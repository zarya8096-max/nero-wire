//! Safe recursive-descent Packet Filter DSL parser and evaluator.
//!
//! Supported examples:
//! - `ip.src == 10.0.0.2`
//! - `tcp.port == 443 && ip.dst == 10.0.2.2`
//! - `protocol == DNS || packet.size > 1024`
//! - `!(protocol == ARP) && tcp.flags contains SYN`

use crate::protocol::ParsedPacket;
use std::net::IpAddr;
use wire_core::{CidrAddr, InputLimits, WireError, WireResult};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    StringLit(String),
    Number(i64),
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
    And,
    Or,
    Not,
    Contains,
    LParen,
    RParen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompareOp {
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
    Contains,
}

#[derive(Debug, Clone)]
enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Compare {
        field: String,
        op: CompareOp,
        rhs: String,
    },
}

/// Compiled safe packet filter expression.
#[derive(Debug, Clone)]
pub struct FilterExpr {
    source: String,
    ast: Option<Expr>,
}

impl FilterExpr {
    /// Parses a filter expression using default security bounds.
    pub fn parse(input: &str) -> WireResult<Self> {
        Self::parse_with_limits(input, &InputLimits::default())
    }

    /// Parses a filter expression enforcing token count and AST depth limits.
    pub fn parse_with_limits(input: &str, limits: &InputLimits) -> WireResult<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Ok(Self {
                source: String::new(),
                ast: None,
            });
        }
        let tokens = tokenize(trimmed, limits.max_filter_tokens)?;
        let mut parser = Parser {
            tokens: &tokens,
            pos: 0,
            max_depth: limits.max_filter_depth,
        };
        let expr = parser.parse_or(0)?;
        if parser.pos < parser.tokens.len() {
            return Err(WireError::ParseError(format!(
                "unexpected trailing token {:?} in filter expression",
                parser.tokens[parser.pos]
            )));
        }
        Ok(Self {
            source: trimmed.to_string(),
            ast: Some(expr),
        })
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// Evaluates the filter expression against a [`ParsedPacket`].
    pub fn matches(&self, pkt: &ParsedPacket) -> bool {
        match &self.ast {
            None => true,
            Some(expr) => eval(expr, pkt),
        }
    }
}

fn tokenize(input: &str, max_tokens: usize) -> WireResult<Vec<Token>> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();

    while i < chars.len() {
        if out.len() >= max_tokens {
            return Err(WireError::ResourceLimitExceeded(format!(
                "filter expression exceeds maximum of {max_tokens} tokens"
            )));
        }
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' => {
                out.push(Token::LParen);
                i += 1;
            }
            ')' => {
                out.push(Token::RParen);
                i += 1;
            }
            '=' if chars.get(i + 1) == Some(&'=') => {
                out.push(Token::Eq);
                i += 2;
            }
            '!' if chars.get(i + 1) == Some(&'=') => {
                out.push(Token::Neq);
                i += 2;
            }
            '!' => {
                out.push(Token::Not);
                i += 1;
            }
            '>' if chars.get(i + 1) == Some(&'=') => {
                out.push(Token::Gte);
                i += 2;
            }
            '>' => {
                out.push(Token::Gt);
                i += 1;
            }
            '<' if chars.get(i + 1) == Some(&'=') => {
                out.push(Token::Lte);
                i += 2;
            }
            '<' => {
                out.push(Token::Lt);
                i += 1;
            }
            '&' if chars.get(i + 1) == Some(&'&') => {
                out.push(Token::And);
                i += 2;
            }
            '|' if chars.get(i + 1) == Some(&'|') => {
                out.push(Token::Or);
                i += 2;
            }
            '"' | '\'' => {
                let quote = c;
                i += 1;
                let mut lit = String::new();
                while i < chars.len() && chars[i] != quote {
                    lit.push(chars[i]);
                    i += 1;
                }
                if i >= chars.len() {
                    return Err(WireError::ParseError(
                        "unterminated string literal in filter".into(),
                    ));
                }
                i += 1;
                out.push(Token::StringLit(lit));
            }
            _ if c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '_' | '-' | '/') => {
                let start = i;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric()
                        || matches!(chars[i], '.' | ':' | '_' | '-' | '/'))
                {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                let lower = word.to_ascii_lowercase();
                match lower.as_str() {
                    "and" => out.push(Token::And),
                    "or" => out.push(Token::Or),
                    "not" => out.push(Token::Not),
                    "contains" => out.push(Token::Contains),
                    _ => {
                        if let Ok(n) = word.parse::<i64>() {
                            out.push(Token::Number(n));
                        } else {
                            out.push(Token::Ident(word));
                        }
                    }
                }
            }
            other => {
                return Err(WireError::ParseError(format!(
                    "unexpected character '{other}' in filter expression"
                )));
            }
        }
    }
    Ok(out)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    max_depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let t = self.tokens.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn parse_or(&mut self, depth: usize) -> WireResult<Expr> {
        if depth > self.max_depth {
            return Err(WireError::ResourceLimitExceeded(
                "filter expression exceeds maximum nesting depth".into(),
            ));
        }
        let mut left = self.parse_and(depth + 1)?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.next();
            let right = self.parse_and(depth + 1)?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self, depth: usize) -> WireResult<Expr> {
        if depth > self.max_depth {
            return Err(WireError::ResourceLimitExceeded(
                "filter expression exceeds maximum nesting depth".into(),
            ));
        }
        let mut left = self.parse_unary(depth + 1)?;
        while matches!(self.peek(), Some(Token::And)) {
            self.next();
            let right = self.parse_unary(depth + 1)?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_unary(&mut self, depth: usize) -> WireResult<Expr> {
        if depth > self.max_depth {
            return Err(WireError::ResourceLimitExceeded(
                "filter expression exceeds maximum nesting depth".into(),
            ));
        }
        if matches!(self.peek(), Some(Token::Not)) {
            self.next();
            let inner = self.parse_unary(depth + 1)?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        if matches!(self.peek(), Some(Token::LParen)) {
            self.next();
            let inner = self.parse_or(depth + 1)?;
            if !matches!(self.next(), Some(Token::RParen)) {
                return Err(WireError::ParseError(
                    "missing closing ')' in filter".into(),
                ));
            }
            return Ok(inner);
        }
        self.parse_comparison()
    }

    fn parse_comparison(&mut self) -> WireResult<Expr> {
        let field = match self.next() {
            Some(Token::Ident(f)) => f.to_ascii_lowercase(),
            other => {
                return Err(WireError::ParseError(format!(
                    "expected field name in filter, got {other:?}"
                )))
            }
        };
        let op = match self.next() {
            Some(Token::Eq) => CompareOp::Eq,
            Some(Token::Neq) => CompareOp::Neq,
            Some(Token::Gt) => CompareOp::Gt,
            Some(Token::Gte) => CompareOp::Gte,
            Some(Token::Lt) => CompareOp::Lt,
            Some(Token::Lte) => CompareOp::Lte,
            Some(Token::Contains) => CompareOp::Contains,
            other => {
                return Err(WireError::ParseError(format!(
                    "expected comparison operator after '{field}', got {other:?}"
                )))
            }
        };
        let rhs = match self.next() {
            Some(Token::Ident(s)) | Some(Token::StringLit(s)) => s,
            Some(Token::Number(n)) => n.to_string(),
            other => {
                return Err(WireError::ParseError(format!(
                    "expected value after operator for '{field}', got {other:?}"
                )))
            }
        };
        Ok(Expr::Compare { field, op, rhs })
    }
}

fn eval(expr: &Expr, pkt: &ParsedPacket) -> bool {
    match expr {
        Expr::And(a, b) => eval(a, pkt) && eval(b, pkt),
        Expr::Or(a, b) => eval(a, pkt) || eval(b, pkt),
        Expr::Not(a) => !eval(a, pkt),
        Expr::Compare { field, op, rhs } => eval_compare(field, *op, rhs, pkt),
    }
}

fn cmp_num(lhs: i64, op: CompareOp, rhs: &str) -> bool {
    let Ok(r) = rhs.parse::<i64>() else {
        return false;
    };
    match op {
        CompareOp::Eq => lhs == r,
        CompareOp::Neq => lhs != r,
        CompareOp::Gt => lhs > r,
        CompareOp::Gte => lhs >= r,
        CompareOp::Lt => lhs < r,
        CompareOp::Lte => lhs <= r,
        CompareOp::Contains => false,
    }
}

fn cmp_str(lhs: &str, op: CompareOp, rhs: &str) -> bool {
    let l = lhs.to_ascii_lowercase();
    let r = rhs.to_ascii_lowercase();
    match op {
        CompareOp::Eq => l == r,
        CompareOp::Neq => l != r,
        CompareOp::Contains => l.contains(&r),
        _ => false,
    }
}

fn cmp_ip(ip: IpAddr, op: CompareOp, rhs: &str) -> bool {
    if let Ok(net) = rhs.parse::<CidrAddr>() {
        return match op {
            CompareOp::Eq => net.contains(ip),
            CompareOp::Neq => !net.contains(ip),
            _ => cmp_str(&ip.to_string(), op, rhs),
        };
    }
    cmp_str(&ip.to_string(), op, rhs)
}

fn eval_compare(field: &str, op: CompareOp, rhs: &str, pkt: &ParsedPacket) -> bool {
    match field {
        "ip.src" => pkt.src_ip.map(|ip| cmp_ip(ip, op, rhs)).unwrap_or(false),
        "ip.dst" => pkt.dst_ip.map(|ip| cmp_ip(ip, op, rhs)).unwrap_or(false),
        "ip.addr" => {
            let m_src = pkt.src_ip.map(|ip| cmp_ip(ip, op, rhs)).unwrap_or(false);
            let m_dst = pkt.dst_ip.map(|ip| cmp_ip(ip, op, rhs)).unwrap_or(false);
            if op == CompareOp::Neq {
                m_src && m_dst
            } else {
                m_src || m_dst
            }
        }
        "udp.srcport" => {
            pkt.tcp_flags.is_none()
                && pkt
                    .src_port
                    .map(|p| cmp_num(p as i64, op, rhs))
                    .unwrap_or(false)
        }
        "udp.dstport" => {
            pkt.tcp_flags.is_none()
                && pkt
                    .dst_port
                    .map(|p| cmp_num(p as i64, op, rhs))
                    .unwrap_or(false)
        }
        "tcp.srcport" => {
            pkt.tcp_flags.is_some()
                && pkt
                    .src_port
                    .map(|p| cmp_num(p as i64, op, rhs))
                    .unwrap_or(false)
        }
        "tcp.dstport" => {
            pkt.tcp_flags.is_some()
                && pkt
                    .dst_port
                    .map(|p| cmp_num(p as i64, op, rhs))
                    .unwrap_or(false)
        }
        "tcp.port" => {
            if pkt.tcp_flags.is_none() {
                return false;
            }
            let s = pkt
                .src_port
                .map(|p| cmp_num(p as i64, op, rhs))
                .unwrap_or(false);
            let d = pkt
                .dst_port
                .map(|p| cmp_num(p as i64, op, rhs))
                .unwrap_or(false);
            if op == CompareOp::Neq {
                s && d
            } else {
                s || d
            }
        }
        "udp.port" => {
            if pkt.tcp_flags.is_some() {
                return false;
            }
            let s = pkt
                .src_port
                .map(|p| cmp_num(p as i64, op, rhs))
                .unwrap_or(false);
            let d = pkt
                .dst_port
                .map(|p| cmp_num(p as i64, op, rhs))
                .unwrap_or(false);
            if op == CompareOp::Neq {
                s && d
            } else {
                s || d
            }
        }
        "port" => {
            let s = pkt
                .src_port
                .map(|p| cmp_num(p as i64, op, rhs))
                .unwrap_or(false);
            let d = pkt
                .dst_port
                .map(|p| cmp_num(p as i64, op, rhs))
                .unwrap_or(false);
            if op == CompareOp::Neq {
                s && d
            } else {
                s || d
            }
        }
        "protocol" | "proto" => cmp_str(&pkt.protocol.to_string(), op, rhs),
        "packet.size" | "length" | "size" => cmp_num(pkt.size as i64, op, rhs),
        "ttl" => pkt.ttl.map(|t| cmp_num(t as i64, op, rhs)).unwrap_or(false),
        "vlan.id" => pkt
            .vlan_id
            .map(|v| cmp_num(v as i64, op, rhs))
            .unwrap_or(false),
        "node" => cmp_str(&pkt.node_id, op, rhs),
        "interface" => cmp_str(&pkt.interface, op, rhs),
        "direction" => cmp_str(&format!("{:?}", pkt.direction), op, rhs),
        "flow" | "flow_id" => cmp_str(&pkt.flow_id, op, rhs),
        "summary" => cmp_str(&pkt.summary, op, rhs),
        "layer" => {
            if op == CompareOp::Neq {
                pkt.layers.iter().all(|l| cmp_str(&l.name, op, rhs))
            } else {
                pkt.layers.iter().any(|l| cmp_str(&l.name, op, rhs))
            }
        }
        "tcp.flags" => pkt
            .tcp_flags
            .map(|f| cmp_str(&f.labels(), op, rhs))
            .unwrap_or(false),
        "dns.qname" => pkt
            .dns
            .as_ref()
            .map(|d| cmp_str(&d.qname, op, rhs))
            .unwrap_or(false),
        "dns.rcode" => pkt
            .dns
            .as_ref()
            .map(|d| cmp_num(d.rcode as i64, op, rhs))
            .unwrap_or(false),
        "http.method" => pkt
            .http
            .as_ref()
            .map(|h| cmp_str(&h.method_or_status, op, rhs))
            .unwrap_or(false),
        "http.status" => pkt
            .http
            .as_ref()
            .filter(|h| !h.is_request)
            .and_then(|h| h.method_or_status.parse::<i64>().ok())
            .map(|code| cmp_num(code, op, rhs))
            .unwrap_or(false),
        "tls.sni" => pkt
            .tls
            .as_ref()
            .and_then(|t| t.sni.as_deref())
            .map(|s| cmp_str(s, op, rhs))
            .unwrap_or(false),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{parse_ethernet_frame, PacketBuilder, PacketDirection, TcpFlags};
    use wire_core::MacAddress;

    #[test]
    fn evaluates_compound_filter_expressions() {
        let raw = PacketBuilder::build_tcp(
            MacAddress::deterministic("a", "eth0"),
            MacAddress::deterministic("b", "eth0"),
            None,
            "10.0.0.2".parse().unwrap(),
            "10.0.2.2".parse().unwrap(),
            64,
            51000,
            443,
            10,
            0,
            TcpFlags {
                syn: true,
                ..Default::default()
            },
            &vec![0u8; 1100],
        );
        let pkt = parse_ethernet_frame(1, 0, "fw", "eth0", PacketDirection::Forwarded, &raw);

        assert!(FilterExpr::parse("ip.src == 10.0.0.2 && tcp.port == 443")
            .unwrap()
            .matches(&pkt));
        assert!(
            FilterExpr::parse("packet.size > 1024 && tcp.flags contains SYN")
                .unwrap()
                .matches(&pkt)
        );
        assert!(!FilterExpr::parse("protocol == DNS").unwrap().matches(&pkt));
        assert!(
            FilterExpr::parse("!(protocol == DNS) || ip.dst == 10.0.2.2")
                .unwrap()
                .matches(&pkt)
        );
    }

    #[test]
    fn rejects_deeply_nested_adversarial_filter() {
        let evil = format!("{}ip.src == 10.0.0.1{}", "(".repeat(80), ")".repeat(80));
        assert!(FilterExpr::parse(&evil).is_err());
    }

    #[test]
    fn supports_cidr_udp_dns_http_and_metadata_fields() {
        let http_raw = PacketBuilder::build_tcp(
            MacAddress::deterministic("a", "eth0"),
            MacAddress::deterministic("b", "eth0"),
            None,
            "10.0.1.10".parse().unwrap(),
            "10.0.2.20".parse().unwrap(),
            64,
            51234,
            80,
            1,
            1,
            TcpFlags {
                psh: true,
                ack: true,
                ..Default::default()
            },
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        );
        let hpkt = parse_ethernet_frame(1, 0, "fw", "eth0", PacketDirection::Forwarded, &http_raw);
        assert!(
            FilterExpr::parse("ip.src == 10.0.1.0/24 && ip.addr == 10.0.2.0/24")
                .unwrap()
                .matches(&hpkt)
        );
        assert!(
            FilterExpr::parse("http.status == 200 && direction == forwarded")
                .unwrap()
                .matches(&hpkt)
        );
        assert!(FilterExpr::parse("layer == TCP && summary contains 200")
            .unwrap()
            .matches(&hpkt));
        let flow_q = format!("flow_id == {}", hpkt.flow_id);
        assert!(FilterExpr::parse(&flow_q).unwrap().matches(&hpkt));

        let dns_payload =
            PacketBuilder::build_dns_payload_with_rcode(0x5555, true, "api.local", 0, 3);
        let dns_raw = PacketBuilder::build_udp(
            MacAddress::deterministic("b", "eth0"),
            MacAddress::deterministic("a", "eth0"),
            None,
            "10.0.2.53".parse().unwrap(),
            "10.0.1.10".parse().unwrap(),
            64,
            53,
            49111,
            &dns_payload,
        );
        let dpkt = parse_ethernet_frame(2, 100, "dns", "eth0", PacketDirection::Outbound, &dns_raw);
        assert!(
            FilterExpr::parse("udp.srcport == 53 && udp.dstport == 49111 && dns.rcode == 3")
                .unwrap()
                .matches(&dpkt)
        );
    }
}

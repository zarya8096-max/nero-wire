//! Binary protocol parsers and builders for Ethernet II, 802.1Q VLAN, ARP, IPv4, IPv6,
//! ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP/1.x, TLS ClientHello metadata, and QUIC metadata.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use wire_core::MacAddress;

/// Highest decoded protocol layer of a packet.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "UPPERCASE")]
pub enum Protocol {
    Ethernet,
    Vlan,
    Arp,
    Ipv4,
    Ipv6,
    Icmp,
    Icmpv6,
    Tcp,
    Udp,
    Dns,
    Dhcp,
    Http,
    Tls,
    Quic,
    Unknown,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Protocol::Ethernet => "ETHERNET",
            Protocol::Vlan => "VLAN",
            Protocol::Arp => "ARP",
            Protocol::Ipv4 => "IPV4",
            Protocol::Ipv6 => "IPV6",
            Protocol::Icmp => "ICMP",
            Protocol::Icmpv6 => "ICMPV6",
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::Dns => "DNS",
            Protocol::Dhcp => "DHCP",
            Protocol::Http => "HTTP",
            Protocol::Tls => "TLS",
            Protocol::Quic => "QUIC",
            Protocol::Unknown => "UNKNOWN",
        };
        write!(f, "{s}")
    }
}

/// Direction of a captured packet relative to a node interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum PacketDirection {
    Inbound,
    #[default]
    Outbound,
    Forwarded,
}

/// Decoded TCP control flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct TcpFlags {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
    pub urg: bool,
}

impl TcpFlags {
    pub fn from_byte(b: u8) -> Self {
        Self {
            fin: (b & 0x01) != 0,
            syn: (b & 0x02) != 0,
            rst: (b & 0x04) != 0,
            psh: (b & 0x08) != 0,
            ack: (b & 0x10) != 0,
            urg: (b & 0x20) != 0,
        }
    }

    pub fn to_byte(self) -> u8 {
        let mut b = 0u8;
        if self.fin {
            b |= 0x01;
        }
        if self.syn {
            b |= 0x02;
        }
        if self.rst {
            b |= 0x04;
        }
        if self.psh {
            b |= 0x08;
        }
        if self.ack {
            b |= 0x10;
        }
        if self.urg {
            b |= 0x20;
        }
        b
    }

    pub fn labels(self) -> String {
        let mut parts = Vec::new();
        if self.syn {
            parts.push("SYN");
        }
        if self.ack {
            parts.push("ACK");
        }
        if self.fin {
            parts.push("FIN");
        }
        if self.rst {
            parts.push("RST");
        }
        if self.psh {
            parts.push("PSH");
        }
        if self.urg {
            parts.push("URG");
        }
        parts.join(",")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HeaderField {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HeaderLayer {
    pub name: String,
    pub fields: Vec<HeaderField>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DnsMetadata {
    pub transaction_id: u16,
    pub is_response: bool,
    pub qname: String,
    pub rcode: u8,
    pub question_count: u16,
    pub answer_count: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HttpMetadata {
    pub is_request: bool,
    pub method_or_status: String,
    pub path_or_reason: String,
    pub host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TlsMetadata {
    pub record_version: String,
    pub handshake_type: String,
    pub sni: Option<String>,
    pub encrypted_payload: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QuicMetadata {
    pub long_header: bool,
    pub version: Option<u32>,
    pub dcid_len: usize,
    pub encrypted_payload: bool,
}

/// Complete decoded representation of a captured network frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ParsedPacket {
    pub id: u64,
    pub timestamp_us: u64,
    pub node_id: String,
    pub interface: String,
    pub direction: PacketDirection,
    pub size: usize,
    pub protocol: Protocol,
    pub src_mac: Option<MacAddress>,
    pub dst_mac: Option<MacAddress>,
    pub vlan_id: Option<u16>,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub ttl: Option<u8>,
    pub tcp_flags: Option<TcpFlags>,
    pub tcp_seq: Option<u32>,
    pub tcp_ack: Option<u32>,
    pub flow_id: String,
    pub summary: String,
    pub encrypted: bool,
    pub dns: Option<DnsMetadata>,
    pub http: Option<HttpMetadata>,
    pub tls: Option<TlsMetadata>,
    pub quic: Option<QuicMetadata>,
    pub layers: Vec<HeaderLayer>,
    /// Raw frame bytes stored hex-encoded in JSON for compact inspection.
    #[serde(with = "hex_serde")]
    #[schemars(with = "String")]
    pub raw: Vec<u8>,
}

mod hex_serde {
    use serde::{de, Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(&s).map_err(de::Error::custom)
    }
}

/// Formats raw packet bytes as a classic 16-byte-per-row hex + ASCII dump.
pub fn hex_dump(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        out.push_str(&format!("{:04x}  ", row * 16));
        for i in 0..16 {
            if let Some(b) = chunk.get(i) {
                out.push_str(&format!("{:02x} ", b));
            } else {
                out.push_str("   ");
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push(' ');
        for b in chunk {
            if b.is_ascii_graphic() || *b == b' ' {
                out.push(*b as char);
            } else {
                out.push('.');
            }
        }
        out.push('\n');
    }
    out
}

/// Parses a raw Ethernet II frame (with optional 802.1Q VLAN tag) into a [`ParsedPacket`].
pub fn parse_ethernet_frame(
    id: u64,
    timestamp_us: u64,
    node_id: impl Into<String>,
    interface: impl Into<String>,
    direction: PacketDirection,
    raw: &[u8],
) -> ParsedPacket {
    let node_id = node_id.into();
    let interface = interface.into();
    let mut pkt = ParsedPacket {
        id,
        timestamp_us,
        node_id,
        interface,
        direction,
        size: raw.len(),
        protocol: Protocol::Unknown,
        src_mac: None,
        dst_mac: None,
        vlan_id: None,
        src_ip: None,
        dst_ip: None,
        src_port: None,
        dst_port: None,
        ttl: None,
        tcp_flags: None,
        tcp_seq: None,
        tcp_ack: None,
        flow_id: "unknown".into(),
        summary: format!("Truncated frame ({} bytes)", raw.len()),
        encrypted: false,
        dns: None,
        http: None,
        tls: None,
        quic: None,
        layers: Vec::new(),
        raw: raw.to_vec(),
    };

    if raw.len() < 14 {
        return pkt;
    }

    let dst_mac = MacAddress([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]]);
    let src_mac = MacAddress([raw[6], raw[7], raw[8], raw[9], raw[10], raw[11]]);
    let mut ethertype = u16::from_be_bytes([raw[12], raw[13]]);
    let mut offset = 14usize;

    pkt.src_mac = Some(src_mac);
    pkt.dst_mac = Some(dst_mac);
    pkt.protocol = Protocol::Ethernet;
    pkt.layers.push(HeaderLayer {
        name: "Ethernet II".into(),
        fields: vec![
            HeaderField {
                name: "src_mac".into(),
                value: src_mac.to_string(),
            },
            HeaderField {
                name: "dst_mac".into(),
                value: dst_mac.to_string(),
            },
            HeaderField {
                name: "ethertype".into(),
                value: format!("0x{ethertype:04x}"),
            },
        ],
    });

    // Optional 802.1Q VLAN tag
    if ethertype == 0x8100 && raw.len() >= offset + 4 {
        let tci = u16::from_be_bytes([raw[offset], raw[offset + 1]]);
        let vid = tci & 0x0fff;
        ethertype = u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]);
        offset += 4;
        pkt.vlan_id = Some(vid);
        pkt.protocol = Protocol::Vlan;
        pkt.layers.push(HeaderLayer {
            name: "802.1Q VLAN".into(),
            fields: vec![
                HeaderField {
                    name: "vlan_id".into(),
                    value: vid.to_string(),
                },
                HeaderField {
                    name: "inner_ethertype".into(),
                    value: format!("0x{ethertype:04x}"),
                },
            ],
        });
    }

    let payload = &raw[offset..];
    match ethertype {
        0x0806 => parse_arp(&mut pkt, payload),
        0x0800 => parse_ipv4(&mut pkt, payload),
        0x86DD => parse_ipv6(&mut pkt, payload),
        _ => {
            pkt.summary = format!("Ethernet 0x{ethertype:04x} {src_mac} -> {dst_mac}");
        }
    }

    pkt.flow_id = compute_flow_id(&pkt);
    pkt
}

fn compute_flow_id(pkt: &ParsedPacket) -> String {
    match (pkt.src_ip, pkt.dst_ip) {
        (Some(sip), Some(dip)) => {
            let sp = pkt.src_port.unwrap_or(0);
            let dp = pkt.dst_port.unwrap_or(0);
            let transport = match pkt.protocol {
                Protocol::Tcp | Protocol::Http | Protocol::Tls => "TCP".to_string(),
                Protocol::Udp | Protocol::Dns | Protocol::Dhcp | Protocol::Quic => {
                    "UDP".to_string()
                }
                other => other.to_string(),
            };
            // Canonical bidirectional L4 flow key so SYN/HTTP/TLS/FIN share one stream ID
            if (sip, sp) <= (dip, dp) {
                format!("{}:{}-{}:{}-{}", sip, sp, dip, dp, transport)
            } else {
                format!("{}:{}-{}:{}-{}", dip, dp, sip, sp, transport)
            }
        }
        _ => match (pkt.src_mac, pkt.dst_mac) {
            (Some(sm), Some(dm)) => format!("{sm}-{dm}-{}", pkt.protocol),
            _ => format!("frame-{}", pkt.id),
        },
    }
}

fn parse_arp(pkt: &mut ParsedPacket, data: &[u8]) {
    pkt.protocol = Protocol::Arp;
    if data.len() < 28 {
        pkt.summary = "Malformed ARP".into();
        return;
    }
    let op = u16::from_be_bytes([data[6], data[7]]);
    let spa = Ipv4Addr::new(data[14], data[15], data[16], data[17]);
    let tpa = Ipv4Addr::new(data[24], data[25], data[26], data[27]);
    pkt.src_ip = Some(IpAddr::V4(spa));
    pkt.dst_ip = Some(IpAddr::V4(tpa));
    let op_str = match op {
        1 => "Request",
        2 => "Reply",
        _ => "Other",
    };
    pkt.layers.push(HeaderLayer {
        name: "ARP".into(),
        fields: vec![
            HeaderField {
                name: "operation".into(),
                value: op_str.into(),
            },
            HeaderField {
                name: "sender_ip".into(),
                value: spa.to_string(),
            },
            HeaderField {
                name: "target_ip".into(),
                value: tpa.to_string(),
            },
        ],
    });
    pkt.summary = format!("ARP {op_str}: who-has {tpa} tell {spa}");
}

fn parse_ipv4(pkt: &mut ParsedPacket, data: &[u8]) {
    pkt.protocol = Protocol::Ipv4;
    if data.len() < 20 {
        pkt.summary = "Truncated IPv4".into();
        return;
    }
    let ihl = ((data[0] & 0x0f) as usize) * 4;
    if ihl < 20 || data.len() < ihl {
        pkt.summary = "Invalid IPv4 header length".into();
        return;
    }
    let total_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let ttl = data[8];
    let proto = data[9];
    let src = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));

    pkt.src_ip = Some(src);
    pkt.dst_ip = Some(dst);
    pkt.ttl = Some(ttl);
    pkt.layers.push(HeaderLayer {
        name: "IPv4".into(),
        fields: vec![
            HeaderField {
                name: "src_ip".into(),
                value: src.to_string(),
            },
            HeaderField {
                name: "dst_ip".into(),
                value: dst.to_string(),
            },
            HeaderField {
                name: "ttl".into(),
                value: ttl.to_string(),
            },
            HeaderField {
                name: "protocol".into(),
                value: proto.to_string(),
            },
            HeaderField {
                name: "total_len".into(),
                value: total_len.to_string(),
            },
        ],
    });

    let end = total_len.min(data.len()).max(ihl);
    let l4 = &data[ihl..end];
    match proto {
        1 => parse_icmp(pkt, l4, false),
        6 => parse_tcp(pkt, l4),
        17 => parse_udp(pkt, l4),
        _ => pkt.summary = format!("IPv4 proto={proto} {src} -> {dst}"),
    }
}

fn parse_ipv6(pkt: &mut ParsedPacket, data: &[u8]) {
    pkt.protocol = Protocol::Ipv6;
    if data.len() < 40 {
        pkt.summary = "Truncated IPv6".into();
        return;
    }
    let payload_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    let next_hdr = data[6];
    let hop_limit = data[7];
    let mut s = [0u8; 16];
    let mut d = [0u8; 16];
    s.copy_from_slice(&data[8..24]);
    d.copy_from_slice(&data[24..40]);
    let src = IpAddr::V6(Ipv6Addr::from(s));
    let dst = IpAddr::V6(Ipv6Addr::from(d));

    pkt.src_ip = Some(src);
    pkt.dst_ip = Some(dst);
    pkt.ttl = Some(hop_limit);
    pkt.layers.push(HeaderLayer {
        name: "IPv6".into(),
        fields: vec![
            HeaderField {
                name: "src_ip".into(),
                value: src.to_string(),
            },
            HeaderField {
                name: "dst_ip".into(),
                value: dst.to_string(),
            },
            HeaderField {
                name: "hop_limit".into(),
                value: hop_limit.to_string(),
            },
            HeaderField {
                name: "next_header".into(),
                value: next_hdr.to_string(),
            },
            HeaderField {
                name: "payload_len".into(),
                value: payload_len.to_string(),
            },
        ],
    });

    let end = (40 + payload_len).min(data.len());
    let l4 = &data[40..end];
    match next_hdr {
        58 => parse_icmp(pkt, l4, true),
        6 => parse_tcp(pkt, l4),
        17 => parse_udp(pkt, l4),
        _ => pkt.summary = format!("IPv6 next_hdr={next_hdr} {src} -> {dst}"),
    }
}

fn parse_icmp(pkt: &mut ParsedPacket, data: &[u8], is_v6: bool) {
    pkt.protocol = if is_v6 {
        Protocol::Icmpv6
    } else {
        Protocol::Icmp
    };
    if data.len() < 4 {
        pkt.summary = "Truncated ICMP".into();
        return;
    }
    let icmp_type = data[0];
    let code = data[1];
    let label = match (is_v6, icmp_type) {
        (false, 8) | (true, 128) => "Echo Request",
        (false, 0) | (true, 129) => "Echo Reply",
        (false, 3) | (true, 1) => "Destination Unreachable",
        (false, 11) | (true, 3) => "Time Exceeded",
        _ => "Message",
    };
    pkt.layers.push(HeaderLayer {
        name: if is_v6 { "ICMPv6" } else { "ICMP" }.into(),
        fields: vec![
            HeaderField {
                name: "type".into(),
                value: format!("{icmp_type} ({label})"),
            },
            HeaderField {
                name: "code".into(),
                value: code.to_string(),
            },
        ],
    });
    pkt.summary = format!("{} {label} (type={icmp_type}, code={code})", pkt.protocol);
}

fn parse_tcp(pkt: &mut ParsedPacket, data: &[u8]) {
    pkt.protocol = Protocol::Tcp;
    if data.len() < 20 {
        pkt.summary = "Truncated TCP".into();
        return;
    }
    let src_port = u16::from_be_bytes([data[0], data[1]]);
    let dst_port = u16::from_be_bytes([data[2], data[3]]);
    let seq = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let ack = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    let data_off = (((data[12] >> 4) as usize) * 4).max(20);
    let flags = TcpFlags::from_byte(data[13]);
    let window = u16::from_be_bytes([data[14], data[15]]);

    pkt.src_port = Some(src_port);
    pkt.dst_port = Some(dst_port);
    pkt.tcp_flags = Some(flags);
    pkt.tcp_seq = Some(seq);
    pkt.tcp_ack = Some(ack);
    pkt.layers.push(HeaderLayer {
        name: "TCP".into(),
        fields: vec![
            HeaderField {
                name: "src_port".into(),
                value: src_port.to_string(),
            },
            HeaderField {
                name: "dst_port".into(),
                value: dst_port.to_string(),
            },
            HeaderField {
                name: "seq".into(),
                value: seq.to_string(),
            },
            HeaderField {
                name: "ack".into(),
                value: ack.to_string(),
            },
            HeaderField {
                name: "flags".into(),
                value: flags.labels(),
            },
            HeaderField {
                name: "window".into(),
                value: window.to_string(),
            },
        ],
    });

    let app = if data.len() > data_off {
        &data[data_off..]
    } else {
        &[]
    };
    if !app.is_empty() {
        if try_parse_tls(pkt, app) {
            return;
        }
        if try_parse_http(pkt, app) {
            return;
        }
    }
    pkt.summary = format!(
        "TCP {src_port} -> {dst_port} [{}] Seq={seq} Ack={ack} Len={}",
        flags.labels(),
        app.len()
    );
}

fn parse_udp(pkt: &mut ParsedPacket, data: &[u8]) {
    pkt.protocol = Protocol::Udp;
    if data.len() < 8 {
        pkt.summary = "Truncated UDP".into();
        return;
    }
    let src_port = u16::from_be_bytes([data[0], data[1]]);
    let dst_port = u16::from_be_bytes([data[2], data[3]]);
    let udp_len = u16::from_be_bytes([data[4], data[5]]);
    pkt.src_port = Some(src_port);
    pkt.dst_port = Some(dst_port);
    pkt.layers.push(HeaderLayer {
        name: "UDP".into(),
        fields: vec![
            HeaderField {
                name: "src_port".into(),
                value: src_port.to_string(),
            },
            HeaderField {
                name: "dst_port".into(),
                value: dst_port.to_string(),
            },
            HeaderField {
                name: "length".into(),
                value: udp_len.to_string(),
            },
        ],
    });

    let app = &data[8..];
    if (src_port == 53 || dst_port == 53) && try_parse_dns(pkt, app) {
        return;
    }
    if (src_port == 67 || src_port == 68 || dst_port == 67 || dst_port == 68)
        && try_parse_dhcp(pkt, app)
    {
        return;
    }
    if (src_port == 443 || dst_port == 443) && try_parse_quic(pkt, app) {
        return;
    }
    pkt.summary = format!("UDP {src_port} -> {dst_port} Len={}", app.len());
}

fn try_parse_dns(pkt: &mut ParsedPacket, data: &[u8]) -> bool {
    if data.len() < 12 {
        return false;
    }
    let txid = u16::from_be_bytes([data[0], data[1]]);
    let flags = u16::from_be_bytes([data[2], data[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([data[4], data[5]]);
    let ancount = u16::from_be_bytes([data[6], data[7]]);

    // Decode first QNAME safely
    let mut labels = Vec::new();
    let mut idx = 12usize;
    while idx < data.len() {
        let len = data[idx] as usize;
        idx += 1;
        if len == 0 || len >= 64 || idx + len > data.len() {
            break;
        }
        labels.push(String::from_utf8_lossy(&data[idx..idx + len]).to_string());
        idx += len;
    }
    let qname = if labels.is_empty() {
        "<root>".to_string()
    } else {
        labels.join(".")
    };

    pkt.protocol = Protocol::Dns;
    pkt.dns = Some(DnsMetadata {
        transaction_id: txid,
        is_response,
        qname: qname.clone(),
        rcode,
        question_count: qdcount,
        answer_count: ancount,
    });
    pkt.layers.push(HeaderLayer {
        name: "DNS".into(),
        fields: vec![
            HeaderField {
                name: "txid".into(),
                value: format!("0x{txid:04x}"),
            },
            HeaderField {
                name: "type".into(),
                value: if is_response { "Response" } else { "Query" }.into(),
            },
            HeaderField {
                name: "qname".into(),
                value: qname.clone(),
            },
            HeaderField {
                name: "answers".into(),
                value: ancount.to_string(),
            },
        ],
    });
    pkt.summary = if is_response {
        format!("DNS Response 0x{txid:04x} {qname} (answers={ancount}, rcode={rcode})")
    } else {
        format!("DNS Query 0x{txid:04x} {qname}")
    };
    true
}

fn try_parse_dhcp(pkt: &mut ParsedPacket, data: &[u8]) -> bool {
    // DHCP/BOOTP minimum 240 bytes including 4-byte magic cookie 99.130.83.99
    if data.len() < 240 || data[236..240] != [99, 130, 83, 99] {
        return false;
    }
    let op = data[0];
    let xid = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let yiaddr = Ipv4Addr::new(data[16], data[17], data[18], data[19]);
    let mut msg_type = None;
    let mut i = 240;
    while i + 1 < data.len() {
        let opt = data[i];
        if opt == 255 {
            break;
        }
        if opt == 0 {
            i += 1;
            continue;
        }
        let len = data[i + 1] as usize;
        if i + 2 + len > data.len() {
            break;
        }
        if opt == 53 && len == 1 {
            msg_type = Some(data[i + 2]);
        }
        i += 2 + len;
    }
    let mt_name = match msg_type {
        Some(1) => "DISCOVER",
        Some(2) => "OFFER",
        Some(3) => "REQUEST",
        Some(5) => "ACK",
        Some(6) => "NAK",
        Some(7) => "RELEASE",
        _ => {
            if op == 1 {
                "BOOTREQUEST"
            } else {
                "BOOTREPLY"
            }
        }
    };
    pkt.protocol = Protocol::Dhcp;
    pkt.layers.push(HeaderLayer {
        name: "DHCP".into(),
        fields: vec![
            HeaderField {
                name: "message_type".into(),
                value: mt_name.into(),
            },
            HeaderField {
                name: "xid".into(),
                value: format!("0x{xid:08x}"),
            },
            HeaderField {
                name: "yiaddr".into(),
                value: yiaddr.to_string(),
            },
        ],
    });
    pkt.summary = format!("DHCP {mt_name} xid=0x{xid:08x} yiaddr={yiaddr}");
    true
}

fn try_parse_http(pkt: &mut ParsedPacket, data: &[u8]) -> bool {
    let text = match std::str::from_utf8(data) {
        Ok(t) => t,
        Err(_) => return false,
    };
    let first_line = text.lines().next().unwrap_or("");
    let methods = [
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "PATCH ", "OPTIONS ",
    ];
    let is_req = methods.iter().any(|m| first_line.starts_with(m));
    let is_resp = first_line.starts_with("HTTP/1.");
    if !is_req && !is_resp {
        return false;
    }
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 {
        return false;
    }
    let host = text
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("host:"))
        .map(|l| l[5..].trim().to_string());

    let (method_or_status, path_or_reason) = if is_req {
        (parts[0].to_string(), parts[1].to_string())
    } else {
        (
            parts[1].to_string(),
            parts.get(2..).map(|s| s.join(" ")).unwrap_or_default(),
        )
    };
    pkt.protocol = Protocol::Http;
    pkt.http = Some(HttpMetadata {
        is_request: is_req,
        method_or_status: method_or_status.clone(),
        path_or_reason: path_or_reason.clone(),
        host: host.clone(),
    });
    pkt.layers.push(HeaderLayer {
        name: "HTTP/1.x".into(),
        fields: vec![
            HeaderField {
                name: if is_req { "method" } else { "status" }.into(),
                value: method_or_status.clone(),
            },
            HeaderField {
                name: if is_req { "path" } else { "reason" }.into(),
                value: path_or_reason.clone(),
            },
            HeaderField {
                name: "host".into(),
                value: host.unwrap_or_else(|| "-".into()),
            },
        ],
    });
    pkt.summary = format!("HTTP {method_or_status} {path_or_reason}");
    true
}

fn try_parse_tls(pkt: &mut ParsedPacket, data: &[u8]) -> bool {
    // TLS record: content_type in 0x14..=0x17, major version 0x03, minor 0x00..=0x04
    if data.len() < 6 || !(0x14..=0x17).contains(&data[0]) || data[1] != 0x03 || data[2] > 0x04 {
        return false;
    }
    let version = match (data[1], data[2]) {
        (3, 1) => "TLS 1.0",
        (3, 2) => "TLS 1.1",
        (3, 3) => "TLS 1.2/1.3",
        (3, 4) => "TLS 1.3",
        _ => "TLS",
    };
    let mut handshake_type = match data[0] {
        0x14 => "ChangeCipherSpec",
        0x15 => "Alert",
        0x16 => "Handshake",
        0x17 => "ApplicationData (Encrypted)",
        _ => "Record",
    }
    .to_string();
    let mut sni = None;

    // Parse ClientHello SNI metadata safely without claiming decryption
    if data[0] == 0x16 && data.len() > 43 && data[5] == 0x01 {
        handshake_type = "ClientHello".into();
        sni = extract_tls_sni(&data[5..]);
    } else if data[0] == 0x16 && data.len() > 6 && data[5] == 0x02 {
        handshake_type = "ServerHello".into();
    }

    pkt.protocol = Protocol::Tls;
    pkt.encrypted = data[0] == 0x17;
    pkt.tls = Some(TlsMetadata {
        record_version: version.into(),
        handshake_type: handshake_type.clone(),
        sni: sni.clone(),
        encrypted_payload: pkt.encrypted,
    });
    pkt.layers.push(HeaderLayer {
        name: "TLS Metadata".into(),
        fields: vec![
            HeaderField {
                name: "version".into(),
                value: version.into(),
            },
            HeaderField {
                name: "record".into(),
                value: handshake_type.clone(),
            },
            HeaderField {
                name: "sni".into(),
                value: sni.clone().unwrap_or_else(|| "-".into()),
            },
            HeaderField {
                name: "payload_state".into(),
                value: if pkt.encrypted {
                    "encrypted (not decrypted)".into()
                } else {
                    "handshake metadata".into()
                },
            },
        ],
    });
    pkt.summary = match sni {
        Some(host) => format!("{version} {handshake_type} SNI={host}"),
        None => format!("{version} {handshake_type}"),
    };
    true
}

fn extract_tls_sni(hs: &[u8]) -> Option<String> {
    // Handshake: type(1) + len(3) + client_version(2) + random(32) = 38 bytes
    if hs.len() < 39 {
        return None;
    }
    let mut pos = 38;
    let sid_len = *hs.get(pos)? as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*hs.get(pos)?, *hs.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    let comp_len = *hs.get(pos)? as usize;
    pos += 1 + comp_len;
    let ext_total = u16::from_be_bytes([*hs.get(pos)?, *hs.get(pos + 1)?]) as usize;
    pos += 2;
    let end = (pos + ext_total).min(hs.len());
    while pos + 4 <= end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // SNI list: list_len(2) + name_type(1) + name_len(2) + name
            let name_len = u16::from_be_bytes([hs[pos + 3], hs[pos + 4]]) as usize;
            if 5 + name_len <= ext_len {
                return std::str::from_utf8(&hs[pos + 5..pos + 5 + name_len])
                    .ok()
                    .map(String::from);
            }
        }
        pos += ext_len;
    }
    None
}

fn try_parse_quic(pkt: &mut ParsedPacket, data: &[u8]) -> bool {
    if data.len() < 7 {
        return false;
    }
    // QUIC Long Header: bit 7 (header form) == 1 and bit 6 (fixed bit) == 1
    let is_long = (data[0] & 0xC0) == 0xC0;
    if !is_long {
        return false;
    }
    let version = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
    let dcid_len = data[5] as usize;
    if 6 + dcid_len > data.len() {
        return false;
    }
    pkt.protocol = Protocol::Quic;
    pkt.encrypted = true;
    pkt.quic = Some(QuicMetadata {
        long_header: true,
        version: Some(version),
        dcid_len,
        encrypted_payload: true,
    });
    pkt.layers.push(HeaderLayer {
        name: "QUIC Metadata".into(),
        fields: vec![
            HeaderField {
                name: "header_form".into(),
                value: "Long".into(),
            },
            HeaderField {
                name: "version".into(),
                value: format!("0x{version:08x}"),
            },
            HeaderField {
                name: "dcid_len".into(),
                value: dcid_len.to_string(),
            },
            HeaderField {
                name: "payload_state".into(),
                value: "encrypted (not decrypted)".into(),
            },
        ],
    });
    pkt.summary = format!("QUIC Long Header v=0x{version:08x} dcid_len={dcid_len} [encrypted]");
    true
}

/// Real binary Ethernet/IP/Transport/App frame encoder used by the simulator and tests.
pub struct PacketBuilder;

impl PacketBuilder {
    fn ethernet_header(
        dst: MacAddress,
        src: MacAddress,
        vlan: Option<u16>,
        ethertype: u16,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(18);
        buf.extend_from_slice(&dst.octets());
        buf.extend_from_slice(&src.octets());
        if let Some(vid) = vlan {
            buf.extend_from_slice(&0x8100u16.to_be_bytes());
            buf.extend_from_slice(&(vid & 0x0fff).to_be_bytes());
        }
        buf.extend_from_slice(&ethertype.to_be_bytes());
        buf
    }

    fn ipv4_header(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        proto: u8,
        ttl: u8,
        payload_len: usize,
    ) -> Vec<u8> {
        let total_len = (20 + payload_len).min(u16::MAX as usize) as u16;
        let mut hdr = vec![
            0x45,
            0x00,
            (total_len >> 8) as u8,
            total_len as u8,
            0x00,
            0x01,
            0x40,
            0x00,
            ttl,
            proto,
            0x00,
            0x00,
        ];
        hdr.extend_from_slice(&src.octets());
        hdr.extend_from_slice(&dst.octets());
        let csum = internet_checksum(&hdr);
        hdr[10] = (csum >> 8) as u8;
        hdr[11] = csum as u8;
        hdr
    }

    fn ipv6_header(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        next_hdr: u8,
        hop_limit: u8,
        payload_len: usize,
    ) -> Vec<u8> {
        let plen = payload_len.min(u16::MAX as usize) as u16;
        let mut hdr = vec![
            0x60,
            0x00,
            0x00,
            0x00,
            (plen >> 8) as u8,
            plen as u8,
            next_hdr,
            hop_limit,
        ];
        hdr.extend_from_slice(&src.octets());
        hdr.extend_from_slice(&dst.octets());
        hdr
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_ip_frame(
        src_mac: MacAddress,
        dst_mac: MacAddress,
        vlan: Option<u16>,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        proto: u8,
        ttl: u8,
        l4_payload: &[u8],
    ) -> Vec<u8> {
        match (src_ip, dst_ip) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                let mut out = Self::ethernet_header(dst_mac, src_mac, vlan, 0x0800);
                out.extend_from_slice(&Self::ipv4_header(s, d, proto, ttl, l4_payload.len()));
                out.extend_from_slice(l4_payload);
                out
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                let next = if proto == 1 { 58 } else { proto };
                let mut out = Self::ethernet_header(dst_mac, src_mac, vlan, 0x86DD);
                out.extend_from_slice(&Self::ipv6_header(s, d, next, ttl, l4_payload.len()));
                out.extend_from_slice(l4_payload);
                out
            }
            _ => Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_icmp_echo(
        src_mac: MacAddress,
        dst_mac: MacAddress,
        vlan: Option<u16>,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        ttl: u8,
        is_reply: bool,
        seq: u16,
        payload_bytes: usize,
    ) -> Vec<u8> {
        let is_v6 = matches!(src_ip, IpAddr::V6(_));
        let icmp_type = match (is_v6, is_reply) {
            (false, false) => 8,
            (false, true) => 0,
            (true, false) => 128,
            (true, true) => 129,
        };
        let mut l4 = vec![icmp_type, 0, 0, 0, 0x00, 0x01, (seq >> 8) as u8, seq as u8];
        l4.resize(8 + payload_bytes, 0x42);
        let csum = internet_checksum(&l4);
        l4[2] = (csum >> 8) as u8;
        l4[3] = csum as u8;
        Self::build_ip_frame(src_mac, dst_mac, vlan, src_ip, dst_ip, 1, ttl, &l4)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_icmp_time_exceeded(
        src_mac: MacAddress,
        dst_mac: MacAddress,
        vlan: Option<u16>,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        ttl: u8,
    ) -> Vec<u8> {
        let is_v6 = matches!(src_ip, IpAddr::V6(_));
        let icmp_type = if is_v6 { 3 } else { 11 };
        let mut l4 = vec![icmp_type, 0, 0, 0, 0, 0, 0, 0];
        let csum = internet_checksum(&l4);
        l4[2] = (csum >> 8) as u8;
        l4[3] = csum as u8;
        Self::build_ip_frame(src_mac, dst_mac, vlan, src_ip, dst_ip, 1, ttl, &l4)
    }

    /// Builds a valid BOOTP/DHCP payload (magic cookie 99.130.83.99 + option 53 message type).
    pub fn build_dhcp_payload(op: u8, xid: u32, msg_type: u8, yiaddr: Ipv4Addr) -> Vec<u8> {
        let mut buf = vec![0u8; 244];
        buf[0] = op;
        buf[1] = 1; // htype Ethernet
        buf[2] = 6; // hlen
        buf[4..8].copy_from_slice(&xid.to_be_bytes());
        buf[16..20].copy_from_slice(&yiaddr.octets());
        buf[236..240].copy_from_slice(&[99, 130, 83, 99]); // DHCP magic cookie
        buf[240] = 53; // Option 53: DHCP Message Type
        buf[241] = 1;
        buf[242] = msg_type;
        buf[243] = 255; // End
        buf
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_tcp(
        src_mac: MacAddress,
        dst_mac: MacAddress,
        vlan: Option<u16>,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        ttl: u8,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: TcpFlags,
        app_payload: &[u8],
    ) -> Vec<u8> {
        let mut l4 = Vec::with_capacity(20 + app_payload.len());
        l4.extend_from_slice(&src_port.to_be_bytes());
        l4.extend_from_slice(&dst_port.to_be_bytes());
        l4.extend_from_slice(&seq.to_be_bytes());
        l4.extend_from_slice(&ack.to_be_bytes());
        l4.push(0x50); // data offset 5 * 4 = 20
        l4.push(flags.to_byte());
        l4.extend_from_slice(&65535u16.to_be_bytes());
        l4.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
        l4.extend_from_slice(&0u16.to_be_bytes()); // urgent pointer
        l4.extend_from_slice(app_payload);
        Self::build_ip_frame(src_mac, dst_mac, vlan, src_ip, dst_ip, 6, ttl, &l4)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_udp(
        src_mac: MacAddress,
        dst_mac: MacAddress,
        vlan: Option<u16>,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        ttl: u8,
        src_port: u16,
        dst_port: u16,
        app_payload: &[u8],
    ) -> Vec<u8> {
        let len = (8 + app_payload.len()).min(u16::MAX as usize) as u16;
        let mut l4 = Vec::with_capacity(len as usize);
        l4.extend_from_slice(&src_port.to_be_bytes());
        l4.extend_from_slice(&dst_port.to_be_bytes());
        l4.extend_from_slice(&len.to_be_bytes());
        l4.extend_from_slice(&0u16.to_be_bytes());
        l4.extend_from_slice(app_payload);
        Self::build_ip_frame(src_mac, dst_mac, vlan, src_ip, dst_ip, 17, ttl, &l4)
    }

    pub fn build_dns_payload(
        txid: u16,
        is_response: bool,
        qname: &str,
        answer_count: u16,
    ) -> Vec<u8> {
        Self::build_dns_payload_with_rcode(txid, is_response, qname, answer_count, 0)
    }

    pub fn build_dns_payload_with_rcode(
        txid: u16,
        is_response: bool,
        qname: &str,
        answer_count: u16,
        rcode: u8,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&txid.to_be_bytes());
        let flags: u16 = if is_response {
            0x8180 | u16::from(rcode & 0x0f)
        } else {
            0x0100
        };
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        buf.extend_from_slice(&answer_count.to_be_bytes()); // ANCOUNT
        buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        for label in qname.split('.') {
            if !label.is_empty() && label.len() < 64 {
                buf.push(label.len() as u8);
                buf.extend_from_slice(label.as_bytes());
            }
        }
        buf.push(0);
        buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
        buf
    }

    /// Builds a minimal RFC 8446 / TLS 1.2 ClientHello record carrying an unencrypted SNI extension
    /// for realistic HTTPS/TLS metadata inspection (application payload remains strictly encrypted).
    pub fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let host = sni.as_bytes();
        // SNI extension: type(2)=0x0000, ext_len(2), list_len(2), name_type(1)=0, name_len(2), name
        let sni_list_len = (3 + host.len()) as u16;
        let sni_ext_len = 2 + sni_list_len;
        let mut exts = Vec::with_capacity(4 + sni_ext_len as usize);
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&sni_ext_len.to_be_bytes());
        exts.extend_from_slice(&sni_list_len.to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
        exts.extend_from_slice(host);

        let mut body = Vec::with_capacity(64 + exts.len());
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0x42; 32]); // Client Random
        body.push(0); // Session ID len = 0
        body.extend_from_slice(&2u16.to_be_bytes()); // Cipher suites len = 2
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[0x01, 0x00]); // Compression: null
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs_len = body.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01); // HandshakeType::ClientHello
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.push(0x16); // ContentType::Handshake
        rec.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record header
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    pub fn build_arp(
        src_mac: MacAddress,
        dst_mac: MacAddress,
        is_reply: bool,
        sender_ip: Ipv4Addr,
        target_ip: Ipv4Addr,
    ) -> Vec<u8> {
        let mut out = Self::ethernet_header(dst_mac, src_mac, None, 0x0806);
        out.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
        out.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4
        out.push(6);
        out.push(4);
        out.extend_from_slice(&(if is_reply { 2u16 } else { 1u16 }).to_be_bytes());
        out.extend_from_slice(&src_mac.octets());
        out.extend_from_slice(&sender_ip.octets());
        out.extend_from_slice(&dst_mac.octets());
        out.extend_from_slice(&target_ip.octets());
        out
    }
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&byte) = rem.first() {
        sum += (byte as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_http_and_dns_and_vlan_frames() {
        let smac = MacAddress::deterministic("client", "eth0");
        let dmac = MacAddress::deterministic("server", "eth0");
        let sip: IpAddr = "10.0.1.2".parse().unwrap();
        let dip: IpAddr = "10.0.2.2".parse().unwrap();

        let http_raw = PacketBuilder::build_tcp(
            smac,
            dmac,
            Some(20),
            sip,
            dip,
            64,
            51234,
            80,
            100,
            1,
            TcpFlags {
                psh: true,
                ack: true,
                ..Default::default()
            },
            b"GET /health HTTP/1.1\r\nHost: web.local\r\n\r\n",
        );
        let pkt = parse_ethernet_frame(
            1,
            1000,
            "router",
            "eth0",
            PacketDirection::Forwarded,
            &http_raw,
        );
        assert_eq!(pkt.protocol, Protocol::Http);
        assert_eq!(pkt.vlan_id, Some(20));
        assert_eq!(pkt.src_ip, Some(sip));
        assert_eq!(pkt.dst_ip, Some(dip));
        assert_eq!(pkt.dst_port, Some(80));
        assert_eq!(pkt.http.as_ref().unwrap().method_or_status, "GET");
        assert_eq!(
            pkt.http.as_ref().unwrap().host.as_deref(),
            Some("web.local")
        );

        let dns_payload = PacketBuilder::build_dns_payload(0x1234, false, "api.office.local", 0);
        let dns_raw =
            PacketBuilder::build_udp(smac, dmac, None, sip, dip, 64, 49000, 53, &dns_payload);
        let dpkt = parse_ethernet_frame(2, 2000, "dns", "eth0", PacketDirection::Inbound, &dns_raw);
        assert_eq!(dpkt.protocol, Protocol::Dns);
        assert_eq!(dpkt.dns.as_ref().unwrap().qname, "api.office.local");
    }

    #[test]
    fn parses_tls_application_data_as_encrypted_never_decrypted() {
        let smac = MacAddress::deterministic("a", "eth0");
        let dmac = MacAddress::deterministic("b", "eth0");
        let tls_app_record = [
            0x17, 0x03, 0x03, 0x00, 0x08, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04,
        ];
        let raw = PacketBuilder::build_tcp(
            smac,
            dmac,
            None,
            "10.0.1.2".parse().unwrap(),
            "10.0.2.2".parse().unwrap(),
            64,
            50000,
            443,
            1,
            1,
            TcpFlags {
                psh: true,
                ack: true,
                ..Default::default()
            },
            &tls_app_record,
        );
        let pkt = parse_ethernet_frame(3, 3000, "fw", "eth0", PacketDirection::Forwarded, &raw);
        assert_eq!(pkt.protocol, Protocol::Tls);
        assert!(pkt.encrypted);
        assert!(pkt.tls.as_ref().unwrap().encrypted_payload);
    }

    #[test]
    fn flow_id_unifies_tcp_handshake_http_and_tls_on_same_five_tuple() {
        let smac = MacAddress::deterministic("a", "eth0");
        let dmac = MacAddress::deterministic("b", "eth0");
        let sip: IpAddr = "10.0.1.2".parse().unwrap();
        let dip: IpAddr = "10.0.2.2".parse().unwrap();

        let syn_raw = PacketBuilder::build_tcp(
            smac,
            dmac,
            None,
            sip,
            dip,
            64,
            51234,
            80,
            10,
            0,
            TcpFlags {
                syn: true,
                ..Default::default()
            },
            b"",
        );
        let http_raw = PacketBuilder::build_tcp(
            dmac,
            smac,
            None,
            dip,
            sip,
            64,
            80,
            51234,
            20,
            11,
            TcpFlags {
                psh: true,
                ack: true,
                ..Default::default()
            },
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        );
        let p_syn = parse_ethernet_frame(1, 0, "n1", "eth0", PacketDirection::Outbound, &syn_raw);
        let p_http = parse_ethernet_frame(2, 10, "n1", "eth0", PacketDirection::Inbound, &http_raw);
        assert_eq!(p_syn.flow_id, p_http.flow_id);
    }
}

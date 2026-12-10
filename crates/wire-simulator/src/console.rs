//! Explicitly sandboxed Simulated Node Console for Simulation Mode.
//!
//! IMPORTANT: This console NEVER invokes a host OS shell or executes host processes.
//! Every command runs deterministically inside the simulated node's network stack.

use crate::engine::SimulationEngine;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use wire_core::{WireError, WireResult};

/// Result of executing a command inside a simulated node's console.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConsoleResult {
    pub node_id: String,
    pub mode: String,
    pub command: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Executes a defined command inside `node_id`'s simulated network console.
pub fn execute_console_command(
    engine: &mut SimulationEngine,
    node_id: &str,
    command: &str,
) -> WireResult<ConsoleResult> {
    let node = engine
        .topology
        .node(node_id)
        .ok_or_else(|| WireError::NotFound(format!("node '{node_id}' not found")))?
        .clone();

    if !node.enabled {
        return Ok(ConsoleResult {
            node_id: node_id.to_string(),
            mode: "simulated_console".into(),
            command: command.to_string(),
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("node '{node_id}' is powered off / disabled\n"),
        });
    }

    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Ok(ConsoleResult {
            node_id: node_id.to_string(),
            mode: "simulated_console".into(),
            command: String::new(),
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        });
    }

    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    let cmd = parts[0];
    let args = &parts[1..];

    let (exit_code, stdout, stderr) = match cmd {
        "help" => (
            0,
            format!(
                "[sim-console:{node_id}] Available simulated commands (isolated from host OS):\n  \
                 ip addr | ip route | arp | ping [-c N] [-s BYTES] <target> | traceroute <target>\n  \
                 dig <hostname> [@server] | curl <host[:port][/path]> | ss | fw status | dhcp renew\n  \
                 hostname | uname | env | services | help\n"
            ),
            String::new(),
        ),
        "hostname" => (0, format!("{}\n", node.name), String::new()),
        "uname" => (
            0,
            format!("NeroWire-SimOS {} {} (sandboxed-console)\n", node.os_runtime, node.node_type),
            String::new(),
        ),
        "env" => {
            let mut out = String::new();
            out.push_str(&format!("NEROWIRE_NODE={}\nNEROWIRE_MODE=simulation\n", node.id));
            for (k, v) in &node.env {
                out.push_str(&format!("{k}={v}\n"));
            }
            (0, out, String::new())
        }
        "ip" => match args.first().copied() {
            Some("addr") | Some("a") | Some("address") | None => {
                let mut out = String::new();
                for (idx, iface) in node.interfaces.iter().enumerate() {
                    let state = if iface.enabled { "UP" } else { "DOWN" };
                    let mac = iface
                        .mac
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| "00:00:00:00:00:00".into());
                    out.push_str(&format!(
                        "{}: {}: <{state}> mtu {}\n    link/ether {mac}\n",
                        idx + 1,
                        iface.name,
                        iface.mtu
                    ));
                    if let Some(ip4) = iface.address {
                        out.push_str(&format!("    inet {ip4}\n"));
                    }
                    if let Some(ip6) = iface.ipv6_address {
                        out.push_str(&format!("    inet6 {ip6}\n"));
                    }
                    if let Some(vid) = iface.vlan_id {
                        out.push_str(&format!("    vlan id {vid}\n"));
                    }
                }
                (0, out, String::new())
            }
            Some("route") | Some("r") => {
                let mut out = String::new();
                for iface in &node.interfaces {
                    if let Some(c) = iface.address {
                        out.push_str(&format!(
                            "{}/{} dev {} proto kernel scope link\n",
                            c.network(),
                            c.prefix_len(),
                            iface.name
                        ));
                    }
                    if let Some(c6) = iface.ipv6_address {
                        out.push_str(&format!(
                            "{}/{} dev {} proto kernel scope link\n",
                            c6.network(),
                            c6.prefix_len(),
                            iface.name
                        ));
                    }
                }
                for r in engine.topology.effective_routes_for(node_id) {
                    let gw = r
                        .gateway
                        .map(|g| format!("via {g} "))
                        .unwrap_or_default();
                    let dev = r
                        .interface
                        .map(|i| format!("dev {i} "))
                        .unwrap_or_default();
                    out.push_str(&format!(
                        "{} {gw}{dev}metric {}\n",
                        r.destination, r.metric
                    ));
                }
                (0, out, String::new())
            }
            Some(sub) => (2, String::new(), format!("ip: unsupported subcommand '{sub}'\n")),
        },
        "arp" => {
            let mut out = String::from("Address                  HWaddress           Iface\n");
            for link in &engine.topology.links {
                if !link.up {
                    continue;
                }
                for iface in &node.interfaces {
                    if let Some(peer) = link.peer_of(node_id, &iface.name) {
                        if let Some(pn) = engine.topology.node(&peer.node) {
                            if let Some(pi) = pn.interface(&peer.interface) {
                                let ip_s = pi
                                    .address
                                    .map(|a| a.addr().to_string())
                                    .unwrap_or_else(|| "-".into());
                                let mac_s = pi
                                    .mac
                                    .map(|m| m.to_string())
                                    .unwrap_or_else(|| "-".into());
                                out.push_str(&format!("{:<24} {:<19} {}\n", ip_s, mac_s, iface.name));
                            }
                        }
                    }
                }
            }
            (0, out, String::new())
        }
        "ping" => {
            let mut count = 4usize;
            let mut size = 64usize;
            let mut target = None;
            let mut i = 0;
            while i < args.len() {
                match args[i] {
                    "-c" if i + 1 < args.len() => {
                        count = args[i + 1].parse().unwrap_or(4);
                        i += 2;
                    }
                    "-s" if i + 1 < args.len() => {
                        size = args[i + 1].parse().unwrap_or(64);
                        i += 2;
                    }
                    a if !a.starts_with('-') => {
                        target = Some(a);
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            if let Some(tgt) = target {
                match engine.ping(node_id, tgt, count, size) {
                    Ok(res) => {
                        let mut out = format!(
                            "PING {tgt} ({}) {size} bytes of data (simulated)\n",
                            res.target_ip
                                .map(|i| i.to_string())
                                .unwrap_or_else(|| "unresolved".into())
                        );
                        for (idx, tr) in res.traces.iter().enumerate() {
                            if tr.delivered {
                                let rtt = res.rtts_ms.get(idx).copied().unwrap_or(0.0);
                                out.push_str(&format!(
                                    "{size} bytes from {}: icmp_seq={} time={:.2} ms\n",
                                    tr.destination_ip
                                        .map(|i| i.to_string())
                                        .unwrap_or_else(|| tgt.into()),
                                    idx + 1,
                                    rtt
                                ));
                            } else {
                                out.push_str(&format!(
                                    "Request timeout / dropped for icmp_seq={}: {}\n",
                                    idx + 1,
                                    tr.drop_detail.as_deref().unwrap_or("unreachable")
                                ));
                            }
                        }
                        out.push_str(&format!(
                            "--- {tgt} ping statistics ---\n{} packets transmitted, {} received, {:.1}% packet loss\n",
                            res.sent, res.received, res.loss_percent
                        ));
                        if res.received > 0 {
                            out.push_str(&format!(
                                "rtt min/avg/max = {:.2}/{:.2}/{:.2} ms\n",
                                res.min_ms, res.avg_ms, res.max_ms
                            ));
                        }
                        let code = if res.received > 0 { 0 } else { 1 };
                        (code, out, String::new())
                    }
                    Err(e) => (1, String::new(), format!("ping: {e}\n")),
                }
            } else {
                (2, String::new(), "usage: ping [-c count] [-s bytes] <target>\n".into())
            }
        }
        "traceroute" => {
            if let Some(tgt) = args.first() {
                match engine.traceroute(node_id, tgt, 16) {
                    Ok(hops) => {
                        let mut out = format!("traceroute to {tgt}, 16 hops max (simulated)\n");
                        for h in hops {
                            let host = h.node_id.unwrap_or_else(|| "*".into());
                            let ip = h
                                .ip
                                .map(|i| format!("({i})"))
                                .unwrap_or_default();
                            let rtt = h
                                .rtt_ms
                                .map(|r| format!("{r:.2} ms"))
                                .unwrap_or_else(|| "*".into());
                            out.push_str(&format!(
                                "{:>2}  {} {}  {}  [{}]\n",
                                h.ttl, host, ip, rtt, h.note
                            ));
                        }
                        (0, out, String::new())
                    }
                    Err(e) => (1, String::new(), format!("traceroute: {e}\n")),
                }
            } else {
                (2, String::new(), "usage: traceroute <target>\n".into())
            }
        }
        "dig" | "nslookup" => {
            let mut server = None;
            let mut qname = None;
            for a in args {
                if let Some(s) = a.strip_prefix('@') {
                    server = Some(s);
                } else if !a.starts_with('+') {
                    qname = Some(*a);
                }
            }
            if let Some(q) = qname {
                let res = engine.dns_lookup(node_id, server, q)?;
                if res.resolved {
                    let mut out = format!(
                        ";; ANSWER SECTION (server={}, latency={:.2}ms):\n",
                        res.dns_server.unwrap_or_else(|| "auto".into()),
                        res.latency_ms
                    );
                    for a in &res.answers {
                        out.push_str(&format!("{q}.  60  IN  A  {a}\n"));
                    }
                    (0, out, String::new())
                } else {
                    (
                        1,
                        String::new(),
                        format!(
                            "DNS lookup failed for '{q}': {}\n",
                            res.error.unwrap_or_else(|| "NXDOMAIN".into())
                        ),
                    )
                }
            } else {
                (2, String::new(), "usage: dig [@dns_server] <hostname>\n".into())
            }
        }
        "curl" => {
            if let Some(raw_url) = args.iter().rev().find(|a| !a.starts_with('-')) {
                let cleaned = raw_url
                    .strip_prefix("http://")
                    .or_else(|| raw_url.strip_prefix("https://"))
                    .unwrap_or(raw_url);
                let (host_port, path) = match cleaned.split_once('/') {
                    Some((hp, p)) => (hp, format!("/{p}")),
                    None => (cleaned, "/".to_string()),
                };
                let (host, port) = match host_port.rsplit_once(':') {
                    Some((h, p)) if p.parse::<u16>().is_ok() => (h, p.parse::<u16>().unwrap()),
                    _ => (host_port, if raw_url.starts_with("https://") { 443 } else { 80 }),
                };
                let res = engine.http_request(node_id, host, port, &path)?;
                if res.success {
                    let out = format!(
                        "HTTP/1.1 {} (backend={}, time={:.2}ms)\n\n{}\n",
                        res.status_code.unwrap_or(200),
                        res.backend_node.unwrap_or_else(|| host.into()),
                        res.total_time_ms,
                        res.body.unwrap_or_default()
                    );
                    (0, out, String::new())
                } else {
                    (
                        7,
                        String::new(),
                        format!(
                            "curl: request to {raw_url} failed: {}\n",
                            res.error.unwrap_or_else(|| "connection error".into())
                        ),
                    )
                }
            } else {
                (2, String::new(), "usage: curl http://<host>[:port][/path]\n".into())
            }
        }
        "ss" | "services" => {
            let mut out = String::from("Service           State     Details\n");
            for s in &node.services {
                let state = if s.is_running() { "LISTEN" } else { "STOPPED" };
                out.push_str(&format!("{:<17} {:<9} {:?}\n", s.kind_name(), state, s));
            }
            (0, out, String::new())
        }
        "fw" | "iptables" | "nft" => {
            let rules = engine.topology.effective_firewall_rules_for(node_id);
            let mut out = String::from("Priority  Chain     Action   Protocol  RuleID             Hits\n");
            for r in rules {
                let hits = engine
                    .firewall_state
                    .hit_counters
                    .get(&format!("{node_id}:{}", r.id))
                    .copied()
                    .unwrap_or(0);
                out.push_str(&format!(
                    "{:<9} {:<9?} {:<8?} {:<9?} {:<18} {}\n",
                    r.priority, r.chain, r.action, r.protocol, r.id, hits
                ));
            }
            (0, out, String::new())
        }
        "dhcp" => match engine.dhcp_request(node_id) {
            Ok(msg) => (0, format!("DHCP lease acquired: {msg}\n"), String::new()),
            Err(e) => (1, String::new(), format!("dhcp: {e}\n")),
        },
        other => (
            127,
            String::new(),
            format!(
                "sim-console: command '{other}' is not available in Simulation Mode (host shell execution is disabled by security policy; run 'help' for supported commands)\n"
            ),
        ),
    };

    Ok(ConsoleResult {
        node_id: node_id.to_string(),
        mode: "simulated_console".into(),
        command: command.to_string(),
        exit_code,
        stdout,
        stderr,
    })
}

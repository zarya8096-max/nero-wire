//! Explicitly sandboxed Simulated Node Console for Simulation Mode.
//!
//! IMPORTANT: This console NEVER invokes a host OS shell or executes host processes.
//! Every command runs deterministically inside the simulated node's network stack,
//! providing realistic network engineering diagnostics (`ip addr/link/route`, `ping`,
//! `traceroute`, `mtr`, `iperf3`, `tcpdump`, `nc`, `curl`, `dig`, `bridge fdb`,
//! `conntrack`, `wg`, `fw`, `ss`, `dhcp`).

use crate::engine::{PacketRequest, SimulationEngine};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use wire_core::{CidrAddr, WireError, WireResult};
use wire_topology::{RouteEntry, ServiceSpec};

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
                "[sim-console:{node_id}] Network engineering commands (isolated from host OS):\n  \
                 ip addr | ip link [set <if> up|down] | ip route [add <cidr> via <gw> | del <cidr>]\n  \
                 arp / ip neigh | bridge fdb | conntrack | fw status | ss | wg show | dhcp renew\n  \
                 ping [-c N] [-s BYTES] <target> | traceroute <target> | mtr [-c N] <target>\n  \
                 iperf3 -c <target> [-t N] [-u] | nc [-u] -zv <host> <port> | tcpdump [-c N] [filter]\n  \
                 dig [@server] <host> | curl [-i|-I] <url> | hostname | uname | env | clear | help\n"
            ),
            String::new(),
        ),
        "clear" => (0, "\x1b[2J\x1b[H".into(), String::new()),
        "hostname" => (0, format!("{}\n", node.name), String::new()),
        "uname" => (
            0,
            format!(
                "NeroWire-SimOS {} {} (sandboxed-console)\n",
                node.os_runtime, node.node_type
            ),
            String::new(),
        ),
        "env" => {
            let mut out = String::new();
            out.push_str(&format!(
                "NEROWIRE_NODE={}\nNEROWIRE_MODE=simulation\n",
                node.id
            ));
            for (k, v) in &node.env {
                out.push_str(&format!("{k}={v}\n"));
            }
            (0, out, String::new())
        }
        "ip" => handle_ip_cmd(engine, node_id, &node, args),
        "arp" => (0, render_arp(engine, node_id, &node), String::new()),
        "bridge" | "show" => {
            let entries = engine.switch_state.entries_for(node_id);
            let mut out = String::from("VLAN  MAC                 PORT        LEARNED_AT_US\n");
            if entries.is_empty() {
                out.push_str("(MAC forwarding table is empty — send traffic across switch to populate)\n");
            } else {
                for e in entries {
                    out.push_str(&format!(
                        "{:<5} {:<19} {:<11} {}\n",
                        e.vlan_id, e.mac, e.interface, e.learned_at_us
                    ));
                }
            }
            if !engine.switch_state.blocked_ports.is_empty() {
                out.push_str(&format!(
                    "STP blocked ports: {:?}\n",
                    engine.switch_state.blocked_ports
                ));
            }
            (0, out, String::new())
        }
        "conntrack" => {
            let entries = engine.firewall_state.conntrack_for_node(node_id);
            let mut out = String::from("PROTO  SRC                       DST                       STATE\n");
            if entries.is_empty() {
                out.push_str("(no active stateful conntrack entries on this node)\n");
            } else {
                for (proto, src, dst) in entries {
                    let pname = match proto {
                        6 => "TCP",
                        17 => "UDP",
                        1 => "ICMP",
                        58 => "ICMPv6",
                        _ => "IP",
                    };
                    out.push_str(&format!("{:<6} {:<25} {:<25} ESTABLISHED\n", pname, src, dst));
                }
            }
            (0, out, String::new())
        }
        "wg" => {
            let mut out = String::new();
            for s in &node.services {
                if let ServiceSpec::Vpn {
                    vpn_kind,
                    listen_port,
                    tunnel_subnet,
                    overhead_bytes,
                    running,
                    ..
                } = s
                {
                    out.push_str(&format!(
                        "interface: wg0 ({vpn_kind:?})\n  listening port: {listen_port}\n  tunnel subnet: {}\n  state: {}\n  encapsulation overhead: {overhead_bytes} bytes\n  private key: (redacted)\n",
                        tunnel_subnet.map(|c| c.to_string()).unwrap_or_else(|| "none".into()),
                        if *running { "UP" } else { "STOPPED" }
                    ));
                }
            }
            if out.is_empty() {
                (1, String::new(), "wg: no VPN tunnel service configured on this node\n".into())
            } else {
                (0, out, String::new())
            }
        }
        "ping" => handle_ping(engine, node_id, args),
        "traceroute" => handle_traceroute(engine, node_id, args),
        "mtr" => handle_mtr(engine, node_id, args),
        "nc" | "telnet" => handle_nc(engine, node_id, args),
        "iperf3" | "iperf" => handle_iperf3(engine, node_id, args),
        "tcpdump" => handle_tcpdump(engine, node_id, args),
        "dig" | "nslookup" => handle_dig(engine, node_id, args)?,
        "curl" => handle_curl(engine, node_id, args)?,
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
            let mut out =
                String::from("Priority  Chain     Action   Protocol  RuleID             Hits\n");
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

fn handle_ip_cmd(
    engine: &mut SimulationEngine,
    node_id: &str,
    node: &wire_topology::Node,
    args: &[&str],
) -> (i32, String, String) {
    match args.first().copied() {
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
        Some("link") | Some("l") => {
            if args.get(1).copied() == Some("set") && args.len() >= 4 {
                let ifname = args[2];
                let action = args[3];
                let enable = match action {
                    "up" => true,
                    "down" => false,
                    _ => {
                        return (
                            2,
                            String::new(),
                            "usage: ip link set <iface> up|down\n".into(),
                        );
                    }
                };
                if let Some(n) = engine.topology.node_mut(node_id) {
                    if let Some(iface) = n.interface_mut(ifname) {
                        iface.enabled = enable;
                        engine.switch_state.detect_and_block_loops(&engine.topology);
                        engine.log_event(
                            "interface_state",
                            Some(node_id.to_string()),
                            None,
                            format!(
                                "interface {node_id}:{ifname} set {}",
                                if enable { "UP" } else { "DOWN" }
                            ),
                            serde_json::json!({ "interface": ifname, "enabled": enable }),
                        );
                        return (
                            0,
                            format!(
                                "interface {node_id}:{ifname} set {}\n",
                                if enable { "UP" } else { "DOWN" }
                            ),
                            String::new(),
                        );
                    }
                }
                return (
                    1,
                    String::new(),
                    format!("ip link: interface '{ifname}' not found\n"),
                );
            }
            let mut out = String::new();
            for (idx, iface) in node.interfaces.iter().enumerate() {
                let st = if iface.enabled { "UP" } else { "DOWN" };
                let peer = engine.topology.links.iter().find_map(|l| {
                    l.peer_of(node_id, &iface.name)
                        .map(|p| (l.id.as_str(), l.up, p))
                });
                let link_info = match peer {
                    Some((lid, up, p)) => format!(
                        "link={lid}({}) peer={p}",
                        if up { "CARRIER" } else { "NO-CARRIER" }
                    ),
                    None => "unconnected".into(),
                };
                out.push_str(&format!(
                    "{}: {}: <{st}> mtu {}  {link_info}\n",
                    idx + 1,
                    iface.name,
                    iface.mtu
                ));
            }
            (0, out, String::new())
        }
        Some("neigh") | Some("n") => (0, render_arp(engine, node_id, node), String::new()),
        Some("route") | Some("r") => {
            if args.get(1).copied() == Some("add") && args.len() >= 5 && args[3] == "via" {
                let Ok(gw) = args[4].parse::<IpAddr>() else {
                    return (
                        2,
                        String::new(),
                        format!("ip route: invalid gateway '{}'\n", args[4]),
                    );
                };
                let cidr_s = if args[2] == "default" {
                    if gw.is_ipv6() {
                        "::/0"
                    } else {
                        "0.0.0.0/0"
                    }
                } else {
                    args[2]
                };
                let Ok(dest) = cidr_s.parse::<CidrAddr>() else {
                    return (
                        2,
                        String::new(),
                        format!("ip route: invalid CIDR '{cidr_s}'\n"),
                    );
                };
                if dest.is_ipv4() != gw.is_ipv4() {
                    return (
                        2,
                        String::new(),
                        format!("ip route: address family mismatch between {dest} and {gw}\n"),
                    );
                }
                let dev_iface = args.windows(2).find_map(|w| {
                    if w[0] == "dev" {
                        Some(w[1].to_string())
                    } else {
                        None
                    }
                });
                let metric = args
                    .windows(2)
                    .find_map(|w| {
                        if w[0] == "metric" {
                            w[1].parse::<u32>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(100);
                if let Some(n) = engine.topology.node_mut(node_id) {
                    n.routes.push(RouteEntry {
                        destination: dest,
                        gateway: Some(gw),
                        interface: dev_iface,
                        metric,
                    });
                    return (
                        0,
                        format!("added route {dest} via {gw} metric {metric}\n"),
                        String::new(),
                    );
                }
            } else if args.get(1).copied() == Some("del") && args.len() >= 3 {
                let cidr_s = if args[2] == "default" {
                    "0.0.0.0/0"
                } else {
                    args[2]
                };
                if let Ok(dest) = cidr_s.parse::<CidrAddr>() {
                    let mut removed = 0usize;
                    if let Some(n) = engine.topology.node_mut(node_id) {
                        let before = n.routes.len();
                        n.routes.retain(|r| r.destination != dest);
                        removed += before - n.routes.len();
                    }
                    let before_g = engine.topology.routes.len();
                    engine
                        .topology
                        .routes
                        .retain(|r| !(r.node == node_id && r.destination == dest));
                    removed += before_g - engine.topology.routes.len();
                    return if removed > 0 {
                        (
                            0,
                            format!("deleted {removed} route(s) for {dest}\n"),
                            String::new(),
                        )
                    } else {
                        (
                            1,
                            String::new(),
                            format!("ip route del: no route matching {dest}\n"),
                        )
                    };
                }
            }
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
                let gw = r.gateway.map(|g| format!("via {g} ")).unwrap_or_default();
                let dev = r.interface.map(|i| format!("dev {i} ")).unwrap_or_default();
                out.push_str(&format!("{} {gw}{dev}metric {}\n", r.destination, r.metric));
            }
            (0, out, String::new())
        }
        Some(sub) => (
            2,
            String::new(),
            format!("ip: unsupported subcommand '{sub}'\n"),
        ),
    }
}

fn render_arp(engine: &SimulationEngine, node_id: &str, node: &wire_topology::Node) -> String {
    use crate::router::RoutingEngine;
    use crate::switch::SwitchState;
    use std::collections::{HashSet, VecDeque};

    let mut out = String::from("Address                  HWaddress           Iface    State\n");
    let mut seen: HashSet<(String, String)> = HashSet::new();

    for iface in &node.interfaces {
        if !iface.enabled || engine.switch_state.is_port_blocked(node_id, &iface.name) {
            continue;
        }
        let Some(first_link) =
            RoutingEngine::active_link_for(&engine.topology, node_id, &iface.name)
        else {
            continue;
        };
        let Some(first_peer) = first_link.peer_of(node_id, &iface.name) else {
            continue;
        };
        let Some(first_pn) = engine.topology.node(&first_peer.node) else {
            continue;
        };
        let Some(first_pi) = first_pn.interface(&first_peer.interface) else {
            continue;
        };
        if !first_pn.enabled
            || !first_pi.enabled
            || engine
                .switch_state
                .is_port_blocked(&first_peer.node, &first_peer.interface)
        {
            continue;
        }

        if !first_pn.node_type.is_l2_switch() {
            let ip_s = first_pi
                .address
                .map(|a| a.addr().to_string())
                .or_else(|| first_pi.ipv6_address.map(|a| a.addr().to_string()))
                .unwrap_or_else(|| "-".into());
            let mac_s = first_pi
                .mac
                .map(|m| m.to_string())
                .unwrap_or_else(|| "-".into());
            if seen.insert((ip_s.clone(), iface.name.clone())) {
                out.push_str(&format!(
                    "{:<24} {:<19} {:<8} REACHABLE\n",
                    ip_s, mac_s, iface.name
                ));
            }
            continue;
        }

        let Some(start_vid) = SwitchState::ingress_vlan(first_pi, iface.vlan_id) else {
            continue;
        };
        let mut visited_sw: HashSet<String> = HashSet::new();
        visited_sw.insert(node_id.to_string());
        visited_sw.insert(first_peer.node.clone());
        let mut queue = VecDeque::new();
        queue.push_back((
            first_peer.node.clone(),
            first_peer.interface.clone(),
            start_vid,
        ));

        while let Some((sw_id, in_if, vid)) = queue.pop_front() {
            let Some(sw_node) = engine.topology.node(&sw_id) else {
                continue;
            };
            for out_if in &sw_node.interfaces {
                if !out_if.enabled
                    || out_if.name == in_if
                    || engine.switch_state.is_port_blocked(&sw_id, &out_if.name)
                {
                    continue;
                }
                let Some(egress_tag) = SwitchState::egress_allowed(out_if, vid) else {
                    continue;
                };
                let Some(link) =
                    RoutingEngine::active_link_for(&engine.topology, &sw_id, &out_if.name)
                else {
                    continue;
                };
                let Some(peer) = link.peer_of(&sw_id, &out_if.name) else {
                    continue;
                };
                let Some(pn) = engine.topology.node(&peer.node) else {
                    continue;
                };
                let Some(pi) = pn.interface(&peer.interface) else {
                    continue;
                };
                if !pn.enabled
                    || !pi.enabled
                    || (pn.node_type.is_l2_switch()
                        && engine
                            .switch_state
                            .is_port_blocked(&peer.node, &peer.interface))
                {
                    continue;
                }
                if pn.node_type.is_l2_switch() && visited_sw.insert(peer.node.clone()) {
                    if let Some(next_vid) = SwitchState::ingress_vlan(pi, egress_tag) {
                        queue.push_back((peer.node.clone(), peer.interface.clone(), next_vid));
                    }
                } else if pi.vlan_id.map(|v| v == vid).unwrap_or(true) {
                    let ip_s = pi
                        .address
                        .map(|a| a.addr().to_string())
                        .or_else(|| pi.ipv6_address.map(|a| a.addr().to_string()))
                        .unwrap_or_else(|| "-".into());
                    let mac_s = pi.mac.map(|m| m.to_string()).unwrap_or_else(|| "-".into());
                    if seen.insert((ip_s.clone(), iface.name.clone())) {
                        out.push_str(&format!(
                            "{:<24} {:<19} {:<8} REACHABLE\n",
                            ip_s, mac_s, iface.name
                        ));
                    }
                }
            }
        }
    }
    out
}

fn handle_ping(
    engine: &mut SimulationEngine,
    node_id: &str,
    args: &[&str],
) -> (i32, String, String) {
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
                    let probe_rtt = res.probe_rtts_ms.get(idx).copied().flatten();
                    if tr.delivered {
                        if let Some(rtt) = probe_rtt {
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
                                "Request timeout / reply dropped for icmp_seq={}: {}\n",
                                idx + 1,
                                tr.drop_detail.as_deref().unwrap_or("reply unreachable")
                            ));
                        }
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
                (if res.received > 0 { 0 } else { 1 }, out, String::new())
            }
            Err(e) => (1, String::new(), format!("ping: {e}\n")),
        }
    } else {
        (
            2,
            String::new(),
            "usage: ping [-c count] [-s bytes] <target>\n".into(),
        )
    }
}

fn handle_traceroute(
    engine: &mut SimulationEngine,
    node_id: &str,
    args: &[&str],
) -> (i32, String, String) {
    if let Some(tgt) = args.first() {
        match engine.traceroute(node_id, tgt, 16) {
            Ok(hops) => {
                let mut out = format!("traceroute to {tgt}, 16 hops max (simulated)\n");
                for h in hops {
                    let host = h.node_id.unwrap_or_else(|| "*".into());
                    let ip = h.ip.map(|i| format!("({i})")).unwrap_or_default();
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

/// Realistic multi-probe `mtr` report computing per-hop loss%, sent, avg, best, worst RTT.
fn handle_mtr(
    engine: &mut SimulationEngine,
    node_id: &str,
    args: &[&str],
) -> (i32, String, String) {
    let mut cycles = 5usize;
    let mut target = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "-c" if i + 1 < args.len() => {
                cycles = args[i + 1].parse().unwrap_or(5).clamp(1, 30);
                i += 2;
            }
            a if !a.starts_with('-') => {
                target = Some(a);
                i += 1;
            }
            _ => i += 1,
        }
    }
    let Some(tgt) = target else {
        return (2, String::new(), "usage: mtr [-c cycles] <target>\n".into());
    };

    let mut hop_stats: std::collections::BTreeMap<u8, (String, usize, usize, Vec<f64>)> =
        std::collections::BTreeMap::new();
    for _ in 0..cycles {
        if let Ok(hops) = engine.traceroute(node_id, tgt, 16) {
            for h in hops {
                let label = match (h.node_id, h.ip) {
                    (Some(n), Some(ip)) => format!("{n} ({ip})"),
                    (Some(n), None) => n,
                    (None, Some(ip)) => ip.to_string(),
                    (None, None) => "???".into(),
                };
                let entry = hop_stats
                    .entry(h.ttl)
                    .or_insert_with(|| (label, 0, 0, Vec::new()));
                entry.1 += 1;
                if let Some(rtt) = h.rtt_ms {
                    entry.2 += 1;
                    entry.3.push(rtt);
                }
            }
        }
    }

    let mut out = format!("HOST: {node_id:<28} Loss%   Snt   Last   Avg  Best  Wrst\n");
    for (ttl, (label, sent, recv, rtts)) in hop_stats {
        let loss = if sent > 0 {
            ((sent - recv) as f64 / sent as f64) * 100.0
        } else {
            100.0
        };
        let last = rtts.last().copied().unwrap_or(0.0);
        let avg = if !rtts.is_empty() {
            rtts.iter().sum::<f64>() / rtts.len() as f64
        } else {
            0.0
        };
        let best = rtts.iter().copied().fold(f64::INFINITY, f64::min);
        let wrst = rtts.iter().copied().fold(0.0_f64, f64::max);
        let best_s = if best.is_finite() { best } else { 0.0 };
        out.push_str(&format!(
            "{:>2}.|-- {:<26} {:>5.1}% {:>5} {:>6.2} {:>5.2} {:>5.2} {:>5.2}\n",
            ttl, label, loss, sent, last, avg, best_s, wrst
        ));
    }
    (0, out, String::new())
}

/// Realistic TCP/UDP port connectivity checker (`nc [-u] -zv <host> <port>` / `telnet <host> <port>`).
fn handle_nc(engine: &mut SimulationEngine, node_id: &str, args: &[&str]) -> (i32, String, String) {
    let udp = args.contains(&"-u");
    let positional: Vec<&str> = args
        .iter()
        .copied()
        .filter(|a| !a.starts_with('-'))
        .collect();
    if positional.len() < 2 {
        return (
            2,
            String::new(),
            "usage: nc [-u] -zv <host> <port>\n".into(),
        );
    }
    let host = positional[0];
    let Ok(port) = positional[1].parse::<u16>() else {
        return (
            2,
            String::new(),
            format!("nc: invalid port '{}'\n", positional[1]),
        );
    };
    let proto = if udp { "udp" } else { "tcp" };
    let sp = 42000u16;
    match engine.send_packet(PacketRequest {
        source_node: node_id.into(),
        destination: host.into(),
        protocol: proto.into(),
        dst_port: Some(port),
        src_port: Some(sp),
        payload_bytes: 32,
        ttl: 64,
        http_path: None,
        dns_qname: None,
    }) {
        Ok(tr) if tr.delivered => {
            // Check whether a listening service matches the effective (post-DNAT) port on target node
            let effective_port = tr.destination_port.unwrap_or(port);
            let dst_node_id = tr.destination_node.clone();
            let dst_node = dst_node_id
                .as_deref()
                .and_then(|id| engine.topology.node(id));
            let listening_kind: Option<String> = dst_node.and_then(|n| {
                n.services.iter().find_map(|s| {
                    if !s.is_running() {
                        return None;
                    }
                    match s {
                        ServiceSpec::Http { port: p, .. } if !udp && *p == effective_port => {
                            Some("http".to_string())
                        }
                        ServiceSpec::LoadBalancer { listen_port: p, .. }
                            if !udp && *p == effective_port =>
                        {
                            Some("load_balancer".to_string())
                        }
                        ServiceSpec::Database { port: p, .. } if !udp && *p == effective_port => {
                            Some("database".to_string())
                        }
                        ServiceSpec::Dns { port: p, .. } if *p == effective_port => {
                            Some("dns".to_string())
                        }
                        ServiceSpec::Dhcp { .. } if udp && effective_port == 67 => {
                            Some("dhcp".to_string())
                        }
                        ServiceSpec::Vpn { listen_port: p, .. } if *p == effective_port => {
                            Some("vpn".to_string())
                        }
                        ServiceSpec::Proxy { listen_port: p, .. }
                            if !udp && *p == effective_port =>
                        {
                            Some("proxy".to_string())
                        }
                        ServiceSpec::Custom { port: p, name, .. } if *p == Some(effective_port) => {
                            Some(name.clone())
                        }
                        _ => None,
                    }
                })
            });
            let mut rtt_ms = (tr.total_latency_us as f64 * 2.0) / 1000.0;
            if let (Some(ref dn), Some(src_ip)) = (&dst_node_id, tr.source_ip) {
                if let Ok(rev) = engine.send_packet(PacketRequest {
                    source_node: dn.clone(),
                    destination: src_ip.to_string(),
                    protocol: proto.into(),
                    dst_port: Some(sp),
                    src_port: Some(effective_port),
                    payload_bytes: 32,
                    ttl: 64,
                    http_path: None,
                    dns_qname: None,
                }) {
                    if !rev.delivered {
                        return (
                            1,
                            String::new(),
                            format!(
                                "nc: return path from {host} port {port} ({proto}) blocked at {}: {}\n",
                                rev.drop_node.as_deref().unwrap_or("network"),
                                rev.drop_detail.as_deref().unwrap_or("unreachable")
                            ),
                        );
                    }
                    rtt_ms = (tr.total_latency_us + rev.total_latency_us) as f64 / 1000.0;
                }
            }
            if let Some(svc) = listening_kind {
                (
                    0,
                    format!(
                        "Connection to {host} ({}) {port} port [{proto}/{svc}] succeeded! (rtt={rtt_ms:.2}ms)\n",
                        tr.destination_ip.map(|i| i.to_string()).unwrap_or_default()
                    ),
                    String::new(),
                )
            } else {
                (
                    1,
                    String::new(),
                    format!(
                        "nc: connect to {host} port {port} ({proto}) failed: Connection refused (host reachable in {rtt_ms:.2}ms, no service listening on port {port})\n"
                    ),
                )
            }
        }
        Ok(tr) => (
            1,
            String::new(),
            format!(
                "nc: connect to {host} port {port} ({proto}) failed at {}: {}\n",
                tr.drop_node.as_deref().unwrap_or("network"),
                tr.drop_detail.as_deref().unwrap_or("unreachable")
            ),
        ),
        Err(e) => (1, String::new(), format!("nc: {e}\n")),
    }
}

/// Realistic `iperf3 -c <target> [-t N] [-u]` running live simulation throughput probes.
fn handle_iperf3(
    engine: &mut SimulationEngine,
    node_id: &str,
    args: &[&str],
) -> (i32, String, String) {
    let mut target = None;
    let mut secs = 5usize;
    let mut udp = false;
    let mut payload_len = 1200usize;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "-c" if i + 1 < args.len() => {
                target = Some(args[i + 1]);
                i += 2;
            }
            "-t" if i + 1 < args.len() => {
                secs = args[i + 1].parse().unwrap_or(5).clamp(1, 20);
                i += 2;
            }
            "-l" if i + 1 < args.len() => {
                payload_len = args[i + 1].parse().unwrap_or(1200).clamp(64, 1460);
                i += 2;
            }
            "-u" => {
                udp = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    let Some(tgt) = target else {
        return (
            2,
            String::new(),
            "usage: iperf3 -c <target> [-t secs] [-l bytes] [-u]\n".into(),
        );
    };

    let probes_per_sec = 4usize;
    let total_probes = secs * probes_per_sec;
    let mut delivered = 0usize;
    let mut rtts = Vec::new();
    let mut min_bw_bps = u64::MAX;
    let mut bottleneck = String::from("n/a");

    for _ in 0..total_probes {
        let Ok(tr) = engine.send_packet(PacketRequest {
            source_node: node_id.into(),
            destination: tgt.into(),
            protocol: if udp { "udp" } else { "tcp" }.into(),
            dst_port: Some(5201),
            src_port: None,
            payload_bytes: payload_len,
            ttl: 64,
            http_path: None,
            dns_qname: None,
        }) else {
            break;
        };
        for h in &tr.hops {
            if let Some(ref lid) = h.link_id {
                if let Some(l) = engine.topology.link(lid) {
                    let dir_bps = l.directional_params(&h.node_id).0.bps();
                    if dir_bps < min_bw_bps {
                        min_bw_bps = dir_bps;
                        bottleneck = l.id.clone();
                    }
                }
            }
        }
        if tr.delivered {
            let mut rtt_us = tr.total_latency_us * 2;
            if let (Some(ref dn), Some(src_ip)) = (&tr.destination_node, tr.source_ip) {
                if let Ok(rev) = engine.send_packet(PacketRequest {
                    source_node: dn.clone(),
                    destination: src_ip.to_string(),
                    protocol: if udp { "udp" } else { "tcp" }.into(),
                    dst_port: None,
                    src_port: Some(5201),
                    payload_bytes: 64,
                    ttl: 64,
                    http_path: None,
                    dns_qname: None,
                }) {
                    if rev.delivered {
                        rtt_us = tr.total_latency_us + rev.total_latency_us;
                    }
                }
            }
            delivered += 1;
            rtts.push(rtt_us as f64 / 1000.0);
        }
    }

    if delivered == 0 {
        return (
            1,
            String::new(),
            format!("iperf3: unable to connect to {tgt}:5201 (100% packet loss / unreachable)\n"),
        );
    }

    let loss_ratio = 1.0 - (delivered as f64 / total_probes as f64);
    let mean_rtt_ms = rtts.iter().sum::<f64>() / rtts.len() as f64;
    let jitter_ms = if rtts.len() > 1 {
        rtts.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (rtts.len() - 1) as f64
    } else {
        0.0
    };
    let cap_mbps = if min_bw_bps < u64::MAX {
        min_bw_bps as f64 / 1_000_000.0
    } else {
        0.0
    };
    let mbps = if udp {
        cap_mbps * (1.0 - loss_ratio)
    } else if loss_ratio <= 1e-6 {
        let rtt_s = (mean_rtt_ms / 1000.0).max(0.0002);
        let bdp_mbps = (4.0 * 1024.0 * 1024.0 * 8.0) / rtt_s / 1_000_000.0;
        cap_mbps.min(bdp_mbps) * 0.94
    } else {
        let rtt_s = (mean_rtt_ms / 1000.0).max(0.0005);
        let mathis = (1.22 * 1400.0 * 8.0) / (rtt_s * loss_ratio.sqrt()) / 1_000_000.0;
        cap_mbps.min(mathis)
    };
    let mbytes = (mbps * secs as f64) / 8.0;

    let mode_lbl = if udp { "UDP" } else { "TCP" };
    let out = format!(
        "Connecting to host {tgt}, port 5201 ({mode_lbl} simulated)\n\
         [ ID] Interval           Transfer     Bitrate         Jitter    Lost/Total   Bottleneck\n\
         [  5] 0.00-{secs}.00 sec    {mbytes:>6.2} MBytes  {mbps:>7.2} Mbits/sec  {jitter_ms:>5.2} ms  {}/{total_probes} ({:.1}%)  {bottleneck}\n\
         mean RTT: {mean_rtt_ms:.2} ms\n",
        total_probes - delivered,
        loss_ratio * 100.0
    );
    (0, out, String::new())
}

/// Realistic `tcpdump [-c count] [filter_dsl]` reading real captured packets for this node.
fn handle_tcpdump(
    engine: &SimulationEngine,
    node_id: &str,
    args: &[&str],
) -> (i32, String, String) {
    let mut limit = 25usize;
    let mut iface_filter: Option<&str> = None;
    let mut extra_filter = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "-c" if i + 1 < args.len() => {
                limit = args[i + 1].parse().unwrap_or(25).clamp(1, 200);
                i += 2;
            }
            "-i" if i + 1 < args.len() => {
                iface_filter = Some(args[i + 1]);
                i += 2;
            }
            "-n" | "-nn" | "-v" => {
                i += 1;
            }
            other => {
                extra_filter.push(other);
                i += 1;
            }
        }
    }
    let mut filter_str = format!("node == {node_id}");
    if let Some(ifn) = iface_filter {
        filter_str.push_str(&format!(" && interface == {ifn}"));
    }
    if !extra_filter.is_empty() {
        filter_str.push_str(&format!(" && ({})", extra_filter.join(" ")));
    }
    match engine.capture.query(Some(&filter_str), 0, limit) {
        Ok(res) => {
            let mut out = format!(
                "tcpdump: listening on {node_id} ({} matched, showing {})\n",
                res.total_matched,
                res.packets.len()
            );
            for p in &res.packets {
                let src = match (p.src_ip, p.src_port) {
                    (Some(ip), Some(pt)) => format!("{ip}.{pt}"),
                    (Some(ip), None) => ip.to_string(),
                    _ => p.node_id.clone(),
                };
                let dst = match (p.dst_ip, p.dst_port) {
                    (Some(ip), Some(pt)) => format!("{ip}.{pt}"),
                    (Some(ip), None) => ip.to_string(),
                    _ => p.interface.clone(),
                };
                let flags = p
                    .tcp_flags
                    .map(|f| format!(" [{}]", f.labels()))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "{:>9.3}ms {:<5} {:<6} {src} > {dst}:{flags} length {} ({})\n",
                    p.timestamp_us as f64 / 1000.0,
                    p.interface,
                    p.protocol,
                    p.size,
                    p.summary
                ));
            }
            (0, out, String::new())
        }
        Err(e) => (2, String::new(), format!("tcpdump filter error: {e}\n")),
    }
}

fn handle_dig(
    engine: &mut SimulationEngine,
    node_id: &str,
    args: &[&str],
) -> WireResult<(i32, String, String)> {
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
                let rr_type = if a.parse::<IpAddr>().map(|ip| ip.is_ipv6()).unwrap_or(false) {
                    "AAAA"
                } else {
                    "A"
                };
                out.push_str(&format!("{q}.  60  IN  {rr_type}  {a}\n"));
            }
            Ok((0, out, String::new()))
        } else {
            Ok((
                1,
                String::new(),
                format!(
                    "DNS lookup failed for '{q}': {}\n",
                    res.error.unwrap_or_else(|| "NXDOMAIN".into())
                ),
            ))
        }
    } else {
        Ok((
            2,
            String::new(),
            "usage: dig [@dns_server] <hostname>\n".into(),
        ))
    }
}

fn handle_curl(
    engine: &mut SimulationEngine,
    node_id: &str,
    args: &[&str],
) -> WireResult<(i32, String, String)> {
    let include_headers = args.contains(&"-i") || args.contains(&"-I") || args.contains(&"--head");
    let head_only = args.contains(&"-I") || args.contains(&"--head");
    if let Some(raw_url) = args.iter().rev().find(|a| !a.starts_with('-')) {
        let cleaned = raw_url
            .strip_prefix("http://")
            .or_else(|| raw_url.strip_prefix("https://"))
            .unwrap_or(raw_url);
        let (host_port, path) = match cleaned.split_once('/') {
            Some((hp, p)) => (hp, format!("/{p}")),
            None => (cleaned, "/".to_string()),
        };
        let default_port = if raw_url.starts_with("https://") {
            443
        } else {
            80
        };
        let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
            if let Some((v6_host, after_bracket)) = rest.split_once(']') {
                let p = after_bracket
                    .strip_prefix(':')
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(default_port);
                (v6_host, p)
            } else {
                (host_port, default_port)
            }
        } else {
            match host_port.rsplit_once(':') {
                Some((h, p)) if p.parse::<u16>().is_ok() => (h, p.parse::<u16>().unwrap()),
                _ => (host_port, default_port),
            }
        };
        let res = engine.http_request(node_id, host, port, &path)?;
        if res.success {
            let status = res.status_code.unwrap_or(200);
            let backend = res.backend_node.unwrap_or_else(|| host.into());
            let body = res.body.unwrap_or_default();
            let out = if head_only {
                format!(
                    "HTTP/1.1 {status} OK\r\nServer: nerowire-sim\r\nX-Backend-Node: {backend}\r\nX-Sim-Total-Ms: {:.2}\r\nContent-Length: {}\r\n",
                    res.total_time_ms,
                    body.len()
                )
            } else if include_headers {
                format!(
                    "HTTP/1.1 {status} OK\r\nServer: nerowire-sim\r\nX-Backend-Node: {backend}\r\nX-Sim-Total-Ms: {:.2}\r\nContent-Length: {}\r\n\r\n{body}\n",
                    res.total_time_ms,
                    body.len()
                )
            } else {
                format!(
                    "HTTP/1.1 {status} (backend={backend}, time={:.2}ms)\n\n{body}\n",
                    res.total_time_ms
                )
            };
            Ok((0, out, String::new()))
        } else {
            Ok((
                7,
                String::new(),
                format!(
                    "curl: request to {raw_url} failed: {}\n",
                    res.error.unwrap_or_else(|| "connection error".into())
                ),
            ))
        }
    } else {
        Ok((
            2,
            String::new(),
            "usage: curl [-i|-I] http://<host>[:port][/path]\n".into(),
        ))
    }
}

//! Stateful firewall policy evaluator, hit counters, logs, and NAT/port-forwarding table.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use wire_topology::{
    FirewallAction, FirewallChain, FirewallProtocol, FirewallRule, NatKind, NatRule, Topology,
};

/// Result of evaluating a packet against a node's firewall rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FirewallDecision {
    pub allowed: bool,
    pub action: FirewallAction,
    pub matched_rule_id: Option<String>,
    pub stateful_match: bool,
    pub reason: String,
}

/// Recorded firewall audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FirewallLogEntry {
    pub timestamp_us: u64,
    pub node_id: String,
    pub chain: FirewallChain,
    pub rule_id: String,
    pub action: FirewallAction,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub protocol: String,
    pub dst_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct ConntrackEntry {
    node_id: String,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
}

/// Runtime stateful firewall state (connection tracking, hit counters, and logs).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallState {
    /// `(node_id:rule_id) -> hit count`
    pub hit_counters: BTreeMap<String, u64>,
    conntrack: HashSet<ConntrackEntry>,
    pub logs: Vec<FirewallLogEntry>,
}

impl FirewallState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns tracked stateful connection 5-tuples `(proto, src:port, dst:port)` for a node.
    pub fn conntrack_for_node(&self, node_id: &str) -> Vec<(u8, String, String)> {
        self.conntrack
            .iter()
            .filter(|e| e.node_id == node_id)
            .map(|e| {
                (
                    e.protocol,
                    format!("{}:{}", e.src_ip, e.src_port),
                    format!("{}:{}", e.dst_ip, e.dst_port),
                )
            })
            .collect()
    }

    /// Evaluates a packet against `node_id`'s firewall rules for `chain`.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        &mut self,
        topo: &Topology,
        timestamp_us: u64,
        node_id: &str,
        chain: FirewallChain,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        proto_num: u8,
        src_port: Option<u16>,
        dst_port: Option<u16>,
    ) -> FirewallDecision {
        let rules = topo.effective_firewall_rules_for(node_id);
        let chain_rules: Vec<&FirewallRule> = rules
            .iter()
            .filter(|r| r.enabled && r.chain == chain)
            .collect();

        if chain_rules.is_empty() {
            return FirewallDecision {
                allowed: true,
                action: FirewallAction::Allow,
                matched_rule_id: None,
                stateful_match: false,
                reason: "no firewall rules configured on chain (default allow)".into(),
            };
        }

        // Check reverse stateful connection tracking entry first
        let sp = src_port.unwrap_or(0);
        let dp = dst_port.unwrap_or(0);
        let reverse_key = ConntrackEntry {
            node_id: node_id.to_string(),
            src_ip: dst_ip,
            dst_ip: src_ip,
            protocol: proto_num,
            src_port: dp,
            dst_port: sp,
        };
        if self.conntrack.contains(&reverse_key) {
            return FirewallDecision {
                allowed: true,
                action: FirewallAction::Allow,
                matched_rule_id: Some("conntrack-established".into()),
                stateful_match: true,
                reason: "allowed by stateful connection tracking (established return flow)".into(),
            };
        }

        for rule in chain_rules {
            if rule_matches(rule, src_ip, dst_ip, proto_num, src_port, dst_port) {
                let counter_key = format!("{}:{}", node_id, rule.id);
                *self.hit_counters.entry(counter_key).or_insert(0) += 1;

                if self.logs.len() < 10_000 {
                    self.logs.push(FirewallLogEntry {
                        timestamp_us,
                        node_id: node_id.to_string(),
                        chain,
                        rule_id: rule.id.clone(),
                        action: rule.action,
                        src_ip,
                        dst_ip,
                        protocol: proto_label(proto_num).into(),
                        dst_port,
                    });
                }

                match rule.action {
                    FirewallAction::Log => {
                        continue;
                    }
                    FirewallAction::Allow => {
                        if rule.stateful {
                            self.conntrack.insert(ConntrackEntry {
                                node_id: node_id.to_string(),
                                src_ip,
                                dst_ip,
                                protocol: proto_num,
                                src_port: sp,
                                dst_port: dp,
                            });
                        }
                        return FirewallDecision {
                            allowed: true,
                            action: FirewallAction::Allow,
                            matched_rule_id: Some(rule.id.clone()),
                            stateful_match: false,
                            reason: format!("allowed by rule '{}'", rule.id),
                        };
                    }
                    FirewallAction::Deny | FirewallAction::Reject => {
                        return FirewallDecision {
                            allowed: false,
                            action: rule.action,
                            matched_rule_id: Some(rule.id.clone()),
                            stateful_match: false,
                            reason: format!(
                                "blocked ({:?}) by firewall rule '{}' on node '{}'",
                                rule.action, rule.id, node_id
                            ),
                        };
                    }
                }
            }
        }

        FirewallDecision {
            allowed: true,
            action: FirewallAction::Allow,
            matched_rule_id: None,
            stateful_match: false,
            reason: "no matching rule; implicit default allow".into(),
        }
    }

    /// Applies destination NAT / Port Forwarding rules on ingress if configured on `node_id`.
    pub fn apply_dnat(
        topo: &Topology,
        node_id: &str,
        dst_ip: IpAddr,
        dst_port: Option<u16>,
    ) -> (IpAddr, Option<u16>, Option<String>) {
        if let Some(node) = topo.node(node_id) {
            for rule in &node.nat_rules {
                if matches!(rule.kind, NatKind::Dnat | NatKind::PortForward) {
                    let port_ok = match (rule.match_dst_port, dst_port) {
                        (Some(mp), Some(dp)) => mp == dp,
                        (None, _) => true,
                        _ => false,
                    };
                    if port_ok {
                        if let Some(tip) = rule.target_ip {
                            return (tip, rule.target_port.or(dst_port), Some(rule.id.clone()));
                        }
                    }
                }
            }
        }
        (dst_ip, dst_port, None)
    }

    /// Applies source NAT / Masquerade translation on egress if configured on `node_id`.
    pub fn apply_snat(
        topo: &Topology,
        node_id: &str,
        out_iface: &str,
        src_ip: IpAddr,
    ) -> (IpAddr, Option<String>) {
        if let Some(node) = topo.node(node_id) {
            for rule in &node.nat_rules {
                if matches!(rule.kind, NatKind::Snat | NatKind::Masquerade) {
                    let iface_ok = rule
                        .out_interface
                        .as_deref()
                        .map(|o| o == out_iface)
                        .unwrap_or(true);
                    if iface_ok {
                        if let Some(tip) = rule.target_ip {
                            return (tip, Some(rule.id.clone()));
                        }
                        if let Some(iface) = node.interface(out_iface) {
                            if let Some(addr) = iface.address {
                                return (addr.addr(), Some(rule.id.clone()));
                            }
                        }
                    }
                }
            }
        }
        (src_ip, None)
    }

    pub fn active_conntrack_count(&self) -> usize {
        self.conntrack.len()
    }
}

fn proto_label(proto: u8) -> &'static str {
    match proto {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        _ => "OTHER",
    }
}

fn rule_matches(
    rule: &FirewallRule,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto_num: u8,
    src_port: Option<u16>,
    dst_port: Option<u16>,
) -> bool {
    let proto_ok = match rule.protocol {
        FirewallProtocol::Any => true,
        FirewallProtocol::Tcp => proto_num == 6,
        FirewallProtocol::Udp => proto_num == 17,
        FirewallProtocol::Icmp => proto_num == 1,
        FirewallProtocol::Icmpv6 => proto_num == 58,
        FirewallProtocol::Dns => (proto_num == 17 || proto_num == 6) && dst_port == Some(53),
        FirewallProtocol::Http => proto_num == 6 && dst_port == Some(80),
        FirewallProtocol::Https => proto_num == 6 && dst_port == Some(443),
    };
    if !proto_ok {
        return false;
    }
    if let Some(sc) = rule.src_cidr {
        if !sc.contains(src_ip) {
            return false;
        }
    }
    if let Some(dc) = rule.dst_cidr {
        if !dc.contains(dst_ip) {
            return false;
        }
    }
    if let Some(sp_spec) = rule.src_port {
        if !src_port.map(|p| sp_spec.matches(p)).unwrap_or(false) {
            return false;
        }
    }
    if let Some(dp_spec) = rule.dst_port {
        if !dst_port.map(|p| dp_spec.matches(p)).unwrap_or(false) {
            return false;
        }
    }
    true
}

#[allow(dead_code)]
fn _keep_nat_import(_: &NatRule) {}

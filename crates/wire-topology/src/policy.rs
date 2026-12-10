//! Firewall and network policy static analyzer.
//! Detects contradictory, redundant, shadowed/unreachable, overly broad rules,
//! and unexpected transitive connectivity paths across segmented topologies.

use crate::graph::TopologyGraph;
use crate::model::{FirewallAction, FirewallProtocol, FirewallRule, NodeType, PortSpec, Topology};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use wire_core::CidrAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyFindingKind {
    ContradictoryRule,
    RedundantRule,
    UnreachableShadowedRule,
    OverlyBroadRule,
    UnexpectedConnectivityPath,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyFinding {
    pub kind: PolicyFindingKind,
    pub node_id: String,
    pub rule_ids: Vec<String>,
    pub message: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyReport {
    pub total_rules_analyzed: usize,
    pub findings: Vec<PolicyFinding>,
}

/// Static analyzer for firewall rules and network segmentation policies.
pub struct PolicyAnalyzer;

impl PolicyAnalyzer {
    pub fn analyze(topo: &Topology) -> PolicyReport {
        let mut findings = Vec::new();
        let mut total_rules = 0usize;

        for node in &topo.nodes {
            let rules: Vec<FirewallRule> = topo
                .effective_firewall_rules_for(&node.id)
                .into_iter()
                .filter(|r| r.enabled)
                .collect();
            total_rules += rules.len();

            // Check overly broad allow rules
            for r in &rules {
                if r.action == FirewallAction::Allow
                    && r.protocol == FirewallProtocol::Any
                    && is_any_cidr(r.src_cidr)
                    && is_any_cidr(r.dst_cidr)
                    && r.src_port.is_none()
                    && r.dst_port.is_none()
                {
                    findings.push(PolicyFinding {
                        kind: PolicyFindingKind::OverlyBroadRule,
                        node_id: node.id.clone(),
                        rule_ids: vec![r.id.clone()],
                        message: format!(
                            "rule '{}' on '{}' allows all traffic (any source -> any destination, any protocol/port)",
                            r.id, node.id
                        ),
                        recommendation:
                            "Restrict source/destination CIDRs, protocol, and explicit destination ports."
                                .into(),
                    });
                }
            }

            // Pairwise rule ordering comparisons within the same chain
            for i in 0..rules.len() {
                for j in (i + 1)..rules.len() {
                    let earlier = &rules[i];
                    let later = &rules[j];
                    if earlier.chain != later.chain {
                        continue;
                    }
                    if earlier.action == FirewallAction::Log || later.action == FirewallAction::Log
                    {
                        continue;
                    }

                    if exact_match_criteria(earlier, later) {
                        if earlier.action == later.action {
                            findings.push(PolicyFinding {
                                kind: PolicyFindingKind::RedundantRule,
                                node_id: node.id.clone(),
                                rule_ids: vec![earlier.id.clone(), later.id.clone()],
                                message: format!(
                                    "rule '{}' on '{}' duplicates earlier rule '{}' with identical match criteria and action",
                                    later.id, node.id, earlier.id
                                ),
                                recommendation: format!("Remove duplicate rule '{}'.", later.id),
                            });
                        } else {
                            findings.push(PolicyFinding {
                                kind: PolicyFindingKind::ContradictoryRule,
                                node_id: node.id.clone(),
                                rule_ids: vec![earlier.id.clone(), later.id.clone()],
                                message: format!(
                                    "rule '{}' ({:?}) conflicts with earlier rule '{}' ({:?}) on identical traffic match",
                                    later.id, later.action, earlier.id, earlier.action
                                ),
                                recommendation:
                                    "Reconcile intent and remove or narrow the conflicting rule."
                                        .into(),
                            });
                        }
                    } else if rule_covers(earlier, later) {
                        findings.push(PolicyFinding {
                            kind: PolicyFindingKind::UnreachableShadowedRule,
                            node_id: node.id.clone(),
                            rule_ids: vec![earlier.id.clone(), later.id.clone()],
                            message: format!(
                                "rule '{}' (priority {}) is completely shadowed by broader earlier rule '{}' (priority {})",
                                later.id, later.priority, earlier.id, earlier.priority
                            ),
                            recommendation: format!(
                                "Place more specific rule '{}' at a lower priority value than '{}', or remove it.",
                                later.id, earlier.id
                            ),
                        });
                    }
                }
            }
        }

        // Topology-level segmentation check: detect paths bypassing firewall nodes
        let firewalls: Vec<&str> = topo
            .nodes
            .iter()
            .filter(|n| n.node_type == NodeType::Firewall)
            .map(|n| n.id.as_str())
            .collect();
        if !firewalls.is_empty() {
            let graph = TopologyGraph::from_topology(topo);
            let endpoints: Vec<&str> = topo
                .nodes
                .iter()
                .filter(|n| {
                    matches!(
                        n.node_type,
                        NodeType::Computer
                            | NodeType::Server
                            | NodeType::WebServer
                            | NodeType::DatabaseServer
                    )
                })
                .map(|n| n.id.as_str())
                .collect();

            for i in 0..endpoints.len() {
                for j in (i + 1)..endpoints.len() {
                    let a = endpoints[i];
                    let b = endpoints[j];
                    let paths = graph.all_simple_paths(a, b, 12, 8);
                    let goes_through_fw = paths
                        .iter()
                        .any(|p| p.nodes.iter().any(|n| firewalls.contains(&n.as_str())));
                    let bypasses_fw = paths
                        .iter()
                        .any(|p| !p.nodes.iter().any(|n| firewalls.contains(&n.as_str())));
                    if goes_through_fw && bypasses_fw {
                        findings.push(PolicyFinding {
                            kind: PolicyFindingKind::UnexpectedConnectivityPath,
                            node_id: a.to_string(),
                            rule_ids: vec![],
                            message: format!(
                                "traffic between '{}' and '{}' has both a firewall-inspected path and a bypass path avoiding all firewalls",
                                a, b
                            ),
                            recommendation:
                                "Remove bypass links or enforce firewall rules on alternate transit routers."
                                    .into(),
                        });
                    }
                }
            }
        }

        PolicyReport {
            total_rules_analyzed: total_rules,
            findings,
        }
    }
}

fn is_any_cidr(c: Option<CidrAddr>) -> bool {
    match c {
        None => true,
        Some(cidr) => cidr.prefix_len() == 0,
    }
}

fn cidr_covers(outer: Option<CidrAddr>, inner: Option<CidrAddr>) -> bool {
    match (outer, inner) {
        (None, _) => true,
        (Some(o), _) if o.prefix_len() == 0 => true,
        (Some(_), None) => false,
        (Some(o), Some(i)) => {
            o.is_ipv4() == i.is_ipv4()
                && o.prefix_len() <= i.prefix_len()
                && o.contains(i.network())
        }
    }
}

fn proto_covers(outer: FirewallProtocol, inner: FirewallProtocol) -> bool {
    outer == FirewallProtocol::Any || outer == inner
}

fn port_covers(outer: Option<PortSpec>, inner: Option<PortSpec>) -> bool {
    match (outer, inner) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(o), Some(i)) => o.covers(i),
    }
}

fn exact_match_criteria(a: &FirewallRule, b: &FirewallRule) -> bool {
    a.protocol == b.protocol
        && a.src_cidr == b.src_cidr
        && a.dst_cidr == b.dst_cidr
        && a.src_port == b.src_port
        && a.dst_port == b.dst_port
}

fn rule_covers(earlier: &FirewallRule, later: &FirewallRule) -> bool {
    proto_covers(earlier.protocol, later.protocol)
        && cidr_covers(earlier.src_cidr, later.src_cidr)
        && cidr_covers(earlier.dst_cidr, later.dst_cidr)
        && port_covers(earlier.src_port, later.src_port)
        && port_covers(earlier.dst_port, later.dst_port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FirewallChain, Node, NodeType};

    #[test]
    fn detects_shadowed_contradictory_and_broad_rules() {
        let mut topo = Topology::default();
        let mut fw = Node::new("fw", NodeType::Firewall);
        fw.firewall_rules = vec![
            FirewallRule {
                id: "r1-allow-all".into(),
                chain: FirewallChain::Forward,
                action: FirewallAction::Allow,
                protocol: FirewallProtocol::Any,
                src_cidr: None,
                dst_cidr: None,
                src_port: None,
                dst_port: None,
                stateful: true,
                priority: 10,
                description: "".into(),
                enabled: true,
            },
            FirewallRule {
                id: "r2-deny-http".into(),
                chain: FirewallChain::Forward,
                action: FirewallAction::Deny,
                protocol: FirewallProtocol::Tcp,
                src_cidr: Some("10.0.1.0/24".parse().unwrap()),
                dst_cidr: Some("10.0.2.0/24".parse().unwrap()),
                src_port: None,
                dst_port: Some(PortSpec::Single(80)),
                stateful: true,
                priority: 20,
                description: "".into(),
                enabled: true,
            },
        ];
        topo.nodes.push(fw);

        let report = PolicyAnalyzer::analyze(&topo);
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == PolicyFindingKind::OverlyBroadRule));
        assert!(report
            .findings
            .iter()
            .any(|f| f.kind == PolicyFindingKind::UnreachableShadowedRule));
    }
}

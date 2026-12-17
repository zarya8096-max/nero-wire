//! Deterministic, LLM-free **Network Doctor** diagnostic engine.
//!
//! Diagnoses connectivity, routing, firewall, DNS, MTU, congestion, saturation,
//! asymmetric routing, and service availability issues with structured evidence
//! and explicit `Definite` vs `Probable` certainty levels.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use wire_simulator::{
    DropReason, PacketRequest, PacketTraceResult, RoutingEngine, SimulationEngine,
};
use wire_topology::{PathCandidate, PolicyAnalyzer, ServiceSpec, TopologyGraph, TopologyValidator};

/// Distinguishes proven root causes from likely contributing factors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Certainty {
    Definite,
    Probable,
}

/// Complete taxonomy of diagnostic problem classes detected by Network Doctor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticKind {
    IpConflict,
    InvalidSubnet,
    MissingGateway,
    DnsFailure,
    RoutingLoop,
    RoutingBlackHole,
    FirewallBlocking,
    MtuMismatch,
    NetworkCongestion,
    PacketLoss,
    LinkSaturation,
    ServiceUnavailability,
    AsymmetricRouting,
    LinkDown,
    NodeDisabled,
    PolicyMisconfiguration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DiagnosticFinding {
    pub kind: DiagnosticKind,
    pub certainty: Certainty,
    pub summary: String,
    pub evidence: Vec<String>,
    pub analysis_path: Vec<String>,
    pub affected_nodes: Vec<String>,
    pub affected_links: Vec<String>,
    pub blocking_rule_id: Option<String>,
    pub remediation: String,
}

/// Lab-wide deterministic health & root-cause report.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DoctorReport {
    pub healthy: bool,
    pub definite_issues: usize,
    pub probable_issues: usize,
    pub findings: Vec<DiagnosticFinding>,
    pub graph_summary: wire_topology::GraphSummary,
}

/// Targeted diagnostic answer for connectivity & throughput queries between two nodes.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConnectivityDiagnosis {
    pub source_node: String,
    pub destination: String,
    pub protocol: String,
    pub dst_port: Option<u16>,
    pub reachable: bool,
    pub forward_trace: PacketTraceResult,
    pub reverse_trace: Option<PacketTraceResult>,
    pub asymmetric_path: bool,
    pub alternate_paths: Vec<PathCandidate>,
    pub throughput_bottleneck: Option<String>,
    pub findings: Vec<DiagnosticFinding>,
    pub answer_summary: String,
}

/// Deterministic Network Doctor engine (zero LLM dependency).
pub struct NetworkDoctor;

impl NetworkDoctor {
    /// Runs a full lab-wide audit across topology, routing, policies, services, and live metrics.
    pub fn audit_lab(engine: &mut SimulationEngine) -> DoctorReport {
        let mut findings = Vec::new();
        let topo = engine.topology.clone();
        let graph = TopologyGraph::from_topology(&topo);
        let graph_summary = graph.summary();

        // 1. Static validation findings (IP conflicts, invalid subnets, MTU mismatches, gateways)
        let validation = TopologyValidator::validate(&topo);
        for issue in validation.errors.iter().chain(validation.warnings.iter()) {
            let (kind, certainty, remediation) = match issue.code.as_str() {
                "DUPLICATE_IP" => (
                    DiagnosticKind::IpConflict,
                    Certainty::Definite,
                    "Assign unique IP addresses to every interface.".into(),
                ),
                "SUBNET_MISMATCH" | "SUBNET_CONFLICT" => (
                    DiagnosticKind::InvalidSubnet,
                    Certainty::Definite,
                    "Align CIDR subnets on directly linked interfaces or separate non-overlapping subnets.".into(),
                ),
                "UNREACHABLE_GATEWAY" | "GATEWAY_IP_UNASSIGNED" => (
                    DiagnosticKind::MissingGateway,
                    Certainty::Definite,
                    "Configure route gateway to an IP belonging to an active router on a directly connected subnet.".into(),
                ),
                "MTU_MISMATCH" | "INVALID_MTU" | "IPV6_MIN_MTU" => (
                    DiagnosticKind::MtuMismatch,
                    Certainty::Probable,
                    "Standardize MTU across connected interfaces and links (e.g., 1500 bytes).".into(),
                ),
                _ => continue,
            };
            findings.push(DiagnosticFinding {
                kind,
                certainty,
                summary: issue.message.clone(),
                evidence: vec![format!("validator code: {}", issue.code)],
                analysis_path: vec!["static_topology_validation".into()],
                affected_nodes: issue.target.clone().into_iter().collect(),
                affected_links: vec![],
                blocking_rule_id: None,
                remediation,
            });
        }

        // 2. Policy Analyzer checks
        let pol_report = PolicyAnalyzer::analyze(&topo);
        for pf in pol_report.findings {
            findings.push(DiagnosticFinding {
                kind: DiagnosticKind::PolicyMisconfiguration,
                certainty: Certainty::Probable,
                summary: pf.message,
                evidence: vec![format!("policy finding kind: {:?}", pf.kind)],
                analysis_path: vec!["firewall_policy_analysis".into()],
                affected_nodes: vec![pf.node_id],
                affected_links: vec![],
                blocking_rule_id: pf.rule_ids.first().cloned(),
                remediation: pf.recommendation,
            });
        }

        // 3. Disabled nodes, disabled interfaces, down links, stopped services, missing gateway, & static routing loops
        let distinct_subnets: BTreeSet<String> = topo
            .nodes
            .iter()
            .flat_map(|n| n.interfaces.iter())
            .filter_map(|i| {
                i.address
                    .map(|c| format!("{}/{}", c.network(), c.prefix_len()))
                    .or_else(|| {
                        i.ipv6_address
                            .map(|c| format!("{}/{}", c.network(), c.prefix_len()))
                    })
            })
            .collect();
        let has_l3_router = topo.nodes.iter().any(|n| n.node_type.forwards_l3());

        for n in &topo.nodes {
            if !n.enabled {
                findings.push(DiagnosticFinding {
                    kind: DiagnosticKind::NodeDisabled,
                    certainty: Certainty::Definite,
                    summary: format!("Node '{}' is disabled/offline", n.id),
                    evidence: vec![format!("node '{}'.enabled == false", n.id)],
                    analysis_path: vec!["node_state_inspection".into()],
                    affected_nodes: vec![n.id.clone()],
                    affected_links: vec![],
                    blocking_rule_id: None,
                    remediation: format!(
                        "Re-enable node '{}' to restore forwarding and services.",
                        n.id
                    ),
                });
            }
            for iface in &n.interfaces {
                if !iface.enabled {
                    findings.push(DiagnosticFinding {
                        kind: DiagnosticKind::LinkDown,
                        certainty: Certainty::Definite,
                        summary: format!(
                            "Interface '{}:{}' is administratively disabled",
                            n.id, iface.name
                        ),
                        evidence: vec![format!(
                            "interface '{}:{}'.enabled == false",
                            n.id, iface.name
                        )],
                        analysis_path: vec!["interface_state_inspection".into()],
                        affected_nodes: vec![n.id.clone()],
                        affected_links: vec![],
                        blocking_rule_id: None,
                        remediation: format!(
                            "Enable interface '{}:{}' to restore link forwarding.",
                            n.id, iface.name
                        ),
                    });
                }
            }
            for s in &n.services {
                if !s.is_running() {
                    let kind = if matches!(s, ServiceSpec::Dns { .. }) {
                        DiagnosticKind::DnsFailure
                    } else {
                        DiagnosticKind::ServiceUnavailability
                    };
                    findings.push(DiagnosticFinding {
                        kind,
                        certainty: Certainty::Definite,
                        summary: format!(
                            "Service '{}' on node '{}' is stopped",
                            s.kind_name(),
                            n.id
                        ),
                        evidence: vec![format!("service '{}' running == false", s.kind_name())],
                        analysis_path: vec!["service_health_check".into()],
                        affected_nodes: vec![n.id.clone()],
                        affected_links: vec![],
                        blocking_rule_id: None,
                        remediation: format!("Restart '{}' service on '{}'.", s.kind_name(), n.id),
                    });
                }
            }
            // Check missing default gateway only in multi-subnet / L3-routed topologies
            if !n.node_type.is_l2_switch()
                && !n.node_type.forwards_l3()
                && (distinct_subnets.len() > 1 || has_l3_router)
                && topo.effective_routes_for(&n.id).is_empty()
                && !n.interfaces.is_empty()
            {
                findings.push(DiagnosticFinding {
                    kind: DiagnosticKind::MissingGateway,
                    certainty: Certainty::Probable,
                    summary: format!("Host '{}' has no default route / gateway configured", n.id),
                    evidence: vec![format!(
                        "effective_routes_for('{}') is empty in a multi-subnet/routed topology",
                        n.id
                    )],
                    analysis_path: vec!["routing_table_audit".into()],
                    affected_nodes: vec![n.id.clone()],
                    affected_links: vec![],
                    blocking_rule_id: None,
                    remediation: format!(
                        "Add a default route (0.0.0.0/0 or ::/0) on '{}' pointing to its local router interface.",
                        n.id
                    ),
                });
            }

            // Static routing loop check across L3 forwarding nodes
            if n.enabled && n.node_type.forwards_l3() {
                for r in topo.effective_routes_for(&n.id) {
                    if r.destination.prefix_len() == 0 {
                        continue;
                    }
                    let probe_ip = r.destination.network();
                    if topo.find_ip_owner(probe_ip).is_some() {
                        continue;
                    }
                    let mut cur = n.id.clone();
                    let mut visited = HashSet::new();
                    visited.insert(cur.clone());
                    for _ in 0..16 {
                        let Some(dec) =
                            RoutingEngine::lookup(&topo, &engine.switch_state, &cur, probe_ip, 1)
                        else {
                            break;
                        };
                        if !visited.insert(dec.next_l3_node.clone()) {
                            findings.push(DiagnosticFinding {
                                kind: DiagnosticKind::RoutingLoop,
                                certainty: Certainty::Definite,
                                summary: format!(
                                    "Static routing loop detected for prefix {} involving '{}' -> '{}'",
                                    r.destination, cur, dec.next_l3_node
                                ),
                                evidence: vec![format!("loop_destination = {probe_ip}")],
                                analysis_path: vec!["static_rib_loop_walk".into()],
                                affected_nodes: visited.into_iter().collect(),
                                affected_links: vec![dec.link_id],
                                blocking_rule_id: None,
                                remediation: format!(
                                    "Fix static next-hop routes for {} between '{}' and '{}'.",
                                    r.destination, cur, dec.next_l3_node
                                ),
                            });
                            break;
                        }
                        cur = dec.next_l3_node;
                    }
                }
            }
        }

        // 4. Live link health: down links, high loss, congestion, saturation
        let metrics = engine.metrics();
        for lm in &metrics.links {
            if !lm.up {
                findings.push(DiagnosticFinding {
                    kind: DiagnosticKind::LinkDown,
                    certainty: Certainty::Definite,
                    summary: format!("Link '{}' is operationally DOWN", lm.link_id),
                    evidence: vec![format!("link '{}'.up == false", lm.link_id)],
                    analysis_path: vec!["link_state_inspection".into()],
                    affected_nodes: vec![],
                    affected_links: vec![lm.link_id.clone()],
                    blocking_rule_id: None,
                    remediation: format!(
                        "Reconnect link '{}' or verify failover routing.",
                        lm.link_id
                    ),
                });
            }
            if lm.configured_loss_percent >= 1.0 || lm.packets_dropped_loss > 0 {
                findings.push(DiagnosticFinding {
                    kind: DiagnosticKind::PacketLoss,
                    certainty: if lm.packets_dropped_loss > 0 {
                        Certainty::Definite
                    } else {
                        Certainty::Probable
                    },
                    summary: format!(
                        "Link '{}' exhibits packet loss (configured {:.2}%, observed {} drops)",
                        lm.link_id, lm.configured_loss_percent, lm.packets_dropped_loss
                    ),
                    evidence: vec![
                        format!(
                            "configured_loss_percent = {:.2}%",
                            lm.configured_loss_percent
                        ),
                        format!("packets_dropped_loss = {}", lm.packets_dropped_loss),
                    ],
                    analysis_path: vec!["link_telemetry_inspection".into()],
                    affected_nodes: vec![],
                    affected_links: vec![lm.link_id.clone()],
                    blocking_rule_id: None,
                    remediation: format!(
                        "Reduce packet loss on '{}' or inspect physical/wireless link degradation.",
                        lm.link_id
                    ),
                });
            }
            if lm.packets_dropped_queue > 0 {
                findings.push(DiagnosticFinding {
                    kind: DiagnosticKind::NetworkCongestion,
                    certainty: Certainty::Definite,
                    summary: format!(
                        "Link '{}' dropped {} packets due to FIFO queue exhaustion",
                        lm.link_id, lm.packets_dropped_queue
                    ),
                    evidence: vec![format!("packets_dropped_queue = {}", lm.packets_dropped_queue)],
                    analysis_path: vec!["queue_telemetry_inspection".into()],
                    affected_nodes: vec![],
                    affected_links: vec![lm.link_id.clone()],
                    blocking_rule_id: None,
                    remediation: format!(
                        "Increase bandwidth or queue_size on '{}' or balance traffic across alternate paths.",
                        lm.link_id
                    ),
                });
            }
            if lm.utilization_percent >= 80.0 {
                findings.push(DiagnosticFinding {
                    kind: DiagnosticKind::LinkSaturation,
                    certainty: Certainty::Probable,
                    summary: format!(
                        "Link '{}' utilization is high ({:.1}%)",
                        lm.link_id, lm.utilization_percent
                    ),
                    evidence: vec![format!(
                        "utilization_percent = {:.1}%",
                        lm.utilization_percent
                    )],
                    analysis_path: vec!["bandwidth_utilization_check".into()],
                    affected_nodes: vec![],
                    affected_links: vec![lm.link_id.clone()],
                    blocking_rule_id: None,
                    remediation: format!(
                        "Increase bandwidth capacity on '{}' or add ECMP multipath links.",
                        lm.link_id
                    ),
                });
            }
            if lm.packets_dropped_mtu > 0 {
                findings.push(DiagnosticFinding {
                    kind: DiagnosticKind::MtuMismatch,
                    certainty: Certainty::Definite,
                    summary: format!(
                        "Link '{}' dropped {} packets exceeding its MTU",
                        lm.link_id, lm.packets_dropped_mtu
                    ),
                    evidence: vec![format!("packets_dropped_mtu = {}", lm.packets_dropped_mtu)],
                    analysis_path: vec!["mtu_drop_counter_check".into()],
                    affected_nodes: vec![],
                    affected_links: vec![lm.link_id.clone()],
                    blocking_rule_id: None,
                    remediation: format!(
                        "Increase MTU on '{}' or lower MSS/payload size.",
                        lm.link_id
                    ),
                });
            }
        }

        let definite_issues = findings
            .iter()
            .filter(|f| f.certainty == Certainty::Definite)
            .count();
        let probable_issues = findings
            .iter()
            .filter(|f| f.certainty == Certainty::Probable)
            .count();

        DoctorReport {
            healthy: definite_issues == 0,
            definite_issues,
            probable_issues,
            findings,
            graph_summary,
        }
    }

    /// Diagnoses exact connectivity, drop point, blocking firewall rule, alternate paths,
    /// asymmetric routing, and throughput bottleneck between `source_node` and `destination`.
    pub fn diagnose_connectivity(
        engine: &mut SimulationEngine,
        source_node: &str,
        destination: &str,
        protocol: &str,
        dst_port: Option<u16>,
    ) -> wire_core::WireResult<ConnectivityDiagnosis> {
        let mut findings = Vec::new();
        let mut analysis_path = vec![
            format!("1. Resolve destination '{destination}' from '{source_node}'"),
            format!("2. Execute live {protocol} forwarding trace through simulator"),
        ];

        // If destination looks like a hostname (not IP and not node ID), test DNS first
        if destination.parse::<std::net::IpAddr>().is_err()
            && engine.topology.node(destination).is_none()
        {
            let dns = engine.dns_lookup(source_node, None, destination)?;
            if !dns.resolved {
                findings.push(DiagnosticFinding {
                    kind: DiagnosticKind::DnsFailure,
                    certainty: Certainty::Definite,
                    summary: format!(
                        "DNS resolution failed for '{}' from '{}': {}",
                        destination,
                        source_node,
                        dns.error.as_deref().unwrap_or("unknown error")
                    ),
                    evidence: vec![format!("dns_server = {:?}", dns.dns_server)],
                    analysis_path: vec!["dns_probe".into()],
                    affected_nodes: dns.dns_server.into_iter().collect(),
                    affected_links: vec![],
                    blocking_rule_id: None,
                    remediation:
                        "Ensure DNS server node is reachable, its DNS service is running, and the record exists."
                            .into(),
                });
            }
        }

        let proto_lc = protocol.to_ascii_lowercase();
        let effective_dst_port = dst_port.or(match proto_lc.as_str() {
            "http" => Some(80),
            "https" | "tls" => Some(443),
            "dns" => Some(53),
            _ => None,
        });
        let fwd_src_port = if matches!(
            proto_lc.as_str(),
            "tcp" | "udp" | "http" | "https" | "tls" | "dns" | "quic"
        ) {
            Some(44000 + ((engine.clock.now_us % 10000) as u16))
        } else {
            None
        };

        let forward_trace = engine.send_packet(PacketRequest {
            source_node: source_node.to_string(),
            destination: destination.to_string(),
            protocol: protocol.to_string(),
            dst_port: effective_dst_port,
            src_port: fwd_src_port,
            payload_bytes: 64,
            ttl: 64,
            http_path: Some("/".into()),
            dns_qname: None,
        })?;

        // Inspect forward failure root cause
        if !forward_trace.delivered {
            let drop_node = forward_trace
                .drop_node
                .clone()
                .unwrap_or_else(|| source_node.to_string());
            let detail = forward_trace
                .drop_detail
                .clone()
                .unwrap_or_else(|| "packet dropped".into());
            let (kind, remediation) = match forward_trace.drop_reason {
                Some(DropReason::FirewallBlocked) => (
                    DiagnosticKind::FirewallBlocking,
                    format!(
                        "Allow matching {protocol} traffic or modify/remove firewall rule '{}' on '{drop_node}'.",
                        forward_trace.blocking_firewall_rule.as_deref().unwrap_or("unknown")
                    ),
                ),
                Some(DropReason::RoutingLoopTtlExpired) => (
                    DiagnosticKind::RoutingLoop,
                    format!(
                        "Inspect static routes around '{drop_node}' to break circular next-hop forwarding."
                    ),
                ),
                Some(DropReason::NoRoute) => (
                    DiagnosticKind::RoutingBlackHole,
                    format!(
                        "Add a route or default gateway on '{drop_node}' toward '{destination}'."
                    ),
                ),
                Some(DropReason::MtuExceeded) => (
                    DiagnosticKind::MtuMismatch,
                    "Increase link MTU or enable path MTU adjustment.".into(),
                ),
                Some(DropReason::LinkDown) => (
                    DiagnosticKind::LinkDown,
                    "Bring the disconnected link back up or configure failover routes.".into(),
                ),
                Some(DropReason::NodeDisabled) => (
                    DiagnosticKind::NodeDisabled,
                    format!("Re-enable offline node '{drop_node}'."),
                ),
                Some(DropReason::QueueFull) => (
                    DiagnosticKind::NetworkCongestion,
                    "Increase link bandwidth/queue_size or relieve congestion.".into(),
                ),
                Some(DropReason::PacketLoss) | Some(DropReason::PacketCorrupted) => (
                    DiagnosticKind::PacketLoss,
                    "Inspect impaired link packet_loss / packet_corruption parameters.".into(),
                ),
                _ => (
                    DiagnosticKind::RoutingBlackHole,
                    "Verify topology links, interfaces, and routing tables.".into(),
                ),
            };
            findings.push(DiagnosticFinding {
                kind,
                certainty: Certainty::Definite,
                summary: format!("Forward path failed at '{drop_node}': {detail}"),
                evidence: forward_trace
                    .hops
                    .iter()
                    .map(|h| {
                        format!(
                            "hop {} ({}:{}) -> {}: {}",
                            h.step, h.node_id, h.interface, h.action, h.detail
                        )
                    })
                    .collect(),
                analysis_path: analysis_path.clone(),
                affected_nodes: vec![drop_node],
                affected_links: forward_trace
                    .hops
                    .iter()
                    .filter_map(|h| h.link_id.clone())
                    .collect(),
                blocking_rule_id: forward_trace.blocking_firewall_rule.clone(),
                remediation,
            });
        }

        // Check reverse return path & asymmetric routing & target service availability if forward delivered
        let mut reverse_trace = None;
        let mut asymmetric_path = false;
        let mut service_ok = true;
        if forward_trace.delivered {
            if let (Some(dst_node), Some(src_ip)) = (
                forward_trace.destination_node.clone(),
                forward_trace.source_ip,
            ) {
                analysis_path.push("3. Verify return path reachability and symmetry".into());
                let rev = engine.send_packet(PacketRequest {
                    source_node: dst_node.clone(),
                    destination: src_ip.to_string(),
                    protocol: protocol.to_string(),
                    dst_port: fwd_src_port,
                    src_port: effective_dst_port,
                    payload_bytes: 64,
                    ttl: 64,
                    http_path: None,
                    dns_qname: None,
                })?;

                if !rev.delivered {
                    let rev_drop_node = rev.drop_node.clone().unwrap_or_else(|| dst_node.clone());
                    let (rkind, rrem) = match rev.drop_reason {
                        Some(DropReason::FirewallBlocked) => (
                            DiagnosticKind::FirewallBlocking,
                            format!(
                                "Allow return traffic or adjust firewall rule '{}' on '{rev_drop_node}'.",
                                rev.blocking_firewall_rule.as_deref().unwrap_or("unknown")
                            ),
                        ),
                        Some(DropReason::LinkDown) => (
                            DiagnosticKind::LinkDown,
                            "Restore disconnected link on reverse path.".into(),
                        ),
                        Some(DropReason::RoutingLoopTtlExpired) => (
                            DiagnosticKind::RoutingLoop,
                            format!("Fix routing loop on reverse path near '{rev_drop_node}'."),
                        ),
                        Some(DropReason::PacketLoss) | Some(DropReason::PacketCorrupted) => (
                            DiagnosticKind::PacketLoss,
                            "Inspect packet loss/corruption on reverse-path links.".into(),
                        ),
                        _ => (
                            DiagnosticKind::RoutingBlackHole,
                            format!(
                                "Add return route on '{rev_drop_node}' back toward '{src_ip}'."
                            ),
                        ),
                    };
                    findings.push(DiagnosticFinding {
                        kind: rkind,
                        certainty: Certainty::Definite,
                        summary: format!(
                            "Forward path succeeded, but return path from '{}' to '{}' failed at '{}': {}",
                            dst_node,
                            src_ip,
                            rev_drop_node,
                            rev.drop_detail.as_deref().unwrap_or("dropped")
                        ),
                        evidence: vec![format!("reverse drop_node = {:?}", rev.drop_node)],
                        analysis_path: analysis_path.clone(),
                        affected_nodes: rev.drop_node.clone().into_iter().collect(),
                        affected_links: vec![],
                        blocking_rule_id: rev.blocking_firewall_rule.clone(),
                        remediation: rrem,
                    });
                } else {
                    let fwd_links: Vec<&str> = forward_trace
                        .hops
                        .iter()
                        .filter_map(|h| h.link_id.as_deref())
                        .collect();
                    let mut rev_links: Vec<&str> = rev
                        .hops
                        .iter()
                        .filter_map(|h| h.link_id.as_deref())
                        .collect();
                    rev_links.reverse();
                    if fwd_links != rev_links {
                        asymmetric_path = true;
                        findings.push(DiagnosticFinding {
                            kind: DiagnosticKind::AsymmetricRouting,
                            certainty: Certainty::Definite,
                            summary: format!(
                                "Asymmetric routing detected between '{}' and '{}' (forward links {:?} != reverse {:?})",
                                source_node, dst_node, fwd_links, rev_links
                            ),
                            evidence: vec![
                                format!("forward_links = {:?}", fwd_links),
                                format!("reverse_links_reversed = {:?}", rev_links),
                            ],
                            analysis_path: analysis_path.clone(),
                            affected_nodes: vec![source_node.to_string(), dst_node.clone()],
                            affected_links: vec![],
                            blocking_rule_id: None,
                            remediation:
                                "Align route metrics on both directions if stateful firewalls require symmetric flows."
                                    .into(),
                        });
                    }
                }
                reverse_trace = Some(rev);

                // 4. Verify matching L7 service is running on destination node for app-layer probes
                if let Some(dn) = engine.topology.node(&dst_node) {
                    let expected_port = effective_dst_port;
                    if matches!(proto_lc.as_str(), "http" | "https" | "dns") {
                        let running_match = dn.services.iter().any(|s| {
                            s.is_running()
                                && match (proto_lc.as_str(), s) {
                                    ("http" | "https", ServiceSpec::Http { port, .. }) => {
                                        Some(*port) == expected_port
                                    }
                                    (
                                        "http" | "https",
                                        ServiceSpec::LoadBalancer { listen_port, .. },
                                    ) => Some(*listen_port) == expected_port,
                                    ("dns", ServiceSpec::Dns { port, .. }) => {
                                        Some(*port) == expected_port
                                    }
                                    _ => false,
                                }
                        });
                        if !running_match {
                            service_ok = false;
                            findings.push(DiagnosticFinding {
                                kind: DiagnosticKind::ServiceUnavailability,
                                certainty: Certainty::Definite,
                                summary: format!(
                                    "Network reaches '{dst_node}', but no running '{}' service is listening on port {}",
                                    protocol,
                                    expected_port.unwrap_or(80)
                                ),
                                evidence: vec![format!(
                                    "destination '{dst_node}' services checked for active port {}",
                                    expected_port.unwrap_or(80)
                                )],
                                analysis_path: analysis_path.clone(),
                                affected_nodes: vec![dst_node],
                                affected_links: vec![],
                                blocking_rule_id: None,
                                remediation: format!(
                                    "Start or configure the '{}' service on the destination node.",
                                    protocol
                                ),
                            });
                        }
                    }
                }
            }
        }

        // Graph alternate path discovery + directional bottleneck analysis
        let dst_node_id = forward_trace
            .destination_node
            .clone()
            .or_else(|| engine.resolve_destination(destination).and_then(|(n, _)| n));
        let graph = TopologyGraph::from_topology(&engine.topology);
        let alternate_paths = if let Some(ref dnid) = dst_node_id {
            graph.all_simple_paths(source_node, dnid, 16, 5)
        } else {
            vec![]
        };

        let throughput_bottleneck = forward_trace
            .hops
            .iter()
            .filter_map(|h| {
                let lid = h.link_id.as_deref()?;
                let l = engine.topology.link(lid)?;
                let (bw, lat, _, loss) = l.directional_params(&h.node_id);
                Some((l.id.clone(), bw, lat, loss))
            })
            .min_by_key(|(_, bw, _, _)| bw.bps())
            .map(|(lid, bw, lat, loss)| {
                format!(
                    "link '{lid}' ({} bandwidth, {} latency, {} loss)",
                    bw, lat, loss
                )
            });

        let reachable = service_ok
            && forward_trace.delivered
            && reverse_trace.as_ref().map(|r| r.delivered).unwrap_or(true);

        let answer_summary = if reachable {
            format!(
                "'{}' can reach '{}' via {} hops ({:.2}ms one-way). Bottleneck: {}. Alternate graph paths: {}.",
                source_node,
                destination,
                forward_trace.hops.len(),
                forward_trace.total_latency_us as f64 / 1000.0,
                throughput_bottleneck.as_deref().unwrap_or("none"),
                alternate_paths.len()
            )
        } else {
            let primary_cause = findings
                .first()
                .map(|f| f.summary.as_str())
                .unwrap_or("connectivity failed");
            format!(
                "'{}' CANNOT reach '{}'. Root cause: {}. Active alternate paths in graph: {}.",
                source_node,
                destination,
                primary_cause,
                alternate_paths.len()
            )
        };

        Ok(ConnectivityDiagnosis {
            source_node: source_node.to_string(),
            destination: destination.to_string(),
            protocol: protocol.to_string(),
            dst_port,
            reachable,
            forward_trace,
            reverse_trace,
            asymmetric_path,
            alternate_paths,
            throughput_bottleneck,
            findings,
            answer_summary,
        })
    }
}

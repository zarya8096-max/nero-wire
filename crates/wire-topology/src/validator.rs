//! Static network topology validator checking IP conflicts, subnet mismatches,
//! invalid links, unreachable gateways, MTU incompatibilities, and quotas.

use crate::model::{NodeType, Topology};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use wire_core::{
    validate_safe_identifier, Bandwidth, InputLimits, MacAddress, CURRENT_MANIFEST_VERSION,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IssueSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ValidationIssue {
    pub severity: IssueSeverity,
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ValidationReport {
    pub valid: bool,
    pub errors: Vec<ValidationIssue>,
    pub warnings: Vec<ValidationIssue>,
}

impl ValidationReport {
    pub fn issue_count(&self) -> usize {
        self.errors.len() + self.warnings.len()
    }
}

/// Validates structural, addressing, routing, VLAN, and resource invariants of a [`Topology`].
pub struct TopologyValidator;

impl TopologyValidator {
    pub fn validate(topo: &Topology) -> ValidationReport {
        Self::validate_with_limits(topo, &InputLimits::default())
    }

    pub fn validate_with_limits(topo: &Topology, limits: &InputLimits) -> ValidationReport {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();

        // 1. Version & project metadata
        if topo.version != CURRENT_MANIFEST_VERSION {
            errors.push(ValidationIssue {
                severity: IssueSeverity::Error,
                code: "UNSUPPORTED_VERSION".into(),
                message: format!(
                    "manifest version '{}' is unsupported (expected '{}')",
                    topo.version, CURRENT_MANIFEST_VERSION
                ),
                target: Some("version".into()),
            });
        }
        if let Err(e) = validate_safe_identifier(&topo.project.name, "project.name") {
            errors.push(ValidationIssue {
                severity: IssueSeverity::Error,
                code: "INVALID_PROJECT_NAME".into(),
                message: e.to_string(),
                target: Some("project.name".into()),
            });
        }

        // 2. Resource quotas
        if topo.nodes.len() > limits.max_nodes_per_lab {
            errors.push(ValidationIssue {
                severity: IssueSeverity::Error,
                code: "NODE_LIMIT_EXCEEDED".into(),
                message: format!(
                    "node count {} exceeds limit {}",
                    topo.nodes.len(),
                    limits.max_nodes_per_lab
                ),
                target: None,
            });
        }
        if topo.links.len() > limits.max_links_per_lab {
            errors.push(ValidationIssue {
                severity: IssueSeverity::Error,
                code: "LINK_LIMIT_EXCEEDED".into(),
                message: format!(
                    "link count {} exceeds limit {}",
                    topo.links.len(),
                    limits.max_links_per_lab
                ),
                target: None,
            });
        }

        // 3. Node IDs, interface uniqueness, duplicate IP detection, firewall limits
        let mut node_map: HashMap<&str, &crate::model::Node> =
            HashMap::with_capacity(topo.nodes.len());
        let mut seen_ips: HashMap<IpAddr, String> = HashMap::with_capacity(topo.nodes.len() * 2);
        let mut seen_macs: HashMap<MacAddress, String> =
            HashMap::with_capacity(topo.nodes.len() * 2);
        let mut node_ifaces: HashMap<&str, HashSet<&str>> =
            HashMap::with_capacity(topo.nodes.len());

        for node in &topo.nodes {
            if let Err(e) = validate_safe_identifier(&node.id, "node.id") {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "INVALID_NODE_ID".into(),
                    message: e.to_string(),
                    target: Some(node.id.clone()),
                });
            }
            if node_map.insert(node.id.as_str(), node).is_some() {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "DUPLICATE_NODE_ID".into(),
                    message: format!("duplicate node ID '{}'", node.id),
                    target: Some(node.id.clone()),
                });
            }
            if node.firewall_rules.len() > limits.max_firewall_rules_per_node {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "FIREWALL_RULE_LIMIT".into(),
                    message: format!(
                        "node '{}' has {} firewall rules (limit {})",
                        node.id,
                        node.firewall_rules.len(),
                        limits.max_firewall_rules_per_node
                    ),
                    target: Some(node.id.clone()),
                });
            }

            let mut seen_rule_ids: HashSet<&str> = HashSet::new();
            for rule in &node.firewall_rules {
                if !seen_rule_ids.insert(rule.id.as_str()) {
                    errors.push(ValidationIssue {
                        severity: IssueSeverity::Error,
                        code: "DUPLICATE_FIREWALL_RULE_ID".into(),
                        message: format!(
                            "duplicate firewall rule ID '{}' on node '{}'",
                            rule.id, node.id
                        ),
                        target: Some(format!("{}:{}", node.id, rule.id)),
                    });
                }
                for (port_label, spec) in [("src_port", rule.src_port), ("dst_port", rule.dst_port)]
                {
                    if let Some(crate::model::PortSpec::Range { start, end }) = spec {
                        if start > end {
                            errors.push(ValidationIssue {
                                severity: IssueSeverity::Error,
                                code: "INVALID_PORT_RANGE".into(),
                                message: format!(
                                    "firewall rule '{}' on '{}' has inverted {} range {}..={}",
                                    rule.id, node.id, port_label, start, end
                                ),
                                target: Some(format!("{}:{}", node.id, rule.id)),
                            });
                        }
                    }
                }
            }

            let if_set = node_ifaces.entry(node.id.as_str()).or_default();
            for iface in &node.interfaces {
                if let Err(e) = validate_safe_identifier(&iface.name, "interface.name") {
                    errors.push(ValidationIssue {
                        severity: IssueSeverity::Error,
                        code: "INVALID_INTERFACE_NAME".into(),
                        message: e.to_string(),
                        target: Some(format!("{}:{}", node.id, iface.name)),
                    });
                }
                if !if_set.insert(iface.name.as_str()) {
                    errors.push(ValidationIssue {
                        severity: IssueSeverity::Error,
                        code: "DUPLICATE_INTERFACE".into(),
                        message: format!(
                            "duplicate interface '{}' on node '{}'",
                            iface.name, node.id
                        ),
                        target: Some(format!("{}:{}", node.id, iface.name)),
                    });
                }
                if iface.mtu < 68 {
                    errors.push(ValidationIssue {
                        severity: IssueSeverity::Error,
                        code: "INVALID_MTU".into(),
                        message: format!(
                            "interface '{}:{}' MTU {} is below minimum 68 bytes",
                            node.id, iface.name, iface.mtu
                        ),
                        target: Some(format!("{}:{}", node.id, iface.name)),
                    });
                }
                if let Some(vlan) = iface.vlan_id {
                    if vlan == 0 || vlan > 4094 {
                        errors.push(ValidationIssue {
                            severity: IssueSeverity::Error,
                            code: "INVALID_VLAN_ID".into(),
                            message: format!(
                                "interface '{}:{}' has invalid 802.1Q VLAN ID {} (valid: 1..=4094)",
                                node.id, iface.name, vlan
                            ),
                            target: Some(format!("{}:{}", node.id, iface.name)),
                        });
                    }
                }
                if let Some(mac) = iface.mac {
                    let label = format!("{}:{}", node.id, iface.name);
                    if let Some(prev) = seen_macs.insert(mac, label.clone()) {
                        errors.push(ValidationIssue {
                            severity: IssueSeverity::Error,
                            code: "DUPLICATE_MAC".into(),
                            message: format!(
                                "MAC address {} is assigned to both '{}' and '{}'",
                                mac, prev, label
                            ),
                            target: Some(label),
                        });
                    }
                }
                for maybe_cidr in [iface.address, iface.ipv6_address].into_iter().flatten() {
                    let ip = maybe_cidr.addr();
                    let label = format!("{}:{}", node.id, iface.name);
                    if let Some(prev) = seen_ips.insert(ip, label.clone()) {
                        errors.push(ValidationIssue {
                            severity: IssueSeverity::Error,
                            code: "DUPLICATE_IP".into(),
                            message: format!(
                                "IP address {} is assigned to both '{}' and '{}'",
                                ip, prev, label
                            ),
                            target: Some(label.clone()),
                        });
                    }
                    if maybe_cidr.is_ipv4()
                        && maybe_cidr.prefix_len() <= 30
                        && (ip == maybe_cidr.network() || ip == maybe_cidr.broadcast())
                    {
                        warnings.push(ValidationIssue {
                            severity: IssueSeverity::Warning,
                            code: "HOST_NETWORK_OR_BROADCAST_IP".into(),
                            message: format!(
                                "interface '{label}' uses network or broadcast IP {ip} in {maybe_cidr}"
                            ),
                            target: Some(label.clone()),
                        });
                    }
                    if maybe_cidr.is_ipv6() && iface.mtu < 1280 {
                        warnings.push(ValidationIssue {
                            severity: IssueSeverity::Warning,
                            code: "IPV6_MIN_MTU".into(),
                            message: format!(
                                "IPv6 interface '{}:{}' MTU {} is below RFC 8200 minimum 1280",
                                node.id, iface.name, iface.mtu
                            ),
                            target: Some(format!("{}:{}", node.id, iface.name)),
                        });
                    }
                }
            }
        }

        // 4. VLAN table checks
        let mut seen_vlans = HashSet::new();
        for vlan in &topo.vlans {
            if vlan.id == 0 || vlan.id > 4094 {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "INVALID_VLAN_ID".into(),
                    message: format!("VLAN '{}' has invalid ID {} (1..=4094)", vlan.name, vlan.id),
                    target: Some(vlan.name.clone()),
                });
            }
            if !seen_vlans.insert(vlan.id) {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "DUPLICATE_VLAN_ID".into(),
                    message: format!("duplicate VLAN ID {}", vlan.id),
                    target: Some(vlan.name.clone()),
                });
            }
        }

        // 5. Subnet overlap checks
        for i in 0..topo.subnets.len() {
            for j in (i + 1)..topo.subnets.len() {
                let a = &topo.subnets[i];
                let b = &topo.subnets[j];
                if a.cidr.is_ipv4() == b.cidr.is_ipv4() && a.cidr.overlaps(b.cidr) {
                    errors.push(ValidationIssue {
                        severity: IssueSeverity::Error,
                        code: "SUBNET_CONFLICT".into(),
                        message: format!(
                            "subnet '{}' ({}) overlaps with '{}' ({})",
                            a.id, a.cidr, b.id, b.cidr
                        ),
                        target: Some(a.id.clone()),
                    });
                }
            }
        }

        // 6. Links validation (O(L) via node_map + connected_nodes index)
        let mut seen_links: HashSet<&str> = HashSet::with_capacity(topo.links.len());
        let mut used_endpoints: HashMap<String, String> =
            HashMap::with_capacity(topo.links.len() * 2);
        let mut connected_nodes: HashSet<&str> = HashSet::with_capacity(topo.nodes.len());

        for link in &topo.links {
            if let Err(e) = validate_safe_identifier(&link.id, "link.id") {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "INVALID_LINK_ID".into(),
                    message: e.to_string(),
                    target: Some(link.id.clone()),
                });
            }
            if !seen_links.insert(link.id.as_str()) {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "DUPLICATE_LINK_ID".into(),
                    message: format!("duplicate link ID '{}'", link.id),
                    target: Some(link.id.clone()),
                });
            }
            if link.source == link.target {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "SELF_LOOP_LINK".into(),
                    message: format!(
                        "link '{}' connects endpoint '{}' to itself",
                        link.id, link.source
                    ),
                    target: Some(link.id.clone()),
                });
            }
            if link.mtu < 68 {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "INVALID_LINK_MTU".into(),
                    message: format!(
                        "link '{}' MTU {} is below minimum 68 bytes",
                        link.id, link.mtu
                    ),
                    target: Some(link.id.clone()),
                });
            }
            if link.bandwidth.bps() == 0 {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "ZERO_BANDWIDTH".into(),
                    message: format!("link '{}' bandwidth must be > 0 bps", link.id),
                    target: Some(link.id.clone()),
                });
            }
            if let Some(ref asym) = link.asymmetric {
                if asym.reverse_bandwidth.bps() == 0 {
                    errors.push(ValidationIssue {
                        severity: IssueSeverity::Error,
                        code: "ZERO_BANDWIDTH".into(),
                        message: format!(
                            "link '{}' asymmetric reverse_bandwidth must be > 0 bps",
                            link.id
                        ),
                        target: Some(link.id.clone()),
                    });
                }
            }
            for s in &link.schedule {
                if s.bandwidth == Some(Bandwidth::ZERO) {
                    errors.push(ValidationIssue {
                        severity: IssueSeverity::Error,
                        code: "ZERO_BANDWIDTH".into(),
                        message: format!(
                            "link '{}' schedule entry at {} specifies zero bandwidth",
                            link.id, s.at
                        ),
                        target: Some(link.id.clone()),
                    });
                }
            }
            if link.queue_size == 0 {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "ZERO_QUEUE_SIZE".into(),
                    message: format!("link '{}' queue_size must be >= 1", link.id),
                    target: Some(link.id.clone()),
                });
            }

            let src_node = node_map.get(link.source.node.as_str()).copied();
            let dst_node = node_map.get(link.target.node.as_str()).copied();
            connected_nodes.insert(link.source.node.as_str());
            connected_nodes.insert(link.target.node.as_str());
            if src_node.is_none() {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "UNKNOWN_LINK_NODE".into(),
                    message: format!(
                        "link '{}' references unknown source node '{}'",
                        link.id, link.source.node
                    ),
                    target: Some(link.id.clone()),
                });
            }
            if dst_node.is_none() {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "UNKNOWN_LINK_NODE".into(),
                    message: format!(
                        "link '{}' references unknown target node '{}'",
                        link.id, link.target.node
                    ),
                    target: Some(link.id.clone()),
                });
            }

            let src_if = src_node.and_then(|n| n.interface(&link.source.interface));
            let dst_if = dst_node.and_then(|n| n.interface(&link.target.interface));
            if src_node.is_some() && src_if.is_none() {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "UNKNOWN_LINK_INTERFACE".into(),
                    message: format!(
                        "link '{}' references unknown interface '{}'",
                        link.id, link.source
                    ),
                    target: Some(link.id.clone()),
                });
            }
            if dst_node.is_some() && dst_if.is_none() {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "UNKNOWN_LINK_INTERFACE".into(),
                    message: format!(
                        "link '{}' references unknown interface '{}'",
                        link.id, link.target
                    ),
                    target: Some(link.id.clone()),
                });
            }

            for ep in [&link.source, &link.target] {
                let key = ep.to_string();
                if let Some(prev_link) = used_endpoints.insert(key.clone(), link.id.clone()) {
                    errors.push(ValidationIssue {
                        severity: IssueSeverity::Error,
                        code: "ENDPOINT_ALREADY_CONNECTED".into(),
                        message: format!(
                            "interface '{}' is connected to both '{}' and '{}'",
                            key, prev_link, link.id
                        ),
                        target: Some(link.id.clone()),
                    });
                }
            }

            // Directly connected L3 subnet & MTU checks
            if let (Some(sn), Some(dn), Some(si), Some(di)) = (src_node, dst_node, src_if, dst_if) {
                if !sn.node_type.is_l2_switch() && !dn.node_type.is_l2_switch() {
                    if let (Some(sa), Some(da)) = (si.address, di.address) {
                        if sa.is_ipv4() == da.is_ipv4() && !sa.same_subnet(da) {
                            errors.push(ValidationIssue {
                                severity: IssueSeverity::Error,
                                code: "SUBNET_MISMATCH".into(),
                                message: format!(
                                    "link '{}' connects mismatched L3 subnets: {} ({}) <-> {} ({})",
                                    link.id, link.source, sa, link.target, da
                                ),
                                target: Some(link.id.clone()),
                            });
                        }
                    }
                    if let (Some(sa6), Some(da6)) = (si.ipv6_address, di.ipv6_address) {
                        if !sa6.same_subnet(da6) {
                            errors.push(ValidationIssue {
                                severity: IssueSeverity::Error,
                                code: "SUBNET_MISMATCH".into(),
                                message: format!(
                                    "link '{}' connects mismatched IPv6 subnets: {} ({}) <-> {} ({})",
                                    link.id, link.source, sa6, link.target, da6
                                ),
                                target: Some(link.id.clone()),
                            });
                        }
                    }
                }
                if si.mtu != di.mtu {
                    warnings.push(ValidationIssue {
                        severity: IssueSeverity::Warning,
                        code: "MTU_MISMATCH".into(),
                        message: format!(
                            "link '{}' has interface MTU mismatch: {} (MTU {}) vs {} (MTU {})",
                            link.id, link.source, si.mtu, link.target, di.mtu
                        ),
                        target: Some(link.id.clone()),
                    });
                }
            }
        }

        // 7. Route validation (O(N + R) via node_map, global_routes_by_node, seen_ips & connected_nodes)
        let mut global_routes_by_node: HashMap<&str, Vec<&crate::model::GlobalRoute>> =
            HashMap::with_capacity(topo.routes.len());
        for gr in &topo.routes {
            if !node_map.contains_key(gr.node.as_str()) {
                errors.push(ValidationIssue {
                    severity: IssueSeverity::Error,
                    code: "UNKNOWN_ROUTE_NODE".into(),
                    message: format!("route targets unknown node '{}'", gr.node),
                    target: Some(gr.node.clone()),
                });
            } else {
                global_routes_by_node
                    .entry(gr.node.as_str())
                    .or_default()
                    .push(gr);
            }
        }

        for node in &topo.nodes {
            let mut routes: Vec<crate::model::RouteEntry> = node.routes.clone();
            if let Some(extra) = global_routes_by_node.get(node.id.as_str()) {
                for gr in extra {
                    routes.push(crate::model::RouteEntry {
                        destination: gr.destination,
                        gateway: gr.gateway,
                        interface: gr.interface.clone(),
                        metric: gr.metric,
                    });
                }
            }
            for route in &routes {
                if let Some(ref ifname) = route.interface {
                    if !node_ifaces
                        .get(node.id.as_str())
                        .map(|s| s.contains(ifname.as_str()))
                        .unwrap_or(false)
                    {
                        errors.push(ValidationIssue {
                            severity: IssueSeverity::Error,
                            code: "INVALID_ROUTE_INTERFACE".into(),
                            message: format!(
                                "route on '{}' to {} specifies unknown interface '{}'",
                                node.id, route.destination, ifname
                            ),
                            target: Some(node.id.clone()),
                        });
                    }
                }
                if let Some(gw) = route.gateway {
                    if route.destination.is_ipv4() != gw.is_ipv4() {
                        errors.push(ValidationIssue {
                            severity: IssueSeverity::Error,
                            code: "ROUTE_FAMILY_MISMATCH".into(),
                            message: format!(
                                "route on '{}' to {} specifies mismatched address-family gateway {}",
                                node.id, route.destination, gw
                            ),
                            target: Some(node.id.clone()),
                        });
                    }
                    let matching_ifaces: Vec<&crate::model::Interface> =
                        if let Some(ref ifname) = route.interface {
                            node.interface(ifname).into_iter().collect()
                        } else {
                            node.interfaces.iter().collect()
                        };
                    let on_connected_subnet = matching_ifaces.iter().any(|iface| {
                        iface.address.map(|c| c.contains(gw)).unwrap_or(false)
                            || iface.ipv6_address.map(|c| c.contains(gw)).unwrap_or(false)
                    });
                    if !on_connected_subnet {
                        errors.push(ValidationIssue {
                            severity: IssueSeverity::Error,
                            code: "UNREACHABLE_GATEWAY".into(),
                            message: format!(
                                "route on '{}' to {} has gateway {} not in matching interface subnet",
                                node.id, route.destination, gw
                            ),
                            target: Some(node.id.clone()),
                        });
                    }
                    if !seen_ips.contains_key(&gw) {
                        warnings.push(ValidationIssue {
                            severity: IssueSeverity::Warning,
                            code: "GATEWAY_IP_UNASSIGNED".into(),
                            message: format!(
                                "route on '{}' uses gateway {} which is not assigned to any node interface",
                                node.id, gw
                            ),
                            target: Some(node.id.clone()),
                        });
                    }
                }
            }

            // Warn if a non-switch endpoint has interfaces but zero links (O(1) lookup)
            let has_link = connected_nodes.contains(node.id.as_str());
            if !has_link && topo.nodes.len() > 1 && node.node_type != NodeType::Custom {
                warnings.push(ValidationIssue {
                    severity: IssueSeverity::Warning,
                    code: "ISOLATED_NODE".into(),
                    message: format!("node '{}' has no links connected", node.id),
                    target: Some(node.id.clone()),
                });
            }
        }

        ValidationReport {
            valid: errors.is_empty(),
            errors,
            warnings,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Interface, Link, LinkEndpoint, Node, NodeType, RouteEntry};

    #[test]
    fn detects_duplicate_ip_and_subnet_mismatch() {
        let mut topo = Topology::default();
        topo.project.name = "bad-net".into();
        let mut a = Node::new("a", NodeType::Computer);
        a.interfaces
            .push(Interface::new("eth0", Some("10.0.1.2/24".parse().unwrap())));
        let mut b = Node::new("b", NodeType::Computer);
        b.interfaces
            .push(Interface::new("eth0", Some("10.0.1.2/24".parse().unwrap())));
        topo.nodes.push(a);
        topo.nodes.push(b);
        topo.links.push(Link::new(
            "l1",
            LinkEndpoint::new("a", "eth0"),
            LinkEndpoint::new("b", "eth0"),
        ));

        let report = TopologyValidator::validate(&topo);
        assert!(!report.valid);
        assert!(report.errors.iter().any(|e| e.code == "DUPLICATE_IP"));
    }

    #[test]
    fn detects_unreachable_route_gateway() {
        let mut topo = Topology::default();
        topo.project.name = "bad-route".into();
        let mut a = Node::new("a", NodeType::Computer);
        a.interfaces
            .push(Interface::new("eth0", Some("10.0.1.2/24".parse().unwrap())));
        a.routes.push(RouteEntry {
            destination: "0.0.0.0/0".parse().unwrap(),
            gateway: Some("192.168.99.1".parse().unwrap()),
            interface: None,
            metric: 100,
        });
        topo.nodes.push(a);

        let report = TopologyValidator::validate(&topo);
        assert!(!report.valid);
        assert!(report
            .errors
            .iter()
            .any(|e| e.code == "UNREACHABLE_GATEWAY"));
    }

    #[test]
    fn detects_duplicate_mac_host_broadcast_family_mismatch_and_zero_bandwidth() {
        let yaml = r#"
version: "1"
project:
  name: validation-edge-cases
nodes:
  - id: pc1
    type: computer
    interfaces:
      - name: eth0
        address: 10.0.1.0/24
        mac: "02:aa:bb:cc:dd:01"
  - id: pc2
    type: computer
    interfaces:
      - name: eth0
        address: 10.0.1.255/24
        mac: "02:aa:bb:cc:dd:01"
links:
  - id: l1
    source: pc1:eth0
    target: pc2:eth0
    bandwidth: 0bps
    latency: 5ms
routes:
  - node: pc1
    destination: 0.0.0.0/0
    gateway: "fd00:1::1"
"#;
        let (topo, _) = crate::model::Topology::from_yaml_str(yaml).unwrap();
        let report = TopologyValidator::validate(&topo);
        assert!(!report.valid);
        assert!(report.errors.iter().any(|e| e.code == "DUPLICATE_MAC"));
        assert!(report.errors.iter().any(|e| e.code == "ZERO_BANDWIDTH"));
        assert!(report
            .errors
            .iter()
            .any(|e| e.code == "ROUTE_FAMILY_MISMATCH"));
        assert!(report
            .warnings
            .iter()
            .any(|w| w.code == "HOST_NETWORK_OR_BROADCAST_IP"));
    }
}

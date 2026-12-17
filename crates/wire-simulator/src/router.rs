//! Layer 3 Routing Engine supporting IPv4 & IPv6 Longest Prefix Match (LPM),
//! route metrics, ECMP multipath, automatic link-down failover, and L2 broadcast-domain peer resolution.

use crate::switch::SwitchState;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use wire_topology::{Interface, Link, Node, Topology};

/// Detailed L2 switch transit metadata preserving ingress port and VLAN for accurate FDB learning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct L2TransitHop {
    pub switch_node: String,
    pub ingress_interface: String,
    pub egress_interface: String,
    pub link_id: String,
    pub vlan_id: u16,
}

/// Resolved next-hop forwarding decision at a Layer 3 node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RouteDecision {
    pub egress_interface: String,
    pub link_id: String,
    pub immediate_peer_node: String,
    pub immediate_peer_interface: String,
    pub next_l3_node: String,
    pub next_l3_interface: String,
    pub next_hop_ip: IpAddr,
    pub matched_prefix: String,
    pub metric: u32,
    pub ecmp_candidates: usize,
    pub l2_transit_hops: Vec<(String, String, String)>, // (switch_node, egress_iface, link_id)
    #[serde(default)]
    pub l2_hops: Vec<L2TransitHop>,
}

/// Stateless Layer 3 routing & ARP/NDP broadcast-domain resolver over a [`Topology`].
pub struct RoutingEngine;

impl RoutingEngine {
    /// Resolves the next L3 hop (and any intermediate L2 switches) from `node_id` towards `dst_ip`.
    /// Uses `flow_hash` for deterministic ECMP selection across equal-prefix, equal-metric active routes.
    pub fn lookup(
        topo: &Topology,
        switch_state: &SwitchState,
        node_id: &str,
        dst_ip: IpAddr,
        flow_hash: u64,
    ) -> Option<RouteDecision> {
        let node = topo.node(node_id)?;
        if !node.enabled {
            return None;
        }

        // Candidate tuple: (prefix_len DESC, metric ASC, decision)
        let mut candidates: Vec<(u8, u32, RouteDecision)> = Vec::new();

        // 1. Directly connected subnets (metric 0, highest priority at equal prefix)
        for iface in &node.interfaces {
            if !iface.enabled {
                continue;
            }
            for cidr in [iface.address, iface.ipv6_address].into_iter().flatten() {
                if cidr.is_ipv4() == dst_ip.is_ipv4() && cidr.contains(dst_ip) {
                    if let Some(dec) = resolve_on_link_peer(
                        topo,
                        switch_state,
                        node,
                        iface,
                        dst_ip,
                        cidr.to_string(),
                        0,
                    ) {
                        candidates.push((cidr.prefix_len(), 0, dec));
                    }
                }
            }
        }

        // 2. Configured static routes (both node-local and top-level)
        let routes = topo.effective_routes_for(node_id);
        for r in &routes {
            if r.destination.is_ipv4() != dst_ip.is_ipv4() || !r.destination.contains(dst_ip) {
                continue;
            }
            let target_ip = r.gateway.unwrap_or(dst_ip);

            // Pick matching egress interface(s)
            let ifaces: Vec<&Interface> = if let Some(ref ifname) = r.interface {
                node.interface(ifname).into_iter().collect()
            } else {
                node.interfaces
                    .iter()
                    .filter(|i| {
                        i.enabled
                            && (i.address.map(|c| c.contains(target_ip)).unwrap_or(false)
                                || i.ipv6_address
                                    .map(|c| c.contains(target_ip))
                                    .unwrap_or(false))
                    })
                    .collect()
            };

            for iface in ifaces {
                if !iface.enabled {
                    continue;
                }
                if let Some(dec) = resolve_on_link_peer(
                    topo,
                    switch_state,
                    node,
                    iface,
                    target_ip,
                    r.destination.to_string(),
                    r.metric,
                ) {
                    candidates.push((r.destination.prefix_len(), r.metric, dec));
                }
            }
        }

        if candidates.is_empty() {
            return None;
        }

        // Longest Prefix Match first, then lowest Metric
        let best_prefix = candidates.iter().map(|c| c.0).max().unwrap();
        let best_metric = candidates
            .iter()
            .filter(|c| c.0 == best_prefix)
            .map(|c| c.1)
            .min()
            .unwrap();

        let mut best: Vec<RouteDecision> = candidates
            .into_iter()
            .filter(|c| c.0 == best_prefix && c.1 == best_metric)
            .map(|c| c.2)
            .collect();

        best.sort_by(|a, b| {
            a.egress_interface
                .cmp(&b.egress_interface)
                .then_with(|| a.next_l3_node.cmp(&b.next_l3_node))
        });

        let ecmp_count = best.len();
        let chosen_idx = (flow_hash as usize) % ecmp_count;
        let mut chosen = best.swap_remove(chosen_idx);
        chosen.ecmp_candidates = ecmp_count;
        Some(chosen)
    }

    /// Finds the active link attached to `(node_id, iface_name)`.
    pub fn active_link_for<'a>(
        topo: &'a Topology,
        node_id: &str,
        iface_name: &str,
    ) -> Option<&'a Link> {
        topo.links.iter().find(|l| {
            l.up && ((l.source.node == node_id && l.source.interface == iface_name)
                || (l.target.node == node_id && l.target.interface == iface_name))
        })
    }
}

/// Resolves an on-link IP (`target_ip`) exiting `node:iface`, traversing any intermediate
/// Layer 2 Switches within the same VLAN/broadcast domain while respecting blocked STP ports.
fn resolve_on_link_peer(
    topo: &Topology,
    switch_state: &SwitchState,
    src_node: &Node,
    src_iface: &Interface,
    target_ip: IpAddr,
    matched_prefix: String,
    metric: u32,
) -> Option<RouteDecision> {
    if switch_state.is_port_blocked(&src_node.id, &src_iface.name) {
        return None;
    }
    let first_link = RoutingEngine::active_link_for(topo, &src_node.id, &src_iface.name)?;
    let first_peer = first_link.peer_of(&src_node.id, &src_iface.name)?;
    let first_peer_node = topo.node(&first_peer.node)?;
    if !first_peer_node.enabled {
        return None;
    }
    let first_peer_iface = first_peer_node.interface(&first_peer.interface)?;
    if !first_peer_iface.enabled {
        return None;
    }

    // Direct L3 neighbor match?
    if interface_has_ip(first_peer_iface, target_ip) {
        return Some(RouteDecision {
            egress_interface: src_iface.name.clone(),
            link_id: first_link.id.clone(),
            immediate_peer_node: first_peer.node.clone(),
            immediate_peer_interface: first_peer.interface.clone(),
            next_l3_node: first_peer.node.clone(),
            next_l3_interface: first_peer.interface.clone(),
            next_hop_ip: target_ip,
            matched_prefix,
            metric,
            ecmp_candidates: 1,
            l2_transit_hops: Vec::new(),
            l2_hops: Vec::new(),
        });
    }

    // If immediate peer is an L2 switch, perform VLAN-aware BFS across switches
    if !first_peer_node.node_type.is_l2_switch() {
        return None;
    }
    if switch_state.is_port_blocked(&first_peer.node, &first_peer.interface) {
        return None;
    }
    let vlan_id = SwitchState::ingress_vlan(first_peer_iface, src_iface.vlan_id)?;

    let mut visited: HashSet<String> = HashSet::new();
    visited.insert(src_node.id.clone());
    visited.insert(first_peer.node.clone());

    type BfsEntry = (String, String, u16, Vec<L2TransitHop>);

    // Queue items: (switch_node_id, ingress_iface, current_vlan, transit_path)
    let mut queue: VecDeque<BfsEntry> = VecDeque::new();
    queue.push_back((
        first_peer.node.clone(),
        first_peer.interface.clone(),
        vlan_id,
        Vec::new(),
    ));

    while let Some((sw_id, in_iface, vid, path)) = queue.pop_front() {
        let Some(sw_node) = topo.node(&sw_id) else {
            continue;
        };
        for out_iface in &sw_node.interfaces {
            if !out_iface.enabled || out_iface.name == in_iface {
                continue;
            }
            if switch_state.is_port_blocked(&sw_id, &out_iface.name) {
                continue;
            }
            let Some(egress_tag) = SwitchState::egress_allowed(out_iface, vid) else {
                continue;
            };
            let Some(link) = RoutingEngine::active_link_for(topo, &sw_id, &out_iface.name) else {
                continue;
            };
            let Some(peer) = link.peer_of(&sw_id, &out_iface.name) else {
                continue;
            };
            let Some(pnode) = topo.node(&peer.node) else {
                continue;
            };
            if !pnode.enabled {
                continue;
            }
            let Some(piface) = pnode.interface(&peer.interface) else {
                continue;
            };
            if !piface.enabled {
                continue;
            }
            if pnode.node_type.is_l2_switch()
                && switch_state.is_port_blocked(&peer.node, &peer.interface)
            {
                continue;
            }

            let mut next_path = path.clone();
            next_path.push(L2TransitHop {
                switch_node: sw_id.clone(),
                ingress_interface: in_iface.clone(),
                egress_interface: out_iface.name.clone(),
                link_id: link.id.clone(),
                vlan_id: vid,
            });

            if interface_has_ip(piface, target_ip) {
                // Verify target interface VLAN compatibility if tagged
                if let Some(p_vlan) = piface.vlan_id {
                    if p_vlan != vid {
                        continue;
                    }
                }
                let l2_transit_hops = next_path
                    .iter()
                    .map(|h| {
                        (
                            h.switch_node.clone(),
                            h.egress_interface.clone(),
                            h.link_id.clone(),
                        )
                    })
                    .collect();
                return Some(RouteDecision {
                    egress_interface: src_iface.name.clone(),
                    link_id: first_link.id.clone(),
                    immediate_peer_node: first_peer.node.clone(),
                    immediate_peer_interface: first_peer.interface.clone(),
                    next_l3_node: peer.node.clone(),
                    next_l3_interface: peer.interface.clone(),
                    next_hop_ip: target_ip,
                    matched_prefix,
                    metric,
                    ecmp_candidates: 1,
                    l2_transit_hops,
                    l2_hops: next_path,
                });
            }

            if pnode.node_type.is_l2_switch() && visited.insert(peer.node.clone()) {
                if let Some(next_vid) = SwitchState::ingress_vlan(piface, egress_tag) {
                    queue.push_back((
                        peer.node.clone(),
                        peer.interface.clone(),
                        next_vid,
                        next_path,
                    ));
                }
            }
        }
    }

    None
}

fn interface_has_ip(iface: &Interface, ip: IpAddr) -> bool {
    iface.address.map(|c| c.addr()) == Some(ip) || iface.ipv6_address.map(|c| c.addr()) == Some(ip)
}

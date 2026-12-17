//! Layer 2 Ethernet Switch engine: MAC learning FDB, VLAN access/trunk enforcement,
//! broadcast domain scoping, and bridge loop detection.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet, VecDeque};
use wire_core::MacAddress;
use wire_topology::{Interface, SwitchPortMode, Topology};

/// Single entry in a switch's MAC Forwarding Database (FDB).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FdbEntry {
    pub mac: MacAddress,
    pub interface: String,
    pub vlan_id: u16,
    pub learned_at_us: u64,
}

/// Runtime L2 switching tables across all switches in a lab.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SwitchState {
    /// `switch_node_id -> ((vlan_id, mac_str) -> FdbEntry)`
    pub fdb: BTreeMap<String, BTreeMap<String, FdbEntry>>,
    /// Ports blocked by loop detection (`switch_id:iface_name`).
    pub blocked_ports: HashSet<String>,
}

impl SwitchState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Scans switch-to-switch cycles per VLAN (PVST) and blocks redundant ports to break L2 loops,
    /// ignoring disabled interfaces and routed Layer 3 ports on `Layer3Switch` nodes.
    pub fn detect_and_block_loops(&mut self, topo: &Topology) -> Vec<String> {
        self.blocked_ports.clear();
        let mut blocked_set: HashSet<String> = HashSet::new();
        let switch_ids: HashSet<&str> = topo
            .nodes
            .iter()
            .filter(|n| n.node_type.is_l2_switch() && n.enabled)
            .map(|n| n.id.as_str())
            .collect();

        if switch_ids.len() < 2 {
            return Vec::new();
        }

        let is_l2_port = |node_id: &str, iface_name: &str| -> Option<&Interface> {
            let n = topo.node(node_id)?;
            let iface = n.interface(iface_name)?;
            if !iface.enabled {
                return None;
            }
            // Routed L3 SVI/router ports on Layer3Switch do not bridge L2 frames across subnets
            if iface.address.is_some() || iface.ipv6_address.is_some() {
                return None;
            }
            Some(iface)
        };

        let port_carries_vlan = |iface: &Interface, vid: u16| -> bool {
            match &iface.switch_port {
                Some(SwitchPortMode::Access { vlan }) => *vlan == vid,
                Some(SwitchPortMode::Trunk { allowed_vlans, .. }) => {
                    allowed_vlans.is_empty() || allowed_vlans.contains(&vid)
                }
                None => iface.vlan_id.unwrap_or(1) == vid,
            }
        };

        let port_vlans = |iface: &Interface| -> Vec<u16> {
            match &iface.switch_port {
                Some(SwitchPortMode::Access { vlan }) => vec![*vlan],
                Some(SwitchPortMode::Trunk {
                    allowed_vlans,
                    native_vlan,
                }) => {
                    if !allowed_vlans.is_empty() {
                        allowed_vlans.clone()
                    } else {
                        vec![native_vlan.unwrap_or(1)]
                    }
                }
                None => vec![iface.vlan_id.unwrap_or(1)],
            }
        };

        // Collect all qualifying switch-to-switch L2 links and candidate VLANs
        let mut candidate_links = Vec::new();
        let mut vlans: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();
        for l in &topo.links {
            if !l.up {
                continue;
            }
            let (a, b) = (l.source.node.as_str(), l.target.node.as_str());
            if !switch_ids.contains(a) || !switch_ids.contains(b) {
                continue;
            }
            let Some(sa) = is_l2_port(a, &l.source.interface) else {
                continue;
            };
            let Some(sb) = is_l2_port(b, &l.target.interface) else {
                continue;
            };
            for v in port_vlans(sa).into_iter().chain(port_vlans(sb)) {
                vlans.insert(v);
            }
            candidate_links.push((l, sa, sb));
        }

        let mut sorted_switches: Vec<&str> = switch_ids.iter().copied().collect();
        sorted_switches.sort_unstable();

        for vid in vlans {
            let vlan_links: Vec<&wire_topology::Link> = candidate_links
                .iter()
                .filter(|(_, sa, sb)| port_carries_vlan(sa, vid) && port_carries_vlan(sb, vid))
                .map(|(l, _, _)| *l)
                .collect();
            if vlan_links.is_empty() {
                continue;
            }

            let mut visited: HashSet<&str> = HashSet::new();
            let mut tree_links: HashSet<&str> = HashSet::new();
            for &root in &sorted_switches {
                if !visited.insert(root) {
                    continue;
                }
                let mut q = VecDeque::new();
                q.push_back(root);
                while let Some(u) = q.pop_front() {
                    for l in &vlan_links {
                        let (a, b) = (l.source.node.as_str(), l.target.node.as_str());
                        let neighbor = if a == u {
                            b
                        } else if b == u {
                            a
                        } else {
                            continue;
                        };
                        if visited.insert(neighbor) {
                            tree_links.insert(l.id.as_str());
                            q.push_back(neighbor);
                        }
                    }
                }
            }

            for l in &vlan_links {
                if !tree_links.contains(l.id.as_str()) {
                    let port_key = format!("{}:{}", l.target.node, l.target.interface);
                    self.blocked_ports.insert(port_key.clone());
                    blocked_set.insert(port_key);
                }
            }
        }

        let mut newly_blocked: Vec<String> = blocked_set.into_iter().collect();
        newly_blocked.sort();
        newly_blocked
    }

    pub fn is_port_blocked(&self, switch_id: &str, iface: &str) -> bool {
        self.blocked_ports.contains(&format!("{switch_id}:{iface}"))
    }

    /// Learns a source MAC on `(switch_id, vlan_id, ingress_iface)`.
    pub fn learn_mac(
        &mut self,
        switch_id: &str,
        vlan_id: u16,
        mac: MacAddress,
        iface: &str,
        now_us: u64,
    ) -> bool {
        if mac.is_multicast() {
            return false;
        }
        let table = self.fdb.entry(switch_id.to_string()).or_default();
        let key = format!("{vlan_id}:{mac}");
        let is_new = !table.contains_key(&key);
        table.insert(
            key,
            FdbEntry {
                mac,
                interface: iface.to_string(),
                vlan_id,
                learned_at_us: now_us,
            },
        );
        is_new
    }

    /// Looks up the egress port for `(switch_id, vlan_id, dst_mac)`.
    pub fn lookup_mac(&self, switch_id: &str, vlan_id: u16, dst_mac: MacAddress) -> Option<&str> {
        let key = format!("{vlan_id}:{dst_mac}");
        self.fdb
            .get(switch_id)
            .and_then(|t| t.get(&key))
            .map(|e| e.interface.as_str())
    }

    /// Determines effective VLAN ID entering a switch port, or `None` if frame VLAN is rejected.
    pub fn ingress_vlan(iface: &Interface, incoming_tag: Option<u16>) -> Option<u16> {
        match &iface.switch_port {
            Some(SwitchPortMode::Access { vlan }) => match incoming_tag {
                None => Some(*vlan),
                Some(t) if t == *vlan => Some(*vlan),
                Some(_) => None,
            },
            Some(SwitchPortMode::Trunk {
                allowed_vlans,
                native_vlan,
            }) => {
                let vid = incoming_tag.or(*native_vlan).unwrap_or(1);
                if allowed_vlans.is_empty() || allowed_vlans.contains(&vid) {
                    Some(vid)
                } else {
                    None
                }
            }
            None => Some(incoming_tag.or(iface.vlan_id).unwrap_or(1)),
        }
    }

    /// Checks whether a frame on `vlan_id` may egress `iface` and whether it carries an 802.1Q tag.
    pub fn egress_allowed(iface: &Interface, vlan_id: u16) -> Option<Option<u16>> {
        match &iface.switch_port {
            Some(SwitchPortMode::Access { vlan }) => {
                if *vlan == vlan_id {
                    Some(None) // untagged on access port
                } else {
                    None
                }
            }
            Some(SwitchPortMode::Trunk {
                allowed_vlans,
                native_vlan,
            }) => {
                if !allowed_vlans.is_empty() && !allowed_vlans.contains(&vlan_id) {
                    return None;
                }
                if *native_vlan == Some(vlan_id) {
                    Some(None)
                } else {
                    Some(Some(vlan_id))
                }
            }
            None => {
                if let Some(iv) = iface.vlan_id {
                    if iv == vlan_id {
                        Some(Some(vlan_id))
                    } else {
                        None
                    }
                } else {
                    Some(if vlan_id == 1 { None } else { Some(vlan_id) })
                }
            }
        }
    }

    /// Returns all FDB entries for inspection.
    pub fn entries_for(&self, switch_id: &str) -> Vec<FdbEntry> {
        self.fdb
            .get(switch_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }
}

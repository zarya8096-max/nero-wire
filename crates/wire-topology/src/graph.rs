//! Graph algorithms over network topologies: reachability, shortest paths,
//! alternate path discovery, and dependency / cut-vertex analysis.

use crate::model::Topology;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

#[derive(Debug, Clone)]
struct Edge {
    link_id: String,
    to: String,
    latency_us: u64,
    bandwidth_bps: u64,
    up: bool,
}

/// Candidate multi-hop path between two nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PathCandidate {
    pub nodes: Vec<String>,
    pub links: Vec<String>,
    pub total_latency_us: u64,
    pub bottleneck_bandwidth_bps: u64,
}

/// High-level structural summary of a topology graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GraphSummary {
    pub node_count: usize,
    pub link_count: usize,
    pub connected_components: usize,
    pub single_points_of_failure: Vec<String>,
    pub isolated_nodes: Vec<String>,
}

/// Adjacency-list view of a [`Topology`] for fast graph analysis.
#[derive(Debug, Clone)]
pub struct TopologyGraph {
    adj: HashMap<String, Vec<Edge>>,
    can_transit: HashMap<String, bool>,
    nodes: Vec<String>,
    link_count: usize,
}

impl TopologyGraph {
    pub fn from_topology(topo: &Topology) -> Self {
        let mut adj: HashMap<String, Vec<Edge>> = HashMap::new();
        let mut can_transit: HashMap<String, bool> = HashMap::with_capacity(topo.nodes.len());
        let mut nodes = Vec::with_capacity(topo.nodes.len());
        for n in &topo.nodes {
            nodes.push(n.id.clone());
            adj.entry(n.id.clone()).or_default();
            can_transit.insert(
                n.id.clone(),
                n.node_type.forwards_l3() || n.node_type.is_l2_switch(),
            );
        }
        for l in &topo.links {
            let src_node = topo.node(&l.source.node);
            let dst_node = topo.node(&l.target.node);
            let src_enabled = src_node.map(|n| n.enabled).unwrap_or(false);
            let dst_enabled = dst_node.map(|n| n.enabled).unwrap_or(false);
            let src_if_enabled = src_node
                .and_then(|n| n.interface(&l.source.interface))
                .map(|i| i.enabled)
                .unwrap_or(false);
            let dst_if_enabled = dst_node
                .and_then(|n| n.interface(&l.target.interface))
                .map(|i| i.enabled)
                .unwrap_or(false);
            let active = l.up && src_enabled && dst_enabled && src_if_enabled && dst_if_enabled;
            let (bw_fwd, lat_fwd, _, _) = l.directional_params(&l.source.node);
            let (bw_rev, lat_rev, _, _) = l.directional_params(&l.target.node);
            adj.entry(l.source.node.clone()).or_default().push(Edge {
                link_id: l.id.clone(),
                to: l.target.node.clone(),
                latency_us: lat_fwd.as_us(),
                bandwidth_bps: bw_fwd.bps(),
                up: active,
            });
            adj.entry(l.target.node.clone()).or_default().push(Edge {
                link_id: l.id.clone(),
                to: l.source.node.clone(),
                latency_us: lat_rev.as_us(),
                bandwidth_bps: bw_rev.bps(),
                up: active,
            });
        }
        Self {
            adj,
            can_transit,
            nodes,
            link_count: topo.links.len(),
        }
    }

    /// Computes lowest-latency active path using Dijkstra's algorithm.
    pub fn shortest_path(&self, src: &str, dst: &str) -> Option<PathCandidate> {
        #[derive(Eq, PartialEq)]
        struct State {
            cost: u64,
            node: String,
        }
        impl Ord for State {
            fn cmp(&self, other: &Self) -> Ordering {
                other
                    .cost
                    .cmp(&self.cost)
                    .then_with(|| self.node.cmp(&other.node))
            }
        }
        impl PartialOrd for State {
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }

        let mut dist: HashMap<String, u64> = HashMap::new();
        let mut prev: HashMap<String, (String, String, u64)> = HashMap::new();
        let mut heap = BinaryHeap::new();

        dist.insert(src.to_string(), 0);
        heap.push(State {
            cost: 0,
            node: src.to_string(),
        });

        while let Some(State { cost, node }) = heap.pop() {
            if node == dst {
                break;
            }
            if cost > *dist.get(&node).unwrap_or(&u64::MAX) {
                continue;
            }
            if node != src && !self.can_transit.get(&node).copied().unwrap_or(false) {
                continue;
            }
            if let Some(edges) = self.adj.get(&node) {
                for e in edges {
                    if !e.up {
                        continue;
                    }
                    let next_cost = cost.saturating_add(e.latency_us.max(1));
                    if next_cost < *dist.get(&e.to).unwrap_or(&u64::MAX) {
                        dist.insert(e.to.clone(), next_cost);
                        prev.insert(
                            e.to.clone(),
                            (node.clone(), e.link_id.clone(), e.bandwidth_bps),
                        );
                        heap.push(State {
                            cost: next_cost,
                            node: e.to.clone(),
                        });
                    }
                }
            }
        }

        if !dist.contains_key(dst) {
            return None;
        }
        let mut path_nodes = vec![dst.to_string()];
        let mut path_links = Vec::new();
        let mut bottleneck = u64::MAX;
        let mut cur = dst.to_string();
        while let Some((p, lid, bw)) = prev.get(&cur) {
            path_links.push(lid.clone());
            bottleneck = bottleneck.min(*bw);
            path_nodes.push(p.clone());
            cur = p.clone();
        }
        path_nodes.reverse();
        path_links.reverse();
        Some(PathCandidate {
            nodes: path_nodes,
            links: path_links,
            total_latency_us: *dist.get(dst).unwrap_or(&0),
            bottleneck_bandwidth_bps: if bottleneck == u64::MAX {
                0
            } else {
                bottleneck
            },
        })
    }

    /// Enumerates up to `max_paths` simple active paths bounded by `max_hops`.
    pub fn all_simple_paths(
        &self,
        src: &str,
        dst: &str,
        max_hops: usize,
        max_paths: usize,
    ) -> Vec<PathCandidate> {
        let mut results = Vec::new();
        let mut visited = HashSet::new();
        let mut cur_nodes = vec![src.to_string()];
        let mut cur_links = Vec::new();
        visited.insert(src.to_string());
        self.dfs_paths(
            src,
            dst,
            max_hops,
            max_paths,
            0,
            u64::MAX,
            &mut visited,
            &mut cur_nodes,
            &mut cur_links,
            &mut results,
        );
        results.sort_by_key(|p| p.total_latency_us);
        results
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs_paths(
        &self,
        cur: &str,
        dst: &str,
        max_hops: usize,
        max_paths: usize,
        lat_acc: u64,
        bw_min: u64,
        visited: &mut HashSet<String>,
        cur_nodes: &mut Vec<String>,
        cur_links: &mut Vec<String>,
        results: &mut Vec<PathCandidate>,
    ) {
        if results.len() >= max_paths {
            return;
        }
        if cur == dst {
            results.push(PathCandidate {
                nodes: cur_nodes.clone(),
                links: cur_links.clone(),
                total_latency_us: lat_acc,
                bottleneck_bandwidth_bps: if bw_min == u64::MAX { 0 } else { bw_min },
            });
            return;
        }
        if !cur_links.is_empty() && !self.can_transit.get(cur).copied().unwrap_or(false) {
            return;
        }
        if cur_links.len() >= max_hops {
            return;
        }
        if let Some(edges) = self.adj.get(cur) {
            for e in edges {
                if !e.up || visited.contains(&e.to) {
                    continue;
                }
                visited.insert(e.to.clone());
                cur_nodes.push(e.to.clone());
                cur_links.push(e.link_id.clone());
                self.dfs_paths(
                    &e.to,
                    dst,
                    max_hops,
                    max_paths,
                    lat_acc.saturating_add(e.latency_us),
                    bw_min.min(e.bandwidth_bps),
                    visited,
                    cur_nodes,
                    cur_links,
                    results,
                );
                cur_links.pop();
                cur_nodes.pop();
                visited.remove(&e.to);
            }
        }
    }

    /// Computes connected components count ignoring a single optional excluded node.
    fn components_without(&self, excluded: Option<&str>) -> usize {
        let mut visited: HashSet<&str> = HashSet::new();
        let mut count = 0usize;
        for n in &self.nodes {
            if excluded == Some(n.as_str()) || visited.contains(n.as_str()) {
                continue;
            }
            count += 1;
            let mut q = VecDeque::new();
            q.push_back(n.as_str());
            visited.insert(n.as_str());
            while let Some(u) = q.pop_front() {
                if let Some(edges) = self.adj.get(u) {
                    for e in edges {
                        if !e.up || excluded == Some(e.to.as_str()) {
                            continue;
                        }
                        if visited.insert(e.to.as_str()) {
                            q.push_back(e.to.as_str());
                        }
                    }
                }
            }
        }
        count
    }

    /// Analyzes connectivity, isolated nodes, and articulation points (single points of failure).
    pub fn summary(&self) -> GraphSummary {
        let base_components = self.components_without(None);
        let isolated_nodes: Vec<String> = self
            .nodes
            .iter()
            .filter(|n| {
                self.adj
                    .get(*n)
                    .map(|es| es.iter().all(|e| !e.up))
                    .unwrap_or(true)
            })
            .cloned()
            .collect();

        // Articulation check (bounded to graphs <= 500 nodes to keep O(V*(V+E)) instantaneous)
        let mut spof = Vec::new();
        if self.nodes.len() <= 500 {
            for n in &self.nodes {
                let active_deg = self
                    .adj
                    .get(n)
                    .map(|es| es.iter().filter(|e| e.up).count())
                    .unwrap_or(0);
                if active_deg >= 2 && self.components_without(Some(n)) > base_components {
                    spof.push(n.clone());
                }
            }
        }

        GraphSummary {
            node_count: self.nodes.len(),
            link_count: self.link_count,
            connected_components: base_components,
            single_points_of_failure: spof,
            isolated_nodes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Interface, Link, LinkEndpoint, Node, NodeType};

    #[test]
    fn finds_shortest_path_and_single_point_of_failure() {
        let mut topo = Topology::default();
        for id in ["a", "r1", "b"] {
            let mut n = Node::new(id, NodeType::Router);
            n.interfaces.push(Interface::new("eth0", None));
            n.interfaces.push(Interface::new("eth1", None));
            topo.nodes.push(n);
        }
        topo.links.push(Link::new(
            "l1",
            LinkEndpoint::new("a", "eth0"),
            LinkEndpoint::new("r1", "eth0"),
        ));
        topo.links.push(Link::new(
            "l2",
            LinkEndpoint::new("r1", "eth1"),
            LinkEndpoint::new("b", "eth0"),
        ));
        let g = TopologyGraph::from_topology(&topo);
        let p = g.shortest_path("a", "b").unwrap();
        assert_eq!(p.nodes, vec!["a", "r1", "b"]);
        let summary = g.summary();
        assert_eq!(summary.connected_components, 1);
        assert_eq!(summary.single_points_of_failure, vec!["r1"]);
    }
}

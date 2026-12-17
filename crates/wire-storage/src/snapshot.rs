//! Configuration & Simulation Runtime Snapshots with diffing and path-safe persistence.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use wire_core::{
    validate_safe_identifier, validate_safe_relative_path, RuntimeMode, SecretRedactor, WireError,
    WireResult,
};
use wire_simulator::{SimulationEngine, SimulationSnapshot};
use wire_topology::Topology;

/// Explicit classification between portable config snapshots and simulation state checkpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotKind {
    /// Stores topology, link settings, routes, and policies (valid in both Simulation and Real Mode).
    Configuration,
    /// Stores full virtual clock, seed, switch FDB, firewall conntrack/counters, and event log (Simulation Mode only).
    SimulationRuntime,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotMeta {
    pub id: String,
    pub lab_id: String,
    pub label: String,
    pub kind: SnapshotKind,
    pub mode: RuntimeMode,
    pub created_at: DateTime<Utc>,
    pub virtual_clock_us: u64,
    pub seed: u64,
    pub node_count: usize,
    pub link_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabSnapshot {
    pub meta: SnapshotMeta,
    pub topology: Topology,
    #[serde(default)]
    pub simulation_state: Option<SimulationSnapshot>,
}

/// Structured difference between two snapshots (`before` -> `after`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotDiff {
    pub before_id: String,
    pub after_id: String,
    pub nodes_added: Vec<String>,
    pub nodes_removed: Vec<String>,
    pub nodes_modified: Vec<String>,
    pub links_added: Vec<String>,
    pub links_removed: Vec<String>,
    pub links_modified: Vec<String>,
    pub routes_delta: i64,
    pub clock_delta_us: i64,
}

/// Computes a clear structural and runtime difference between two [`LabSnapshot`]s.
pub fn diff_snapshots(before: &LabSnapshot, after: &LabSnapshot) -> SnapshotDiff {
    let before_nodes: BTreeMap<&str, _> = before
        .topology
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n))
        .collect();
    let after_nodes: BTreeMap<&str, _> = after
        .topology
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n))
        .collect();

    let mut nodes_added = Vec::new();
    let mut nodes_removed = Vec::new();
    let mut nodes_modified = Vec::new();

    for (id, an) in &after_nodes {
        match before_nodes.get(id) {
            None => nodes_added.push((*id).to_string()),
            Some(bn) if bn != an => nodes_modified.push((*id).to_string()),
            _ => {}
        }
    }
    for id in before_nodes.keys() {
        if !after_nodes.contains_key(id) {
            nodes_removed.push((*id).to_string());
        }
    }

    let before_links: BTreeMap<&str, _> = before
        .topology
        .links
        .iter()
        .map(|l| (l.id.as_str(), l))
        .collect();
    let after_links: BTreeMap<&str, _> = after
        .topology
        .links
        .iter()
        .map(|l| (l.id.as_str(), l))
        .collect();

    let mut links_added = Vec::new();
    let mut links_removed = Vec::new();
    let mut links_modified = Vec::new();

    for (id, al) in &after_links {
        match before_links.get(id) {
            None => links_added.push((*id).to_string()),
            Some(bl) if bl != al => links_modified.push((*id).to_string()),
            _ => {}
        }
    }
    for id in before_links.keys() {
        if !after_links.contains_key(id) {
            links_removed.push((*id).to_string());
        }
    }

    let before_routes = before.topology.routes.len()
        + before
            .topology
            .nodes
            .iter()
            .map(|n| n.routes.len())
            .sum::<usize>();
    let after_routes = after.topology.routes.len()
        + after
            .topology
            .nodes
            .iter()
            .map(|n| n.routes.len())
            .sum::<usize>();
    let routes_delta = after_routes as i64 - before_routes as i64;
    let clock_delta_us = after.meta.virtual_clock_us as i64 - before.meta.virtual_clock_us as i64;

    SnapshotDiff {
        before_id: before.meta.id.clone(),
        after_id: after.meta.id.clone(),
        nodes_added,
        nodes_removed,
        nodes_modified,
        links_added,
        links_removed,
        links_modified,
        routes_delta,
        clock_delta_us,
    }
}

/// Path-traversal-safe disk & in-memory snapshot store.
#[derive(Debug, Clone)]
pub struct SnapshotStore {
    root_dir: PathBuf,
    cache: BTreeMap<String, LabSnapshot>,
}

impl SnapshotStore {
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            cache: BTreeMap::new(),
        }
    }

    /// Captures a new snapshot from a live engine and persists it safely.
    pub fn create(
        &mut self,
        lab_id: &str,
        label: impl Into<String>,
        kind: SnapshotKind,
        engine: &SimulationEngine,
    ) -> WireResult<SnapshotMeta> {
        validate_safe_identifier(lab_id, "lab_id")?;
        let mode = engine.topology.runtime.mode;
        if kind == SnapshotKind::SimulationRuntime && mode == RuntimeMode::Real {
            return Err(WireError::UnsupportedPlatform(
                "SimulationRuntime snapshot is only supported in Simulation Mode; use Configuration snapshot in Real Network Mode".into(),
            ));
        }

        let id = format!("snap-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let sim_state = match kind {
            SnapshotKind::SimulationRuntime => Some(engine.snapshot()),
            SnapshotKind::Configuration => None,
        };
        let meta = SnapshotMeta {
            id: id.clone(),
            lab_id: lab_id.to_string(),
            label: SecretRedactor::redact(&label.into()),
            kind,
            mode,
            created_at: Utc::now(),
            virtual_clock_us: engine.clock.now_us,
            seed: engine.topology.runtime.seed,
            node_count: engine.topology.nodes.len(),
            link_count: engine.topology.links.len(),
        };
        let snap = LabSnapshot {
            meta: meta.clone(),
            topology: engine.topology.clone(),
            simulation_state: sim_state,
        };

        let rel = PathBuf::from(lab_id).join(format!("{id}.json"));
        let path = validate_safe_relative_path(&self.root_dir, &rel)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let encoded = serde_json::to_string_pretty(&snap)
            .map_err(|e| WireError::Serialization(e.to_string()))?;
        std::fs::write(&path, SecretRedactor::redact(&encoded))?;

        self.cache.insert(id, snap);
        Ok(meta)
    }

    pub fn list(&self, lab_id: &str) -> Vec<SnapshotMeta> {
        self.cache
            .values()
            .filter(|s| s.meta.lab_id == lab_id)
            .map(|s| s.meta.clone())
            .collect()
    }

    pub fn get(&self, snapshot_id: &str) -> WireResult<&LabSnapshot> {
        validate_safe_identifier(snapshot_id, "snapshot_id")?;
        self.cache
            .get(snapshot_id)
            .ok_or_else(|| WireError::NotFound(format!("snapshot '{snapshot_id}' not found")))
    }

    pub fn restore_into(
        &self,
        snapshot_id: &str,
        engine: &mut SimulationEngine,
    ) -> WireResult<SnapshotMeta> {
        let snap = self.get(snapshot_id)?;
        Self::apply_snapshot(snap, engine)?;
        Ok(snap.meta.clone())
    }

    /// Restores a snapshot into `engine` while verifying that it belongs to `lab_id`.
    pub fn restore_for_lab(
        &self,
        lab_id: &str,
        snapshot_id: &str,
        engine: &mut SimulationEngine,
    ) -> WireResult<SnapshotMeta> {
        let snap = self.get(snapshot_id)?;
        if snap.meta.lab_id != lab_id {
            return Err(WireError::InvalidInput(format!(
                "snapshot '{snapshot_id}' belongs to lab '{}', not '{lab_id}'",
                snap.meta.lab_id
            )));
        }
        Self::apply_snapshot(snap, engine)?;
        Ok(snap.meta.clone())
    }

    fn apply_snapshot(snap: &LabSnapshot, engine: &mut SimulationEngine) -> WireResult<()> {
        match (&snap.meta.kind, &snap.simulation_state) {
            (SnapshotKind::SimulationRuntime, Some(sim)) => {
                engine.restore_snapshot(sim);
            }
            _ => {
                engine.topology = snap.topology.clone();
                engine.topology.normalize();
                engine.switch_state.detect_and_block_loops(&engine.topology);
            }
        }
        Ok(())
    }

    pub fn diff(&self, before_id: &str, after_id: &str) -> WireResult<SnapshotDiff> {
        let a = self.get(before_id)?;
        let b = self.get(after_id)?;
        Ok(diff_snapshots(a, b))
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Loads previously persisted snapshots for `lab_id` from disk into the store cache.
    pub fn load_lab_from_disk(&mut self, lab_id: &str) -> WireResult<usize> {
        validate_safe_identifier(lab_id, "lab_id")?;
        let dir = validate_safe_relative_path(&self.root_dir, Path::new(lab_id))?;
        if !dir.exists() {
            return Ok(0);
        }
        let mut loaded = 0usize;
        for entry in std::fs::read_dir(&dir)?.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json") {
                if let Ok(raw) = std::fs::read_to_string(&p) {
                    if let Ok(snap) = serde_json::from_str::<LabSnapshot>(&raw) {
                        self.cache.insert(snap.meta.id.clone(), snap);
                        loaded += 1;
                    }
                }
            }
        }
        Ok(loaded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_core::SimDuration;
    use wire_topology::{Interface, Link, LinkEndpoint, Node, NodeType};

    #[test]
    fn creates_diffs_and_restores_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = SnapshotStore::new(dir.path());
        let mut topo = Topology::default();
        topo.project.name = "snap-lab".into();
        let mut a = Node::new("a", NodeType::Computer);
        a.interfaces
            .push(Interface::new("eth0", Some("10.0.0.1/24".parse().unwrap())));
        let mut b = Node::new("b", NodeType::Server);
        b.interfaces
            .push(Interface::new("eth0", Some("10.0.0.2/24".parse().unwrap())));
        topo.nodes.push(a);
        topo.nodes.push(b);
        topo.links.push(Link::new(
            "l1",
            LinkEndpoint::new("a", "eth0"),
            LinkEndpoint::new("b", "eth0"),
        ));

        let mut sim = SimulationEngine::new(topo);
        let s1 = store
            .create("lab-1", "baseline", SnapshotKind::SimulationRuntime, &sim)
            .unwrap();
        sim.set_link_conditions(
            "l1",
            None,
            Some(SimDuration::from_ms(120)),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let s2 = store
            .create(
                "lab-1",
                "high-latency",
                SnapshotKind::SimulationRuntime,
                &sim,
            )
            .unwrap();

        let d = store.diff(&s1.id, &s2.id).unwrap();
        assert_eq!(d.links_modified, vec!["l1"]);

        store.restore_into(&s1.id, &mut sim).unwrap();
        assert_eq!(
            sim.topology.link("l1").unwrap().latency,
            SimDuration::from_ms(1)
        );
    }
}

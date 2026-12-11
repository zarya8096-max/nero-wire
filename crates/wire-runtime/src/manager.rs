//! Concurrent multi-lab lifecycle manager supporting Simulation Mode and Real Network Mode.

use crate::capabilities::PlatformCapabilityMatrix;
use crate::helper::{
    render_nftables_ruleset, scoped_resource_name, NetHelperClient, NetHelperRequest,
    ResourceLedger,
};
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;
use wire_core::{validate_safe_identifier, RuntimeMode, WireError, WireResult};
use wire_simulator::SimulationEngine;
use wire_topology::{Topology, TopologyValidator};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LabState {
    Created,
    Running,
    Paused,
    Stopped,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LabInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub mode: RuntimeMode,
    pub state: LabState,
    pub seed: u64,
    pub node_count: usize,
    pub link_count: usize,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
}

/// Active lab instance managed by [`LabManager`].
#[derive(Debug, Clone)]
pub struct LabInstance {
    pub id: String,
    pub mode: RuntimeMode,
    pub state: LabState,
    pub created_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub engine: SimulationEngine,
    pub ledger: ResourceLedger,
}

impl LabInstance {
    pub fn info(&self) -> LabInfo {
        LabInfo {
            id: self.id.clone(),
            name: self.engine.topology.project.name.clone(),
            description: self.engine.topology.project.description.clone(),
            mode: self.mode,
            state: self.state,
            seed: self.engine.topology.runtime.seed,
            node_count: self.engine.topology.nodes.len(),
            link_count: self.engine.topology.links.len(),
            created_at: self.created_at,
            started_at: self.started_at,
        }
    }
}

/// Thread-safe-ready manager owning multiple isolated lab instances.
#[derive(Debug, Default)]
pub struct LabManager {
    labs: BTreeMap<String, LabInstance>,
    capabilities: Option<PlatformCapabilityMatrix>,
}

impl LabManager {
    pub fn new() -> Self {
        Self {
            labs: BTreeMap::new(),
            capabilities: Some(PlatformCapabilityMatrix::detect()),
        }
    }

    pub fn capabilities(&self) -> PlatformCapabilityMatrix {
        self.capabilities
            .clone()
            .unwrap_or_else(PlatformCapabilityMatrix::detect)
    }

    /// Creates a new isolated lab from a [`Topology`].
    pub fn create_lab(
        &mut self,
        requested_id: Option<String>,
        topology: Topology,
    ) -> WireResult<LabInfo> {
        let id = match requested_id {
            Some(custom) => {
                validate_safe_identifier(&custom, "lab_id")?;
                if self.labs.contains_key(&custom) {
                    return Err(WireError::Conflict(format!(
                        "lab '{custom}' already exists"
                    )));
                }
                custom
            }
            None => format!("lab-{}", &Uuid::new_v4().simple().to_string()[..8]),
        };

        let mode = topology.runtime.mode;
        let engine = SimulationEngine::new(topology);
        let inst = LabInstance {
            id: id.clone(),
            mode,
            state: LabState::Created,
            created_at: Utc::now(),
            started_at: None,
            engine,
            ledger: ResourceLedger::default(),
        };
        let info = inst.info();
        self.labs.insert(id, inst);
        Ok(info)
    }

    pub fn list_labs(&self) -> Vec<LabInfo> {
        self.labs.values().map(LabInstance::info).collect()
    }

    pub fn get(&self, lab_id: &str) -> WireResult<&LabInstance> {
        self.labs
            .get(lab_id)
            .ok_or_else(|| WireError::NotFound(format!("lab '{lab_id}' not found")))
    }

    pub fn get_mut(&mut self, lab_id: &str) -> WireResult<&mut LabInstance> {
        self.labs
            .get_mut(lab_id)
            .ok_or_else(|| WireError::NotFound(format!("lab '{lab_id}' not found")))
    }

    /// Validates topology and starts the lab according to its configured [`RuntimeMode`].
    pub fn start_lab(&mut self, lab_id: &str) -> WireResult<LabInfo> {
        let caps = self.capabilities();
        let inst = self.get_mut(lab_id)?;
        let report = TopologyValidator::validate(&inst.engine.topology);
        if !report.valid {
            let summary = report
                .errors
                .iter()
                .map(|e| format!("{}: {}", e.code, e.message))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(WireError::ValidationFailed(summary));
        }
        if inst.mode == RuntimeMode::Real {
            if !caps.real_network_namespaces.available {
                return Err(WireError::UnsupportedPlatform(format!(
                    "Real Network Mode unavailable on {}/{}: {}",
                    caps.os, caps.arch, caps.real_network_namespaces.detail
                )));
            }
            // Provision real Linux namespaces, veth links, tc netem, and nftables via scoped wire-nethelper
            let helper = NetHelperClient::default_socket();
            if helper.is_available() {
                for node in &inst.engine.topology.nodes {
                    let ns = scoped_resource_name(lab_id, &node.id);
                    helper.send(&NetHelperRequest::CreateNetns {
                        lab_id: lab_id.to_string(),
                        netns_name: ns.clone(),
                    })?;
                    inst.ledger.record(lab_id, "netns", &ns)?;

                    let fw_rules = inst.engine.topology.effective_firewall_rules_for(&node.id);
                    if !fw_rules.is_empty() {
                        let tbl = scoped_resource_name(lab_id, &format!("fw-{}", node.id));
                        let ruleset = render_nftables_ruleset(&tbl, &fw_rules)?;
                        helper.send(&NetHelperRequest::ApplyNftables {
                            lab_id: lab_id.to_string(),
                            netns_name: ns,
                            table_name: tbl.clone(),
                            ruleset,
                        })?;
                        inst.ledger.record(lab_id, "nftables", &tbl)?;
                    }
                }
                for (idx, link) in inst.engine.topology.links.iter().enumerate() {
                    let v0 = scoped_resource_name(lab_id, &format!("v{idx}a"));
                    let v1 = scoped_resource_name(lab_id, &format!("v{idx}b"));
                    helper.send(&NetHelperRequest::CreateVeth {
                        lab_id: lab_id.to_string(),
                        local_name: v0.clone(),
                        peer_name: v1.clone(),
                        mtu: link.mtu,
                    })?;
                    inst.ledger.record(lab_id, "veth", &v0)?;
                }
            }
        }
        inst.engine.start();
        inst.state = LabState::Running;
        inst.started_at = Some(Utc::now());
        Ok(inst.info())
    }

    pub fn stop_lab(&mut self, lab_id: &str) -> WireResult<LabInfo> {
        let inst = self.get_mut(lab_id)?;
        inst.engine.stop();
        if inst.mode == RuntimeMode::Real {
            let helper = NetHelperClient::default_socket();
            if helper.is_available() {
                let _ = helper.send(&NetHelperRequest::CleanupLab {
                    lab_id: lab_id.to_string(),
                });
            }
        }
        inst.ledger.remove_lab(lab_id);
        inst.state = LabState::Stopped;
        Ok(inst.info())
    }

    pub fn pause_lab(&mut self, lab_id: &str) -> WireResult<LabInfo> {
        let inst = self.get_mut(lab_id)?;
        inst.engine.pause();
        inst.state = LabState::Paused;
        Ok(inst.info())
    }

    pub fn resume_lab(&mut self, lab_id: &str) -> WireResult<LabInfo> {
        let inst = self.get_mut(lab_id)?;
        inst.engine.resume();
        inst.state = LabState::Running;
        Ok(inst.info())
    }

    pub fn delete_lab(&mut self, lab_id: &str) -> WireResult<()> {
        let mut inst = self
            .labs
            .remove(lab_id)
            .ok_or_else(|| WireError::NotFound(format!("lab '{lab_id}' not found")))?;
        inst.engine.stop();
        if inst.mode == RuntimeMode::Real {
            let helper = NetHelperClient::default_socket();
            if helper.is_available() {
                let _ = helper.send(&NetHelperRequest::CleanupLab {
                    lab_id: lab_id.to_string(),
                });
            }
        }
        inst.ledger.remove_lab(lab_id);
        Ok(())
    }
}

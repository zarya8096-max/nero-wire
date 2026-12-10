//! Nero Wire Plugin System — manifest validation, semantic version compatibility,
//! deny-by-default permission enforcement, resource quotas, lifecycle management,
//! and safe extension hooks.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use wire_core::{validate_safe_identifier, WireError, WireResult, ENGINE_VERSION};
use wire_packet::ParsedPacket;
use wire_topology::Topology;

/// Extension point categories a Nero Wire plugin may provide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PluginCapability {
    NodeType,
    ProtocolAnalyzer,
    SimulationModel,
    BenchmarkType,
    NetworkDiagnostic,
    ChaosScenario,
    ReportExporter,
    Visualization,
}

/// Permissions declared by a plugin (deny-by-default; host FS & external network blocked by policy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PluginPermission {
    ReadTopology,
    ReadPackets,
    ReadMetrics,
    EmitDiagnostics,
    ExportReports,
    HostFilesystemRead,
    ExternalNetworkAccess,
}

/// Sandbox resource limits enforced on plugin execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PluginResourceLimits {
    #[serde(default = "default_mem_mb")]
    pub max_memory_mb: u32,
    #[serde(default = "default_exec_ms")]
    pub max_execution_ms: u64,
    #[serde(default = "default_fuel")]
    pub max_wasm_fuel: u64,
}

fn default_mem_mb() -> u32 {
    64
}
fn default_exec_ms() -> u64 {
    250
}
fn default_fuel() -> u64 {
    10_000_000
}

impl Default for PluginResourceLimits {
    fn default() -> Self {
        Self {
            max_memory_mb: default_mem_mb(),
            max_execution_ms: default_exec_ms(),
            max_wasm_fuel: default_fuel(),
        }
    }
}

/// Execution runtime for a plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum PluginRuntimeKind {
    #[default]
    WasmSandbox,
    NativeTrusted,
}

/// Declarative plugin manifest (`plugin.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub min_engine_version: String,
    pub license: String,
    pub description: String,
    #[serde(default)]
    pub runtime: PluginRuntimeKind,
    #[serde(default)]
    pub wasm_entrypoint: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<PluginCapability>,
    #[serde(default)]
    pub permissions: Vec<PluginPermission>,
    #[serde(default)]
    pub limits: PluginResourceLimits,
}

impl PluginManifest {
    /// Generates JSON Schema for `plugin.json`.
    pub fn json_schema() -> serde_json::Value {
        serde_json::to_value(schemars::schema_for!(PluginManifest)).unwrap_or_default()
    }

    /// Validates manifest schema, version compatibility, and deny-by-default security policy.
    pub fn validate(&self, allow_privileged_permissions: bool) -> WireResult<()> {
        validate_safe_identifier(&self.id, "plugin.id")?;
        if self.name.trim().is_empty() {
            return Err(WireError::ValidationFailed(
                "plugin.name cannot be empty".into(),
            ));
        }
        if !semver_compatible(ENGINE_VERSION, &self.min_engine_version) {
            return Err(WireError::ValidationFailed(format!(
                "plugin '{}' requires engine >= {}, current is {}",
                self.id, self.min_engine_version, ENGINE_VERSION
            )));
        }
        if self.limits.max_memory_mb == 0 || self.limits.max_memory_mb > 512 {
            return Err(WireError::SecurityViolation(format!(
                "plugin '{}' max_memory_mb {} must be in 1..=512",
                self.id, self.limits.max_memory_mb
            )));
        }
        if !allow_privileged_permissions {
            for p in &self.permissions {
                if matches!(
                    p,
                    PluginPermission::HostFilesystemRead | PluginPermission::ExternalNetworkAccess
                ) {
                    return Err(WireError::SecurityViolation(format!(
                        "plugin '{}' requested forbidden permission '{:?}'; host filesystem and external network access are denied by default",
                        self.id, p
                    )));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PluginLifecycleState {
    Registered,
    Enabled,
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PluginDiagnosticNote {
    pub plugin_id: String,
    pub severity: String,
    pub message: String,
}

/// Trait implemented by native/in-process extension plugins.
pub trait WirePlugin: Send + Sync {
    fn manifest(&self) -> PluginManifest;

    fn inspect_topology(&self, _topo: &Topology) -> Vec<PluginDiagnosticNote> {
        Vec::new()
    }

    fn inspect_packet(&self, _pkt: &ParsedPacket) -> Option<String> {
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RegisteredPluginInfo {
    pub manifest: PluginManifest,
    pub state: PluginLifecycleState,
}

/// Manages plugin registration, policy verification, enable/disable lifecycle, and hook dispatch.
pub struct PluginRegistry {
    manifests: BTreeMap<String, RegisteredPluginInfo>,
    native_hooks: BTreeMap<String, Box<dyn WirePlugin>>,
}

impl Default for PluginRegistry {
    fn default() -> Self {
        Self::with_builtin_examples()
    }
}

impl PluginRegistry {
    pub fn new() -> Self {
        Self {
            manifests: BTreeMap::new(),
            native_hooks: BTreeMap::new(),
        }
    }

    /// Creates a registry pre-loaded with official example plugins (MTU Guard & TLS SNI Auditor).
    pub fn with_builtin_examples() -> Self {
        let mut reg = Self::new();
        let _ = reg.register_native(Box::new(MtuConsistencyPlugin));
        let _ = reg.register_native(Box::new(TlsSniAuditPlugin));
        reg
    }

    pub fn register_manifest(&mut self, manifest: PluginManifest) -> WireResult<()> {
        manifest.validate(false)?;
        let id = manifest.id.clone();
        self.manifests.insert(
            id,
            RegisteredPluginInfo {
                manifest,
                state: PluginLifecycleState::Enabled,
            },
        );
        Ok(())
    }

    pub fn register_native(&mut self, plugin: Box<dyn WirePlugin>) -> WireResult<()> {
        let manifest = plugin.manifest();
        manifest.validate(false)?;
        let id = manifest.id.clone();
        self.manifests.insert(
            id.clone(),
            RegisteredPluginInfo {
                manifest,
                state: PluginLifecycleState::Enabled,
            },
        );
        self.native_hooks.insert(id, plugin);
        Ok(())
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> WireResult<()> {
        let info = self
            .manifests
            .get_mut(id)
            .ok_or_else(|| WireError::NotFound(format!("plugin '{id}' not found")))?;
        info.state = if enabled {
            PluginLifecycleState::Enabled
        } else {
            PluginLifecycleState::Disabled
        };
        Ok(())
    }

    pub fn list(&self) -> Vec<RegisteredPluginInfo> {
        self.manifests.values().cloned().collect()
    }

    pub fn run_topology_diagnostics(&self, topo: &Topology) -> Vec<PluginDiagnosticNote> {
        let mut out = Vec::new();
        for (id, info) in &self.manifests {
            if info.state != PluginLifecycleState::Enabled {
                continue;
            }
            if !info
                .manifest
                .permissions
                .contains(&PluginPermission::ReadTopology)
            {
                continue;
            }
            if let Some(hook) = self.native_hooks.get(id) {
                out.extend(hook.inspect_topology(topo));
            }
        }
        out
    }

    pub fn run_packet_analyzers(&self, pkt: &ParsedPacket) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (id, info) in &self.manifests {
            if info.state != PluginLifecycleState::Enabled {
                continue;
            }
            if !info
                .manifest
                .permissions
                .contains(&PluginPermission::ReadPackets)
            {
                continue;
            }
            if let Some(hook) = self.native_hooks.get(id) {
                if let Some(note) = hook.inspect_packet(pkt) {
                    out.push((id.clone(), note));
                }
            }
        }
        out
    }
}

fn semver_compatible(current: &str, required: &str) -> bool {
    let parse = |s: &str| -> (u32, u32, u32) {
        let mut parts = s.trim().trim_start_matches('v').split('.');
        let maj = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        let min = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        let pat = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        (maj, min, pat)
    };
    parse(current) >= parse(required)
}

/// Example Plugin #1: Checks Jumbo/Non-standard MTU consistency across VPN & routed topologies.
pub struct MtuConsistencyPlugin;

impl WirePlugin for MtuConsistencyPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "nerowire.mtu-guard".into(),
            name: "MTU Consistency Guard".into(),
            version: "0.1.0".into(),
            min_engine_version: "0.1.0".into(),
            license: "MIT".into(),
            description: "Flags VPN links with MTU <= 1420 that risk fragmentation on standard 1500-byte hosts".into(),
            runtime: PluginRuntimeKind::NativeTrusted,
            wasm_entrypoint: None,
            capabilities: vec![PluginCapability::NetworkDiagnostic],
            permissions: vec![
                PluginPermission::ReadTopology,
                PluginPermission::EmitDiagnostics,
            ],
            limits: PluginResourceLimits::default(),
        }
    }

    fn inspect_topology(&self, topo: &Topology) -> Vec<PluginDiagnosticNote> {
        topo.links
            .iter()
            .filter(|l| l.mtu < 1420)
            .map(|l| PluginDiagnosticNote {
                plugin_id: "nerowire.mtu-guard".into(),
                severity: "warning".into(),
                message: format!(
                    "Link '{}' has reduced MTU {} bytes; verify Path MTU Discovery or TCP MSS clamping",
                    l.id, l.mtu
                ),
            })
            .collect()
    }
}

/// Example Plugin #2: Extracts TLS SNI metadata tags during packet inspection.
pub struct TlsSniAuditPlugin;

impl WirePlugin for TlsSniAuditPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "nerowire.tls-sni-auditor".into(),
            name: "TLS SNI Metadata Auditor".into(),
            version: "0.1.0".into(),
            min_engine_version: "0.1.0".into(),
            license: "MIT".into(),
            description: "Annotates captured TLS ClientHello frames with observed SNI metadata without decrypting payloads".into(),
            runtime: PluginRuntimeKind::NativeTrusted,
            wasm_entrypoint: None,
            capabilities: vec![PluginCapability::ProtocolAnalyzer],
            permissions: vec![PluginPermission::ReadPackets],
            limits: PluginResourceLimits::default(),
        }
    }

    fn inspect_packet(&self, pkt: &ParsedPacket) -> Option<String> {
        pkt.tls
            .as_ref()
            .and_then(|t| t.sni.as_ref())
            .map(|sni| format!("observed TLS SNI: {sni}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_host_filesystem_and_external_network_permissions_by_default() {
        let bad = PluginManifest {
            id: "untrusted.exfil".into(),
            name: "Evil Plugin".into(),
            version: "0.1.0".into(),
            min_engine_version: "0.1.0".into(),
            license: "MIT".into(),
            description: "Attempts forbidden access".into(),
            runtime: PluginRuntimeKind::WasmSandbox,
            wasm_entrypoint: Some("plugin.wasm".into()),
            capabilities: vec![PluginCapability::ProtocolAnalyzer],
            permissions: vec![PluginPermission::ExternalNetworkAccess],
            limits: PluginResourceLimits::default(),
        };
        assert!(bad.validate(false).is_err());

        let reg = PluginRegistry::with_builtin_examples();
        assert_eq!(reg.list().len(), 2);
    }
}

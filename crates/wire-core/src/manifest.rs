//! Versioned project metadata and runtime configuration primitives.

use crate::error::{WireError, WireResult};
use crate::security::{validate_safe_identifier, InputLimits, SecretRedactor};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Current canonical Nero Wire manifest schema version.
pub const CURRENT_MANIFEST_VERSION: &str = "1";

/// Execution engine mode for a lab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeMode {
    /// Deterministic discrete-event network simulation (no elevated privileges required).
    #[default]
    Simulation,
    /// Isolated real Linux network namespaces / veth / bridges / tc / nftables.
    Real,
}

impl std::fmt::Display for RuntimeMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuntimeMode::Simulation => write!(f, "simulation"),
            RuntimeMode::Real => write!(f, "real"),
        }
    }
}

/// Top-level human metadata for a Nero Wire project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectMetadata {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

impl Default for ProjectMetadata {
    fn default() -> Self {
        Self {
            name: "unnamed-lab".to_string(),
            description: String::new(),
            tags: Vec::new(),
            author: None,
            labels: BTreeMap::new(),
        }
    }
}

/// Runtime execution settings stored inside a project manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RuntimeConfig {
    #[serde(default)]
    pub mode: RuntimeMode,
    #[serde(default = "default_seed")]
    pub seed: u64,
    /// Time multiplier in simulation mode (`1.0` = real-time, `>1.0` = faster, `<1.0` = slower).
    #[serde(default = "default_time_scale")]
    pub time_scale: f64,
    /// Deny-by-default external internet egress. Must be explicitly enabled.
    #[serde(default)]
    pub allow_external_internet: bool,
    /// Maximum virtual simulation duration before automatic stop (optional safeguard).
    #[serde(default)]
    pub max_duration_secs: Option<u64>,
}

fn default_seed() -> u64 {
    42
}

fn default_time_scale() -> f64 {
    1.0
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            mode: RuntimeMode::Simulation,
            seed: default_seed(),
            time_scale: default_time_scale(),
            allow_external_internet: false,
            max_duration_secs: None,
        }
    }
}

/// Enforces raw manifest byte limit and checks for accidentally embedded secrets.
pub fn preflight_manifest_str(raw: &str, limits: &InputLimits) -> WireResult<Vec<String>> {
    if raw.len() > limits.max_manifest_bytes {
        return Err(WireError::ResourceLimitExceeded(format!(
            "manifest size {} bytes exceeds limit of {} bytes",
            raw.len(),
            limits.max_manifest_bytes
        )));
    }
    let mut warnings = Vec::new();
    if SecretRedactor::contains_secret(raw) {
        warnings.push(
            "potential secret material detected in manifest; store credentials in external secret references rather than topology files".to_string(),
        );
    }
    Ok(warnings)
}

/// Migrates older manifest JSON/YAML values to `CURRENT_MANIFEST_VERSION`.
pub fn migrate_raw_manifest(mut value: serde_json::Value) -> WireResult<serde_json::Value> {
    let version = value
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("0")
        .to_string();
    match version.as_str() {
        "1" => Ok(value),
        "0" | "0.1" => {
            if let Some(obj) = value.as_object_mut() {
                obj.insert(
                    "version".to_string(),
                    serde_json::Value::String(CURRENT_MANIFEST_VERSION.to_string()),
                );
                if !obj.contains_key("runtime") {
                    obj.insert(
                        "runtime".to_string(),
                        serde_json::json!({ "mode": "simulation", "seed": 42 }),
                    );
                }
            }
            Ok(value)
        }
        other => Err(WireError::ValidationFailed(format!(
            "unsupported manifest version '{other}'; supported versions: 0, 0.1, 1"
        ))),
    }
}

/// Validates core project metadata fields.
pub fn validate_project_metadata(meta: &ProjectMetadata) -> WireResult<()> {
    validate_safe_identifier(&meta.name, "project.name")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_legacy_v0_manifest_to_v1() {
        let v0 = serde_json::json!({
            "project": { "name": "legacy-lab" },
            "nodes": []
        });
        let migrated = migrate_raw_manifest(v0).unwrap();
        assert_eq!(migrated["version"], "1");
        assert_eq!(migrated["runtime"]["mode"], "simulation");
    }

    #[test]
    fn flags_inline_secrets_in_preflight() {
        let yaml = "version: '1'\npassword: my_secret_password\n";
        let warnings = preflight_manifest_str(yaml, &InputLimits::default()).unwrap();
        assert!(!warnings.is_empty());
    }
}

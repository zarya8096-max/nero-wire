//! Security controls: input quotas, safe identifier & path validation,
//! permission scopes, and secret redaction.

use crate::error::{WireError, WireResult};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

/// Hard resource and input bounds preventing DoS from untrusted inputs.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
pub struct InputLimits {
    /// Maximum topology YAML/JSON file size in bytes (default: 16 MiB).
    pub max_manifest_bytes: usize,
    /// Maximum PCAP file ingest size in bytes (default: 1 GiB).
    pub max_pcap_bytes: u64,
    /// Maximum single packet size in bytes (default: 65,535).
    pub max_packet_bytes: usize,
    /// Maximum nodes allowed per lab (default: 10,000).
    pub max_nodes_per_lab: usize,
    /// Maximum links allowed per lab (default: 50,000).
    pub max_links_per_lab: usize,
    /// Maximum firewall rules per node (default: 4,096).
    pub max_firewall_rules_per_node: usize,
    /// Maximum packet filter expression tokens (default: 256).
    pub max_filter_tokens: usize,
    /// Maximum packet filter AST recursion depth (default: 32).
    pub max_filter_depth: usize,
    /// Maximum buffered captured packets per lab ring buffer (default: 250,000).
    pub max_capture_packets: usize,
}

impl Default for InputLimits {
    fn default() -> Self {
        Self {
            max_manifest_bytes: 16 * 1024 * 1024,
            max_pcap_bytes: 1024 * 1024 * 1024,
            max_packet_bytes: 65_535,
            max_nodes_per_lab: 10_000,
            max_links_per_lab: 50_000,
            max_firewall_rules_per_node: 4_096,
            max_filter_tokens: 256,
            max_filter_depth: 32,
            max_capture_packets: 250_000,
        }
    }
}

/// Permission scopes enforced across MCP Server, REST API, and Plugin sandboxes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PermissionScope {
    /// Read topology, metrics, diagnostics, logs, and status.
    Read,
    /// Step, start, stop, benchmark, or run chaos within an isolated simulation lab.
    Simulate,
    /// Create, modify, or delete labs, nodes, links, routes, firewall rules, and snapshots.
    Mutate,
    /// Start/stop/query packet captures on lab-owned interfaces.
    Capture,
    /// Perform privileged native network or administrative operations (explicit opt-in).
    Admin,
}

/// Validates that an identifier (lab id, node id, link id, snapshot id, plugin id)
/// contains only safe ASCII characters (`[A-Za-z0-9._-]`), starts with an alphanumeric,
/// has length `1..=64`, and cannot cause path traversal or shell injection.
pub fn validate_safe_identifier(value: &str, field: &str) -> WireResult<()> {
    if value.is_empty() || value.len() > 64 {
        return Err(WireError::SecurityViolation(format!(
            "{field} must be 1..=64 characters, got length {}",
            value.len()
        )));
    }
    if value.contains("..") || value.contains('/') || value.contains('\\') || value.contains('\0') {
        return Err(WireError::SecurityViolation(format!(
            "{field} '{value}' contains disallowed path characters"
        )));
    }
    let mut chars = value.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_alphanumeric() {
        return Err(WireError::SecurityViolation(format!(
            "{field} '{value}' must start with an ASCII alphanumeric character"
        )));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
        return Err(WireError::SecurityViolation(format!(
            "{field} '{value}' contains disallowed characters; permitted: [A-Za-z0-9._-]"
        )));
    }
    Ok(())
}

/// Validates that `relative` stays strictly inside `base_dir` without `..` traversal,
/// root prefixes, or null bytes.
pub fn validate_safe_relative_path(base_dir: &Path, relative: &Path) -> WireResult<PathBuf> {
    if relative.as_os_str().is_empty() {
        return Err(WireError::SecurityViolation(
            "relative path cannot be empty".into(),
        ));
    }
    if relative.is_absolute() {
        return Err(WireError::SecurityViolation(format!(
            "absolute path '{}' is not permitted inside sandboxed storage",
            relative.display()
        )));
    }
    let mut clean = PathBuf::new();
    for comp in relative.components() {
        match comp {
            Component::Normal(part) => {
                if part.to_string_lossy().contains('\0') {
                    return Err(WireError::SecurityViolation(
                        "null byte in path component".into(),
                    ));
                }
                clean.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(WireError::SecurityViolation(format!(
                    "path traversal component rejected in '{}'",
                    relative.display()
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(WireError::SecurityViolation(
            "normalized path cannot be empty".into(),
        ));
    }
    Ok(base_dir.join(clean))
}

/// Deterministic secret redactor for logs, reports, snapshots, and MCP responses.
pub struct SecretRedactor;

impl SecretRedactor {
    const REDACTED: &'static str = "[REDACTED]";

    /// Redacts private key PEM blocks, WireGuard/OpenVPN keys, API/GitHub tokens,
    /// bearer headers, and inline password/secret assignments.
    pub fn redact(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut in_pem_key = false;

        for line in input.split_inclusive('\n') {
            let trimmed = line.trim();
            if trimmed.starts_with("-----BEGIN") && trimmed.contains("PRIVATE KEY") {
                in_pem_key = true;
                out.push_str("[REDACTED_PRIVATE_KEY_BLOCK]\n");
                continue;
            }
            if in_pem_key {
                if trimmed.starts_with("-----END") && trimmed.contains("PRIVATE KEY") {
                    in_pem_key = false;
                }
                continue;
            }
            out.push_str(&Self::redact_line(line));
        }

        out
    }

    fn redact_line(line: &str) -> String {
        let has_newline = line.ends_with('\n');
        let body = line.strip_suffix('\n').unwrap_or(line);

        // Redact key = value or key: value for sensitive field names
        let lower = body.to_ascii_lowercase();
        let sensitive_keys = [
            "privatekey",
            "private_key",
            "presharedkey",
            "preshared_key",
            "password",
            "passwd",
            "api_key",
            "apikey",
            "secret_key",
            "client_secret",
            "auth_token",
            "access_token",
            "bearer_token",
            "wg_private_key",
            "ss_password",
        ];

        for key in sensitive_keys {
            if let Some(pos) = lower.find(key) {
                let after = &body[pos + key.len()..];
                if let Some(sep_offset) = after.find(['=', ':']) {
                    let prefix_end = pos + key.len() + sep_offset + 1;
                    let mut redacted = format!("{} {}", &body[..prefix_end], Self::REDACTED);
                    if has_newline {
                        redacted.push('\n');
                    }
                    return redacted;
                }
            }
        }

        // Redact well-known token prefixes anywhere in the line using a monotonic cursor
        let mut current = body.to_string();
        for prefix in [
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "github_pat_",
            "sk-",
            "Bearer ",
        ] {
            let mut cursor = 0usize;
            while cursor < current.len() {
                let Some(rel_idx) = current[cursor..].find(prefix) else {
                    break;
                };
                let idx = cursor + rel_idx;
                let start_val = if prefix == "Bearer " {
                    idx + prefix.len()
                } else {
                    idx
                };
                let rest = &current[start_val..];
                if rest.starts_with(Self::REDACTED) {
                    cursor = start_val + Self::REDACTED.len();
                    continue;
                }
                let end_rel = rest
                    .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')'))
                    .unwrap_or(rest.len());
                if end_rel == 0 {
                    cursor = start_val + 1;
                    continue;
                }
                let replacement = if prefix == "Bearer " {
                    format!("Bearer {}", Self::REDACTED)
                } else {
                    Self::REDACTED.to_string()
                };
                current.replace_range(idx..start_val + end_rel, &replacement);
                cursor = idx + replacement.len();
            }
        }

        if has_newline {
            current.push('\n');
        }
        current
    }

    /// Returns `true` if `input` appears to contain unredacted secret material.
    pub fn contains_secret(input: &str) -> bool {
        Self::redact(input) != input
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_validation_blocks_traversal_and_shell_chars() {
        assert!(validate_safe_identifier("router-01", "node_id").is_ok());
        assert!(validate_safe_identifier("web_server.1", "node_id").is_ok());
        assert!(validate_safe_identifier("../etc/passwd", "node_id").is_err());
        assert!(validate_safe_identifier("node;rm -rf /", "node_id").is_err());
        assert!(validate_safe_identifier("-leading-dash", "node_id").is_err());
        assert!(validate_safe_identifier("", "node_id").is_err());
    }

    #[test]
    fn relative_path_blocks_escape() {
        let base = Path::new("/tmp/nw-store");
        assert_eq!(
            validate_safe_relative_path(base, Path::new("labs/lab1/snap.json")).unwrap(),
            PathBuf::from("/tmp/nw-store/labs/lab1/snap.json")
        );
        assert!(validate_safe_relative_path(base, Path::new("../../etc/shadow")).is_err());
        assert!(validate_safe_relative_path(base, Path::new("/etc/passwd")).is_err());
    }

    #[test]
    fn secret_redactor_scrubs_keys_and_tokens() {
        let fake_pat = ["ghp", "_1234567890abcdefghijklmnop"].concat();
        let sample = format!(
            "PrivateKey = cGFzc3dvcmQtd2lyZWd1YXJkLXNlY3JldA==\n\
             Authorization: Bearer super_secret_jwt_12345\n\
             token={fake_pat}\n\
             -----BEGIN RSA PRIVATE KEY-----\n\
             MIIEowIBAAKCAQEAnFakeKeyDataHere\n\
             -----END RSA PRIVATE KEY-----\n\
             normal_field: ok\n"
        );
        let clean = SecretRedactor::redact(&sample);
        assert!(!clean.contains("cGFzc3dvcmQ"));
        assert!(!clean.contains("super_secret_jwt"));
        assert!(!clean.contains(&fake_pat));
        assert!(!clean.contains("MIIEowIBAAKCAQEA"));
        assert!(clean.contains("normal_field: ok"));
        assert!(SecretRedactor::contains_secret(&sample));
        assert!(!SecretRedactor::contains_secret("normal_field: ok\n"));
    }
}

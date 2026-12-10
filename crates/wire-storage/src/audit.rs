//! Append-only JSONL security audit logger with automatic secret redaction.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use wire_core::{PermissionScope, SecretRedactor, WireResult};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub channel: String,
    pub action: String,
    pub scope: PermissionScope,
    pub target: Option<String>,
    pub allowed: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct AuditLogger {
    path: Option<PathBuf>,
    entries: Vec<AuditEntry>,
}

impl AuditLogger {
    pub fn in_memory() -> Self {
        Self {
            path: None,
            entries: Vec::new(),
        }
    }

    pub fn with_file(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Some(path.into()),
            entries: Vec::new(),
        }
    }

    pub fn record(&mut self, mut entry: AuditEntry) -> WireResult<()> {
        entry.detail = SecretRedactor::redact(&entry.detail);
        if let Some(ref p) = self.path {
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut file = OpenOptions::new().create(true).append(true).open(p)?;
            if let Ok(line) = serde_json::to_string(&entry) {
                let _ = writeln!(file, "{line}");
            }
        }
        if self.entries.len() >= 10_000 {
            self.entries.drain(0..1000);
        }
        self.entries.push(entry);
        Ok(())
    }

    pub fn recent(&self, limit: usize) -> Vec<AuditEntry> {
        let len = self.entries.len();
        let start = len.saturating_sub(limit.clamp(1, 500));
        self.entries[start..].to_vec()
    }
}

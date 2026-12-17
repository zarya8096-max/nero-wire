//! Shared thread-safe application state, live broadcast bus, MCP session registry, and rate-limiter.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use wire_analysis::{BenchmarkReport, ChaosReport};
use wire_plugins::PluginRegistry;
use wire_runtime::LabManager;
use wire_storage::{AuditLogger, SnapshotStore};

#[derive(Debug, Clone)]
pub struct ApiConfig {
    pub bind_addr: String,
    pub auth_token: Option<String>,
    pub data_dir: PathBuf,
    pub web_dir: Option<PathBuf>,
    pub templates_dir: Option<PathBuf>,
    pub rate_limit_per_min: usize,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:7878".to_string(),
            auth_token: None,
            data_dir: PathBuf::from(".nerowire"),
            web_dir: None,
            templates_dir: None,
            rate_limit_per_min: 1200,
        }
    }
}

/// Real-time event broadcast over WebSocket & SSE channels.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveStreamEvent {
    pub lab_id: String,
    pub event_type: String,
    pub timestamp: DateTime<Utc>,
    pub payload: serde_json::Value,
}

/// Metadata tracked for each connected MCP Streamable HTTP agent session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpSessionInfo {
    pub session_id: String,
    pub client_name: String,
    pub client_version: String,
    pub protocol_version: String,
    pub connected_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub tool_calls: u64,
    pub last_tool: Option<String>,
}

/// Recent MCP tool or protocol activity entry surfaced live in the UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpActivityEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub session_id: String,
    pub client_name: String,
    pub method: String,
    pub tool_name: Option<String>,
    pub lab_id: Option<String>,
    pub ok: bool,
    pub duration_ms: u64,
    pub summary: String,
}

/// Sliding-window in-memory rate limiter for API protection.
#[derive(Debug, Default)]
pub struct RateLimiter {
    window: Duration,
    max_requests: usize,
    buckets: HashMap<String, VecDeque<Instant>>,
}

impl RateLimiter {
    pub fn new(max_requests_per_min: usize) -> Self {
        Self {
            window: Duration::from_secs(60),
            max_requests: max_requests_per_min.max(10),
            buckets: HashMap::new(),
        }
    }

    pub fn allow(&mut self, key: &str) -> bool {
        let now = Instant::now();
        let q = self.buckets.entry(key.to_string()).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) > self.window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.max_requests {
            return false;
        }
        q.push_back(now);
        true
    }
}

/// Shared state held across all REST, WebSocket, SSE, and MCP handlers.
pub struct AppState {
    pub started_at: DateTime<Utc>,
    pub bind_addr: String,
    pub manager: Mutex<LabManager>,
    pub snapshots: Mutex<SnapshotStore>,
    pub audit: Mutex<AuditLogger>,
    pub plugins: Mutex<PluginRegistry>,
    pub last_benchmarks: Mutex<HashMap<String, Vec<BenchmarkReport>>>,
    pub last_chaos: Mutex<HashMap<String, ChaosReport>>,
    pub mcp_sessions: Mutex<HashMap<String, McpSessionInfo>>,
    pub mcp_activity: Mutex<VecDeque<McpActivityEntry>>,
    pub rate_limiter: Mutex<RateLimiter>,
    pub auth_token: Option<String>,
    pub templates_dir: Option<PathBuf>,
    pub events_tx: broadcast::Sender<LiveStreamEvent>,
}

impl AppState {
    pub fn new(config: &ApiConfig) -> Arc<Self> {
        let (tx, _) = broadcast::channel(1024);
        let snap_dir = config.data_dir.join("snapshots");
        let audit_file = config.data_dir.join("audit.jsonl");
        Arc::new(Self {
            started_at: Utc::now(),
            bind_addr: config.bind_addr.clone(),
            manager: Mutex::new(LabManager::new()),
            snapshots: Mutex::new(SnapshotStore::new(snap_dir)),
            audit: Mutex::new(AuditLogger::with_file(audit_file)),
            plugins: Mutex::new(PluginRegistry::with_builtin_examples()),
            last_benchmarks: Mutex::new(HashMap::new()),
            last_chaos: Mutex::new(HashMap::new()),
            mcp_sessions: Mutex::new(HashMap::new()),
            mcp_activity: Mutex::new(VecDeque::with_capacity(200)),
            rate_limiter: Mutex::new(RateLimiter::new(config.rate_limit_per_min)),
            auth_token: config.auth_token.clone(),
            templates_dir: config.templates_dir.clone(),
            events_tx: tx,
        })
    }

    pub fn emit(&self, lab_id: impl Into<String>, event_type: &str, payload: serde_json::Value) {
        let _ = self.events_tx.send(LiveStreamEvent {
            lab_id: lab_id.into(),
            event_type: event_type.to_string(),
            timestamp: Utc::now(),
            payload,
        });
    }

    pub fn record_mcp_activity(&self, entry: McpActivityEntry) {
        if let Ok(mut log) = self.mcp_activity.lock() {
            if log.len() >= 200 {
                log.pop_front();
            }
            log.push_back(entry.clone());
        }
        self.emit(
            "*",
            "mcp_activity",
            serde_json::to_value(&entry).unwrap_or_default(),
        );
    }
}

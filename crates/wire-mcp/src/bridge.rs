//! Stdio-to-HTTP MCP Bridge, local running-app discovery, live MCP doctor diagnostics,
//! and ready-to-paste client configuration generator for Antigravity, Claude Code,
//! Codex, Cursor, and Claude Desktop.
//!
//! This module allows any AI coding agent (whether it speaks `stdio` or Streamable HTTP)
//! to connect directly to a running Nero Wire app on the user's workstation OR on a
//! remote Linux server (`http://` or `https://` via pure-Rust rustls TLS).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use wire_core::{SecretRedactor, WireError, WireResult, ENGINE_VERSION};

/// Discovery metadata written by a running `nerowire server` or Desktop app
/// to `~/.nerowire/server.json` (never stores secret tokens).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerDiscovery {
    pub url: String,
    pub mcp_url: String,
    pub pid: u32,
    pub auth_required: bool,
    pub version: String,
    pub started_at: String,
}

/// Normalizes any user-provided server address (e.g. `http://127.0.0.1:7878`,
/// `https://lab.example.com/`, or `https://lab.example.com/mcp`) into the canonical `/mcp` URL.
pub fn normalize_mcp_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.ends_with("/mcp") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/mcp")
    }
}

/// Derives the base HTTP origin from a normalized `/mcp` or `/api/v1/mcp` URL.
pub fn base_url_from_mcp(mcp_url: &str) -> String {
    let trimmed = mcp_url.trim().trim_end_matches('/');
    if let Some(base) = trimmed.strip_suffix("/api/v1/mcp") {
        base.to_string()
    } else if let Some(base) = trimmed.strip_suffix("/mcp") {
        base.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Default location for the local Nero Wire runtime discovery file (`~/.nerowire/server.json`).
pub fn discovery_file_path() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("NEROWIRE_DISCOVERY_FILE") {
        if !explicit.trim().is_empty() {
            return Some(PathBuf::from(explicit));
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()?;
    Some(PathBuf::from(home).join(".nerowire").join("server.json"))
}

fn quick_health_probe(base_url: &str) -> Option<(String, bool)> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_millis(350))
        .timeout_read(Duration::from_millis(450))
        .build();
    let health_url = format!("{}/api/v1/health", base_url.trim_end_matches('/'));
    let resp = agent.get(&health_url).call().ok()?;
    let body: Value = resp.into_json().ok()?;
    if body.get("status").and_then(|v| v.as_str()) == Some("ok") {
        let ver = body
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or(ENGINE_VERSION)
            .to_string();
        let auth_req = body
            .get("auth_required")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        return Some((ver, auth_req));
    }
    None
}

/// Discovers a currently running local Nero Wire app/server so `nerowire mcp serve`
/// can automatically bridge directly into the live GUI/server state instead of spawning
/// an isolated in-memory session.
pub fn discover_local_server() -> Option<ServerDiscovery> {
    // 1. Explicit environment override
    if let Ok(env_url) = std::env::var("NEROWIRE_URL") {
        let trimmed = env_url.trim();
        if !trimmed.is_empty() {
            let mcp_url = normalize_mcp_url(trimmed);
            let base = base_url_from_mcp(&mcp_url);
            return Some(ServerDiscovery {
                url: base,
                mcp_url,
                pid: 0,
                auth_required: std::env::var("NEROWIRE_API_TOKEN").is_ok(),
                version: ENGINE_VERSION.to_string(),
                started_at: String::new(),
            });
        }
    }

    // 2. Runtime discovery file written by `nerowire server` or Tauri Desktop app
    if let Some(path) = discovery_file_path() {
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Ok(disc) = serde_json::from_str::<ServerDiscovery>(&raw) {
                if quick_health_probe(&disc.url).is_some() {
                    return Some(disc);
                }
            }
        }
    }

    // 3. Fast localhost probe on default port 7878
    let default_base = "http://127.0.0.1:7878";
    if let Some((version, auth_required)) = quick_health_probe(default_base) {
        return Some(ServerDiscovery {
            url: default_base.to_string(),
            mcp_url: format!("{default_base}/mcp"),
            pid: 0,
            auth_required,
            version,
            started_at: String::new(),
        });
    }

    None
}

/// Transparent stdio-to-Streamable-HTTP MCP Bridge.
/// Connects any stdio-based AI agent (Claude Desktop, Claude Code, Codex, Cursor,
/// Antigravity) directly to a running local Nero Wire app or remote Linux server.
pub struct McpBridge {
    mcp_url: String,
    token: Option<String>,
    session_id: Option<String>,
    agent: ureq::Agent,
}

impl McpBridge {
    pub fn new(target_url: impl AsRef<str>, token: Option<String>) -> Self {
        let mcp_url = normalize_mcp_url(target_url.as_ref());
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(120))
            .build();
        Self {
            mcp_url,
            token: token.filter(|t| !t.trim().is_empty()),
            session_id: None,
            agent,
        }
    }

    pub fn mcp_url(&self) -> &str {
        &self.mcp_url
    }

    /// Runs the stdio JSON-RPC bridge loop until EOF, auto-detecting NDJSON vs `Content-Length`.
    pub fn serve_stdio(&mut self) -> WireResult<()> {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut reader = BufReader::new(stdin.lock());
        let mut writer = stdout.lock();

        eprintln!(
            "[nerowire-mcp-bridge] bridging stdio -> {} (auth={})",
            self.mcp_url,
            if self.token.is_some() {
                "bearer"
            } else {
                "none"
            }
        );

        let mut line = String::new();
        loop {
            line.clear();
            let bytes = reader.read_line(&mut line)?;
            if bytes == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let (payload, use_content_length) =
                if trimmed.to_ascii_lowercase().starts_with("content-length:") {
                    let len_str = trimmed.split(':').nth(1).unwrap_or("0").trim();
                    let content_len: usize = len_str.parse().unwrap_or(0);
                    loop {
                        let mut hdr = String::new();
                        let n = reader.read_line(&mut hdr)?;
                        if n == 0 || hdr.trim().is_empty() {
                            break;
                        }
                    }
                    if content_len == 0 || content_len > 16 * 1024 * 1024 {
                        continue;
                    }
                    let mut buf = vec![0u8; content_len];
                    reader.read_exact(&mut buf)?;
                    (String::from_utf8_lossy(&buf).into_owned(), true)
                } else {
                    (trimmed.to_string(), false)
                };

            let responses = self.forward_message(&payload);
            for resp_json in responses {
                if use_content_length {
                    write!(
                        writer,
                        "Content-Length: {}\r\n\r\n{}",
                        resp_json.len(),
                        resp_json
                    )?;
                } else {
                    writeln!(writer, "{resp_json}")?;
                }
                writer.flush()?;
            }
        }

        // Cleanly close our Mcp-Session-Id on the remote/local app
        self.close_session();
        Ok(())
    }

    /// Forwards a single raw JSON-RPC message over Streamable HTTP and returns 0..N JSON-RPC responses.
    pub fn forward_message(&mut self, raw_json: &str) -> Vec<String> {
        let req_id = serde_json::from_str::<Value>(raw_json)
            .ok()
            .and_then(|v| v.get("id").cloned());

        let mut req = self
            .agent
            .post(&self.mcp_url)
            .set("Content-Type", "application/json")
            .set("Accept", "application/json, text/event-stream")
            .set("MCP-Protocol-Version", "2025-03-26");

        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {tok}"));
        }
        if let Some(sid) = &self.session_id {
            req = req.set("Mcp-Session-Id", sid);
        }

        match req.send_string(raw_json) {
            Ok(resp) => {
                if let Some(sid) = resp
                    .header("Mcp-Session-Id")
                    .or_else(|| resp.header("mcp-session-id"))
                {
                    if !sid.trim().is_empty() {
                        self.session_id = Some(sid.trim().to_string());
                    }
                }
                let status = resp.status();
                if status == 202 || status == 204 {
                    return Vec::new();
                }
                let ctype = resp
                    .header("Content-Type")
                    .unwrap_or("application/json")
                    .to_ascii_lowercase();
                let body = resp.into_string().unwrap_or_default();
                let trimmed = body.trim();
                if trimmed.is_empty() {
                    return Vec::new();
                }
                if ctype.contains("text/event-stream") {
                    extract_sse_data_messages(trimmed)
                } else {
                    vec![trimmed.to_string()]
                }
            }
            Err(ureq::Error::Status(code, resp)) => {
                let detail = resp.into_string().unwrap_or_default();
                let hint = match code {
                    401 | 403 => format!(
                        "Authentication failed (HTTP {code}) against {}. Pass --token or set NEROWIRE_API_TOKEN.",
                        self.mcp_url
                    ),
                    404 => format!(
                        "MCP endpoint not found (HTTP 404) at {}. Verify the Nero Wire server URL and version >= 0.2.0.",
                        self.mcp_url
                    ),
                    _ => format!(
                        "Upstream Nero Wire server returned HTTP {code}: {}",
                        SecretRedactor::redact(detail.trim())
                    ),
                };
                make_bridge_error(req_id, -32001, &hint)
            }
            Err(ureq::Error::Transport(t)) => {
                let msg = format!(
                    "Cannot reach Nero Wire app at {}: {}. Ensure `nerowire server` or the Nero Wire Desktop app is running.",
                    self.mcp_url, t
                );
                make_bridge_error(req_id, -32000, &msg)
            }
        }
    }

    fn close_session(&self) {
        let Some(sid) = &self.session_id else {
            return;
        };
        let quick = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(2))
            .timeout_read(Duration::from_secs(2))
            .build();
        let mut req = quick.delete(&self.mcp_url).set("Mcp-Session-Id", sid);
        if let Some(tok) = &self.token {
            req = req.set("Authorization", &format!("Bearer {tok}"));
        }
        let _ = req.call();
    }
}

fn make_bridge_error(req_id: Option<Value>, code: i32, message: &str) -> Vec<String> {
    match req_id {
        Some(id) => vec![json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message }
        })
        .to_string()],
        None => {
            eprintln!("[nerowire-mcp-bridge] error: {message}");
            Vec::new()
        }
    }
}

fn extract_sse_data_messages(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for line in raw.lines() {
        let l = line.trim_end_matches('\r');
        if l.is_empty() {
            if !current.trim().is_empty() {
                out.push(current.trim().to_string());
                current.clear();
            }
        } else if let Some(rest) = l.strip_prefix("data:") {
            if !current.is_empty() {
                current.push('\n');
            }
            current.push_str(rest.trim_start());
        }
    }
    if !current.trim().is_empty() {
        out.push(current.trim().to_string());
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheckStep {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpDoctorReport {
    pub ok: bool,
    pub target_url: String,
    pub mcp_url: String,
    pub server_version: Option<String>,
    pub protocol_version: Option<String>,
    pub session_id_issued: bool,
    pub tool_count: usize,
    pub resource_count: usize,
    pub prompt_count: usize,
    pub rtt_ms: u128,
    pub checks: Vec<DoctorCheckStep>,
    pub hints: Vec<String>,
}

/// Runs an end-to-end MCP connectivity and protocol handshake diagnostic against a
/// running local Nero Wire app or remote Linux server.
pub fn probe_mcp_endpoint(target_url: &str, token: Option<&str>) -> McpDoctorReport {
    let started = Instant::now();
    let mcp_url = normalize_mcp_url(target_url);
    let base_url = base_url_from_mcp(&mcp_url);
    let health_url = format!("{base_url}/api/v1/health");

    let mut checks = Vec::new();
    let mut hints = Vec::new();
    let mut server_version = None;
    let mut protocol_version = None;
    let mut session_id: Option<String> = None;
    let mut tool_count = 0usize;
    let mut resource_count = 0usize;
    let mut prompt_count = 0usize;

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(10))
        .build();

    // 1. Health endpoint check
    match agent.get(&health_url).call() {
        Ok(resp) => {
            if let Ok(v) = resp.into_json::<Value>() {
                let ver = v.get("version").and_then(|s| s.as_str()).map(String::from);
                let auth_req = v
                    .get("auth_required")
                    .and_then(|b| b.as_bool())
                    .unwrap_or(false);
                server_version = ver.clone();
                checks.push(DoctorCheckStep {
                    name: "HTTP Health (/api/v1/health)".into(),
                    ok: true,
                    detail: format!(
                        "Reachable (version={}, auth_required={auth_req})",
                        ver.as_deref().unwrap_or("unknown")
                    ),
                });
                if auth_req && token.map(|t| t.trim().is_empty()).unwrap_or(true) {
                    hints.push(
                        "Server requires authentication. Pass `--token <TOKEN>` or set `NEROWIRE_API_TOKEN`."
                            .into(),
                    );
                }
            } else {
                checks.push(DoctorCheckStep {
                    name: "HTTP Health (/api/v1/health)".into(),
                    ok: false,
                    detail: "Non-JSON response from /api/v1/health".into(),
                });
            }
        }
        Err(e) => {
            checks.push(DoctorCheckStep {
                name: "HTTP Health (/api/v1/health)".into(),
                ok: false,
                detail: format!("Failed to reach {health_url}: {e}"),
            });
            hints.push(format!(
                "Start the app locally (`nerowire server`) or verify firewall/TLS routing to {base_url}."
            ));
            return McpDoctorReport {
                ok: false,
                target_url: base_url,
                mcp_url,
                server_version,
                protocol_version,
                session_id_issued: false,
                tool_count,
                resource_count,
                prompt_count,
                rtt_ms: started.elapsed().as_millis(),
                checks,
                hints,
            };
        }
    }

    let send_rpc =
        |body: Value, sid: Option<&str>| -> Result<(u16, Option<String>, Value), String> {
            let mut req = agent
                .post(&mcp_url)
                .set("Content-Type", "application/json")
                .set("Accept", "application/json, text/event-stream")
                .set("MCP-Protocol-Version", "2025-03-26");
            if let Some(t) = token.filter(|t| !t.trim().is_empty()) {
                req = req.set("Authorization", &format!("Bearer {t}"));
            }
            if let Some(s) = sid {
                req = req.set("Mcp-Session-Id", s);
            }
            match req.send_string(&body.to_string()) {
                Ok(resp) => {
                    let status = resp.status();
                    let resp_sid = resp
                        .header("Mcp-Session-Id")
                        .or_else(|| resp.header("mcp-session-id"))
                        .map(|s| s.to_string());
                    let raw = resp.into_string().unwrap_or_default();
                    let parsed = if raw.trim().is_empty() {
                        Value::Null
                    } else {
                        serde_json::from_str(&raw).unwrap_or(Value::String(raw))
                    };
                    Ok((status, resp_sid, parsed))
                }
                Err(ureq::Error::Status(code, resp)) => {
                    let raw = resp.into_string().unwrap_or_default();
                    Err(format!("HTTP {code}: {}", raw.trim()))
                }
                Err(e) => Err(e.to_string()),
            }
        };

    // 2. MCP initialize handshake
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "nerowire-mcp-doctor", "version": ENGINE_VERSION }
        }
    });
    match send_rpc(init_req, None) {
        Ok((status, sid, val)) if status == 200 && val.get("result").is_some() => {
            protocol_version = val
                .pointer("/result/protocolVersion")
                .and_then(|v| v.as_str())
                .map(String::from);
            session_id = sid;
            checks.push(DoctorCheckStep {
                name: "MCP Initialize Handshake".into(),
                ok: true,
                detail: format!(
                    "protocolVersion={}, Mcp-Session-Id={}",
                    protocol_version.as_deref().unwrap_or("unknown"),
                    session_id.as_deref().unwrap_or("none")
                ),
            });
        }
        Ok((status, _, val)) => {
            checks.push(DoctorCheckStep {
                name: "MCP Initialize Handshake".into(),
                ok: false,
                detail: format!("Unexpected HTTP {status} response: {val}"),
            });
        }
        Err(e) => {
            checks.push(DoctorCheckStep {
                name: "MCP Initialize Handshake".into(),
                ok: false,
                detail: e.clone(),
            });
            if e.contains("401") || e.contains("403") {
                hints.push("Invalid or missing Bearer token. Check `/etc/nerowire/server.env` on your server.".into());
            }
        }
    }

    // 3. notifications/initialized -> 202 Accepted check
    if session_id.is_some() || protocol_version.is_some() {
        let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        match send_rpc(notif, session_id.as_deref()) {
            Ok((status, _, _)) if status == 202 || status == 204 || status == 200 => {
                checks.push(DoctorCheckStep {
                    name: "MCP Notification Ack (notifications/initialized)".into(),
                    ok: true,
                    detail: format!("HTTP {status}"),
                });
            }
            Ok((status, _, _)) => checks.push(DoctorCheckStep {
                name: "MCP Notification Ack (notifications/initialized)".into(),
                ok: false,
                detail: format!("Unexpected HTTP {status}"),
            }),
            Err(e) => checks.push(DoctorCheckStep {
                name: "MCP Notification Ack (notifications/initialized)".into(),
                ok: false,
                detail: e,
            }),
        }

        // 4. tools/list, resources/list, prompts/list
        if let Ok((_, _, val)) = send_rpc(
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            session_id.as_deref(),
        ) {
            tool_count = val
                .pointer("/result/tools")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            checks.push(DoctorCheckStep {
                name: "MCP Tools Discovery (tools/list)".into(),
                ok: tool_count > 0,
                detail: format!("{tool_count} tools available"),
            });
        }

        if let Ok((_, _, val)) = send_rpc(
            json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/list" }),
            session_id.as_deref(),
        ) {
            resource_count = val
                .pointer("/result/resources")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            checks.push(DoctorCheckStep {
                name: "MCP Resources Discovery (resources/list)".into(),
                ok: resource_count > 0,
                detail: format!("{resource_count} live resources available"),
            });
        }

        if let Ok((_, _, val)) = send_rpc(
            json!({ "jsonrpc": "2.0", "id": 4, "method": "prompts/list" }),
            session_id.as_deref(),
        ) {
            prompt_count = val
                .pointer("/result/prompts")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            checks.push(DoctorCheckStep {
                name: "MCP Prompts Discovery (prompts/list)".into(),
                ok: prompt_count > 0,
                detail: format!("{prompt_count} workflow prompts available"),
            });
        }

        // 5. Clean session teardown (DELETE /mcp)
        if let Some(sid) = &session_id {
            let mut del = agent.delete(&mcp_url).set("Mcp-Session-Id", sid);
            if let Some(t) = token.filter(|t| !t.trim().is_empty()) {
                del = del.set("Authorization", &format!("Bearer {t}"));
            }
            let del_ok = del
                .call()
                .map(|r| r.status() == 204 || r.status() == 200)
                .unwrap_or(false);
            checks.push(DoctorCheckStep {
                name: "MCP Session Teardown (DELETE /mcp)".into(),
                ok: del_ok,
                detail: if del_ok {
                    "Session closed cleanly".into()
                } else {
                    "DELETE /mcp not supported or failed".into()
                },
            });
        }
    }

    let ok = !checks.is_empty() && checks.iter().all(|c| c.ok);
    McpDoctorReport {
        ok,
        target_url: base_url,
        mcp_url,
        server_version,
        protocol_version,
        session_id_issued: session_id.is_some(),
        tool_count,
        resource_count,
        prompt_count,
        rtt_ms: started.elapsed().as_millis(),
        checks,
        hints,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfigSnippet {
    pub client: String,
    pub transport: String,
    pub mcp_url: String,
    pub target_file: String,
    pub format: String,
    pub content: String,
    pub note: String,
}

/// Generates exact, copy-paste-ready MCP client configuration so an AI agent on the user's
/// machine connects directly to their running local Nero Wire app OR remote Linux server.
pub fn render_client_config(
    client: &str,
    target_url: &str,
    token: Option<&str>,
    transport: &str,
) -> WireResult<ClientConfigSnippet> {
    let mcp_url = normalize_mcp_url(target_url);
    let base_url = base_url_from_mcp(&mcp_url);
    let tok = token.filter(|t| !t.trim().is_empty());
    let use_bridge = transport.eq_ignore_ascii_case("stdio-bridge")
        || transport.eq_ignore_ascii_case("stdio")
        || client.eq_ignore_ascii_case("claude-desktop");

    let normalized_client = client.to_ascii_lowercase();
    match normalized_client.as_str() {
        "antigravity" => {
            if use_bridge {
                let mut env = serde_json::Map::new();
                if let Some(t) = tok {
                    env.insert("NEROWIRE_API_TOKEN".into(), Value::String(t.into()));
                }
                let cfg = json!({
                    "mcpServers": {
                        "nero-wire": {
                            "command": "nerowire",
                            "args": ["mcp", "connect", base_url],
                            "env": env
                        }
                    }
                });
                Ok(ClientConfigSnippet {
                    client: "antigravity".into(),
                    transport: "stdio-bridge".into(),
                    mcp_url,
                    target_file: "~/.gemini/antigravity/mcp_config.json".into(),
                    format: "json".into(),
                    content: serde_json::to_string_pretty(&cfg).unwrap(),
                    note: "Bridges stdio directly to your running local app or remote Linux server with live GUI sync.".into(),
                })
            } else {
                let mut entry = json!({ "serverUrl": mcp_url });
                if let Some(t) = tok {
                    entry["headers"] = json!({ "Authorization": format!("Bearer {t}") });
                }
                let cfg = json!({ "mcpServers": { "nero-wire": entry } });
                Ok(ClientConfigSnippet {
                    client: "antigravity".into(),
                    transport: "http".into(),
                    mcp_url,
                    target_file: "~/.gemini/antigravity/mcp_config.json".into(),
                    format: "json".into(),
                    content: serde_json::to_string_pretty(&cfg).unwrap(),
                    note: "Direct Streamable HTTP connection to your running Nero Wire app/server (zero local binary needed on agent host).".into(),
                })
            }
        }
        "claude-code" | "claude" => {
            if use_bridge {
                let cmd = if let Some(t) = tok {
                    format!(
                        "claude mcp add nero-wire -e NEROWIRE_API_TOKEN=\"{t}\" -- nerowire mcp connect {base_url}"
                    )
                } else {
                    format!("claude mcp add nero-wire -- nerowire mcp connect {base_url}")
                };
                Ok(ClientConfigSnippet {
                    client: "claude-code".into(),
                    transport: "stdio-bridge".into(),
                    mcp_url,
                    target_file: "CLI command (~/.claude.json)".into(),
                    format: "bash".into(),
                    content: cmd,
                    note: "Connects Claude Code via local stdio bridge to your running app or remote Linux server.".into(),
                })
            } else {
                let cmd = if let Some(t) = tok {
                    format!(
                        "claude mcp add --transport http nero-wire {mcp_url} --header \"Authorization: Bearer {t}\""
                    )
                } else {
                    format!("claude mcp add --transport http nero-wire {mcp_url}")
                };
                Ok(ClientConfigSnippet {
                    client: "claude-code".into(),
                    transport: "http".into(),
                    mcp_url,
                    target_file: "CLI command (~/.claude.json)".into(),
                    format: "bash".into(),
                    content: cmd,
                    note: "Direct Streamable HTTP connection to your running Nero Wire app or remote Linux server.".into(),
                })
            }
        }
        "codex" => {
            if use_bridge {
                let mut toml = format!(
                    "[mcp_servers.nero-wire]\ncommand = \"nerowire\"\nargs = [\"mcp\", \"connect\", \"{base_url}\"]\n"
                );
                if let Some(t) = tok {
                    toml.push_str(&format!(
                        "\n[mcp_servers.nero-wire.env]\nNEROWIRE_API_TOKEN = \"{t}\"\n"
                    ));
                }
                Ok(ClientConfigSnippet {
                    client: "codex".into(),
                    transport: "stdio-bridge".into(),
                    mcp_url,
                    target_file: "~/.codex/config.toml".into(),
                    format: "toml".into(),
                    content: toml,
                    note: "Connects OpenAI Codex via stdio bridge directly to your running app or remote server.".into(),
                })
            } else {
                let mut toml = format!("[mcp_servers.nero-wire]\nurl = \"{mcp_url}\"\n");
                if let Some(t) = tok {
                    toml.push_str(&format!(
                        "http_headers = {{ Authorization = \"Bearer {t}\" }}\n"
                    ));
                }
                Ok(ClientConfigSnippet {
                    client: "codex".into(),
                    transport: "http".into(),
                    mcp_url,
                    target_file: "~/.codex/config.toml".into(),
                    format: "toml".into(),
                    content: toml,
                    note: "Direct Streamable HTTP connection from Codex to your running Nero Wire app or remote server.".into(),
                })
            }
        }
        "cursor" => {
            let entry = if use_bridge {
                let mut env = serde_json::Map::new();
                if let Some(t) = tok {
                    env.insert("NEROWIRE_API_TOKEN".into(), Value::String(t.into()));
                }
                json!({
                    "command": "nerowire",
                    "args": ["mcp", "connect", base_url],
                    "env": env
                })
            } else {
                let mut obj = json!({ "url": mcp_url });
                if let Some(t) = tok {
                    obj["headers"] = json!({ "Authorization": format!("Bearer {t}") });
                }
                obj
            };
            let cfg = json!({ "mcpServers": { "nero-wire": entry } });
            Ok(ClientConfigSnippet {
                client: "cursor".into(),
                transport: if use_bridge { "stdio-bridge" } else { "http" }.into(),
                mcp_url,
                target_file: ".cursor/mcp.json".into(),
                format: "json".into(),
                content: serde_json::to_string_pretty(&cfg).unwrap(),
                note: "Drop into .cursor/mcp.json (workspace) or ~/.cursor/mcp.json (global).".into(),
            })
        }
        "claude-desktop" => {
            let mut env = serde_json::Map::new();
            if let Some(t) = tok {
                env.insert("NEROWIRE_API_TOKEN".into(), Value::String(t.into()));
            }
            let cfg = json!({
                "mcpServers": {
                    "nero-wire": {
                        "command": "nerowire",
                        "args": ["mcp", "connect", base_url],
                        "env": env
                    }
                }
            });
            Ok(ClientConfigSnippet {
                client: "claude-desktop".into(),
                transport: "stdio-bridge".into(),
                mcp_url,
                target_file: "claude_desktop_config.json".into(),
                format: "json".into(),
                content: serde_json::to_string_pretty(&cfg).unwrap(),
                note: "Claude Desktop uses stdio; `nerowire mcp connect` bridges it transparently to your running local Desktop/Web app or remote Linux server.".into(),
            })
        }
        "generic" => {
            let mut obj = json!({
                "transport": "streamable-http",
                "url": mcp_url,
                "protocolVersion": "2025-03-26",
                "stdioBridgeCommand": ["nerowire", "mcp", "connect", base_url]
            });
            if let Some(t) = tok {
                obj["headers"] = json!({ "Authorization": format!("Bearer {t}") });
            }
            Ok(ClientConfigSnippet {
                client: "generic".into(),
                transport: if use_bridge { "stdio-bridge" } else { "http" }.into(),
                mcp_url,
                target_file: "MCP client configuration".into(),
                format: "json".into(),
                content: serde_json::to_string_pretty(&obj).unwrap(),
                note: "Compatible with any MCP 2025-03-26 / 2024-11-05 client.".into(),
            })
        }
        other => Err(WireError::InvalidInput(format!(
            "unsupported MCP client '{other}' (expected: antigravity, claude-code, codex, cursor, claude-desktop, generic)"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_urls_and_renders_all_client_configs() {
        assert_eq!(
            normalize_mcp_url("http://127.0.0.1:7878"),
            "http://127.0.0.1:7878/mcp"
        );
        assert_eq!(
            normalize_mcp_url("https://lab.example.com/mcp/"),
            "https://lab.example.com/mcp"
        );
        assert_eq!(
            base_url_from_mcp("https://lab.example.com/api/v1/mcp"),
            "https://lab.example.com"
        );

        for client in [
            "antigravity",
            "claude-code",
            "codex",
            "cursor",
            "claude-desktop",
            "generic",
        ] {
            let http_cfg = render_client_config(
                client,
                "https://srv.example.com:7878",
                Some("tok123"),
                "http",
            )
            .expect("http config");
            assert!(http_cfg.content.contains("srv.example.com:7878"));

            let bridge_cfg = render_client_config(
                client,
                "https://srv.example.com:7878",
                Some("tok123"),
                "stdio-bridge",
            )
            .expect("bridge config");
            assert!(bridge_cfg.content.contains("nerowire"));
            assert!(bridge_cfg.content.contains("connect"));
        }
    }
}

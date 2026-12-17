//! High-capability JSON-RPC 2.0 MCP Server supporting:
//! - Both NDJSON and LSP `Content-Length` stdio framing
//! - Shared-state embedding inside `wire-api` HTTP `/mcp` endpoint
//! - 40 tools, MCP Resources, MCP Prompts, atomic `batch_operations`, scopes, and audit logging.

use crate::prompts::{get_prompt, list_prompts};
use crate::resources::{list_resource_templates, list_resources, read_resource, scan_templates};
use crate::tools::tool_definitions;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use wire_analysis::{
    benchmark::run_benchmark, export_lab_report, BenchmarkConfig, ChaosRunner, NetworkDoctor,
    ReportFormat,
};
use wire_core::{
    validate_safe_identifier, validate_safe_relative_path, Bandwidth, CidrAddr, PacketLoss,
    PermissionScope, RuntimeMode, SecretRedactor, SimDuration, WireError, WireResult,
    ENGINE_VERSION,
};
use wire_runtime::{compare_vpn_configs, LabManager, VpnProxyEvalConfig};
use wire_simulator::{execute_console_command, PacketRequest};
use wire_storage::{AuditEntry, AuditLogger, SnapshotKind, SnapshotStore};
use wire_topology::{
    CanvasPos, FirewallAction, FirewallChain, FirewallProtocol, FirewallRule, Interface, Link,
    LinkEndpoint, Node, NodeType, PolicyAnalyzer, PortSpec, RouteEntry, ServiceSpec, Topology,
    TopologyValidator,
};

#[derive(Debug, Clone)]
pub struct McpConfig {
    pub allowed_scopes: HashSet<PermissionScope>,
    pub data_dir: PathBuf,
    pub templates_dir: Option<PathBuf>,
    pub actor_name: String,
}

impl Default for McpConfig {
    fn default() -> Self {
        let mut scopes = HashSet::new();
        scopes.insert(PermissionScope::Read);
        scopes.insert(PermissionScope::Simulate);
        scopes.insert(PermissionScope::Mutate);
        scopes.insert(PermissionScope::Capture);
        let default_tpl = PathBuf::from("templates");
        Self {
            allowed_scopes: scopes,
            data_dir: PathBuf::from(".nerowire"),
            templates_dir: default_tpl.exists().then_some(default_tpl),
            actor_name: "mcp-agent".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<Value>,
}

/// Borrowed execution context enabling MCP to run either standalone (`McpServer`)
/// or directly inside `wire-api`'s live shared `AppState` (so Web UI updates live!).
pub struct McpContext<'a> {
    pub manager: &'a mut LabManager,
    pub snapshots: &'a mut SnapshotStore,
    pub audit: &'a mut AuditLogger,
    pub allowed_scopes: &'a HashSet<PermissionScope>,
    pub templates_dir: Option<&'a Path>,
    pub actor_name: &'a str,
}

impl<'a> McpContext<'a> {
    /// Handles a single JSON-RPC 2.0 message value and returns `Some(response)` or `None` for notifications.
    pub fn handle_json_rpc(&mut self, raw: &str) -> Option<Value> {
        let req: JsonRpcRequest = match serde_json::from_str(raw) {
            Ok(r) => r,
            Err(e) => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                }));
            }
        };

        let id = req.id?;

        let response = match req.method.as_str() {
            "initialize" => {
                let requested = req
                    .params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2025-03-26");
                let negotiated = match requested {
                    "2024-11-05" => "2024-11-05",
                    _ => "2025-03-26",
                };
                JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": { "listChanged": true },
                            "resources": { "subscribe": true, "listChanged": true },
                            "prompts": { "listChanged": false },
                            "logging": {}
                        },
                        "serverInfo": {
                            "name": "nero-wire-mcp",
                            "version": ENGINE_VERSION
                        },
                        "instructions": "Nero Wire MCP Server controls your live local or remote Nero Wire app. Use `get_active_lab` / `list_labs` to inspect open labs, `launch_template` or `batch_operations` to build networks, `auto_layout_topology` + `focus_lab` / `focus_node` to drive the live GUI, `trace_packet` to animate packets live, and `diagnose_connectivity` for deterministic root-cause analysis."
                    })),
                    error: None,
                }
            }
            "ping" => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({})),
                error: None,
            },
            "tools/list" => {
                let tools: Vec<Value> = tool_definitions()
                    .into_iter()
                    .map(|t| {
                        json!({
                            "name": t.name,
                            "description": t.description,
                            "inputSchema": t.input_schema,
                            "annotations": t.annotations,
                        })
                    })
                    .collect();
                JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({ "tools": tools })),
                    error: None,
                }
            }
            "tools/call" => {
                let tool_name = req
                    .params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                match self.dispatch_tool(tool_name, args) {
                    Ok(payload) => {
                        let safe_text = SecretRedactor::redact(
                            &serde_json::to_string_pretty(&payload).unwrap_or_default(),
                        );
                        JsonRpcResponse {
                            jsonrpc: "2.0",
                            id,
                            result: Some(json!({
                                "content": [{ "type": "text", "text": safe_text }],
                                "structuredContent": serde_json::from_str::<Value>(&safe_text).unwrap_or(Value::Null),
                                "isError": false
                            })),
                            error: None,
                        }
                    }
                    Err(err) => {
                        let err_json = json!({
                            "error": {
                                "code": err.code(),
                                "message": SecretRedactor::redact(&err.to_string()),
                            }
                        });
                        JsonRpcResponse {
                            jsonrpc: "2.0",
                            id,
                            result: Some(json!({
                                "content": [{ "type": "text", "text": err_json.to_string() }],
                                "isError": true
                            })),
                            error: None,
                        }
                    }
                }
            }
            "resources/list" => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(list_resources(self.manager)),
                error: None,
            },
            "resources/templates/list" => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(list_resource_templates()),
                error: None,
            },
            "resources/read" => {
                let uri = req.params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
                match read_resource(self.manager, self.templates_dir, uri) {
                    Ok(res) => JsonRpcResponse {
                        jsonrpc: "2.0",
                        id,
                        result: Some(res),
                        error: None,
                    },
                    Err(e) => JsonRpcResponse {
                        jsonrpc: "2.0",
                        id,
                        result: None,
                        error: Some(json!({ "code": -32002, "message": e.to_string() })),
                    },
                }
            }
            "prompts/list" => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(list_prompts()),
                error: None,
            },
            "prompts/get" => {
                let pname = req
                    .params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let pargs = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match get_prompt(pname, &pargs) {
                    Ok(res) => JsonRpcResponse {
                        jsonrpc: "2.0",
                        id,
                        result: Some(res),
                        error: None,
                    },
                    Err(e) => JsonRpcResponse {
                        jsonrpc: "2.0",
                        id,
                        result: None,
                        error: Some(json!({ "code": -32602, "message": e.to_string() })),
                    },
                }
            }
            other => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: None,
                error: Some(json!({
                    "code": -32601,
                    "message": format!("Method not found: {other}")
                })),
            },
        };

        serde_json::to_value(response).ok()
    }

    /// Direct typed tool dispatcher enforcing permission scopes and recording audit entries.
    pub fn dispatch_tool(&mut self, name: &str, args: Value) -> WireResult<Value> {
        let spec = tool_definitions()
            .into_iter()
            .find(|t| t.name == name)
            .ok_or_else(|| WireError::NotFound(format!("unknown MCP tool '{name}'")))?;

        let target_hint = args
            .get("lab_id")
            .and_then(|v| v.as_str())
            .map(String::from);

        if !self.allowed_scopes.contains(&spec.scope) {
            let _ = self.audit.record(AuditEntry {
                timestamp: Utc::now(),
                actor: self.actor_name.to_string(),
                channel: "mcp".into(),
                action: name.to_string(),
                scope: spec.scope,
                target: target_hint,
                allowed: false,
                detail: format!("denied: missing required scope {:?}", spec.scope),
            });
            return Err(WireError::PermissionDenied(format!(
                "MCP tool '{name}' requires permission scope '{:?}'",
                spec.scope
            )));
        }

        let res = self.execute_tool_inner(name, args);
        let _ = self.audit.record(AuditEntry {
            timestamp: Utc::now(),
            actor: self.actor_name.to_string(),
            channel: "mcp".into(),
            action: name.to_string(),
            scope: spec.scope,
            target: target_hint,
            allowed: res.is_ok(),
            detail: match &res {
                Ok(_) => "ok".into(),
                Err(e) => e.to_string(),
            },
        });
        res
    }

    fn execute_tool_inner(&mut self, name: &str, args: Value) -> WireResult<Value> {
        let req_str = |key: &str| -> WireResult<String> {
            args.get(key)
                .and_then(|v| v.as_str())
                .map(String::from)
                .ok_or_else(|| WireError::InvalidInput(format!("missing required string '{key}'")))
        };

        match name {
            "create_lab" => {
                let topo = if let Some(yaml) = args.get("yaml").and_then(|v| v.as_str()) {
                    Topology::from_yaml_str(yaml)?.0
                } else {
                    let mut t = Topology::default();
                    if let Some(n) = args.get("name").and_then(|v| v.as_str()) {
                        t.project.name = n.to_string();
                    }
                    if let Some(m) = args.get("mode").and_then(|v| v.as_str()) {
                        t.runtime.mode = match m {
                            "real" => RuntimeMode::Real,
                            _ => RuntimeMode::Simulation,
                        };
                    }
                    if let Some(s) = args.get("seed").and_then(|v| v.as_u64()) {
                        t.runtime.seed = s;
                    }
                    t
                };
                let id_opt = args.get("id").and_then(|v| v.as_str()).map(String::from);
                let info = self.manager.create_lab(id_opt, topo)?;
                Ok(serde_json::to_value(info).unwrap())
            }
            "list_labs" => Ok(json!({ "labs": self.manager.list_labs() })),
            "list_templates" => Ok(json!({ "templates": scan_templates(self.templates_dir) })),
            "launch_template" => {
                let tpl_name = req_str("template_name")?;
                validate_safe_identifier(&tpl_name, "template_name")?;
                let dir = self.templates_dir.ok_or_else(|| {
                    WireError::NotFound("templates directory not configured".into())
                })?;
                let path =
                    validate_safe_relative_path(dir, Path::new(&format!("{tpl_name}.yaml")))?;
                let raw = std::fs::read_to_string(&path)
                    .map_err(|_| WireError::NotFound(format!("template '{tpl_name}' not found")))?;
                let (topo, _) = Topology::from_yaml_str(&raw)?;
                let req_id = args
                    .get("lab_id")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let created = self.manager.create_lab(req_id, topo)?;
                let started = self.manager.start_lab(&created.id)?;
                Ok(serde_json::to_value(started).unwrap())
            }
            "get_capabilities" => Ok(serde_json::to_value(self.manager.capabilities()).unwrap()),
            "get_lab_status" => {
                let lab_id = req_str("lab_id")?;
                let inst = self.manager.get(&lab_id)?;
                Ok(json!({
                    "info": inst.info(),
                    "clock": inst.engine.clock,
                    "validation": TopologyValidator::validate(&inst.engine.topology),
                }))
            }
            "validate_topology" => {
                let lab_id = req_str("lab_id")?;
                let inst = self.manager.get(&lab_id)?;
                Ok(json!({
                    "validation": TopologyValidator::validate(&inst.engine.topology),
                    "policy": PolicyAnalyzer::analyze(&inst.engine.topology),
                }))
            }
            "analyze_policies" => {
                let lab_id = req_str("lab_id")?;
                let inst = self.manager.get(&lab_id)?;
                Ok(serde_json::to_value(PolicyAnalyzer::analyze(&inst.engine.topology)).unwrap())
            }
            "export_topology_yaml" => {
                let lab_id = req_str("lab_id")?;
                let inst = self.manager.get(&lab_id)?;
                Ok(json!({ "lab_id": lab_id, "yaml": inst.engine.topology.to_yaml_string()? }))
            }
            "batch_operations" => {
                let lab_id = req_str("lab_id")?;
                let validate_after = args
                    .get("validate_after")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let ops = args
                    .get("operations")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .ok_or_else(|| WireError::InvalidInput("missing 'operations' array".into()))?;
                if ops.len() > 200 {
                    return Err(WireError::ResourceLimitExceeded(
                        "batch_operations limited to 200 operations per call".into(),
                    ));
                }

                // Take an in-memory rollback checkpoint before mutating
                let checkpoint = self.manager.get(&lab_id)?.engine.snapshot();
                let mut results = Vec::with_capacity(ops.len());

                for (idx, item) in ops.into_iter().enumerate() {
                    let op_name = item
                        .get("op")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if op_name == "batch_operations" {
                        self.manager
                            .get_mut(&lab_id)?
                            .engine
                            .restore_snapshot(&checkpoint);
                        return Err(WireError::InvalidInput(
                            "nested batch_operations are not permitted".into(),
                        ));
                    }
                    let mut op_args = item.get("args").cloned().unwrap_or_else(|| json!({}));
                    if let Some(obj) = op_args.as_object_mut() {
                        obj.entry("lab_id".to_string())
                            .or_insert_with(|| Value::String(lab_id.clone()));
                    }
                    match self.execute_tool_inner(&op_name, op_args) {
                        Ok(res) => results.push(
                            json!({ "index": idx, "op": op_name, "ok": true, "result": res }),
                        ),
                        Err(e) => {
                            // Atomic rollback on any failure!
                            self.manager
                                .get_mut(&lab_id)?
                                .engine
                                .restore_snapshot(&checkpoint);
                            return Err(WireError::ValidationFailed(format!(
                                "batch_operations rolled back at index {idx} ('{op_name}'): {e}"
                            )));
                        }
                    }
                }

                let validation = if validate_after {
                    let report =
                        TopologyValidator::validate(&self.manager.get(&lab_id)?.engine.topology);
                    if !report.valid {
                        self.manager
                            .get_mut(&lab_id)?
                            .engine
                            .restore_snapshot(&checkpoint);
                        let summary = report
                            .errors
                            .iter()
                            .map(|e| format!("{}: {}", e.code, e.message))
                            .collect::<Vec<_>>()
                            .join("; ");
                        return Err(WireError::ValidationFailed(format!(
                            "batch_operations rolled back after post-batch validation failed: {summary}"
                        )));
                    }
                    Some(report)
                } else {
                    None
                };

                Ok(json!({
                    "committed": true,
                    "applied_count": results.len(),
                    "results": results,
                    "validation": validation,
                }))
            }
            "create_node" => {
                let lab_id = req_str("lab_id")?;
                let node_id = req_str("node_id")?;
                validate_safe_identifier(&node_id, "node_id")?;
                let nt_str = req_str("node_type")?;
                let node_type: NodeType = serde_json::from_value(json!(nt_str)).map_err(|_| {
                    WireError::InvalidInput(format!("invalid node_type '{nt_str}'"))
                })?;

                let inst = self.manager.get_mut(&lab_id)?;
                if inst.engine.topology.node(&node_id).is_some() {
                    return Err(WireError::Conflict(format!(
                        "node '{node_id}' already exists"
                    )));
                }
                let mut node = Node::new(&node_id, node_type);
                if let Some(arr) = args.get("interfaces").and_then(|v| v.as_array()) {
                    for item in arr {
                        let ifname = item.get("name").and_then(|v| v.as_str()).unwrap_or("eth0");
                        let addr = item
                            .get("address")
                            .and_then(|v| v.as_str())
                            .map(|s| s.parse::<CidrAddr>())
                            .transpose()?;
                        let mut iface = Interface::new(ifname, addr);
                        if let Some(a6) = item.get("ipv6_address").and_then(|v| v.as_str()) {
                            iface.ipv6_address = Some(a6.parse()?);
                        }
                        if let Some(mtu) = item.get("mtu").and_then(|v| v.as_u64()) {
                            iface.mtu = mtu as u16;
                        }
                        if let Some(vid) = item.get("vlan_id").and_then(|v| v.as_u64()) {
                            iface.vlan_id = Some(vid as u16);
                        }
                        node.interfaces.push(iface);
                    }
                }
                if node.interfaces.is_empty() {
                    node.interfaces.push(Interface::new("eth0", None));
                }
                if let Some(svcs_val) = args.get("services") {
                    if let Ok(svcs) = serde_json::from_value::<Vec<ServiceSpec>>(svcs_val.clone()) {
                        node.services = svcs;
                    }
                }
                if let Some(pos_val) = args.get("position") {
                    if let Ok(pos) = serde_json::from_value::<CanvasPos>(pos_val.clone()) {
                        node.position = Some(pos);
                    }
                }
                inst.engine.topology.nodes.push(node);
                inst.engine.topology.normalize();
                Ok(serde_json::to_value(inst.engine.topology.node(&node_id)).unwrap())
            }
            "remove_node" => {
                let lab_id = req_str("lab_id")?;
                let node_id = req_str("node_id")?;
                let inst = self.manager.get_mut(&lab_id)?;
                let before = inst.engine.topology.nodes.len();
                inst.engine.topology.nodes.retain(|n| n.id != node_id);
                if inst.engine.topology.nodes.len() == before {
                    return Err(WireError::NotFound(format!("node '{node_id}' not found")));
                }
                inst.engine
                    .topology
                    .links
                    .retain(|l| l.source.node != node_id && l.target.node != node_id);
                inst.engine.topology.routes.retain(|r| r.node != node_id);
                inst.engine
                    .switch_state
                    .detect_and_block_loops(&inst.engine.topology);
                Ok(json!({ "removed": true, "node_id": node_id }))
            }
            "connect_nodes" => {
                let lab_id = req_str("lab_id")?;
                let link_id = req_str("link_id")?;
                validate_safe_identifier(&link_id, "link_id")?;
                let src: LinkEndpoint = req_str("source")?.parse()?;
                let dst: LinkEndpoint = req_str("target")?.parse()?;
                if src == dst {
                    return Err(WireError::InvalidInput(format!(
                        "link '{link_id}' cannot connect endpoint '{src}' to itself"
                    )));
                }
                let mut link = Link::new(&link_id, src, dst);
                if let Some(bw) = args.get("bandwidth").and_then(|v| v.as_str()) {
                    link.bandwidth = bw.parse()?;
                }
                if let Some(lat) = args.get("latency").and_then(|v| v.as_str()) {
                    link.latency = lat.parse()?;
                }
                if let Some(jit) = args.get("jitter").and_then(|v| v.as_str()) {
                    link.jitter = jit.parse()?;
                }
                if let Some(loss) = args.get("packet_loss").and_then(|v| v.as_str()) {
                    link.packet_loss = loss.parse()?;
                }
                if let Some(mtu) = args.get("mtu").and_then(|v| v.as_u64()) {
                    link.mtu = mtu as u16;
                }
                let inst = self.manager.get_mut(&lab_id)?;
                if inst.engine.topology.link(&link_id).is_some() {
                    return Err(WireError::Conflict(format!(
                        "link '{link_id}' already exists"
                    )));
                }
                for (label, ep) in [("source", &link.source), ("target", &link.target)] {
                    let node = inst.engine.topology.node(&ep.node).ok_or_else(|| {
                        WireError::NotFound(format!("{label} node '{}' not found", ep.node))
                    })?;
                    if node.interface(&ep.interface).is_none() {
                        return Err(WireError::NotFound(format!(
                            "{label} interface '{}' not found on node '{}'",
                            ep.interface, ep.node
                        )));
                    }
                    if let Some(existing) = inst
                        .engine
                        .topology
                        .links
                        .iter()
                        .find(|l| l.source == *ep || l.target == *ep)
                    {
                        return Err(WireError::Conflict(format!(
                            "endpoint '{ep}' is already connected to link '{}'",
                            existing.id
                        )));
                    }
                }
                inst.engine.topology.links.push(link.clone());
                inst.engine
                    .switch_state
                    .detect_and_block_loops(&inst.engine.topology);
                Ok(serde_json::to_value(link).unwrap())
            }
            "disconnect_nodes" => {
                let lab_id = req_str("lab_id")?;
                let link_id = req_str("link_id")?;
                let remove = args
                    .get("remove")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let inst = self.manager.get_mut(&lab_id)?;
                if remove {
                    inst.engine.topology.links.retain(|l| l.id != link_id);
                    inst.engine
                        .switch_state
                        .detect_and_block_loops(&inst.engine.topology);
                    Ok(json!({ "link_id": link_id, "removed": true }))
                } else {
                    let link = inst.engine.set_link_conditions(
                        &link_id,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        Some(false),
                    )?;
                    Ok(serde_json::to_value(link).unwrap())
                }
            }
            "configure_interface" => {
                let lab_id = req_str("lab_id")?;
                let node_id = req_str("node_id")?;
                let ifname = req_str("interface")?;
                let inst = self.manager.get_mut(&lab_id)?;
                let node =
                    inst.engine.topology.node_mut(&node_id).ok_or_else(|| {
                        WireError::NotFound(format!("node '{node_id}' not found"))
                    })?;
                if node.interface(&ifname).is_none() {
                    node.interfaces.push(Interface::new(&ifname, None));
                }
                let iface = node.interface_mut(&ifname).unwrap();
                if let Some(a) = args.get("address").and_then(|v| v.as_str()) {
                    iface.address = Some(a.parse()?);
                }
                if let Some(a6) = args.get("ipv6_address").and_then(|v| v.as_str()) {
                    iface.ipv6_address = Some(a6.parse()?);
                }
                if let Some(mtu) = args.get("mtu").and_then(|v| v.as_u64()) {
                    iface.mtu = mtu as u16;
                }
                if let Some(vid) = args.get("vlan_id").and_then(|v| v.as_u64()) {
                    iface.vlan_id = Some(vid as u16);
                }
                if let Some(en) = args.get("enabled").and_then(|v| v.as_bool()) {
                    iface.enabled = en;
                }
                let updated = iface.clone();
                inst.engine
                    .switch_state
                    .detect_and_block_loops(&inst.engine.topology);
                Ok(serde_json::to_value(updated).unwrap())
            }
            "configure_route" => {
                let lab_id = req_str("lab_id")?;
                let node_id = req_str("node_id")?;
                let dst: CidrAddr = req_str("destination")?.parse()?;
                let gateway = args
                    .get("gateway")
                    .and_then(|v| v.as_str())
                    .map(|s| {
                        s.parse()
                            .map_err(|_| WireError::ParseError(format!("invalid gateway IP '{s}'")))
                    })
                    .transpose()?;
                let interface = args
                    .get("interface")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let metric = args.get("metric").and_then(|v| v.as_u64()).unwrap_or(100) as u32;
                let entry = RouteEntry {
                    destination: dst,
                    gateway,
                    interface,
                    metric,
                };
                let inst = self.manager.get_mut(&lab_id)?;
                let node =
                    inst.engine.topology.node_mut(&node_id).ok_or_else(|| {
                        WireError::NotFound(format!("node '{node_id}' not found"))
                    })?;
                node.routes.push(entry.clone());
                Ok(serde_json::to_value(entry).unwrap())
            }
            "configure_firewall" => {
                let lab_id = req_str("lab_id")?;
                let node_id = req_str("node_id")?;
                let rule_id = req_str("rule_id")?;
                let chain: FirewallChain = args
                    .get("chain")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or(FirewallChain::Forward);
                let action: FirewallAction =
                    serde_json::from_value(args.get("action").cloned().unwrap_or(json!("deny")))
                        .map_err(|_| WireError::InvalidInput("invalid firewall action".into()))?;
                let protocol: FirewallProtocol = args
                    .get("protocol")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or(FirewallProtocol::Any);
                let src_cidr = args
                    .get("src_cidr")
                    .and_then(|v| v.as_str())
                    .map(|s| s.parse())
                    .transpose()?;
                let dst_cidr = args
                    .get("dst_cidr")
                    .and_then(|v| v.as_str())
                    .map(|s| s.parse())
                    .transpose()?;
                let dst_port = args
                    .get("dst_port")
                    .and_then(|v| v.as_u64())
                    .map(|p| PortSpec::Single(p as u16));
                let priority = args.get("priority").and_then(|v| v.as_i64()).unwrap_or(100) as i32;
                let rule = FirewallRule {
                    id: rule_id,
                    chain,
                    action,
                    protocol,
                    src_cidr,
                    dst_cidr,
                    src_port: None,
                    dst_port,
                    stateful: true,
                    priority,
                    description: String::new(),
                    enabled: true,
                };
                let inst = self.manager.get_mut(&lab_id)?;
                let node =
                    inst.engine.topology.node_mut(&node_id).ok_or_else(|| {
                        WireError::NotFound(format!("node '{node_id}' not found"))
                    })?;
                node.firewall_rules.push(rule.clone());
                Ok(serde_json::to_value(rule).unwrap())
            }
            "start_lab" => {
                let lab_id = req_str("lab_id")?;
                Ok(serde_json::to_value(self.manager.start_lab(&lab_id)?).unwrap())
            }
            "stop_lab" => {
                let lab_id = req_str("lab_id")?;
                Ok(serde_json::to_value(self.manager.stop_lab(&lab_id)?).unwrap())
            }
            "step_simulation" => {
                let lab_id = req_str("lab_id")?;
                let inst = self.manager.get_mut(&lab_id)?;
                let mut processed = 0usize;
                if let Some(ms) = args.get("advance_ms").and_then(|v| v.as_u64()) {
                    let target = inst
                        .engine
                        .clock
                        .now_us
                        .saturating_add(ms.saturating_mul(1000));
                    processed = inst.engine.run_until(target);
                } else {
                    let steps = args
                        .get("steps")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(1)
                        .clamp(1, 1000);
                    for _ in 0..steps {
                        if inst.engine.step().is_some() {
                            processed += 1;
                        } else {
                            break;
                        }
                    }
                }
                Ok(json!({ "events_processed": processed, "clock": inst.engine.clock }))
            }
            "inspect_node" => {
                let lab_id = req_str("lab_id")?;
                let node_id = req_str("node_id")?;
                let inst = self.manager.get(&lab_id)?;
                let node =
                    inst.engine.topology.node(&node_id).ok_or_else(|| {
                        WireError::NotFound(format!("node '{node_id}' not found"))
                    })?;
                Ok(json!({
                    "node": node,
                    "effective_routes": inst.engine.topology.effective_routes_for(&node_id),
                    "effective_firewall_rules": inst.engine.topology.effective_firewall_rules_for(&node_id),
                    "switch_fdb": inst.engine.switch_state.entries_for(&node_id),
                }))
            }
            "inspect_link" => {
                let lab_id = req_str("lab_id")?;
                let link_id = req_str("link_id")?;
                let inst = self.manager.get(&lab_id)?;
                let link =
                    inst.engine.topology.link(&link_id).ok_or_else(|| {
                        WireError::NotFound(format!("link '{link_id}' not found"))
                    })?;
                let metrics = inst
                    .engine
                    .metrics()
                    .links
                    .into_iter()
                    .find(|l| l.link_id == link_id);
                Ok(json!({ "link": link, "metrics": metrics }))
            }
            "run_node_command" => {
                let lab_id = req_str("lab_id")?;
                let node_id = req_str("node_id")?;
                let cmd = req_str("command")?;
                let inst = self.manager.get_mut(&lab_id)?;
                let res = execute_console_command(&mut inst.engine, &node_id, &cmd)?;
                Ok(json!({
                    "trust_boundary": "untrusted_lab_node_output",
                    "host_execution": false,
                    "result": res,
                }))
            }
            "trace_packet" => {
                let lab_id = req_str("lab_id")?;
                let req = PacketRequest {
                    source_node: req_str("source_node")?,
                    destination: req_str("destination")?,
                    protocol: args
                        .get("protocol")
                        .and_then(|v| v.as_str())
                        .unwrap_or("icmp")
                        .to_string(),
                    dst_port: args
                        .get("dst_port")
                        .and_then(|v| v.as_u64())
                        .map(|p| p as u16),
                    src_port: None,
                    payload_bytes: args
                        .get("payload_bytes")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(64) as usize,
                    ttl: args.get("ttl").and_then(|v| v.as_u64()).unwrap_or(64) as u8,
                    http_path: None,
                    dns_qname: None,
                };
                let inst = self.manager.get_mut(&lab_id)?;
                let res = inst.engine.send_packet(req)?;
                Ok(serde_json::to_value(res).unwrap())
            }
            "run_http_request" => {
                let lab_id = req_str("lab_id")?;
                let src = req_str("source_node")?;
                let tgt = req_str("target")?;
                let port = args.get("port").and_then(|v| v.as_u64()).unwrap_or(80) as u16;
                let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("/");
                let inst = self.manager.get_mut(&lab_id)?;
                let res = inst.engine.http_request(&src, &tgt, port, path)?;
                Ok(json!({
                    "trust_boundary": "untrusted_http_response",
                    "response": res,
                }))
            }
            "run_dns_lookup" => {
                let lab_id = req_str("lab_id")?;
                let src = req_str("source_node")?;
                let qname = req_str("qname")?;
                let dns_srv = args.get("dns_server").and_then(|v| v.as_str());
                let inst = self.manager.get_mut(&lab_id)?;
                let res = inst.engine.dns_lookup(&src, dns_srv, &qname)?;
                Ok(serde_json::to_value(res).unwrap())
            }
            "start_packet_capture" => {
                let lab_id = req_str("lab_id")?;
                let nodes: Vec<String> = args
                    .get("nodes")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let inst = self.manager.get_mut(&lab_id)?;
                inst.engine.capture.start(nodes.clone());
                Ok(json!({ "capturing": true, "nodes": nodes }))
            }
            "stop_packet_capture" => {
                let lab_id = req_str("lab_id")?;
                let inst = self.manager.get_mut(&lab_id)?;
                inst.engine.capture.stop();
                Ok(json!({ "capturing": false }))
            }
            "query_packets" => {
                let lab_id = req_str("lab_id")?;
                let filter = args.get("filter").and_then(|v| v.as_str());
                let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
                let inst = self.manager.get(&lab_id)?;
                let res = inst.engine.capture.query(filter, offset, limit)?;
                Ok(json!({
                    "trust_boundary": "untrusted_packet_data",
                    "query_result": res,
                }))
            }
            "set_link_conditions" => {
                let lab_id = req_str("lab_id")?;
                let link_id = req_str("link_id")?;
                let bw: Option<Bandwidth> = args
                    .get("bandwidth")
                    .and_then(|v| v.as_str())
                    .map(|s| s.parse())
                    .transpose()?;
                let lat: Option<SimDuration> = args
                    .get("latency")
                    .and_then(|v| v.as_str())
                    .map(|s| s.parse())
                    .transpose()?;
                let jit: Option<SimDuration> = args
                    .get("jitter")
                    .and_then(|v| v.as_str())
                    .map(|s| s.parse())
                    .transpose()?;
                let loss: Option<PacketLoss> = args
                    .get("packet_loss")
                    .and_then(|v| v.as_str())
                    .map(|s| s.parse())
                    .transpose()?;
                let corr: Option<PacketLoss> = args
                    .get("packet_corruption")
                    .and_then(|v| v.as_str())
                    .map(|s| s.parse())
                    .transpose()?;
                let mtu = args.get("mtu").and_then(|v| v.as_u64()).map(|m| m as u16);
                let up = args.get("up").and_then(|v| v.as_bool());
                let inst = self.manager.get_mut(&lab_id)?;
                let updated = inst
                    .engine
                    .set_link_conditions(&link_id, bw, lat, jit, loss, corr, None, None, mtu, up)?;
                Ok(serde_json::to_value(updated).unwrap())
            }
            "run_benchmark" => {
                let lab_id = req_str("lab_id")?;
                let cfg = BenchmarkConfig {
                    source_node: req_str("source_node")?,
                    target: req_str("target")?,
                    iterations: args
                        .get("iterations")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(20) as usize,
                    payload_bytes: args
                        .get("payload_bytes")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(1200) as usize,
                    http_port: args
                        .get("http_port")
                        .and_then(|v| v.as_u64())
                        .map(|p| p as u16),
                    dns_qname: args
                        .get("dns_qname")
                        .and_then(|v| v.as_str())
                        .map(String::from),
                };
                let inst = self.manager.get_mut(&lab_id)?;
                let report = run_benchmark(&mut inst.engine, &cfg)?;
                Ok(serde_json::to_value(report).unwrap())
            }
            "evaluate_vpn_proxy" => {
                let lab_id = req_str("lab_id")?;
                let cfgs_val = args
                    .get("configs")
                    .cloned()
                    .ok_or_else(|| WireError::InvalidInput("missing 'configs' array".into()))?;
                let cfgs: Vec<VpnProxyEvalConfig> = serde_json::from_value(cfgs_val)
                    .map_err(|e| WireError::ParseError(format!("invalid VPN eval configs: {e}")))?;
                let inst = self.manager.get_mut(&lab_id)?;
                let cmp = compare_vpn_configs(&mut inst.engine, &cfgs)?;
                Ok(serde_json::to_value(cmp).unwrap())
            }
            "run_chaos_scenario" => {
                let lab_id = req_str("lab_id")?;
                let yaml = req_str("scenario_yaml")?;
                let scenario = ChaosRunner::parse_yaml(&yaml)?;
                let inst = self.manager.get_mut(&lab_id)?;
                let report = ChaosRunner::run(&mut inst.engine, &scenario, None)?;
                Ok(serde_json::to_value(report).unwrap())
            }
            "get_network_metrics" => {
                let lab_id = req_str("lab_id")?;
                let inst = self.manager.get(&lab_id)?;
                Ok(serde_json::to_value(inst.engine.metrics()).unwrap())
            }
            "diagnose_connectivity" => {
                let lab_id = req_str("lab_id")?;
                let inst = self.manager.get_mut(&lab_id)?;
                let audit = NetworkDoctor::audit_lab(&mut inst.engine);
                let conn = match (
                    args.get("source_node").and_then(|v| v.as_str()),
                    args.get("destination").and_then(|v| v.as_str()),
                ) {
                    (Some(s), Some(d)) => Some(NetworkDoctor::diagnose_connectivity(
                        &mut inst.engine,
                        s,
                        d,
                        args.get("protocol")
                            .and_then(|v| v.as_str())
                            .unwrap_or("icmp"),
                        args.get("dst_port")
                            .and_then(|v| v.as_u64())
                            .map(|p| p as u16),
                    )?),
                    _ => None,
                };
                Ok(json!({ "audit": audit, "connectivity": conn }))
            }
            "create_snapshot" => {
                let lab_id = req_str("lab_id")?;
                let label = args
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("mcp-snapshot");
                let kind = match args.get("kind").and_then(|v| v.as_str()) {
                    Some("configuration") => SnapshotKind::Configuration,
                    _ => SnapshotKind::SimulationRuntime,
                };
                let inst = self.manager.get(&lab_id)?;
                let meta = self.snapshots.create(&lab_id, label, kind, &inst.engine)?;
                Ok(serde_json::to_value(meta).unwrap())
            }
            "list_snapshots" => {
                let lab_id = req_str("lab_id")?;
                Ok(json!({ "snapshots": self.snapshots.list(&lab_id) }))
            }
            "diff_snapshots" => {
                let before = req_str("before_id")?;
                let after = req_str("after_id")?;
                Ok(serde_json::to_value(self.snapshots.diff(&before, &after)?).unwrap())
            }
            "restore_snapshot" => {
                let lab_id = req_str("lab_id")?;
                let snap_id = req_str("snapshot_id")?;
                let inst = self.manager.get_mut(&lab_id)?;
                let meta = self
                    .snapshots
                    .restore_for_lab(&lab_id, &snap_id, &mut inst.engine)?;
                Ok(serde_json::to_value(meta).unwrap())
            }
            "export_report" => {
                let lab_id = req_str("lab_id")?;
                let fmt = match args
                    .get("format")
                    .and_then(|v| v.as_str())
                    .unwrap_or("markdown")
                {
                    "json" => ReportFormat::Json,
                    "html" => ReportFormat::Html,
                    _ => ReportFormat::Markdown,
                };
                let inst = self.manager.get_mut(&lab_id)?;
                let text = export_lab_report(&mut inst.engine, fmt, None, None)?;
                Ok(json!({ "format": format!("{fmt:?}").to_lowercase(), "content": text }))
            }
            "get_active_lab" => {
                let labs = self.manager.list_labs();
                let active = labs
                    .iter()
                    .find(|l| matches!(l.state, wire_runtime::LabState::Running))
                    .or_else(|| labs.first())
                    .cloned();
                Ok(json!({
                    "active_lab": active,
                    "lab_count": labs.len(),
                    "labs": labs,
                }))
            }
            "focus_lab" => {
                let lab_id = req_str("lab_id")?;
                let inst = self.manager.get(&lab_id)?;
                Ok(json!({
                    "focused": true,
                    "lab_id": lab_id,
                    "project_name": inst.engine.topology.project.name,
                    "node_count": inst.engine.topology.nodes.len(),
                    "link_count": inst.engine.topology.links.len(),
                }))
            }
            "focus_node" => {
                let lab_id = req_str("lab_id")?;
                let node_id = req_str("node_id")?;
                let panel = args
                    .get("panel")
                    .and_then(|v| v.as_str())
                    .unwrap_or("inspector");
                let inst = self.manager.get(&lab_id)?;
                let node =
                    inst.engine.topology.node(&node_id).ok_or_else(|| {
                        WireError::NotFound(format!("node '{node_id}' not found"))
                    })?;
                Ok(json!({
                    "focused": true,
                    "lab_id": lab_id,
                    "node_id": node.id,
                    "node_type": node.node_type,
                    "panel": panel,
                }))
            }
            "auto_layout_topology" => {
                let lab_id = req_str("lab_id")?;
                let inst = self.manager.get_mut(&lab_id)?;
                let mut tier_counts = [0usize; 5];
                let mut positions = Vec::new();
                for node in &mut inst.engine.topology.nodes {
                    let tier = match node.node_type {
                        NodeType::Computer | NodeType::IotDevice | NodeType::Container => 0,
                        NodeType::Switch => 1,
                        NodeType::Firewall
                        | NodeType::VpnGateway
                        | NodeType::ProxyServer
                        | NodeType::LoadBalancer => 2,
                        NodeType::Router | NodeType::Layer3Switch | NodeType::InternetSimulator => {
                            3
                        }
                        NodeType::Server
                        | NodeType::WebServer
                        | NodeType::DatabaseServer
                        | NodeType::DnsServer
                        | NodeType::DhcpServer
                        | NodeType::Custom => 4,
                    };
                    let row = tier_counts[tier];
                    tier_counts[tier] += 1;
                    let x = 110.0 + (tier as f64) * 230.0;
                    let y = 95.0 + (row as f64) * 140.0;
                    node.position = Some(CanvasPos { x, y });
                    positions.push(json!({ "node_id": node.id, "x": x, "y": y }));
                }
                Ok(json!({
                    "lab_id": lab_id,
                    "laid_out_nodes": positions.len(),
                    "positions": positions,
                }))
            }
            other => Err(WireError::NotFound(format!("unknown MCP tool '{other}'"))),
        }
    }
}

/// Standalone stateful Nero Wire MCP Server (for `nerowire mcp serve`).
pub struct McpServer {
    pub config: McpConfig,
    pub manager: LabManager,
    pub snapshots: SnapshotStore,
    pub audit: AuditLogger,
}

impl McpServer {
    pub fn new(config: McpConfig) -> Self {
        let snap_dir = config.data_dir.join("snapshots");
        let audit_path = config.data_dir.join("mcp-audit.jsonl");
        Self {
            config,
            manager: LabManager::new(),
            snapshots: SnapshotStore::new(snap_dir),
            audit: AuditLogger::with_file(audit_path),
        }
    }

    fn as_ctx(&mut self) -> McpContext<'_> {
        McpContext {
            manager: &mut self.manager,
            snapshots: &mut self.snapshots,
            audit: &mut self.audit,
            allowed_scopes: &self.config.allowed_scopes,
            templates_dir: self.config.templates_dir.as_deref(),
            actor_name: &self.config.actor_name,
        }
    }

    pub fn handle_raw_message(&mut self, raw: &str) -> Option<String> {
        self.as_ctx()
            .handle_json_rpc(raw)
            .and_then(|v| serde_json::to_string(&v).ok())
    }

    pub fn dispatch_tool(&mut self, name: &str, args: Value) -> WireResult<Value> {
        self.as_ctx().dispatch_tool(name, args)
    }

    /// Runs the MCP `stdio` JSON-RPC 2.0 loop, auto-detecting both NDJSON and `Content-Length` framing.
    pub fn serve_stdio(&mut self) -> WireResult<()> {
        let stdin = std::io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        let stdout = std::io::stdout();
        let mut out = stdout.lock();

        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            // Detect LSP-style Content-Length framing vs newline-delimited JSON
            if let Some(len_str) = trimmed
                .strip_prefix("Content-Length:")
                .or_else(|| trimmed.strip_prefix("content-length:"))
            {
                let content_len: usize = len_str.trim().parse().map_err(|_| {
                    WireError::ParseError(format!("invalid Content-Length header '{trimmed}'"))
                })?;
                if content_len > 16 * 1024 * 1024 {
                    return Err(WireError::ResourceLimitExceeded(
                        "MCP Content-Length exceeds 16 MiB".into(),
                    ));
                }
                // Consume remaining headers until blank line
                loop {
                    line.clear();
                    if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
                        break;
                    }
                }
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body)?;
                let raw = String::from_utf8_lossy(&body);
                if let Some(resp) = self.handle_raw_message(&raw) {
                    write!(out, "Content-Length: {}\r\n\r\n{}", resp.len(), resp)?;
                    out.flush()?;
                }
            } else if let Some(resp) = self.handle_raw_message(trimmed) {
                writeln!(out, "{resp}")?;
                out.flush()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_exposes_44_tools_resources_prompts_and_atomic_batch_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = McpConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let mut srv = McpServer::new(cfg);

        // 0. initialize negotiates 2025-03-26
        let init_raw = srv
            .handle_raw_message(r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test-agent","version":"1.0"}}}"#)
            .unwrap();
        let init_json: Value = serde_json::from_str(&init_raw).unwrap();
        assert_eq!(init_json["result"]["protocolVersion"], "2025-03-26");

        // 1. tools/list -> 44 annotated tools
        let list_raw = srv
            .handle_raw_message(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .unwrap();
        let list_json: Value = serde_json::from_str(&list_raw).unwrap();
        let tools = list_json["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 44);
        assert!(tools[0]["annotations"].is_object());

        // 2. prompts/list & prompts/get
        let prompts_raw = srv
            .handle_raw_message(r#"{"jsonrpc":"2.0","id":2,"method":"prompts/list"}"#)
            .unwrap();
        let prompts_json: Value = serde_json::from_str(&prompts_raw).unwrap();
        assert_eq!(
            prompts_json["result"]["prompts"].as_array().unwrap().len(),
            5
        );

        // 3. Atomic batch_operations: valid batch succeeds
        let lab = srv
            .dispatch_tool(
                "create_lab",
                json!({ "name": "batch-e2e", "mode": "simulation" }),
            )
            .unwrap();
        let lab_id = lab["id"].as_str().unwrap().to_string();

        let batch_ok = srv
            .dispatch_tool(
                "batch_operations",
                json!({
                    "lab_id": lab_id,
                    "operations": [
                        { "op": "create_node", "args": { "node_id": "pc1", "node_type": "computer", "interfaces": [{ "name": "eth0", "address": "10.0.1.2/24" }] } },
                        { "op": "create_node", "args": { "node_id": "srv1", "node_type": "web_server", "interfaces": [{ "name": "eth0", "address": "10.0.1.10/24" }], "services": [{ "kind": "http", "port": 80, "body": "MCP Batch OK" }] } },
                        { "op": "connect_nodes", "args": { "link_id": "l1", "source": "pc1:eth0", "target": "srv1:eth0", "latency": "10ms", "bandwidth": "100mbps" } }
                    ]
                }),
            )
            .unwrap();
        assert_eq!(batch_ok["committed"], true);
        assert_eq!(batch_ok["applied_count"], 3);

        // 4. Atomic batch_operations: invalid batch rolls back cleanly (duplicate IP)
        let bad_batch = srv.dispatch_tool(
            "batch_operations",
            json!({
                "lab_id": lab_id,
                "operations": [
                    { "op": "create_node", "args": { "node_id": "bad-node", "node_type": "computer", "interfaces": [{ "name": "eth0", "address": "10.0.1.2/24" }] } }
                ]
            }),
        );
        assert!(bad_batch.is_err());
        // Verify bad-node was rolled back!
        assert!(srv
            .manager
            .get(&lab_id)
            .unwrap()
            .engine
            .topology
            .node("bad-node")
            .is_none());

        // 5. Resources read (live YAML & capabilities)
        let res_raw = srv
            .handle_raw_message(&format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{{"uri":"nerowire://labs/{lab_id}/topology.yaml"}}}}"#
            ))
            .unwrap();
        let res_json: Value = serde_json::from_str(&res_raw).unwrap();
        assert!(res_json["result"]["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("batch-e2e"));

        // 6. Start + HTTP + Trace + Diagnose + Snapshot diff
        srv.dispatch_tool("start_lab", json!({ "lab_id": lab_id }))
            .unwrap();
        let http = srv
            .dispatch_tool(
                "run_http_request",
                json!({ "lab_id": lab_id, "source_node": "pc1", "target": "srv1", "port": 80, "path": "/" }),
            )
            .unwrap();
        assert_eq!(http["response"]["success"], true);
        assert_eq!(http["response"]["body"], "MCP Batch OK");
    }
}

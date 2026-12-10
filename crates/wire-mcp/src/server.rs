//! JSON-RPC 2.0 MCP Server implementation over `stdio` (and embeddable dispatcher for tests/HTTP).

use crate::tools::tool_definitions;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use wire_analysis::{
    benchmark::run_benchmark, export_lab_report, BenchmarkConfig, ChaosRunner, NetworkDoctor,
    ReportFormat,
};
use wire_core::{
    validate_safe_identifier, Bandwidth, CidrAddr, PacketLoss, PermissionScope, RuntimeMode,
    SecretRedactor, SimDuration, WireError, WireResult, ENGINE_VERSION,
};
use wire_runtime::LabManager;
use wire_simulator::execute_console_command;
use wire_storage::{AuditEntry, AuditLogger, SnapshotKind, SnapshotStore};
use wire_topology::{
    FirewallAction, FirewallChain, FirewallProtocol, FirewallRule, Interface, Link, LinkEndpoint,
    Node, NodeType, PolicyAnalyzer, PortSpec, RouteEntry, ServiceSpec, Topology, TopologyValidator,
};

#[derive(Debug, Clone)]
pub struct McpConfig {
    pub allowed_scopes: HashSet<PermissionScope>,
    pub data_dir: PathBuf,
    pub actor_name: String,
}

impl Default for McpConfig {
    fn default() -> Self {
        // Default MCP grants isolated simulation/read/mutate/capture; Admin (privileged host ops) is opt-in only.
        let mut scopes = HashSet::new();
        scopes.insert(PermissionScope::Read);
        scopes.insert(PermissionScope::Simulate);
        scopes.insert(PermissionScope::Mutate);
        scopes.insert(PermissionScope::Capture);
        Self {
            allowed_scopes: scopes,
            data_dir: PathBuf::from(".nerowire"),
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

/// Stateful Nero Wire MCP Server.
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

    /// Runs the standard MCP `stdio` JSON-RPC 2.0 loop until EOF.
    pub fn serve_stdio(&mut self) -> WireResult<()> {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut out = stdout.lock();

        for line in stdin.lock().lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(resp) = self.handle_raw_message(trimmed) {
                writeln!(out, "{resp}")?;
                out.flush()?;
            }
        }
        Ok(())
    }

    /// Processes a single JSON-RPC 2.0 line and returns the serialized JSON response (or `None` for notifications).
    pub fn handle_raw_message(&mut self, raw: &str) -> Option<String> {
        let req: JsonRpcRequest = match serde_json::from_str(raw) {
            Ok(r) => r,
            Err(e) => {
                let err = JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(json!({ "code": -32700, "message": format!("Parse error: {e}") })),
                };
                return serde_json::to_string(&err).ok();
            }
        };

        // Notifications (no id) require no response
        let id = req.id?;

        let response = match req.method.as_str() {
            "initialize" => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "nero-wire-mcp",
                        "version": ENGINE_VERSION
                    }
                })),
                error: None,
            },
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

        serde_json::to_string(&response).ok()
    }

    /// Direct typed tool execution entry point enforcing scopes and recording audit logs.
    pub fn dispatch_tool(&mut self, name: &str, args: Value) -> WireResult<Value> {
        let spec = tool_definitions()
            .into_iter()
            .find(|t| t.name == name)
            .ok_or_else(|| WireError::NotFound(format!("unknown MCP tool '{name}'")))?;

        let target_hint = args
            .get("lab_id")
            .and_then(|v| v.as_str())
            .map(String::from);

        if !self.config.allowed_scopes.contains(&spec.scope) {
            let _ = self.audit.record(AuditEntry {
                timestamp: Utc::now(),
                actor: self.config.actor_name.clone(),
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
            actor: self.config.actor_name.clone(),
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
                        node.interfaces.push(Interface::new(ifname, addr));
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
                Ok(json!({ "removed": true, "node_id": node_id }))
            }
            "connect_nodes" => {
                let lab_id = req_str("lab_id")?;
                let link_id = req_str("link_id")?;
                validate_safe_identifier(&link_id, "link_id")?;
                let src: LinkEndpoint = req_str("source")?.parse()?;
                let dst: LinkEndpoint = req_str("target")?.parse()?;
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
                // Explicitly frame simulated node output as untrusted data
                Ok(json!({
                    "trust_boundary": "untrusted_lab_node_output",
                    "host_execution": false,
                    "result": res,
                }))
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
                let mtu = args.get("mtu").and_then(|v| v.as_u64()).map(|m| m as u16);
                let up = args.get("up").and_then(|v| v.as_bool());
                let inst = self.manager.get_mut(&lab_id)?;
                let updated = inst
                    .engine
                    .set_link_conditions(&link_id, bw, lat, jit, loss, None, None, None, mtu, up)?;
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
            "restore_snapshot" => {
                let lab_id = req_str("lab_id")?;
                let snap_id = req_str("snapshot_id")?;
                let inst = self.manager.get_mut(&lab_id)?;
                let meta = self.snapshots.restore_into(&snap_id, &mut inst.engine)?;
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
            other => Err(WireError::NotFound(format!("unknown MCP tool '{other}'"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_lists_all_27_tools_and_executes_full_lab_workflow() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = McpConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let mut srv = McpServer::new(cfg);

        // Initialize + tools/list
        let list_raw = srv
            .handle_raw_message(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .unwrap();
        let list_json: Value = serde_json::from_str(&list_raw).unwrap();
        assert_eq!(list_json["result"]["tools"].as_array().unwrap().len(), 27);

        // Create lab, nodes, link, start, run console ping, diagnose, snapshot, report
        let lab = srv
            .dispatch_tool(
                "create_lab",
                json!({ "name": "mcp-e2e", "mode": "simulation" }),
            )
            .unwrap();
        let lab_id = lab["id"].as_str().unwrap().to_string();

        srv.dispatch_tool(
            "create_node",
            json!({
                "lab_id": lab_id,
                "node_id": "pc1",
                "node_type": "computer",
                "interfaces": [{ "name": "eth0", "address": "10.0.1.2/24" }]
            }),
        )
        .unwrap();
        srv.dispatch_tool(
            "create_node",
            json!({
                "lab_id": lab_id,
                "node_id": "srv1",
                "node_type": "web_server",
                "interfaces": [{ "name": "eth0", "address": "10.0.1.10/24" }]
            }),
        )
        .unwrap();
        srv.dispatch_tool(
            "connect_nodes",
            json!({
                "lab_id": lab_id,
                "link_id": "l1",
                "source": "pc1:eth0",
                "target": "srv1:eth0",
                "latency": "15ms",
                "bandwidth": "100mbps"
            }),
        )
        .unwrap();
        srv.dispatch_tool("start_lab", json!({ "lab_id": lab_id }))
            .unwrap();

        let cmd_out = srv
            .dispatch_tool(
                "run_node_command",
                json!({ "lab_id": lab_id, "node_id": "pc1", "command": "ping -c 3 10.0.1.10" }),
            )
            .unwrap();
        assert_eq!(cmd_out["host_execution"], false);
        assert_eq!(cmd_out["result"]["exit_code"], 0);

        let diag = srv
            .dispatch_tool(
                "diagnose_connectivity",
                json!({ "lab_id": lab_id, "source_node": "pc1", "destination": "10.0.1.10" }),
            )
            .unwrap();
        assert_eq!(diag["connectivity"]["reachable"], true);

        let snap = srv
            .dispatch_tool(
                "create_snapshot",
                json!({ "lab_id": lab_id, "label": "ok" }),
            )
            .unwrap();
        assert!(snap["id"].as_str().unwrap().starts_with("snap-"));

        let report = srv
            .dispatch_tool(
                "export_report",
                json!({ "lab_id": lab_id, "format": "markdown" }),
            )
            .unwrap();
        assert!(report["content"]
            .as_str()
            .unwrap()
            .contains("Nero Wire Lab Report"));
    }
}

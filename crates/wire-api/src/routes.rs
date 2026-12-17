//! Axum HTTP v1, WebSocket, and Server-Sent Events route handlers.

use crate::openapi::openapi_spec;
use crate::state::{ApiConfig, AppState, McpActivityEntry, McpSessionInfo};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use futures::stream::Stream;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tower_http::cors::CorsLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::services::{ServeDir, ServeFile};
use wire_analysis::{
    benchmark::{compare_benchmarks, run_benchmark},
    export_lab_report, BenchmarkConfig, ChaosRunner, ChaosScenario, NetworkDoctor, ReportFormat,
};
use wire_core::{
    Bandwidth, CidrAddr, InputLimits, PacketLoss, RuntimeMode, SimDuration, WireError,
    ENGINE_VERSION,
};
use wire_packet::{export_csv, export_json, read_pcap, read_pcapng, write_pcap, write_pcapng};
use wire_runtime::{compare_vpn_configs, VpnProxyEvalConfig};
use wire_simulator::{execute_console_command, PacketRequest};
use wire_storage::SnapshotKind;
use wire_topology::{
    CanvasPos, FirewallRule, Interface, Link, LinkEndpoint, Node, NodeType, PolicyAnalyzer,
    PortSpec, RouteEntry, ServiceSpec, Topology, TopologyValidator,
};

/// Unified JSON error response.
pub struct ApiError(pub WireError);

impl From<WireError> for ApiError {
    fn from(e: WireError) -> Self {
        Self(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            WireError::InvalidInput(_)
            | WireError::ParseError(_)
            | WireError::ValidationFailed(_) => StatusCode::BAD_REQUEST,
            WireError::NotFound(_) => StatusCode::NOT_FOUND,
            WireError::Conflict(_) => StatusCode::CONFLICT,
            WireError::PermissionDenied(_) | WireError::SecurityViolation(_) => {
                StatusCode::FORBIDDEN
            }
            WireError::ResourceLimitExceeded(_) => StatusCode::PAYLOAD_TOO_LARGE,
            WireError::UnsupportedPlatform(_) => StatusCode::NOT_IMPLEMENTED,
            WireError::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let body = serde_json::json!({
            "error": {
                "code": self.0.code(),
                "message": self.0.to_string(),
            }
        });
        (status, Json(body)).into_response()
    }
}

type ApiResult<T> = Result<T, ApiError>;

/// Builds the complete Axum router with auth, rate-limit, CORS, and optional Web UI static hosting.
pub fn build_router(state: Arc<AppState>, config: &ApiConfig) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/openapi.json", get(get_openapi))
        .route("/capabilities", get(get_capabilities))
        .route("/templates", get(list_templates))
        .route("/templates/:name/launch", post(launch_template))
        .route("/plugins", get(list_plugins))
        .route("/plugins/:id/toggle", post(toggle_plugin))
        .route("/labs", get(list_labs).post(create_lab))
        .route("/labs/:id", get(get_lab).delete(delete_lab))
        .route("/labs/:id/topology", get(get_topology).put(put_topology))
        .route("/labs/:id/topology/yaml", post(put_topology_yaml))
        .route("/labs/:id/validate", post(validate_lab))
        .route("/labs/:id/start", post(start_lab))
        .route("/labs/:id/stop", post(stop_lab))
        .route("/labs/:id/pause", post(pause_lab))
        .route("/labs/:id/resume", post(resume_lab))
        .route("/labs/:id/step", post(step_lab))
        .route("/labs/:id/speed", post(set_speed))
        .route("/labs/:id/nodes", get(list_nodes).post(add_node))
        .route(
            "/labs/:id/nodes/:node_id",
            get(get_node).patch(patch_node).delete(delete_node),
        )
        .route("/labs/:id/nodes/:node_id/exec", post(exec_node_command))
        .route("/labs/:id/nodes/:node_id/routes", post(add_route))
        .route(
            "/labs/:id/nodes/:node_id/routes/:route_idx",
            delete(delete_route),
        )
        .route("/labs/:id/nodes/:node_id/firewall", post(add_firewall_rule))
        .route(
            "/labs/:id/nodes/:node_id/firewall/:rule_id",
            delete(delete_firewall_rule),
        )
        .route("/labs/:id/links", get(list_links).post(add_link))
        .route(
            "/labs/:id/links/:link_id",
            patch(patch_link).delete(delete_link),
        )
        .route("/labs/:id/trace", post(trace_packet))
        .route("/labs/:id/ping", post(run_ping))
        .route("/labs/:id/http", post(run_http))
        .route("/labs/:id/dns", post(run_dns))
        .route("/labs/:id/metrics", get(get_metrics))
        .route("/labs/:id/events", get(get_events))
        .route("/labs/:id/events/stream", get(stream_events_sse))
        .route("/labs/:id/ws", get(ws_handler))
        .route("/labs/:id/capture/start", post(start_capture))
        .route("/labs/:id/capture/stop", post(stop_capture))
        .route("/labs/:id/packets", get(query_packets))
        .route("/labs/:id/packets/stats", get(packet_stats))
        .route("/labs/:id/packets/export", get(export_packets))
        .route("/labs/:id/packets/import", post(import_packets))
        .route("/labs/:id/benchmark", post(run_lab_benchmark))
        .route("/labs/:id/benchmarks", get(list_lab_benchmarks))
        .route("/labs/:id/vpn/evaluate", post(evaluate_vpn))
        .route("/labs/:id/chaos", post(run_chaos))
        .route("/labs/:id/diagnose", post(diagnose_lab))
        .route(
            "/labs/:id/snapshots",
            get(list_snapshots).post(create_snapshot),
        )
        .route("/labs/:id/snapshots/diff", get(diff_lab_snapshots))
        .route(
            "/labs/:id/snapshots/:snap_id/restore",
            post(restore_snapshot),
        )
        .route("/labs/:id/report", get(export_report))
        .route("/ws", get(global_ws_handler))
        .route("/mcp/status", get(get_mcp_status))
        .route(
            "/mcp",
            post(handle_http_mcp)
                .get(handle_mcp_sse)
                .delete(handle_mcp_delete),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_and_rate_limit,
        ));

    let mcp_root = Router::new()
        .route(
            "/mcp",
            post(handle_http_mcp)
                .get(handle_mcp_sse)
                .delete(handle_mcp_delete),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_and_rate_limit,
        ));

    let cors = CorsLayer::permissive().expose_headers([
        HeaderName::from_static("mcp-session-id"),
        HeaderName::from_static("mcp-protocol-version"),
    ]);

    let mut root = Router::new()
        .nest("/api/v1", api)
        .merge(mcp_root)
        .layer(RequestBodyLimitLayer::new(16 * 1024 * 1024))
        .layer(cors)
        .with_state(state);

    if let Some(ref web_dir) = config.web_dir {
        if web_dir.exists() {
            let index = web_dir.join("index.html");
            let svc = ServeDir::new(web_dir).fallback(ServeFile::new(index));
            root = root.fallback_service(svc);
        }
    }

    root
}

async fn auth_and_rate_limit(
    State(state): State<Arc<AppState>>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    // Allow unauthenticated health & OpenAPI checks
    let path = req.uri().path();
    if path != "/health" && path != "/openapi.json" {
        if let Some(ref expected) = state.auth_token {
            let auth_hdr = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let x_api_key = req
                .headers()
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let query_token = req
                .uri()
                .query()
                .and_then(|q| q.split('&').find_map(|pair| pair.strip_prefix("token=")));
            let expected_hdr = format!("Bearer {expected}");
            let ok = auth_hdr == expected_hdr
                || x_api_key == expected.as_str()
                || ((path.ends_with("/ws") || path.ends_with("/events/stream"))
                    && query_token == Some(expected.as_str()));
            if !ok {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({
                        "error": { "code": "permission_denied", "message": "missing or invalid Bearer token" }
                    })),
                )
                    .into_response();
            }
        }
    }
    let allowed = state
        .rate_limiter
        .lock()
        .map(|mut rl| rl.allow("local-client"))
        .unwrap_or(true);
    if !allowed {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": { "code": "resource_limit_exceeded", "message": "API rate limit exceeded" }
            })),
        )
            .into_response();
    }
    next.run(req).await
}

async fn health(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let mgr = state.manager.lock().unwrap();
    let mcp_sessions = state.mcp_sessions.lock().map(|m| m.len()).unwrap_or(0);
    Json(serde_json::json!({
        "status": "ok",
        "engine": "nero-wire",
        "version": ENGINE_VERSION,
        "started_at": state.started_at,
        "auth_required": state.auth_token.is_some(),
        "active_labs": mgr.list_labs().len(),
        "mcp": {
            "endpoint": "/mcp",
            "protocol_versions": ["2025-03-26", "2024-11-05"],
            "tool_count": wire_mcp::tool_definitions().len(),
            "active_sessions": mcp_sessions,
        },
        "capabilities": mgr.capabilities(),
    }))
}

async fn get_openapi() -> Json<serde_json::Value> {
    Json(openapi_spec())
}

async fn get_capabilities(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let mgr = state.manager.lock().unwrap();
    Json(serde_json::to_value(mgr.capabilities()).unwrap_or_default())
}

#[derive(Serialize)]
struct TemplateSummary {
    name: String,
    project_name: String,
    description: String,
    nodes: usize,
    links: usize,
}

async fn list_templates(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let mut items = Vec::new();
    if let Some(ref dir) = state.templates_dir {
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            paths.sort();
            for p in paths {
                if p.extension().and_then(|s| s.to_str()) == Some("yaml") {
                    if let Ok(raw) = std::fs::read_to_string(&p) {
                        if let Ok((topo, _)) = Topology::from_yaml_str(&raw) {
                            let stem = p
                                .file_stem()
                                .and_then(|s| s.to_str())
                                .unwrap_or("template")
                                .to_string();
                            items.push(TemplateSummary {
                                name: stem,
                                project_name: topo.project.name,
                                description: topo.project.description,
                                nodes: topo.nodes.len(),
                                links: topo.links.len(),
                            });
                        }
                    }
                }
            }
        }
    }
    Json(serde_json::json!({ "templates": items }))
}

async fn launch_template(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    wire_core::validate_safe_identifier(&name, "template_name")?;
    let dir = state
        .templates_dir
        .as_ref()
        .ok_or_else(|| WireError::NotFound("templates directory not configured".into()))?;
    let path =
        wire_core::validate_safe_relative_path(dir, std::path::Path::new(&format!("{name}.yaml")))?;
    let raw = std::fs::read_to_string(&path)
        .map_err(|_| WireError::NotFound(format!("template '{name}' not found")))?;
    let (topo, _) = Topology::from_yaml_str(&raw)?;
    let info = {
        let mut mgr = state.manager.lock().unwrap();
        let created = mgr.create_lab(None, topo)?;
        mgr.start_lab(&created.id)?
    };
    state.emit(
        &info.id,
        "lab_created",
        serde_json::to_value(&info).unwrap_or_default(),
    );
    Ok(Json(serde_json::to_value(info).unwrap_or_default()))
}

async fn list_plugins(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let reg = state.plugins.lock().unwrap();
    Json(serde_json::json!({ "plugins": reg.list() }))
}

#[derive(Deserialize)]
struct ToggleReq {
    enabled: bool,
}

async fn toggle_plugin(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<ToggleReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut reg = state.plugins.lock().unwrap();
    reg.set_enabled(&id, req.enabled)?;
    Ok(Json(
        serde_json::json!({ "id": id, "enabled": req.enabled }),
    ))
}

async fn list_labs(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let mgr = state.manager.lock().unwrap();
    Json(serde_json::json!({ "labs": mgr.list_labs() }))
}

#[derive(Deserialize)]
struct CreateLabRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    mode: Option<RuntimeMode>,
    #[serde(default)]
    seed: Option<u64>,
    #[serde(default)]
    topology: Option<Topology>,
    #[serde(default)]
    yaml: Option<String>,
}

async fn create_lab(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateLabRequest>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let topo = if let Some(yaml) = req.yaml {
        Topology::from_yaml_str(&yaml)?.0
    } else if let Some(mut t) = req.topology {
        t.normalize();
        t
    } else {
        let mut t = Topology::default();
        t.project.name = req.name.unwrap_or_else(|| "new-lab".into());
        if let Some(d) = req.description {
            t.project.description = d;
        }
        if let Some(m) = req.mode {
            t.runtime.mode = m;
        }
        if let Some(s) = req.seed {
            t.runtime.seed = s;
        }
        t
    };

    let info = state.manager.lock().unwrap().create_lab(req.id, topo)?;
    state.emit(
        &info.id,
        "lab_created",
        serde_json::to_value(&info).unwrap_or_default(),
    );
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(info).unwrap_or_default()),
    ))
}

async fn get_lab(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let mgr = state.manager.lock().unwrap();
    let inst = mgr.get(&id)?;
    let validation = TopologyValidator::validate(&inst.engine.topology);
    Ok(Json(serde_json::json!({
        "info": inst.info(),
        "topology": inst.engine.topology,
        "validation": validation,
        "metrics": inst.engine.metrics(),
    })))
}

async fn delete_lab(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    state.manager.lock().unwrap().delete_lab(&id)?;
    state.last_benchmarks.lock().unwrap().remove(&id);
    state.last_chaos.lock().unwrap().remove(&id);
    state.emit(&id, "lab_deleted", serde_json::json!({ "id": id }));
    Ok(Json(serde_json::json!({ "deleted": true, "id": id })))
}

#[derive(Deserialize)]
struct FormatQuery {
    format: Option<String>,
}

async fn get_topology(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<FormatQuery>,
) -> ApiResult<Response> {
    let mgr = state.manager.lock().unwrap();
    let inst = mgr.get(&id)?;
    if q.format.as_deref() == Some("yaml") {
        let y = inst.engine.topology.to_yaml_string()?;
        Ok(([(header::CONTENT_TYPE, "text/yaml; charset=utf-8")], y).into_response())
    } else {
        Ok(Json(&inst.engine.topology).into_response())
    }
}

async fn put_topology(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(mut topo): Json<Topology>,
) -> ApiResult<Json<serde_json::Value>> {
    topo.normalize();
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    inst.engine.topology = topo;
    inst.engine
        .switch_state
        .detect_and_block_loops(&inst.engine.topology);
    let validation = TopologyValidator::validate(&inst.engine.topology);
    let info = inst.info();
    drop(mgr);
    state.emit(&id, "topology_updated", serde_json::json!({ "lab_id": id }));
    Ok(Json(serde_json::json!({
        "info": info,
        "validation": validation,
    })))
}

#[derive(Deserialize)]
struct RawYamlReq {
    yaml: String,
}

async fn put_topology_yaml(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<RawYamlReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let (topo, warnings) = Topology::from_yaml_str(&req.yaml)?;
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    inst.engine.topology = topo;
    inst.engine
        .switch_state
        .detect_and_block_loops(&inst.engine.topology);
    let validation = TopologyValidator::validate(&inst.engine.topology);
    let info = inst.info();
    drop(mgr);
    state.emit(&id, "topology_updated", serde_json::json!({ "lab_id": id }));
    Ok(Json(serde_json::json!({
        "info": info,
        "validation": validation,
        "warnings": warnings,
    })))
}

async fn validate_lab(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let mgr = state.manager.lock().unwrap();
    let inst = mgr.get(&id)?;
    let validation = TopologyValidator::validate(&inst.engine.topology);
    let policy = PolicyAnalyzer::analyze(&inst.engine.topology);
    let plugin_notes = state
        .plugins
        .lock()
        .unwrap()
        .run_topology_diagnostics(&inst.engine.topology);
    Ok(Json(serde_json::json!({
        "validation": validation,
        "policy": policy,
        "plugin_diagnostics": plugin_notes,
    })))
}

async fn start_lab(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let info = state.manager.lock().unwrap().start_lab(&id)?;
    state.emit(
        &id,
        "lab_started",
        serde_json::to_value(&info).unwrap_or_default(),
    );
    Ok(Json(serde_json::to_value(info).unwrap_or_default()))
}

async fn stop_lab(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let info = state.manager.lock().unwrap().stop_lab(&id)?;
    state.emit(
        &id,
        "lab_stopped",
        serde_json::to_value(&info).unwrap_or_default(),
    );
    Ok(Json(serde_json::to_value(info).unwrap_or_default()))
}

async fn pause_lab(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let info = state.manager.lock().unwrap().pause_lab(&id)?;
    state.emit(
        &id,
        "lab_paused",
        serde_json::to_value(&info).unwrap_or_default(),
    );
    Ok(Json(serde_json::to_value(info).unwrap_or_default()))
}

async fn resume_lab(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let info = state.manager.lock().unwrap().resume_lab(&id)?;
    state.emit(
        &id,
        "lab_resumed",
        serde_json::to_value(&info).unwrap_or_default(),
    );
    Ok(Json(serde_json::to_value(info).unwrap_or_default()))
}

async fn step_lab(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let ev = inst.engine.step();
    Ok(Json(serde_json::json!({
        "clock": inst.engine.clock,
        "event": ev,
    })))
}

#[derive(Deserialize)]
struct SpeedReq {
    time_scale: f64,
}

async fn set_speed(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<SpeedReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    inst.engine.set_time_scale(req.time_scale)?;
    Ok(Json(serde_json::json!({ "clock": inst.engine.clock })))
}

async fn list_nodes(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let mgr = state.manager.lock().unwrap();
    let inst = mgr.get(&id)?;
    Ok(Json(
        serde_json::json!({ "nodes": inst.engine.topology.nodes }),
    ))
}

#[derive(Deserialize)]
struct AddNodeRequest {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "type", default)]
    node_type: NodeType,
    #[serde(default)]
    interfaces: Vec<Interface>,
    #[serde(default)]
    services: Vec<ServiceSpec>,
    #[serde(default)]
    position: Option<CanvasPos>,
}

async fn add_node(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<AddNodeRequest>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    wire_core::validate_safe_identifier(&req.id, "node.id")?;
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    if inst.engine.topology.node(&req.id).is_some() {
        return Err(WireError::Conflict(format!("node '{}' already exists", req.id)).into());
    }
    let mut node = Node::new(&req.id, req.node_type);
    if let Some(name) = req.name {
        node.name = name;
    }
    node.interfaces = if req.interfaces.is_empty() {
        vec![Interface::new("eth0", None)]
    } else {
        req.interfaces
    };
    node.services = req.services;
    node.position = req.position;
    inst.engine.topology.nodes.push(node);
    inst.engine.topology.normalize();
    let created = inst.engine.topology.node(&req.id).cloned().unwrap();
    state.emit(
        &id,
        "node_added",
        serde_json::to_value(&created).unwrap_or_default(),
    );
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(created).unwrap_or_default()),
    ))
}

async fn get_node(
    State(state): State<Arc<AppState>>,
    Path((id, node_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let mgr = state.manager.lock().unwrap();
    let inst = mgr.get(&id)?;
    let node = inst
        .engine
        .topology
        .node(&node_id)
        .ok_or_else(|| WireError::NotFound(format!("node '{node_id}' not found")))?;
    let routes = inst.engine.topology.effective_routes_for(&node_id);
    let firewall = inst.engine.topology.effective_firewall_rules_for(&node_id);
    let fdb = inst.engine.switch_state.entries_for(&node_id);
    let metrics = inst
        .engine
        .metrics()
        .nodes
        .into_iter()
        .find(|n| n.node_id == node_id);
    Ok(Json(serde_json::json!({
        "node": node,
        "effective_routes": routes,
        "effective_firewall_rules": firewall,
        "switch_fdb": fdb,
        "metrics": metrics,
    })))
}

#[derive(Deserialize)]
struct PatchNodeRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    position: Option<CanvasPos>,
    #[serde(default)]
    interfaces: Option<Vec<Interface>>,
    #[serde(default)]
    services: Option<Vec<ServiceSpec>>,
}

async fn patch_node(
    State(state): State<Arc<AppState>>,
    Path((id, node_id)): Path<(String, String)>,
    Json(req): Json<PatchNodeRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    if let Some(en) = req.enabled {
        inst.engine.set_node_enabled(&node_id, en)?;
    }
    let node = inst
        .engine
        .topology
        .node_mut(&node_id)
        .ok_or_else(|| WireError::NotFound(format!("node '{node_id}' not found")))?;
    if let Some(n) = req.name {
        node.name = n;
    }
    if let Some(p) = req.position {
        node.position = Some(p);
    }
    if let Some(ifaces) = req.interfaces {
        node.interfaces = ifaces;
    }
    if let Some(svcs) = req.services {
        node.services = svcs;
    }
    inst.engine.topology.normalize();
    inst.engine
        .switch_state
        .detect_and_block_loops(&inst.engine.topology);
    let updated = inst.engine.topology.node(&node_id).cloned().unwrap();
    state.emit(
        &id,
        "node_updated",
        serde_json::to_value(&updated).unwrap_or_default(),
    );
    Ok(Json(serde_json::to_value(updated).unwrap_or_default()))
}

async fn delete_node(
    State(state): State<Arc<AppState>>,
    Path((id, node_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let prev_len = inst.engine.topology.nodes.len();
    inst.engine.topology.nodes.retain(|n| n.id != node_id);
    if inst.engine.topology.nodes.len() == prev_len {
        return Err(WireError::NotFound(format!("node '{node_id}' not found")).into());
    }
    inst.engine
        .topology
        .links
        .retain(|l| l.source.node != node_id && l.target.node != node_id);
    inst.engine.topology.routes.retain(|r| r.node != node_id);
    inst.engine
        .switch_state
        .detect_and_block_loops(&inst.engine.topology);
    state.emit(
        &id,
        "node_removed",
        serde_json::json!({ "node_id": node_id }),
    );
    Ok(Json(
        serde_json::json!({ "deleted": true, "node_id": node_id }),
    ))
}

#[derive(Deserialize)]
struct ExecReq {
    command: String,
}

async fn exec_node_command(
    State(state): State<Arc<AppState>>,
    Path((id, node_id)): Path<(String, String)>,
    Json(req): Json<ExecReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let res = {
        let mut mgr = state.manager.lock().unwrap();
        let inst = mgr.get_mut(&id)?;
        execute_console_command(&mut inst.engine, &node_id, &req.command)?
    };
    state.emit(
        &id,
        "node_exec",
        serde_json::json!({ "node_id": node_id, "exit_code": res.exit_code }),
    );
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn add_route(
    State(state): State<Arc<AppState>>,
    Path((id, node_id)): Path<(String, String)>,
    Json(route): Json<RouteEntry>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let node = inst
        .engine
        .topology
        .node_mut(&node_id)
        .ok_or_else(|| WireError::NotFound(format!("node '{node_id}' not found")))?;
    node.routes.push(route.clone());
    drop(mgr);
    state.emit(
        &id,
        "topology_updated",
        serde_json::json!({ "node_id": node_id }),
    );
    Ok(Json(serde_json::to_value(route).unwrap_or_default()))
}

async fn delete_route(
    State(state): State<Arc<AppState>>,
    Path((id, node_id, route_idx)): Path<(String, String, usize)>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let node_route_len = {
        let node = inst
            .engine
            .topology
            .node(&node_id)
            .ok_or_else(|| WireError::NotFound(format!("node '{node_id}' not found")))?;
        node.routes.len()
    };
    if route_idx < node_route_len {
        inst.engine
            .topology
            .node_mut(&node_id)
            .unwrap()
            .routes
            .remove(route_idx);
    } else {
        let g_target_idx = route_idx - node_route_len;
        let matching_pos = inst
            .engine
            .topology
            .routes
            .iter()
            .enumerate()
            .filter(|(_, r)| r.node == node_id)
            .nth(g_target_idx)
            .map(|(idx, _)| idx)
            .ok_or_else(|| WireError::NotFound(format!("route index {route_idx} out of range")))?;
        inst.engine.topology.routes.remove(matching_pos);
    }
    drop(mgr);
    state.emit(
        &id,
        "topology_updated",
        serde_json::json!({ "node_id": node_id }),
    );
    Ok(Json(serde_json::json!({ "deleted": true })))
}

async fn add_firewall_rule(
    State(state): State<Arc<AppState>>,
    Path((id, node_id)): Path<(String, String)>,
    Json(rule): Json<FirewallRule>,
) -> ApiResult<Json<serde_json::Value>> {
    for (label, spec) in [("src_port", rule.src_port), ("dst_port", rule.dst_port)] {
        if let Some(PortSpec::Range { start, end }) = spec {
            if start > end {
                return Err(WireError::InvalidInput(format!(
                    "firewall rule '{}' has inverted {label} range {start}..={end}",
                    rule.id
                ))
                .into());
            }
        }
    }
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let node = inst
        .engine
        .topology
        .node_mut(&node_id)
        .ok_or_else(|| WireError::NotFound(format!("node '{node_id}' not found")))?;
    if node.firewall_rules.iter().any(|r| r.id == rule.id) {
        return Err(WireError::Conflict(format!(
            "firewall rule '{}' already exists on node '{node_id}'",
            rule.id
        ))
        .into());
    }
    node.firewall_rules.push(rule.clone());
    drop(mgr);
    state.emit(
        &id,
        "topology_updated",
        serde_json::json!({ "node_id": node_id }),
    );
    Ok(Json(serde_json::to_value(rule).unwrap_or_default()))
}

async fn delete_firewall_rule(
    State(state): State<Arc<AppState>>,
    Path((id, node_id, rule_id)): Path<(String, String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let node = inst
        .engine
        .topology
        .node_mut(&node_id)
        .ok_or_else(|| WireError::NotFound(format!("node '{node_id}' not found")))?;
    let prev = node.firewall_rules.len();
    node.firewall_rules.retain(|r| r.id != rule_id);
    if node.firewall_rules.len() == prev {
        return Err(WireError::NotFound(format!("firewall rule '{rule_id}' not found")).into());
    }
    drop(mgr);
    state.emit(
        &id,
        "topology_updated",
        serde_json::json!({ "node_id": node_id }),
    );
    Ok(Json(
        serde_json::json!({ "deleted": true, "rule_id": rule_id }),
    ))
}

async fn list_links(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let mgr = state.manager.lock().unwrap();
    let inst = mgr.get(&id)?;
    Ok(Json(
        serde_json::json!({ "links": inst.engine.topology.links }),
    ))
}

#[derive(Deserialize)]
struct AddLinkRequest {
    id: String,
    source: LinkEndpoint,
    target: LinkEndpoint,
    #[serde(default)]
    bandwidth: Option<Bandwidth>,
    #[serde(default)]
    latency: Option<SimDuration>,
    #[serde(default)]
    jitter: Option<SimDuration>,
    #[serde(default)]
    packet_loss: Option<PacketLoss>,
    #[serde(default)]
    mtu: Option<u16>,
}

async fn add_link(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<AddLinkRequest>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    wire_core::validate_safe_identifier(&req.id, "link.id")?;
    if req.source == req.target {
        return Err(WireError::InvalidInput(format!(
            "link '{}' cannot connect endpoint '{}' to itself",
            req.id, req.source
        ))
        .into());
    }
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    if inst.engine.topology.link(&req.id).is_some() {
        return Err(WireError::Conflict(format!("link '{}' already exists", req.id)).into());
    }
    for (label, ep) in [("source", &req.source), ("target", &req.target)] {
        let node =
            inst.engine.topology.node(&ep.node).ok_or_else(|| {
                WireError::NotFound(format!("{label} node '{}' not found", ep.node))
            })?;
        if node.interface(&ep.interface).is_none() {
            return Err(WireError::NotFound(format!(
                "{label} interface '{}' not found on node '{}'",
                ep.interface, ep.node
            ))
            .into());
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
            ))
            .into());
        }
    }
    let mut link = Link::new(&req.id, req.source, req.target);
    if let Some(b) = req.bandwidth {
        link.bandwidth = b;
    }
    if let Some(l) = req.latency {
        link.latency = l;
    }
    if let Some(j) = req.jitter {
        link.jitter = j;
    }
    if let Some(p) = req.packet_loss {
        link.packet_loss = p;
    }
    if let Some(m) = req.mtu {
        link.mtu = m;
    }
    inst.engine.topology.links.push(link.clone());
    inst.engine
        .switch_state
        .detect_and_block_loops(&inst.engine.topology);
    state.emit(
        &id,
        "link_added",
        serde_json::to_value(&link).unwrap_or_default(),
    );
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(link).unwrap_or_default()),
    ))
}

#[derive(Deserialize)]
struct PatchLinkRequest {
    bandwidth: Option<Bandwidth>,
    latency: Option<SimDuration>,
    jitter: Option<SimDuration>,
    packet_loss: Option<PacketLoss>,
    packet_corruption: Option<PacketLoss>,
    packet_duplication: Option<PacketLoss>,
    packet_reordering: Option<PacketLoss>,
    mtu: Option<u16>,
    up: Option<bool>,
}

async fn patch_link(
    State(state): State<Arc<AppState>>,
    Path((id, link_id)): Path<(String, String)>,
    Json(req): Json<PatchLinkRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let updated = inst.engine.set_link_conditions(
        &link_id,
        req.bandwidth,
        req.latency,
        req.jitter,
        req.packet_loss,
        req.packet_corruption,
        req.packet_duplication,
        req.packet_reordering,
        req.mtu,
        req.up,
    )?;
    state.emit(
        &id,
        "link_updated",
        serde_json::to_value(&updated).unwrap_or_default(),
    );
    Ok(Json(serde_json::to_value(updated).unwrap_or_default()))
}

async fn delete_link(
    State(state): State<Arc<AppState>>,
    Path((id, link_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let prev = inst.engine.topology.links.len();
    inst.engine.topology.links.retain(|l| l.id != link_id);
    if inst.engine.topology.links.len() == prev {
        return Err(WireError::NotFound(format!("link '{link_id}' not found")).into());
    }
    inst.engine
        .switch_state
        .detect_and_block_loops(&inst.engine.topology);
    state.emit(
        &id,
        "link_removed",
        serde_json::json!({ "link_id": link_id }),
    );
    Ok(Json(
        serde_json::json!({ "deleted": true, "link_id": link_id }),
    ))
}

async fn trace_packet(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<PacketRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let res = inst.engine.send_packet(req)?;
    state.emit(
        &id,
        "packet_trace",
        serde_json::to_value(&res).unwrap_or_default(),
    );
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

#[derive(Deserialize)]
struct PingReq {
    source_node: String,
    target: String,
    #[serde(default = "def_count")]
    count: usize,
    #[serde(default = "def_size")]
    payload_bytes: usize,
}
fn def_count() -> usize {
    4
}
fn def_size() -> usize {
    64
}

async fn run_ping(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<PingReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let res = inst
        .engine
        .ping(&req.source_node, &req.target, req.count, req.payload_bytes)?;
    state.emit(
        &id,
        "ping_result",
        serde_json::to_value(&res).unwrap_or_default(),
    );
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

#[derive(Deserialize)]
struct HttpReq {
    source_node: String,
    target: String,
    #[serde(default = "def_http_port")]
    port: u16,
    #[serde(default = "def_path")]
    path: String,
}
fn def_http_port() -> u16 {
    80
}
fn def_path() -> String {
    "/".into()
}

async fn run_http(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<HttpReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let res = inst
        .engine
        .http_request(&req.source_node, &req.target, req.port, &req.path)?;
    state.emit(
        &id,
        "http_result",
        serde_json::to_value(&res).unwrap_or_default(),
    );
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

#[derive(Deserialize)]
struct DnsReq {
    source_node: String,
    #[serde(default)]
    dns_server: Option<String>,
    qname: String,
}

async fn run_dns(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<DnsReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let res = inst
        .engine
        .dns_lookup(&req.source_node, req.dns_server.as_deref(), &req.qname)?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn get_metrics(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let mgr = state.manager.lock().unwrap();
    let inst = mgr.get(&id)?;
    Ok(Json(
        serde_json::to_value(inst.engine.metrics()).unwrap_or_default(),
    ))
}

#[derive(Deserialize)]
struct EventsQuery {
    limit: Option<usize>,
}

async fn get_events(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<EventsQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let mgr = state.manager.lock().unwrap();
    let inst = mgr.get(&id)?;
    let limit = q.limit.unwrap_or(200).clamp(1, 2000);
    let len = inst.engine.event_log.len();
    let start = len.saturating_sub(limit);
    Ok(Json(serde_json::json!({
        "events": &inst.engine.event_log[start..],
        "total": len,
    })))
}

async fn stream_events_sse(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.events_tx.subscribe();
    let stream = async_stream_sse(id, rx);
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

fn async_stream_sse(
    lab_id: String,
    rx: tokio::sync::broadcast::Receiver<crate::state::LiveStreamEvent>,
) -> impl Stream<Item = Result<Event, Infallible>> {
    futures::stream::unfold(rx, move |mut rx| {
        let lab_id = lab_id.clone();
        async move {
            loop {
                match rx.recv().await {
                    Ok(ev) if ev.lab_id == lab_id => {
                        let data = serde_json::to_string(&ev).unwrap_or_default();
                        let sse = Event::default().event(ev.event_type).data(data);
                        return Some((Ok(sse), rx));
                    }
                    Ok(_) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        }
    })
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws(socket, state, id))
}

async fn handle_ws(mut socket: WebSocket, state: Arc<AppState>, lab_id: String) {
    let mut rx = state.events_tx.subscribe();
    // Send initial metrics snapshot immediately upon connect (drop MutexGuard before .await)
    let init_msg = state.manager.lock().ok().and_then(|mgr| {
        mgr.get(&lab_id).ok().map(|inst| {
            serde_json::json!({
                "event_type": "metrics_snapshot",
                "lab_id": lab_id,
                "payload": inst.engine.metrics(),
            })
            .to_string()
        })
    });
    if let Some(text) = init_msg {
        let _ = socket.send(Message::Text(text)).await;
    }

    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            ev = rx.recv() => {
                match ev {
                    Ok(e) if e.lab_id == lab_id => {
                        if let Ok(text) = serde_json::to_string(&e) {
                            if socket.send(Message::Text(text)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => break,
                }
            }
            _ = ticker.tick() => {
                let maybe_metrics = state.manager.lock().ok().and_then(|mgr| {
                    mgr.get(&lab_id).ok().map(|inst| inst.engine.metrics())
                });
                if let Some(m) = maybe_metrics {
                    let msg = serde_json::json!({
                        "event_type": "metrics_snapshot",
                        "lab_id": lab_id,
                        "payload": m,
                    });
                    if socket.send(Message::Text(msg.to_string())).await.is_err() {
                        break;
                    }
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(p))) => {
                        let _ = socket.send(Message::Pong(p)).await;
                    }
                    _ => {}
                }
            }
        }
    }
}

#[derive(Deserialize, Default)]
struct CaptureStartReq {
    #[serde(default)]
    nodes: Vec<String>,
}

async fn start_capture(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<CaptureStartReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    inst.engine.capture.start(req.nodes.clone());
    Ok(Json(
        serde_json::json!({ "capturing": true, "nodes": req.nodes }),
    ))
}

async fn stop_capture(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    inst.engine.capture.stop();
    Ok(Json(serde_json::json!({ "capturing": false })))
}

#[derive(Deserialize)]
struct PacketQuery {
    filter: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

async fn query_packets(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<PacketQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let mgr = state.manager.lock().unwrap();
    let inst = mgr.get(&id)?;
    let res = inst.engine.capture.query(
        q.filter.as_deref(),
        q.offset.unwrap_or(0),
        q.limit.unwrap_or(100),
    )?;
    Ok(Json(serde_json::to_value(res).unwrap_or_default()))
}

async fn packet_stats(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let mgr = state.manager.lock().unwrap();
    let inst = mgr.get(&id)?;
    let stats = inst.engine.capture.stats();
    let mut val = serde_json::to_value(&stats).unwrap_or_default();
    let plugin_notes: Vec<serde_json::Value> = {
        let reg = state.plugins.lock().unwrap();
        inst.engine
            .capture
            .all_packets()
            .iter()
            .flat_map(|p| {
                reg.run_packet_analyzers(p)
                    .into_iter()
                    .map(move |(pid, note)| {
                        serde_json::json!({
                            "packet_id": p.id,
                            "plugin_id": pid,
                            "note": note,
                        })
                    })
            })
            .take(200)
            .collect()
    };
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "plugin_annotations".into(),
            serde_json::Value::Array(plugin_notes),
        );
    }
    Ok(Json(val))
}

async fn import_packets(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    let limits = InputLimits::default();
    if body.len() < 4 {
        return Err(WireError::ParseError(
            "uploaded capture file is too short to be PCAP or PCAPNG".into(),
        )
        .into());
    }
    let magic = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    let (format, parsed) = if magic == 0x0a0d_0d0a {
        ("pcapng", read_pcapng(&body, &limits)?)
    } else {
        ("pcap", read_pcap(&body, &limits)?)
    };
    let imported = {
        let mut mgr = state.manager.lock().unwrap();
        let inst = mgr.get_mut(&id)?;
        inst.engine.capture.import_packets(parsed)
    };
    state.emit(
        &id,
        "mcp_mutation",
        serde_json::json!({ "lab_id": id, "imported_packets": imported, "format": format }),
    );
    Ok(Json(serde_json::json!({
        "imported": imported,
        "format": format,
    })))
}

async fn export_packets(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<FormatQuery>,
) -> ApiResult<Response> {
    let mgr = state.manager.lock().unwrap();
    let inst = mgr.get(&id)?;
    let packets = inst.engine.capture.all_packets();
    match q.format.as_deref().unwrap_or("pcap") {
        "pcap" => Ok((
            [(header::CONTENT_TYPE, "application/vnd.tcpdump.pcap")],
            write_pcap(&packets),
        )
            .into_response()),
        "pcapng" => Ok((
            [(header::CONTENT_TYPE, "application/x-pcapng")],
            write_pcapng(&packets),
        )
            .into_response()),
        "csv" => Ok((
            [(header::CONTENT_TYPE, "text/csv; charset=utf-8")],
            export_csv(&packets),
        )
            .into_response()),
        "json" => Ok((
            [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
            export_json(&packets)?,
        )
            .into_response()),
        other => {
            Err(WireError::InvalidInput(format!("unsupported export format '{other}'")).into())
        }
    }
}

async fn run_lab_benchmark(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(cfg): Json<BenchmarkConfig>,
) -> ApiResult<Json<serde_json::Value>> {
    let report = {
        let mut mgr = state.manager.lock().unwrap();
        let inst = mgr.get_mut(&id)?;
        run_benchmark(&mut inst.engine, &cfg)?
    };
    state
        .last_benchmarks
        .lock()
        .unwrap()
        .entry(id.clone())
        .or_default()
        .push(report.clone());
    state.emit(
        &id,
        "benchmark_complete",
        serde_json::to_value(&report).unwrap_or_default(),
    );
    Ok(Json(serde_json::to_value(report).unwrap_or_default()))
}

async fn list_lab_benchmarks(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Json<serde_json::Value> {
    let runs = state
        .last_benchmarks
        .lock()
        .unwrap()
        .get(&id)
        .cloned()
        .unwrap_or_default();
    let comparison = if runs.len() >= 2 {
        Some(compare_benchmarks(
            &runs[runs.len() - 2],
            &runs[runs.len() - 1],
        ))
    } else {
        None
    };
    Json(serde_json::json!({
        "runs": runs,
        "latest_comparison": comparison,
    }))
}

#[derive(Deserialize)]
struct VpnEvalReq {
    configs: Vec<VpnProxyEvalConfig>,
}

async fn evaluate_vpn(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<VpnEvalReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let cmp = compare_vpn_configs(&mut inst.engine, &req.configs)?;
    Ok(Json(serde_json::to_value(cmp).unwrap_or_default()))
}

#[derive(Deserialize)]
struct ChaosReq {
    #[serde(default)]
    yaml: Option<String>,
    #[serde(default)]
    scenario: Option<ChaosScenario>,
}

async fn run_chaos(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<ChaosReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let scenario = if let Some(y) = req.yaml {
        ChaosRunner::parse_yaml(&y)?
    } else if let Some(s) = req.scenario {
        s
    } else {
        return Err(WireError::InvalidInput("provide either 'yaml' or 'scenario'".into()).into());
    };
    let report = {
        let mut mgr = state.manager.lock().unwrap();
        let inst = mgr.get_mut(&id)?;
        ChaosRunner::run(&mut inst.engine, &scenario, None)?
    };
    state
        .last_chaos
        .lock()
        .unwrap()
        .insert(id.clone(), report.clone());
    state.emit(
        &id,
        "chaos_complete",
        serde_json::to_value(&report).unwrap_or_default(),
    );
    Ok(Json(serde_json::to_value(report).unwrap_or_default()))
}

#[derive(Deserialize, Default)]
struct DiagnoseReq {
    #[serde(default)]
    source_node: Option<String>,
    #[serde(default)]
    destination: Option<String>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    dst_port: Option<u16>,
}

async fn diagnose_lab(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<DiagnoseReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let audit = NetworkDoctor::audit_lab(&mut inst.engine);
    let connectivity = match (req.source_node.as_deref(), req.destination.as_deref()) {
        (Some(src), Some(dst)) => Some(NetworkDoctor::diagnose_connectivity(
            &mut inst.engine,
            src,
            dst,
            req.protocol.as_deref().unwrap_or("icmp"),
            req.dst_port,
        )?),
        _ => None,
    };
    let plugin_findings = {
        let reg = state.plugins.lock().unwrap();
        reg.run_topology_diagnostics(&inst.engine.topology)
    };
    Ok(Json(serde_json::json!({
        "audit": audit,
        "connectivity": connectivity,
        "plugin_findings": plugin_findings,
    })))
}

#[derive(Deserialize)]
struct CreateSnapReq {
    #[serde(default = "def_snap_label")]
    label: String,
    #[serde(default = "def_snap_kind")]
    kind: SnapshotKind,
}
fn def_snap_label() -> String {
    "manual-snapshot".into()
}
fn def_snap_kind() -> SnapshotKind {
    SnapshotKind::SimulationRuntime
}

async fn list_snapshots(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Json<serde_json::Value> {
    let snaps = state.snapshots.lock().unwrap().list(&id);
    Json(serde_json::json!({ "snapshots": snaps }))
}

async fn create_snapshot(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<CreateSnapReq>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let mgr = state.manager.lock().unwrap();
    let inst = mgr.get(&id)?;
    let meta = state
        .snapshots
        .lock()
        .unwrap()
        .create(&id, req.label, req.kind, &inst.engine)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(meta).unwrap_or_default()),
    ))
}

async fn restore_snapshot(
    State(state): State<Arc<AppState>>,
    Path((id, snap_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let meta = state
        .snapshots
        .lock()
        .unwrap()
        .restore_for_lab(&id, &snap_id, &mut inst.engine)?;
    state.emit(
        &id,
        "snapshot_restored",
        serde_json::to_value(&meta).unwrap_or_default(),
    );
    Ok(Json(serde_json::to_value(meta).unwrap_or_default()))
}

#[derive(Deserialize)]
struct DiffQuery {
    before: String,
    after: String,
}

async fn diff_lab_snapshots(
    State(state): State<Arc<AppState>>,
    Query(q): Query<DiffQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let diff = state.snapshots.lock().unwrap().diff(&q.before, &q.after)?;
    Ok(Json(serde_json::to_value(diff).unwrap_or_default()))
}

async fn export_report(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<FormatQuery>,
) -> ApiResult<Response> {
    let fmt = match q.format.as_deref().unwrap_or("markdown") {
        "markdown" | "md" => ReportFormat::Markdown,
        "json" => ReportFormat::Json,
        "html" => ReportFormat::Html,
        other => {
            return Err(WireError::InvalidInput(format!("unknown report format '{other}'")).into())
        }
    };
    let last_bench = state
        .last_benchmarks
        .lock()
        .unwrap()
        .get(&id)
        .and_then(|v| v.last().cloned());
    let last_ch = state.last_chaos.lock().unwrap().get(&id).cloned();
    let body = {
        let mut mgr = state.manager.lock().unwrap();
        let inst = mgr.get_mut(&id)?;
        export_lab_report(&mut inst.engine, fmt, last_bench.as_ref(), last_ch.as_ref())?
    };
    let ctype = match fmt {
        ReportFormat::Markdown => "text/markdown; charset=utf-8",
        ReportFormat::Json => "application/json; charset=utf-8",
        ReportFormat::Html => "text/html; charset=utf-8",
    };
    Ok(([(header::CONTENT_TYPE, ctype)], body).into_response())
}

/// Global WebSocket endpoint broadcasting lab lifecycle, UI focus commands,
/// live packet traces, and connected MCP AI agent activity to the open Desktop/Web UI.
async fn global_ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_global_ws(socket, state))
}

async fn handle_global_ws(mut socket: WebSocket, state: Arc<AppState>) {
    let mut rx = state.events_tx.subscribe();
    let init_payload = {
        let sessions: Vec<McpSessionInfo> = state
            .mcp_sessions
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        let activity: Vec<McpActivityEntry> = state
            .mcp_activity
            .lock()
            .map(|q| q.iter().rev().take(30).cloned().collect())
            .unwrap_or_default();
        serde_json::json!({
            "event_type": "mcp_status_snapshot",
            "lab_id": "*",
            "payload": {
                "active_sessions": sessions,
                "recent_activity": activity,
            }
        })
        .to_string()
    };
    let _ = socket.send(Message::Text(init_payload)).await;

    loop {
        tokio::select! {
            ev = rx.recv() => {
                match ev {
                    Ok(e) => {
                        if let Ok(text) = serde_json::to_string(&e) {
                            if socket.send(Message::Text(text)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}

/// Returns live MCP Streamable HTTP status, active connected agent sessions, and recent agent activity.
async fn get_mcp_status(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let mut sessions: Vec<McpSessionInfo> = state
        .mcp_sessions
        .lock()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();
    sessions.sort_by_key(|a| std::cmp::Reverse(a.last_seen_at));
    let activity: Vec<McpActivityEntry> = state
        .mcp_activity
        .lock()
        .map(|q| q.iter().rev().take(50).cloned().collect())
        .unwrap_or_default();
    Json(serde_json::json!({
        "endpoint": "/mcp",
        "versioned_endpoint": "/api/v1/mcp",
        "bind_addr": state.bind_addr,
        "auth_required": state.auth_token.is_some(),
        "protocol_versions": ["2025-03-26", "2024-11-05"],
        "tool_count": wire_mcp::tool_definitions().len(),
        "active_sessions": sessions,
        "recent_activity": activity,
    }))
}

/// Live Streamable HTTP MCP 2025-03-26 JSON-RPC 2.0 endpoint sharing live AppState with Web & Desktop UI.
async fn handle_http_mcp(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let started = std::time::Instant::now();
    let default_scopes = wire_mcp::McpConfig::default().allowed_scopes;

    let parsed_req = serde_json::from_str::<serde_json::Value>(&body).ok();
    let method = parsed_req
        .as_ref()
        .and_then(|v| v.get("method"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let tool_name = if method == "tools/call" {
        parsed_req
            .as_ref()
            .and_then(|v| v.pointer("/params/name"))
            .and_then(|v| v.as_str())
            .map(String::from)
    } else {
        None
    };
    let args_lab_id = parsed_req
        .as_ref()
        .and_then(|v| v.pointer("/params/arguments/lab_id"))
        .and_then(|v| v.as_str())
        .map(String::from);

    let incoming_sid = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let session_id = incoming_sid.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    // Register or update connected MCP agent session
    let mut client_name = "mcp-agent".to_string();
    {
        let now = chrono::Utc::now();
        if let Ok(mut map) = state.mcp_sessions.lock() {
            let entry = map
                .entry(session_id.clone())
                .or_insert_with(|| McpSessionInfo {
                    session_id: session_id.clone(),
                    client_name: "mcp-http-client".to_string(),
                    client_version: "unknown".to_string(),
                    protocol_version: "2025-03-26".to_string(),
                    connected_at: now,
                    last_seen_at: now,
                    tool_calls: 0,
                    last_tool: None,
                });
            entry.last_seen_at = now;
            if method == "initialize" {
                if let Some(n) = parsed_req
                    .as_ref()
                    .and_then(|v| v.pointer("/params/clientInfo/name"))
                    .and_then(|v| v.as_str())
                {
                    entry.client_name = n.to_string();
                }
                if let Some(ver) = parsed_req
                    .as_ref()
                    .and_then(|v| v.pointer("/params/clientInfo/version"))
                    .and_then(|v| v.as_str())
                {
                    entry.client_version = ver.to_string();
                }
                if let Some(pv) = parsed_req
                    .as_ref()
                    .and_then(|v| v.pointer("/params/protocolVersion"))
                    .and_then(|v| v.as_str())
                {
                    entry.protocol_version = pv.to_string();
                }
            }
            if let Some(ref tn) = tool_name {
                entry.tool_calls += 1;
                entry.last_tool = Some(tn.clone());
            }
            client_name = entry.client_name.clone();
        }
    }

    let response = {
        let mut mgr = state.manager.lock().unwrap();
        let mut snaps = state.snapshots.lock().unwrap();
        let mut audit = state.audit.lock().unwrap();
        let mut ctx = wire_mcp::McpContext {
            manager: &mut mgr,
            snapshots: &mut snaps,
            audit: &mut audit,
            allowed_scopes: &default_scopes,
            templates_dir: state.templates_dir.as_deref(),
            actor_name: &client_name,
        };
        ctx.handle_json_rpc(&body)
    };

    let duration_ms = started.elapsed().as_millis() as u64;
    let is_tool_err = response
        .as_ref()
        .and_then(|v| v.pointer("/result/isError"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || response.as_ref().and_then(|v| v.get("error")).is_some();

    let structured = response
        .as_ref()
        .and_then(|v| v.pointer("/result/structuredContent"))
        .cloned();

    // Extract lab_id either from arguments or newly created lab result
    let effective_lab_id = args_lab_id.or_else(|| {
        structured
            .as_ref()
            .and_then(|s| s.get("id").or_else(|| s.get("lab_id")))
            .and_then(|v| v.as_str())
            .map(String::from)
    });

    // Emit live UI synchronization events over WebSocket!
    if method == "initialize" {
        if let Ok(map) = state.mcp_sessions.lock() {
            if let Some(sess) = map.get(&session_id) {
                state.emit(
                    "*",
                    "mcp_session_connected",
                    serde_json::to_value(sess).unwrap_or_default(),
                );
            }
        }
    }

    if let Some(ref tn) = tool_name {
        if !is_tool_err {
            match tn.as_str() {
                "create_lab" | "launch_template" => {
                    if let Some(ref lid) = effective_lab_id {
                        state.emit(
                            "*",
                            "lab_created",
                            serde_json::json!({
                                "lab_id": lid,
                                "client": client_name,
                                "tool": tn,
                            }),
                        );
                        state.emit(
                            lid,
                            "mcp_mutation",
                            serde_json::json!({ "lab_id": lid, "tool": tn }),
                        );
                    }
                }
                "focus_lab" => {
                    if let Some(ref lid) = effective_lab_id {
                        state.emit(
                            "*",
                            "ui_focus_lab",
                            serde_json::json!({ "lab_id": lid, "client": client_name }),
                        );
                    }
                }
                "focus_node" => {
                    if let Some(ref s) = structured {
                        state.emit(
                            "*",
                            "ui_focus_node",
                            serde_json::json!({
                                "lab_id": s.get("lab_id"),
                                "node_id": s.get("node_id"),
                                "panel": s.get("panel"),
                                "client": client_name,
                            }),
                        );
                    }
                }
                "trace_packet" => {
                    if let (Some(ref lid), Some(ref s)) = (&effective_lab_id, &structured) {
                        state.emit(lid, "packet_traced", s.clone());
                        state.emit(
                            lid,
                            "mcp_mutation",
                            serde_json::json!({ "lab_id": lid, "tool": tn }),
                        );
                    }
                }
                _ => {
                    if let Some(ref lid) = effective_lab_id {
                        state.emit(
                            lid,
                            "mcp_mutation",
                            serde_json::json!({ "lab_id": lid, "tool": tn, "client": client_name }),
                        );
                    }
                }
            }
        }

        state.record_mcp_activity(McpActivityEntry {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: chrono::Utc::now(),
            session_id: session_id.clone(),
            client_name: client_name.clone(),
            method: method.clone(),
            tool_name: Some(tn.clone()),
            lab_id: effective_lab_id.clone(),
            ok: !is_tool_err,
            duration_ms,
            summary: format!(
                "{}({}) -> {}",
                tn,
                effective_lab_id.as_deref().unwrap_or("global"),
                if is_tool_err { "error" } else { "ok" }
            ),
        });
    }

    let mut resp = match response {
        Some(val) => (StatusCode::OK, Json(val)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    };

    if let Ok(hv) = HeaderValue::from_str(&session_id) {
        resp.headers_mut()
            .insert(HeaderName::from_static("mcp-session-id"), hv);
    }
    resp.headers_mut().insert(
        HeaderName::from_static("mcp-protocol-version"),
        HeaderValue::from_static("2025-03-26"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

/// Streamable HTTP MCP SSE endpoint (`GET /mcp`) delivering live JSON-RPC notifications
/// (`notifications/message` & `notifications/resources/updated`) to connected agents.
async fn handle_mcp_sse(
    State(state): State<Arc<AppState>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.events_tx.subscribe();
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let notification = serde_json::json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/message",
                        "params": {
                            "level": "info",
                            "logger": "nero-wire",
                            "data": ev,
                        }
                    });
                    let sse = Event::default()
                        .event("message")
                        .data(notification.to_string());
                    return Some((Ok(sse), rx));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

/// Clean MCP session teardown (`DELETE /mcp`) removing the session from the active registry.
async fn handle_mcp_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Some(sid) = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
    {
        let removed = state
            .mcp_sessions
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&sid));
        if let Some(sess) = removed {
            state.emit(
                "*",
                "mcp_session_disconnected",
                serde_json::to_value(&sess).unwrap_or_default(),
            );
        }
    }
    StatusCode::NO_CONTENT
}

#[allow(dead_code)]
fn _keep_cidr(_: CidrAddr) {}

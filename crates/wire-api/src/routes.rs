//! Axum HTTP v1, WebSocket, and Server-Sent Events route handlers.

use crate::openapi::openapi_spec;
use crate::state::{ApiConfig, AppState};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, Request, StatusCode};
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
    benchmark::run_benchmark, export_lab_report, BenchmarkConfig, ChaosRunner, ChaosScenario,
    NetworkDoctor, ReportFormat,
};
use wire_core::{
    Bandwidth, CidrAddr, PacketLoss, RuntimeMode, SimDuration, WireError, ENGINE_VERSION,
};
use wire_packet::{export_csv, export_json, write_pcap, write_pcapng};
use wire_runtime::{compare_vpn_configs, VpnProxyEvalConfig};
use wire_simulator::{execute_console_command, PacketRequest};
use wire_storage::SnapshotKind;
use wire_topology::{
    CanvasPos, FirewallRule, Interface, Link, LinkEndpoint, Node, NodeType, PolicyAnalyzer,
    RouteEntry, ServiceSpec, Topology, TopologyValidator,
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
        .route("/labs/:id/benchmark", post(run_lab_benchmark))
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
        .route("/mcp", post(handle_http_mcp))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_and_rate_limit,
        ));

    let mcp_root =
        Router::new()
            .route("/mcp", post(handle_http_mcp))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                auth_and_rate_limit,
            ));

    let mut root = Router::new()
        .nest("/api/v1", api)
        .merge(mcp_root)
        .layer(RequestBodyLimitLayer::new(16 * 1024 * 1024))
        .layer(CorsLayer::permissive())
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
            let expected_hdr = format!("Bearer {expected}");
            if auth_hdr != expected_hdr {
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
    Json(serde_json::json!({
        "status": "ok",
        "engine": "nero-wire",
        "version": ENGINE_VERSION,
        "started_at": state.started_at,
        "active_labs": mgr.list_labs().len(),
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
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let res = execute_console_command(&mut inst.engine, &node_id, &req.command)?;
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
    let node = inst
        .engine
        .topology
        .node_mut(&node_id)
        .ok_or_else(|| WireError::NotFound(format!("node '{node_id}' not found")))?;
    if route_idx >= node.routes.len() {
        return Err(WireError::NotFound(format!("route index {route_idx} out of range")).into());
    }
    node.routes.remove(route_idx);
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
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    let node = inst
        .engine
        .topology
        .node_mut(&node_id)
        .ok_or_else(|| WireError::NotFound(format!("node '{node_id}' not found")))?;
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
    let mut mgr = state.manager.lock().unwrap();
    let inst = mgr.get_mut(&id)?;
    if inst.engine.topology.link(&req.id).is_some() {
        return Err(WireError::Conflict(format!("link '{}' already exists", req.id)).into());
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
    Ok(Json(
        serde_json::to_value(inst.engine.capture.stats()).unwrap_or_default(),
    ))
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
    Ok(Json(serde_json::json!({
        "audit": audit,
        "connectivity": connectivity,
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
        .restore_into(&snap_id, &mut inst.engine)?;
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

/// Live Streamable HTTP MCP JSON-RPC 2.0 endpoint sharing state with REST API and Web UI.
async fn handle_http_mcp(State(state): State<Arc<AppState>>, body: String) -> impl IntoResponse {
    let default_scopes = wire_mcp::McpConfig::default().allowed_scopes;
    let maybe_lab_id = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| {
            v.get("params")
                .and_then(|p| p.get("arguments"))
                .and_then(|a| a.get("lab_id"))
                .and_then(|s| s.as_str())
                .map(String::from)
        });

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
            actor_name: "mcp-http-client",
        };
        ctx.handle_json_rpc(&body)
    };

    if let Some(lid) = maybe_lab_id {
        state.emit(&lid, "mcp_mutation", serde_json::json!({ "lab_id": lid }));
    }

    match response {
        Some(val) => (StatusCode::OK, Json(val)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

#[allow(dead_code)]
fn _keep_cidr(_: CidrAddr) {}

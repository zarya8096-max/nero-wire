#![recursion_limit = "256"]

//! Nero Wire REST API v1 + WebSocket, SSE & Streamable HTTP MCP 2025-03-26 server.

pub mod openapi;
pub mod routes;
pub mod state;

pub use openapi::openapi_spec;
pub use routes::build_router;
pub use state::{ApiConfig, AppState, LiveStreamEvent, McpActivityEntry, McpSessionInfo};

use std::net::SocketAddr;
use std::sync::Arc;
use wire_core::{WireError, WireResult, ENGINE_VERSION};

/// Starts the Nero Wire HTTP/WebSocket/MCP API server.
/// Enforces loopback-only default binding unless an explicit bearer token is configured.
/// Also writes a non-secret local discovery file (`~/.nerowire/server.json`) so local AI agents
/// invoking `nerowire mcp serve` automatically attach to this running app.
pub async fn serve(config: ApiConfig, state: Arc<AppState>) -> WireResult<()> {
    let addr: SocketAddr = config.bind_addr.parse().map_err(|e| {
        WireError::InvalidInput(format!("invalid bind address '{}': {e}", config.bind_addr))
    })?;

    if !addr.ip().is_loopback() && config.auth_token.is_none() {
        return Err(WireError::SecurityViolation(
            "refusing to bind REST API to a non-loopback address without an explicit auth_token"
                .into(),
        ));
    }

    let router = build_router(state.clone(), &config);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;

    // Write local runtime discovery metadata (never writes secrets)
    let disc_host = if bound.ip().is_unspecified() {
        "127.0.0.1".to_string()
    } else {
        bound.ip().to_string()
    };
    let base_url = format!("http://{disc_host}:{}", bound.port());
    if let Some(disc_path) = wire_mcp::discovery_file_path() {
        if let Some(parent) = disc_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let disc = wire_mcp::ServerDiscovery {
            url: base_url.clone(),
            mcp_url: format!("{base_url}/mcp"),
            pid: std::process::id(),
            auth_required: config.auth_token.is_some(),
            version: ENGINE_VERSION.to_string(),
            started_at: state.started_at.to_rfc3339(),
        };
        if let Ok(raw) = serde_json::to_string_pretty(&disc) {
            let _ = std::fs::write(&disc_path, raw);
        }
    }

    tracing::info!(%bound, mcp_url = %format!("{base_url}/mcp"), "Nero Wire API & Streamable HTTP MCP listening");
    axum::serve(listener, router).await?;
    Ok(())
}

/// Serves the API & Streamable HTTP MCP router on a pre-bound `TcpListener` with graceful shutdown
/// (useful for embedded desktop hosts and integration tests).
pub async fn serve_on_listener(
    listener: tokio::net::TcpListener,
    config: ApiConfig,
    state: Arc<AppState>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> WireResult<()> {
    let router = build_router(state, &config);
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            let _ = shutdown.await;
        })
        .await?;
    Ok(())
}

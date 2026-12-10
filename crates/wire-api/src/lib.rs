#![recursion_limit = "256"]

//! Nero Wire REST API v1 + WebSocket & SSE streaming server.

pub mod openapi;
pub mod routes;
pub mod state;

pub use openapi::openapi_spec;
pub use routes::build_router;
pub use state::{ApiConfig, AppState, LiveStreamEvent};

use std::net::SocketAddr;
use std::sync::Arc;
use wire_core::{WireError, WireResult};

/// Starts the Nero Wire HTTP/WebSocket API server.
/// Enforces loopback-only default binding unless an explicit bearer token is configured.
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

    let router = build_router(state, &config);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "Nero Wire API listening");
    axum::serve(listener, router).await?;
    Ok(())
}

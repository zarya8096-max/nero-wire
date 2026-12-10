//! Nero Wire **Model Context Protocol (MCP)** Server (`wire-mcp`).
//!
//! Exposes 27 strongly-typed network engineering tools over JSON-RPC 2.0 (`stdio` transport),
//! enforcing permission scopes, audit logging, resource bounds, secret redaction,
//! and explicit untrusted-data framing for logs, packets, and simulated console output.

pub mod server;
pub mod tools;

pub use server::{McpConfig, McpServer};
pub use tools::tool_definitions;

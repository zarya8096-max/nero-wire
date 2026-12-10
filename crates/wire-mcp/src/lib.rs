//! Nero Wire **Model Context Protocol (MCP)** Server & Live App Bridge (`wire-mcp`).
//!
//! Full MCP 2025-03-26 / 2024-11-05 JSON-RPC 2.0 implementation featuring:
//! - 44 annotated network engineering & live-app control tools including atomic `batch_operations`
//! - Live MCP Resources (`nerowire://capabilities`, `nerowire://labs/{id}/...`)
//! - Reusable MCP Engineering Prompts (`prompts/list`, `prompts/get`)
//! - Transparent `stdio`-to-Streamable-HTTP bridge (`McpBridge`) connecting AI coding agents
//!   directly to a running local Desktop/Web app OR a remote Linux server (HTTP/HTTPS + Bearer auth)
//! - Auto-discovery of local running apps, `probe_mcp_endpoint` diagnostics, and client config generators.

pub mod bridge;
pub mod prompts;
pub mod resources;
pub mod server;
pub mod tools;

pub use bridge::{
    base_url_from_mcp, discover_local_server, discovery_file_path, normalize_mcp_url,
    probe_mcp_endpoint, render_client_config, ClientConfigSnippet, DoctorCheckStep, McpBridge,
    McpDoctorReport, ServerDiscovery,
};
pub use prompts::{get_prompt, list_prompts};
pub use resources::{list_resource_templates, list_resources, read_resource};
pub use server::{McpConfig, McpContext, McpServer};
pub use tools::{tool_definitions, ToolAnnotations, ToolSpec};

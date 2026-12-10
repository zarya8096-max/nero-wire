//! Nero Wire **Model Context Protocol (MCP)** Server (`wire-mcp`).
//!
//! Full MCP 2024-11-05 / 2025-03-26 JSON-RPC 2.0 implementation featuring:
//! - 39 annotated network engineering tools including atomic `batch_operations`
//! - Live MCP Resources (`nerowire://capabilities`, `nerowire://labs/{id}/...`)
//! - Reusable MCP Engineering Prompts (`prompts/list`, `prompts/get`)
//! - Auto-detected `stdio` framing (NDJSON & `Content-Length`) + embeddable HTTP dispatcher
//! - Permission scopes, append-only audit logging, secret redaction, and untrusted output framing.

pub mod prompts;
pub mod resources;
pub mod server;
pub mod tools;

pub use prompts::{get_prompt, list_prompts};
pub use resources::{list_resource_templates, list_resources, read_resource};
pub use server::{McpConfig, McpContext, McpServer};
pub use tools::{tool_definitions, ToolAnnotations, ToolSpec};

# MCP Integration Guide — Antigravity, Claude Code & Codex

**Nero Wire** includes a standards-compliant **Model Context Protocol (MCP)** JSON-RPC 2.0 server (`nerowire mcp serve`) exposing **27 network engineering tools** over `stdio`.

## Security Guarantees

- **Zero host command execution**: `run_node_command` executes exclusively inside the isolated lab simulation console (or isolated lab network namespace). It can never run host shell commands.
- **Permission Scopes**: Every tool is gated by `read`, `simulate`, `mutate`, `capture`, or `admin`. Default MCP sessions exclude `admin`.
- **Untrusted Data Provenance**: Outputs from `run_node_command` and `query_packets` carry explicit `trust_boundary: "untrusted_*"` metadata so prompts inside network payloads cannot escalate agent privileges.
- **Secret Redaction & Audit Trail**: All responses pass through `SecretRedactor`, and every tool call is logged to `.nerowire/mcp-audit.jsonl`.

---

## Connecting to Antigravity

Add Nero Wire to your Antigravity MCP configuration (`.gemini/antigravity/mcp_config.json` or workspace MCP settings):

```json
{
  "mcpServers": {
    "nero-wire": {
      "command": "/absolute/path/to/nerowire",
      "args": ["mcp", "serve", "--state-dir", "/tmp/nerowire-mcp"]
    }
  }
}
```

## Connecting to Claude Code

Register via the Claude Code CLI or `.mcp.json` in your project root:

```bash
claude mcp add nero-wire -- /absolute/path/to/nerowire mcp serve
```

Or in `.mcp.json`:

```json
{
  "mcpServers": {
    "nero-wire": {
      "command": "/absolute/path/to/nerowire",
      "args": ["mcp", "serve"]
    }
  }
}
```

## Connecting to Codex

Add to `~/.codex/config.toml`:

```toml
[mcp_servers.nero-wire]
command = "/absolute/path/to/nerowire"
args = ["mcp", "serve"]
```

---

## Available MCP Tools (27)

| Category | Tools |
|---|---|
| **Lab Lifecycle** | `create_lab`, `list_labs`, `get_lab_status`, `validate_topology`, `start_lab`, `stop_lab` |
| **Topology Editing** | `create_node`, `remove_node`, `connect_nodes`, `disconnect_nodes`, `configure_interface`, `configure_route`, `configure_firewall` |
| **Inspection & Console** | `inspect_node`, `inspect_link`, `run_node_command`, `get_network_metrics` |
| **Packet Capture** | `start_packet_capture`, `stop_packet_capture`, `query_packets` |
| **Impairments & Testing** | `set_link_conditions`, `run_benchmark`, `run_chaos_scenario`, `diagnose_connectivity` |
| **Snapshots & Reports** | `create_snapshot`, `restore_snapshot`, `export_report` |

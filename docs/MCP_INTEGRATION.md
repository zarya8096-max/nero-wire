# MCP Integration Guide — Antigravity, Claude Code & Codex

**Nero Wire** ships a full-featured **Model Context Protocol (MCP)** JSON-RPC 2.0 server supporting:
- **40 annotated tools** (including atomic `batch_operations` with automatic rollback on validation error)
- **Live MCP Resources** (`nerowire://capabilities`, `nerowire://templates`, `nerowire://labs`, `nerowire://labs/{id}/topology.yaml`, `metrics.json`, `events.json`, `report.md`)
- **5 Built-in Engineering Prompts** (`debug_connectivity_failure`, `design_resilient_topology`, `audit_firewall_policies`, `run_chaos_resilience_drill`, `compare_vpn_tunnels`)
- **Dual `stdio` framing** (auto-detects both NDJSON and LSP `Content-Length`)
- **Live Shared Streamable HTTP MCP** (`POST /mcp` on `nerowire server` — AI agents manipulate the exact same live labs visible in the Web UI in real time!)

---

## Transport Option A: Local `stdio` (Recommended for IDE / CLI Agents)

### Antigravity (`.gemini/antigravity/mcp_config.json`)
```json
{
  "mcpServers": {
    "nero-wire": {
      "command": "/usr/local/bin/nerowire",
      "args": ["mcp", "serve", "--templates-dir", "/usr/local/share/nerowire/templates"]
    }
  }
}
```

### Claude Code
```bash
claude mcp add nero-wire -- /usr/local/bin/nerowire mcp serve --templates-dir /usr/local/share/nerowire/templates
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.nero-wire]
command = "/usr/local/bin/nerowire"
args = ["mcp", "serve", "--templates-dir", "/usr/local/share/nerowire/templates"]
```

---

## Transport Option B: Shared Streamable HTTP MCP (Live Sync with Web UI & Linux Servers)

When running `nerowire server` (or `nerowire mcp serve --http 127.0.0.1:7879 --token <secret>`):
- Endpoint: `POST http://127.0.0.1:7878/mcp`
- Auth header (when `--token` is enabled): `Authorization: Bearer <secret>`
- Every mutation made by an AI agent (`create_node`, `batch_operations`, `set_link_conditions`, `trace_packet`) broadcasts over WebSocket to any open Nero Wire Web UI window in real time!

---

## Complete Tool Surface (40 Tools)

| Category | Tools |
|---|---|
| **Discovery & Templates** | `list_labs`, `get_lab_status`, `list_templates`, `launch_template`, `get_capabilities`, `export_topology_yaml` |
| **Atomic & Topology Mutations** | `create_lab`, `batch_operations` (atomic + auto-rollback), `create_node`, `remove_node`, `connect_nodes`, `disconnect_nodes`, `configure_interface`, `configure_route`, `configure_firewall` |
| **Execution & Stepping** | `start_lab`, `stop_lab`, `step_simulation`, `set_link_conditions` |
| **Inspection & Console** | `inspect_node`, `inspect_link`, `run_node_command` (isolated), `get_network_metrics` |
| **Live Protocol Probing** | `trace_packet`, `run_http_request`, `run_dns_lookup`, `evaluate_vpn_proxy` |
| **Packet Capture** | `start_packet_capture`, `stop_packet_capture`, `query_packets` |
| **Validation, Doctor, Chaos & Bench** | `validate_topology`, `analyze_policies`, `diagnose_connectivity`, `run_benchmark`, `run_chaos_scenario` |
| **Snapshots & Reports** | `create_snapshot`, `list_snapshots`, `diff_snapshots`, `restore_snapshot`, `export_report` |

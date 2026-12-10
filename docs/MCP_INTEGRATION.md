# Nero Wire — Connecting AI Agents via MCP (Local App & Remote Server)

Nero Wire implements **Model Context Protocol (MCP `2025-03-26` + `2024-11-05`)** specifically so AI coding agents (**Antigravity**, **Claude Code**, **OpenAI Codex**, **Cursor**, **Claude Desktop**) can connect directly to the **running Nero Wire app** installed on your own workstation **or** on your remote Linux server — with **live real-time sync** to the Web/Desktop GUI.

---

## How Agent → App Connection Works

There are **two ways** an AI agent connects to your running Nero Wire app:

1. **Direct Streamable HTTP (`/mcp`) — Recommended for Local App & Remote Linux Servers**
   - Every running `nerowire server` and Nero Wire Desktop app automatically exposes:
     - `POST /mcp` (JSON-RPC 2.0 + `Mcp-Session-Id` + `MCP-Protocol-Version: 2025-03-26` + `202 Accepted` on notifications)
     - `GET /mcp` (Server-Sent Events notification stream)
     - `DELETE /mcp` (clean session teardown)
   - Shares the **exact same live `AppState`** as the Web/Desktop UI and broadcasts over `/api/v1/ws`, so every lab, node, auto-layout, focus command, and packet trace executed by your AI agent updates live on your screen.
   - Zero local `nerowire` binary is needed on the agent's machine when connecting to a remote Linux server over HTTP/HTTPS!

2. **Stdio-to-App Bridge (`nerowire mcp connect` / `nerowire mcp serve`) — Works in 100% of MCP Clients**
   - For stdio-only clients (like **Claude Desktop**) or agents running on your laptop targeting a remote Linux server:
     - `nerowire mcp connect http://127.0.0.1:7878` (local app)
     - `nerowire mcp connect https://your-linux-server:7878 --token "$NEROWIRE_API_TOKEN"` (remote server over pure-Rust rustls HTTPS)
   - Even if you just run `nerowire mcp serve` with no flags, Nero Wire **automatically discovers** any running local Nero Wire app (`~/.nerowire/server.json` or `http://127.0.0.1:7878/api/v1/health`) and bridges straight into it so your agent and GUI never drift out of sync! Pass `--standalone` only when you explicitly want an offline isolated session.

---

## Step 1: Start Nero Wire on Your PC or Linux Server

### On your local workstation (Desktop App or Web Workbench)
```bash
nerowire server --bind 127.0.0.1:7878 --web-dir apps/web/dist --templates-dir templates
# Open http://127.0.0.1:7878 — click "MCP Connect" in the top bar for one-click agent configs!
```

### On a remote Linux server (with systemd & Bearer token auth)
```bash
# Installed via packaging/linux/install.sh or nerowire_*.deb:
sudo nano /etc/nerowire/server.env
# Set:
#   NEROWIRE_BIND=0.0.0.0:7878
#   NEROWIRE_API_TOKEN=<strong-random-token>

sudo systemctl restart nerowire-server
```
> Put Caddy or Nginx with TLS in front of port `7878` when exposing over the public internet (`https://lab.example.com/mcp`). Nero Wire refuses to bind outside loopback without `NEROWIRE_API_TOKEN`.

---

## Step 2: Verify Connectivity with `nerowire mcp doctor`

Run from the machine where your AI agent lives:

```bash
# Local running app:
nerowire mcp doctor --url http://127.0.0.1:7878

# Remote Linux server:
nerowire mcp doctor --url https://lab.example.com --token "$NEROWIRE_API_TOKEN"
```

This performs a live 6-step handshake (`/api/v1/health`, Bearer auth, `initialize`, `Mcp-Session-Id`, `notifications/initialized`, `tools/list` = 44 tools, `resources/list`, `prompts/list` = 5, `DELETE /mcp`) and reports exact latency and troubleshooting hints.

---

## Step 3: Generate Exact Client Configs (`nerowire mcp config`)

You can also click **MCP Connect** in the Nero Wire top toolbar, or generate exact configs from the CLI:

```bash
nerowire mcp config --client antigravity --url http://127.0.0.1:7878
nerowire mcp config --client claude-code --url https://lab.example.com --token "$NEROWIRE_API_TOKEN"
nerowire mcp config --client codex       --url https://lab.example.com --token "$NEROWIRE_API_TOKEN"
nerowire mcp config --client cursor      --url http://127.0.0.1:7878
nerowire mcp config --client claude-desktop --url https://lab.example.com --token "$NEROWIRE_API_TOKEN"
```

### Antigravity (`~/.gemini/antigravity/mcp_config.json`)
```json
{
  "mcpServers": {
    "nero-wire": {
      "serverUrl": "http://127.0.0.1:7878/mcp"
    }
  }
}
```
For a remote Linux server, add `"headers": { "Authorization": "Bearer YOUR_TOKEN" }` and replace the URL with `https://your-server/mcp`.

### Claude Code
```bash
# Local running app
claude mcp add --transport http nero-wire http://127.0.0.1:7878/mcp

# Remote Linux server
claude mcp add --transport http nero-wire https://lab.example.com/mcp \
  --header "Authorization: Bearer $NEROWIRE_API_TOKEN"
```

### OpenAI Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.nero-wire]
url = "https://lab.example.com/mcp"
http_headers = { Authorization = "Bearer YOUR_TOKEN" }
```

### Cursor (`.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "nero-wire": {
      "url": "http://127.0.0.1:7878/mcp"
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`, stdio bridge to local app or remote server)
```json
{
  "mcpServers": {
    "nero-wire": {
      "command": "nerowire",
      "args": ["mcp", "connect", "http://127.0.0.1:7878"],
      "env": {}
    }
  }
}
```
(For a remote server, change the URL to `https://lab.example.com` and set `"NEROWIRE_API_TOKEN": "YOUR_TOKEN"` inside `"env"`.)

---

## Capabilities Exposed (44 Annotated Tools + Live Resources + 5 Prompts)

- **Live App Control:** `get_active_lab`, `focus_lab`, `focus_node`, `auto_layout_topology` (all sync live to the open Web/Desktop GUI over `/api/v1/ws`, and `trace_packet` animates hop-by-hop live on the canvas!)
- **Lab & Atomic Topology Ops:** `create_lab`, `list_labs`, `list_templates`, `launch_template`, `get_lab_status`, `get_capabilities`, `validate_topology`, `analyze_policies`, `export_topology_yaml`, `batch_operations` (atomic with automatic rollback), `create_node`, `remove_node`, `connect_nodes`, `disconnect_nodes`, `configure_interface`, `configure_route`, `configure_firewall`
- **Simulation & Execution:** `start_lab`, `stop_lab`, `step_simulation`, `inspect_node`, `inspect_link`, `run_node_command`, `trace_packet`, `run_http_request`, `run_dns_lookup`, `set_link_conditions`
- **Capture, Analysis, Chaos, VPN & Snapshots:** `start_packet_capture`, `stop_packet_capture`, `query_packets`, `run_benchmark`, `evaluate_vpn_proxy`, `run_chaos_scenario`, `get_network_metrics`, `diagnose_connectivity`, `create_snapshot`, `list_snapshots`, `diff_snapshots`, `restore_snapshot`, `export_report`
- **Live MCP Resources (`nerowire://`):** `capabilities`, `templates`, `labs`, `labs/{id}/topology.yaml`, `labs/{id}/metrics.json`, `labs/{id}/events.json`, `labs/{id}/report.md`
- **Reusable Prompts:** `debug_connectivity_failure`, `design_resilient_topology`, `audit_firewall_policies`, `run_chaos_resilience_drill`, `compare_vpn_tunnels`

---

## Security & Isolation Guarantees

1. **Loopback-only by default:** Remote exposure (`0.0.0.0:7878`) is rejected at startup unless `NEROWIRE_API_TOKEN` is set.
2. **No host shell escape:** `run_node_command` only executes the sandboxed simulated console (in Simulation Mode) or lab-scoped namespaces (never host shell commands).
3. **Secret redaction & audit log:** Every MCP tool call is secret-redacted and appended to `.nerowire/audit.jsonl`, plus visible live in the UI's **MCP Connect** agent stream.
4. **Never stores secrets in discovery files:** `~/.nerowire/server.json` only stores URL, PID, version, and `auth_required` boolean.

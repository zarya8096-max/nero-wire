//! OpenAPI 3.1.0 specification generator for Nero Wire REST API v1.

use wire_core::ENGINE_VERSION;

pub fn openapi_spec() -> serde_json::Value {
    serde_json::json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Nero Wire API",
            "version": ENGINE_VERSION,
            "description": "Open Source Network Engineering, Simulation & Testing Platform REST & Streaming API.",
            "license": { "name": "MIT" }
        },
        "servers": [{ "url": "http://127.0.0.1:7878", "description": "Local Loopback Server (default)" }],
        "paths": {
            "/mcp": {
                "post": { "summary": "Streamable HTTP MCP 2025-03-26 JSON-RPC 2.0 endpoint (44 tools, resources, prompts; shares live AppState with Web/Desktop UI)" },
                "get": { "summary": "Streamable HTTP MCP SSE notification stream for connected AI agents" },
                "delete": { "summary": "Close an active Mcp-Session-Id cleanly" }
            },
            "/api/v1/mcp": {
                "post": { "summary": "Versioned alias for Streamable HTTP MCP JSON-RPC 2.0 endpoint" },
                "get": { "summary": "Versioned alias for MCP SSE stream" },
                "delete": { "summary": "Versioned alias for MCP session teardown" }
            },
            "/api/v1/mcp/status": { "get": { "summary": "Inspect live connected MCP AI agent sessions, recent agent tool activity, and endpoint configuration" } },
            "/api/v1/ws": { "get": { "summary": "Global live WebSocket bus broadcasting lab creation, UI focus commands, packet traces, and MCP agent activity" } },
            "/api/v1/health": { "get": { "summary": "Server health, auth requirement, MCP status, and runtime capability summary" } },
            "/api/v1/openapi.json": { "get": { "summary": "OpenAPI 3.1 specification" } },
            "/api/v1/capabilities": { "get": { "summary": "Host Platform Capability Matrix" } },
            "/api/v1/templates": { "get": { "summary": "List available built-in lab templates" } },
            "/api/v1/templates/{name}/launch": { "post": { "summary": "Instantiate a lab directly from a template" } },
            "/api/v1/plugins": { "get": { "summary": "List registered plugins and permissions" } },
            "/api/v1/labs": {
                "get": { "summary": "List active labs" },
                "post": { "summary": "Create a new lab from Topology JSON, YAML, or name/mode" }
            },
            "/api/v1/labs/{id}": {
                "get": { "summary": "Inspect lab metadata, topology, and validation summary" },
                "delete": { "summary": "Stop and delete a lab" }
            },
            "/api/v1/labs/{id}/topology": {
                "get": { "summary": "Fetch full topology (JSON or ?format=yaml)" },
                "put": { "summary": "Replace lab topology" }
            },
            "/api/v1/labs/{id}/topology/yaml": {
                "post": { "summary": "Validate and replace live lab topology from YAML manifest" }
            },
            "/api/v1/labs/{id}/validate": { "post": { "summary": "Run static topology validation and policy analyzer" } },
            "/api/v1/labs/{id}/start": { "post": { "summary": "Start lab simulation or isolated runtime" } },
            "/api/v1/labs/{id}/stop": { "post": { "summary": "Stop lab runtime and clean up lab resources" } },
            "/api/v1/labs/{id}/pause": { "post": { "summary": "Pause simulation clock" } },
            "/api/v1/labs/{id}/resume": { "post": { "summary": "Resume simulation clock" } },
            "/api/v1/labs/{id}/step": { "post": { "summary": "Execute a single discrete event step" } },
            "/api/v1/labs/{id}/speed": { "post": { "summary": "Set simulation time scale factor" } },
            "/api/v1/labs/{id}/nodes": {
                "get": { "summary": "List all nodes in a lab" },
                "post": { "summary": "Add a node to the lab" }
            },
            "/api/v1/labs/{id}/nodes/{node_id}": {
                "get": { "summary": "Inspect a single node, its interfaces, routes, and metrics" },
                "patch": { "summary": "Update node properties (position, enabled, interfaces, services)" },
                "delete": { "summary": "Remove a node and attached links" }
            },
            "/api/v1/labs/{id}/nodes/{node_id}/exec": { "post": { "summary": "Run command inside isolated node console" } },
            "/api/v1/labs/{id}/nodes/{node_id}/routes": { "post": { "summary": "Add static route to node" } },
            "/api/v1/labs/{id}/nodes/{node_id}/routes/{route_idx}": { "delete": { "summary": "Delete static route by index from node" } },
            "/api/v1/labs/{id}/nodes/{node_id}/firewall": { "post": { "summary": "Add firewall rule to node" } },
            "/api/v1/labs/{id}/nodes/{node_id}/firewall/{rule_id}": { "delete": { "summary": "Delete firewall rule by ID from node" } },
            "/api/v1/labs/{id}/links": {
                "get": { "summary": "List all links in a lab" },
                "post": { "summary": "Connect two node interfaces with a new link" }
            },
            "/api/v1/labs/{id}/links/{link_id}": {
                "patch": { "summary": "Update live link conditions (bandwidth, latency, jitter, loss, up)" },
                "delete": { "summary": "Disconnect and remove a link" }
            },
            "/api/v1/labs/{id}/trace": { "post": { "summary": "Send and trace a packet hop-by-hop across the network" } },
            "/api/v1/labs/{id}/ping": { "post": { "summary": "Run simulated ICMP/ICMPv6 ping" } },
            "/api/v1/labs/{id}/http": { "post": { "summary": "Run simulated HTTP request" } },
            "/api/v1/labs/{id}/dns": { "post": { "summary": "Run simulated DNS lookup" } },
            "/api/v1/labs/{id}/metrics": { "get": { "summary": "Get real-time simulation node and link metrics" } },
            "/api/v1/labs/{id}/events": { "get": { "summary": "Fetch simulation event log" } },
            "/api/v1/labs/{id}/events/stream": { "get": { "summary": "Server-Sent Events (SSE) live lab event stream" } },
            "/api/v1/labs/{id}/ws": { "get": { "summary": "WebSocket bidirectional live telemetry & event stream" } },
            "/api/v1/labs/{id}/capture/start": { "post": { "summary": "Start packet capture on lab nodes" } },
            "/api/v1/labs/{id}/capture/stop": { "post": { "summary": "Stop packet capture" } },
            "/api/v1/labs/{id}/packets": { "get": { "summary": "Query captured packets using safe Packet Filter DSL" } },
            "/api/v1/labs/{id}/packets/stats": { "get": { "summary": "Get capture protocol distribution, flows, DNS & TCP stream stats" } },
            "/api/v1/labs/{id}/packets/export": { "get": { "summary": "Export captured packets as pcap, pcapng, json, or csv" } },
            "/api/v1/labs/{id}/packets/import": { "post": { "summary": "Import binary PCAP or PCAPNG capture file into live Packet Inspector" } },
            "/api/v1/labs/{id}/benchmark": { "post": { "summary": "Run statistical performance benchmark" } },
            "/api/v1/labs/{id}/benchmarks": { "get": { "summary": "List benchmark run history and automatic delta comparison vs previous run" } },
            "/api/v1/labs/{id}/vpn/evaluate": { "post": { "summary": "Evaluate and compare VPN/Proxy tunnel configs inside lab" } },
            "/api/v1/labs/{id}/chaos": { "post": { "summary": "Execute a Chaos Engineering scenario" } },
            "/api/v1/labs/{id}/diagnose": { "post": { "summary": "Run deterministic Network Doctor lab audit or connectivity diagnosis" } },
            "/api/v1/labs/{id}/snapshots": {
                "get": { "summary": "List snapshots for a lab" },
                "post": { "summary": "Create a Configuration or SimulationRuntime snapshot" }
            },
            "/api/v1/labs/{id}/snapshots/{snap_id}/restore": { "post": { "summary": "Restore lab from a snapshot" } },
            "/api/v1/labs/{id}/snapshots/diff": { "get": { "summary": "Diff two snapshots (?before=..&after=..)" } },
            "/api/v1/labs/{id}/report": { "get": { "summary": "Export secret-redacted lab report (?format=markdown|json|html)" } }
        }
    })
}

//! Complete JSON Schema definitions, permission scopes, and MCP tool annotations
//! for all 39 Nero Wire MCP tools.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wire_core::PermissionScope;

/// Standard MCP Tool Annotations helping AI agents reason safely about side effects.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

impl ToolAnnotations {
    pub const fn read_only() -> Self {
        Self {
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        }
    }
    pub const fn mutate(destructive: bool, idempotent: bool) -> Self {
        Self {
            read_only_hint: false,
            destructive_hint: destructive,
            idempotent_hint: idempotent,
            open_world_hint: false,
        }
    }
}

pub struct ToolSpec {
    pub name: &'static str,
    pub scope: PermissionScope,
    pub annotations: ToolAnnotations,
    pub description: &'static str,
    pub input_schema: Value,
}

/// Returns all 39 Nero Wire MCP tool specifications with JSON Schemas and annotations.
pub fn tool_definitions() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "create_lab",
            scope: PermissionScope::Mutate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Create a new isolated network lab from name/mode/seed or a YAML topology manifest.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "id": { "type": "string" },
                    "name": { "type": "string" },
                    "mode": { "type": "string", "enum": ["simulation", "real"] },
                    "seed": { "type": "integer" },
                    "yaml": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "list_labs",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "List all active labs managed by this Nero Wire instance.",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolSpec {
            name: "list_templates",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "List all 20 bundled ready-to-run network laboratory templates.",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolSpec {
            name: "launch_template",
            scope: PermissionScope::Mutate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Instantiate and start a lab directly from a bundled template name (e.g. '02-enterprise-network').",
            input_schema: json!({
                "type": "object",
                "required": ["template_name"],
                "properties": {
                    "template_name": { "type": "string" },
                    "lab_id": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "get_capabilities",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "Return the live Platform Capability Matrix for the host (Simulation Mode, Linux NetNS, Netlink, tc, nftables, iperf3).",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolSpec {
            name: "get_lab_status",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "Get status, node/link counts, validation summary, and clock state of a lab.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": { "lab_id": { "type": "string" } }
            }),
        },
        ToolSpec {
            name: "validate_topology",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "Run static topology validation and firewall Policy Analyzer on a lab.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": { "lab_id": { "type": "string" } }
            }),
        },
        ToolSpec {
            name: "analyze_policies",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "Run dedicated firewall Policy Analyzer to detect contradictory, redundant, shadowed, overly broad, and bypass-path findings.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": { "lab_id": { "type": "string" } }
            }),
        },
        ToolSpec {
            name: "export_topology_yaml",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "Export the current live topology of a lab as canonical Git-friendly version 1 YAML.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": { "lab_id": { "type": "string" } }
            }),
        },
        ToolSpec {
            name: "batch_operations",
            scope: PermissionScope::Mutate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Atomically execute multiple topology mutations (create_node, connect_nodes, configure_interface, configure_route, configure_firewall, set_link_conditions) in one call with automatic rollback on any failure.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "operations"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "validate_after": { "type": "boolean" },
                    "operations": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["op", "args"],
                            "properties": {
                                "op": { "type": "string" },
                                "args": { "type": "object" }
                            }
                        }
                    }
                }
            }),
        },
        ToolSpec {
            name: "create_node",
            scope: PermissionScope::Mutate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Add a node (computer, router, switch, firewall, dns_server, web_server, load_balancer, vpn_gateway, etc.) to a lab.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "node_id", "node_type"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "node_id": { "type": "string" },
                    "node_type": { "type": "string" },
                    "interfaces": { "type": "array" },
                    "services": { "type": "array" },
                    "position": { "type": "object" }
                }
            }),
        },
        ToolSpec {
            name: "remove_node",
            scope: PermissionScope::Mutate,
            annotations: ToolAnnotations::mutate(true, true),
            description: "Remove a node and its attached links from a lab.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "node_id"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "node_id": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "connect_nodes",
            scope: PermissionScope::Mutate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Create a link connecting source_node:source_iface to target_node:target_iface with optional latency/bandwidth/jitter/loss/mtu.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "link_id", "source", "target"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "link_id": { "type": "string" },
                    "source": { "type": "string" },
                    "target": { "type": "string" },
                    "bandwidth": { "type": "string" },
                    "latency": { "type": "string" },
                    "jitter": { "type": "string" },
                    "packet_loss": { "type": "string" },
                    "mtu": { "type": "integer" }
                }
            }),
        },
        ToolSpec {
            name: "disconnect_nodes",
            scope: PermissionScope::Mutate,
            annotations: ToolAnnotations::mutate(true, true),
            description: "Disconnect (bring down or remove) a link by link_id.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "link_id"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "link_id": { "type": "string" },
                    "remove": { "type": "boolean" }
                }
            }),
        },
        ToolSpec {
            name: "configure_interface",
            scope: PermissionScope::Mutate,
            annotations: ToolAnnotations::mutate(false, true),
            description: "Configure IPv4/IPv6 CIDR, MTU, VLAN ID, or enabled state on a node interface.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "node_id", "interface"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "node_id": { "type": "string" },
                    "interface": { "type": "string" },
                    "address": { "type": "string" },
                    "ipv6_address": { "type": "string" },
                    "mtu": { "type": "integer" },
                    "vlan_id": { "type": "integer" },
                    "enabled": { "type": "boolean" }
                }
            }),
        },
        ToolSpec {
            name: "configure_route",
            scope: PermissionScope::Mutate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Install a static IPv4/IPv6 route on a node.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "node_id", "destination"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "node_id": { "type": "string" },
                    "destination": { "type": "string" },
                    "gateway": { "type": "string" },
                    "interface": { "type": "string" },
                    "metric": { "type": "integer" }
                }
            }),
        },
        ToolSpec {
            name: "configure_firewall",
            scope: PermissionScope::Mutate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Add a firewall rule (inbound/outbound/forward, allow/deny/reject/log) to a node.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "node_id", "rule_id", "action"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "node_id": { "type": "string" },
                    "rule_id": { "type": "string" },
                    "chain": { "type": "string", "enum": ["inbound", "outbound", "forward"] },
                    "action": { "type": "string", "enum": ["allow", "deny", "reject", "log"] },
                    "protocol": { "type": "string" },
                    "src_cidr": { "type": "string" },
                    "dst_cidr": { "type": "string" },
                    "dst_port": { "type": "integer" },
                    "priority": { "type": "integer" }
                }
            }),
        },
        ToolSpec {
            name: "start_lab",
            scope: PermissionScope::Simulate,
            annotations: ToolAnnotations::mutate(false, true),
            description: "Validate and start a lab.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": { "lab_id": { "type": "string" } }
            }),
        },
        ToolSpec {
            name: "stop_lab",
            scope: PermissionScope::Simulate,
            annotations: ToolAnnotations::mutate(false, true),
            description: "Stop a running lab and release lab resources.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": { "lab_id": { "type": "string" } }
            }),
        },
        ToolSpec {
            name: "step_simulation",
            scope: PermissionScope::Simulate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Advance the discrete-event simulator by N queued events or advance virtual clock by advance_ms milliseconds.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "steps": { "type": "integer" },
                    "advance_ms": { "type": "integer" }
                }
            }),
        },
        ToolSpec {
            name: "inspect_node",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "Inspect a node's interfaces, routes, firewall rules, switch FDB, and live metrics.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "node_id"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "node_id": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "inspect_link",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "Inspect link parameters and live drop/latency/utilization telemetry.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "link_id"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "link_id": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "run_node_command",
            scope: PermissionScope::Simulate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Execute a command strictly inside an isolated node's simulated console (never executes on the host OS).",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "node_id", "command"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "node_id": { "type": "string" },
                    "command": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "trace_packet",
            scope: PermissionScope::Simulate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Inject a real binary packet and trace every hop, NAT translation, latency, drop reason, and blocking firewall rule.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "source_node", "destination"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "source_node": { "type": "string" },
                    "destination": { "type": "string" },
                    "protocol": { "type": "string" },
                    "dst_port": { "type": "integer" },
                    "payload_bytes": { "type": "integer" },
                    "ttl": { "type": "integer" }
                }
            }),
        },
        ToolSpec {
            name: "run_http_request",
            scope: PermissionScope::Simulate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Execute a simulated HTTP request (DNS lookup + TCP handshake + HTTP GET + Load Balancer backend dispatch).",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "source_node", "target"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "source_node": { "type": "string" },
                    "target": { "type": "string" },
                    "port": { "type": "integer" },
                    "path": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "run_dns_lookup",
            scope: PermissionScope::Simulate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Query a DNS server inside the lab for a hostname and inspect resolution latency and answers.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "source_node", "qname"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "source_node": { "type": "string" },
                    "dns_server": { "type": "string" },
                    "qname": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "start_packet_capture",
            scope: PermissionScope::Capture,
            annotations: ToolAnnotations::mutate(false, true),
            description: "Start packet capture on lab-owned interfaces (optionally scoped to specific nodes).",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "nodes": { "type": "array", "items": { "type": "string" } }
                }
            }),
        },
        ToolSpec {
            name: "stop_packet_capture",
            scope: PermissionScope::Capture,
            annotations: ToolAnnotations::mutate(false, true),
            description: "Stop packet capture on a lab.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": { "lab_id": { "type": "string" } }
            }),
        },
        ToolSpec {
            name: "query_packets",
            scope: PermissionScope::Capture,
            annotations: ToolAnnotations::read_only(),
            description: "Query captured lab packets using the safe Packet Filter DSL with pagination.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "filter": { "type": "string" },
                    "offset": { "type": "integer" },
                    "limit": { "type": "integer" }
                }
            }),
        },
        ToolSpec {
            name: "set_link_conditions",
            scope: PermissionScope::Mutate,
            annotations: ToolAnnotations::mutate(false, true),
            description: "Dynamically modify link bandwidth, latency, jitter, packet_loss, corruption, mtu, or up state.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "link_id"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "link_id": { "type": "string" },
                    "bandwidth": { "type": "string" },
                    "latency": { "type": "string" },
                    "jitter": { "type": "string" },
                    "packet_loss": { "type": "string" },
                    "packet_corruption": { "type": "string" },
                    "mtu": { "type": "integer" },
                    "up": { "type": "boolean" }
                }
            }),
        },
        ToolSpec {
            name: "run_benchmark",
            scope: PermissionScope::Simulate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Run statistical TCP/UDP throughput, RTT percentiles (P50/P95/P99), jitter, loss, DNS, and HTTP benchmark inside a lab.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "source_node", "target"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "source_node": { "type": "string" },
                    "target": { "type": "string" },
                    "iterations": { "type": "integer" },
                    "payload_bytes": { "type": "integer" },
                    "http_port": { "type": "integer" },
                    "dns_qname": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "evaluate_vpn_proxy",
            scope: PermissionScope::Simulate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Compare WireGuard, OpenVPN, SOCKS5, HTTP Proxy, Shadowsocks, Xray-core, and sing-box configs under identical lab conditions (secrets automatically redacted).",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "configs"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "configs": { "type": "array" }
                }
            }),
        },
        ToolSpec {
            name: "run_chaos_scenario",
            scope: PermissionScope::Simulate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Execute a declarative Chaos Engineering scenario (YAML) and return availability/recovery report.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "scenario_yaml"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "scenario_yaml": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "get_network_metrics",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "Return live node/link metrics, virtual clock, packet counters, and capture totals.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": { "lab_id": { "type": "string" } }
            }),
        },
        ToolSpec {
            name: "diagnose_connectivity",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "Run deterministic LLM-free Network Doctor to diagnose why source cannot reach destination, blocking firewall rules, alternate paths, and bottlenecks.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "source_node": { "type": "string" },
                    "destination": { "type": "string" },
                    "protocol": { "type": "string" },
                    "dst_port": { "type": "integer" }
                }
            }),
        },
        ToolSpec {
            name: "create_snapshot",
            scope: PermissionScope::Mutate,
            annotations: ToolAnnotations::mutate(false, false),
            description: "Create a Configuration or SimulationRuntime snapshot of a lab.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "label": { "type": "string" },
                    "kind": { "type": "string", "enum": ["configuration", "simulation_runtime"] }
                }
            }),
        },
        ToolSpec {
            name: "list_snapshots",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "List all saved snapshots for a lab.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": { "lab_id": { "type": "string" } }
            }),
        },
        ToolSpec {
            name: "diff_snapshots",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "Compute exact node, link, route, and clock differences between two snapshots.",
            input_schema: json!({
                "type": "object",
                "required": ["before_id", "after_id"],
                "properties": {
                    "before_id": { "type": "string" },
                    "after_id": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "restore_snapshot",
            scope: PermissionScope::Mutate,
            annotations: ToolAnnotations::mutate(true, true),
            description: "Restore a lab to a previously saved snapshot.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "snapshot_id"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "snapshot_id": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "export_report",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "Generate a secret-redacted Markdown, JSON, or HTML lab report.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "format": { "type": "string", "enum": ["markdown", "json", "html"] }
                }
            }),
        },
        ToolSpec {
            name: "get_active_lab",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::read_only(),
            description: "Inspect labs currently open on the connected Nero Wire app/server and identify the primary active lab.",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolSpec {
            name: "focus_lab",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::mutate(false, true),
            description: "Switch the connected Nero Wire Desktop/Web UI live to a specific lab so the user watches your changes in real time.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": {
                    "lab_id": { "type": "string" }
                }
            }),
        },
        ToolSpec {
            name: "focus_node",
            scope: PermissionScope::Read,
            annotations: ToolAnnotations::mutate(false, true),
            description: "Highlight and select a specific node in the connected Nero Wire Desktop/Web UI and optionally open an analysis panel.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "node_id"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "node_id": { "type": "string" },
                    "panel": { "type": "string", "enum": ["inspector", "doctor", "benchmark", "chaos", "terminal"] }
                }
            }),
        },
        ToolSpec {
            name: "auto_layout_topology",
            scope: PermissionScope::Mutate,
            annotations: ToolAnnotations::mutate(false, true),
            description: "Compute clean layered canvas coordinates for every node in a lab (Endpoints -> Switching -> Security -> Routing -> Core Services) so topologies render crisply in the UI.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": {
                    "lab_id": { "type": "string" }
                }
            }),
        },
    ]
}

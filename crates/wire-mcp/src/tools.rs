//! Exact JSON Schema definitions and required permission scopes for all 27 MCP tools.

use serde_json::{json, Value};
use wire_core::PermissionScope;

pub struct ToolSpec {
    pub name: &'static str,
    pub scope: PermissionScope,
    pub description: &'static str,
    pub input_schema: Value,
}

/// Returns all 27 Nero Wire MCP tool specifications with JSON Schema input definitions.
pub fn tool_definitions() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: "create_lab",
            scope: PermissionScope::Mutate,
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
            description: "List all active labs managed by this Nero Wire MCP session.",
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        ToolSpec {
            name: "get_lab_status",
            scope: PermissionScope::Read,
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
            description: "Run static topology validation and firewall Policy Analyzer on a lab.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": { "lab_id": { "type": "string" } }
            }),
        },
        ToolSpec {
            name: "create_node",
            scope: PermissionScope::Mutate,
            description: "Add a node (computer, router, switch, firewall, dns_server, web_server, etc.) to a lab.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "node_id", "node_type"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "node_id": { "type": "string" },
                    "node_type": { "type": "string" },
                    "interfaces": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["name"],
                            "properties": {
                                "name": { "type": "string" },
                                "address": { "type": "string" }
                            }
                        }
                    },
                    "services": { "type": "array" }
                }
            }),
        },
        ToolSpec {
            name: "remove_node",
            scope: PermissionScope::Mutate,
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
            description: "Create a link connecting source_node:source_iface to target_node:target_iface with optional latency/bandwidth/loss.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id", "link_id", "source", "target"],
                "properties": {
                    "lab_id": { "type": "string" },
                    "link_id": { "type": "string" },
                    "source": { "type": "string", "description": "node_id:interface" },
                    "target": { "type": "string", "description": "node_id:interface" },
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
            description: "Disconnect (remove or bring down) a link by link_id.",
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
            description: "Stop a running lab and release lab resources.",
            input_schema: json!({
                "type": "object",
                "required": ["lab_id"],
                "properties": { "lab_id": { "type": "string" } }
            }),
        },
        ToolSpec {
            name: "inspect_node",
            scope: PermissionScope::Read,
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
            description: "Execute a command strictly inside an isolated node's simulated console (never runs on the host OS).",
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
            name: "start_packet_capture",
            scope: PermissionScope::Capture,
            description: "Start packet capture on lab-owned interfaces (optionally filtered to specific nodes).",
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
                    "mtu": { "type": "integer" },
                    "up": { "type": "boolean" }
                }
            }),
        },
        ToolSpec {
            name: "run_benchmark",
            scope: PermissionScope::Simulate,
            description: "Run statistical TCP/UDP throughput, RTT, jitter, loss, DNS, and HTTP benchmark inside a lab.",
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
            name: "run_chaos_scenario",
            scope: PermissionScope::Simulate,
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
            description: "Run deterministic Network Doctor to diagnose why source cannot reach destination, blocking firewall rules, alternate paths, and bottlenecks.",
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
            name: "restore_snapshot",
            scope: PermissionScope::Mutate,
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
    ]
}

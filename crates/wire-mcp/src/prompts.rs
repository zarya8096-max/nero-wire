//! Reusable MCP engineering workflow prompts (`prompts/list` and `prompts/get`).

use serde_json::{json, Value};
use wire_core::{WireError, WireResult};

pub fn list_prompts() -> Value {
    json!({
        "prompts": [
            {
                "name": "debug_connectivity_failure",
                "description": "Systematic root-cause workflow to diagnose why a source node cannot reach a destination in a Nero Wire lab.",
                "arguments": [
                    { "name": "lab_id", "description": "Target lab ID", "required": true },
                    { "name": "source_node", "description": "Source node ID", "required": true },
                    { "name": "destination", "description": "Target IP, node ID, or hostname", "required": true }
                ]
            },
            {
                "name": "design_resilient_topology",
                "description": "Build a multi-path redundant network atomically using batch_operations, validate policies, and verify failover.",
                "arguments": [
                    { "name": "project_name", "description": "Lab project name", "required": true }
                ]
            },
            {
                "name": "audit_firewall_policies",
                "description": "Audit firewall rules for shadowed, contradictory, overly broad, or bypass paths and verify with live packet traces.",
                "arguments": [
                    { "name": "lab_id", "description": "Target lab ID", "required": true }
                ]
            },
            {
                "name": "run_chaos_resilience_drill",
                "description": "Snapshot baseline, measure pre-fault benchmark, inject link/node failures with assertions, and export redacted report.",
                "arguments": [
                    { "name": "lab_id", "description": "Target lab ID", "required": true },
                    { "name": "target_link", "description": "Link ID to disrupt", "required": true }
                ]
            },
            {
                "name": "compare_vpn_tunnels",
                "description": "Compare WireGuard, OpenVPN, Shadowsocks, and Xray-core tunnels under identical lab impairment conditions.",
                "arguments": [
                    { "name": "lab_id", "description": "Target lab ID", "required": true }
                ]
            }
        ]
    })
}

pub fn get_prompt(name: &str, args: &Value) -> WireResult<Value> {
    let arg = |k: &str, def: &str| -> String {
        args.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or(def)
            .to_string()
    };

    let (desc, text) = match name {
        "debug_connectivity_failure" => {
            let lab = arg("lab_id", "<lab_id>");
            let src = arg("source_node", "<source>");
            let dst = arg("destination", "<destination>");
            (
                "Root-cause connectivity debugging workflow",
                format!(
                    "Diagnose connectivity failure in Nero Wire lab '{lab}' from '{src}' to '{dst}':\n\
                     1. Call `validate_topology` and `diagnose_connectivity` (source_node='{src}', destination='{dst}').\n\
                     2. Call `trace_packet` to inspect the exact hop-by-hop drop node, TTL, NAT, or `blocking_firewall_rule`.\n\
                     3. Call `inspect_node` on the drop node and `query_packets` with a targeted filter.\n\
                     4. Distinguish Definite vs Probable causes, apply the minimal fix (`configure_route`, `configure_firewall`, or `set_link_conditions`), and re-run `diagnose_connectivity` to prove recovery."
                ),
            )
        }
        "design_resilient_topology" => {
            let proj = arg("project_name", "resilient-wan");
            (
                "Resilient topology design workflow",
                format!(
                    "Design and test a resilient redundant network named '{proj}':\n\
                     1. Call `create_lab` with name='{proj}', mode='simulation'.\n\
                     2. Use `batch_operations` to atomically add edge routers, dual transit routers, endpoints, redundant links, and metric-tiered routes (metric 10 primary, metric 50 backup).\n\
                     3. Call `validate_topology` and `start_lab`.\n\
                     4. Call `trace_packet` before and after calling `set_link_conditions(up=false)` on the primary link to prove automatic route failover."
                ),
            )
        }
        "audit_firewall_policies" => {
            let lab = arg("lab_id", "<lab_id>");
            (
                "Firewall policy security audit workflow",
                format!(
                    "Audit firewall segmentation in lab '{lab}':\n\
                     1. Call `analyze_policies` to identify contradictory, redundant, shadowed, overly broad, and bypass paths.\n\
                     2. Verify permitted and denied flows using `trace_packet` for both allowed and blocked ports.\n\
                     3. Export an audit report using `export_report(format='markdown')`."
                ),
            )
        }
        "run_chaos_resilience_drill" => {
            let lab = arg("lab_id", "<lab_id>");
            let link = arg("target_link", "link-01");
            (
                "Chaos resilience drill workflow",
                format!(
                    "Execute a repeatable chaos drill in lab '{lab}' targeting link '{link}':\n\
                     1. Call `create_snapshot` with label='pre-chaos'.\n\
                     2. Call `run_benchmark` to establish baseline RTT and throughput.\n\
                     3. Call `run_chaos_scenario` injecting latency spike + disconnect + reconnect + restore on '{link}' with `must_recover_at_end`.\n\
                     4. Call `export_report` and restore snapshot if needed."
                ),
            )
        }
        "compare_vpn_tunnels" => {
            let lab = arg("lab_id", "<lab_id>");
            (
                "VPN/Proxy tunnel comparison workflow",
                format!(
                    "Compare tunnel protocols in lab '{lab}':\n\
                     1. Call `get_lab_status` to identify client, gateway, and target nodes.\n\
                     2. Call `evaluate_vpn_proxy` comparing `wireguard`, `openvpn`, `shadowsocks`, and `xray` configs.\n\
                     3. Summarize latency, jitter, effective MTU, throughput, and stability scores without exposing any secret keys."
                ),
            )
        }
        other => return Err(WireError::NotFound(format!("unknown MCP prompt '{other}'"))),
    };

    Ok(json!({
        "description": desc,
        "messages": [
            {
                "role": "user",
                "content": { "type": "text", "text": text }
            }
        ]
    }))
}

//! Live MCP Resources (`resources/list`, `resources/templates/list`, `resources/read`).

use serde_json::{json, Value};
use std::path::Path;
use wire_analysis::{export_lab_report, ReportFormat};
use wire_core::{SecretRedactor, WireError, WireResult};
use wire_runtime::LabManager;
use wire_topology::Topology;

pub fn list_resources(manager: &LabManager) -> Value {
    let mut resources = vec![
        json!({
            "uri": "nerowire://capabilities",
            "name": "Host Platform Capability Matrix",
            "description": "Live OS, architecture, simulation, Netlink, tc, nftables, and namespace capabilities.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "nerowire://templates",
            "name": "Bundled Lab Templates Catalog",
            "description": "All ready-to-run Nero Wire network laboratory templates.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "nerowire://labs",
            "name": "Active Labs Directory",
            "description": "Metadata and state for every active lab.",
            "mimeType": "application/json"
        }),
    ];

    for lab in manager.list_labs() {
        resources.push(json!({
            "uri": format!("nerowire://labs/{}/topology.yaml", lab.id),
            "name": format!("{} Topology (YAML)", lab.name),
            "description": format!("Canonical version 1 YAML manifest for lab '{}'", lab.id),
            "mimeType": "text/yaml"
        }));
        resources.push(json!({
            "uri": format!("nerowire://labs/{}/metrics.json", lab.id),
            "name": format!("{} Live Metrics", lab.name),
            "description": format!("Real-time virtual clock, node, and link metrics for lab '{}'", lab.id),
            "mimeType": "application/json"
        }));
        resources.push(json!({
            "uri": format!("nerowire://labs/{}/report.md", lab.id),
            "name": format!("{} Redacted Report", lab.name),
            "description": format!("Secret-redacted Markdown health and telemetry report for lab '{}'", lab.id),
            "mimeType": "text/markdown"
        }));
    }

    json!({ "resources": resources })
}

pub fn list_resource_templates() -> Value {
    json!({
        "resourceTemplates": [
            {
                "uriTemplate": "nerowire://labs/{lab_id}/topology.yaml",
                "name": "Lab Topology YAML",
                "mimeType": "text/yaml"
            },
            {
                "uriTemplate": "nerowire://labs/{lab_id}/metrics.json",
                "name": "Lab Live Telemetry JSON",
                "mimeType": "application/json"
            },
            {
                "uriTemplate": "nerowire://labs/{lab_id}/events.json",
                "name": "Lab Simulation Event Log",
                "mimeType": "application/json"
            },
            {
                "uriTemplate": "nerowire://labs/{lab_id}/report.md",
                "name": "Lab Redacted Engineering Report",
                "mimeType": "text/markdown"
            }
        ]
    })
}

pub fn read_resource(
    manager: &mut LabManager,
    templates_dir: Option<&Path>,
    uri: &str,
) -> WireResult<Value> {
    let (mime, text) = match uri {
        "nerowire://capabilities" => (
            "application/json",
            serde_json::to_string_pretty(&manager.capabilities()).unwrap_or_default(),
        ),
        "nerowire://labs" => (
            "application/json",
            serde_json::to_string_pretty(&manager.list_labs()).unwrap_or_default(),
        ),
        "nerowire://templates" => {
            let list = scan_templates(templates_dir);
            (
                "application/json",
                serde_json::to_string_pretty(&list).unwrap_or_default(),
            )
        }
        other => {
            let rest = other.strip_prefix("nerowire://labs/").ok_or_else(|| {
                WireError::NotFound(format!("unsupported MCP resource URI '{other}'"))
            })?;
            let (lab_id, sub) = rest.split_once('/').ok_or_else(|| {
                WireError::NotFound(format!("malformed lab resource URI '{other}'"))
            })?;
            match sub {
                "topology.yaml" => {
                    let inst = manager.get(lab_id)?;
                    ("text/yaml", inst.engine.topology.to_yaml_string()?)
                }
                "metrics.json" => {
                    let inst = manager.get(lab_id)?;
                    (
                        "application/json",
                        serde_json::to_string_pretty(&inst.engine.metrics()).unwrap_or_default(),
                    )
                }
                "events.json" => {
                    let inst = manager.get(lab_id)?;
                    let len = inst.engine.event_log.len();
                    let tail = &inst.engine.event_log[len.saturating_sub(200)..];
                    (
                        "application/json",
                        serde_json::to_string_pretty(&tail).unwrap_or_default(),
                    )
                }
                "report.md" => {
                    let inst = manager.get_mut(lab_id)?;
                    (
                        "text/markdown",
                        export_lab_report(&mut inst.engine, ReportFormat::Markdown, None, None)?,
                    )
                }
                _ => {
                    return Err(WireError::NotFound(format!(
                        "unknown lab resource '{sub}' in '{other}'"
                    )))
                }
            }
        }
    };

    Ok(json!({
        "contents": [
            {
                "uri": uri,
                "mimeType": mime,
                "text": SecretRedactor::redact(&text)
            }
        ]
    }))
}

pub fn scan_templates(templates_dir: Option<&Path>) -> Vec<Value> {
    let mut out = Vec::new();
    let Some(dir) = templates_dir else {
        return out;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if p.extension().and_then(|s| s.to_str()) == Some("yaml") {
            if let Ok(raw) = std::fs::read_to_string(&p) {
                if let Ok((topo, _)) = Topology::from_yaml_str(&raw) {
                    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("template");
                    out.push(json!({
                        "name": stem,
                        "project_name": topo.project.name,
                        "description": topo.project.description,
                        "tags": topo.project.tags,
                        "nodes": topo.nodes.len(),
                        "links": topo.links.len(),
                    }));
                }
            }
        }
    }
    out
}

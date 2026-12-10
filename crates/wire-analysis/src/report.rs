//! Redacted laboratory report exporter supporting Markdown, JSON, and HTML.

use crate::benchmark::BenchmarkReport;
use crate::chaos::ChaosReport;
use crate::doctor::NetworkDoctor;
use chrono::Utc;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use wire_core::{SecretRedactor, WireError, WireResult, ENGINE_VERSION};
use wire_simulator::SimulationEngine;
use wire_topology::{PolicyAnalyzer, TopologyValidator};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReportFormat {
    #[default]
    Markdown,
    Json,
    Html,
}

/// Generates a comprehensive, secret-redacted engineering lab report.
pub fn export_lab_report(
    engine: &mut SimulationEngine,
    format: ReportFormat,
    benchmark: Option<&BenchmarkReport>,
    chaos: Option<&ChaosReport>,
) -> WireResult<String> {
    let validation = TopologyValidator::validate(&engine.topology);
    let policy = PolicyAnalyzer::analyze(&engine.topology);
    let doctor = NetworkDoctor::audit_lab(engine);
    let metrics = engine.metrics();
    let capture_stats = engine.capture.stats();

    let raw = match format {
        ReportFormat::Json => {
            let payload = serde_json::json!({
                "generator": format!("Nero Wire v{ENGINE_VERSION}"),
                "generated_at": Utc::now(),
                "project": engine.topology.project,
                "runtime": engine.topology.runtime,
                "validation": validation,
                "policy_analysis": policy,
                "doctor": doctor,
                "metrics": metrics,
                "capture_stats": capture_stats,
                "benchmark": benchmark,
                "chaos": chaos,
            });
            serde_json::to_string_pretty(&payload)
                .map_err(|e| WireError::Serialization(e.to_string()))?
        }
        ReportFormat::Markdown => {
            let mut md = String::new();
            md.push_str(&format!(
                "# Nero Wire Lab Report — {}\n\n",
                engine.topology.project.name
            ));
            md.push_str(&format!(
                "- **Engine**: Nero Wire v{ENGINE_VERSION}\n- **Generated**: {}\n- **Mode**: {}\n- **Seed**: {}\n- **Nodes / Links**: {} / {}\n\n",
                Utc::now().to_rfc3339(),
                engine.topology.runtime.mode,
                engine.topology.runtime.seed,
                engine.topology.nodes.len(),
                engine.topology.links.len(),
            ));
            md.push_str("## Topology Validation\n\n");
            md.push_str(&format!(
                "- Valid: **{}** ({} errors, {} warnings)\n\n",
                validation.valid,
                validation.errors.len(),
                validation.warnings.len()
            ));
            md.push_str("## Network Doctor Audit\n\n");
            md.push_str(&format!(
                "- Overall Healthy: **{}** (Definite issues: {}, Probable issues: {})\n",
                doctor.healthy, doctor.definite_issues, doctor.probable_issues
            ));
            for f in &doctor.findings {
                md.push_str(&format!(
                    "- `[{:?} / {:?}]` {} — *Remediation*: {}\n",
                    f.certainty, f.kind, f.summary, f.remediation
                ));
            }
            md.push_str("\n## Live Telemetry Summary\n\n");
            md.push_str(&format!(
                "- Virtual Clock: {} us ({:.2} ms)\n- Packets Sent / Delivered / Dropped: {} / {} / {}\n- Captured Packets: {}\n\n",
                metrics.clock.now_us,
                metrics.clock.now_us as f64 / 1000.0,
                metrics.total_packets_sent,
                metrics.total_packets_delivered,
                metrics.total_packets_dropped,
                capture_stats.buffered_count
            ));
            md.push_str("| Link | Status | Bandwidth | Latency | Loss | TX Packets | Drops |\n|---|---|---|---|---|---|---|\n");
            for l in &metrics.links {
                let drops =
                    l.packets_dropped_loss + l.packets_dropped_queue + l.packets_dropped_mtu;
                md.push_str(&format!(
                    "| `{}` | {} | {:.1} Mbps | {:.2} ms | {:.2}% | {} | {} |\n",
                    l.link_id,
                    if l.up { "UP" } else { "DOWN" },
                    l.bandwidth_bps as f64 / 1_000_000.0,
                    l.configured_latency_ms,
                    l.configured_loss_percent,
                    l.packets_transmitted,
                    drops
                ));
            }
            if let Some(b) = benchmark {
                md.push_str(&format!(
                    "\n## Performance Benchmark ({} -> {})\n\n- TCP Throughput: {:.2} Mbps\n- UDP Throughput: {:.2} Mbps\n- RTT (min/mean/p95/p99/max): {:.2} / {:.2} / {:.2} / {:.2} / {:.2} ms\n- Packet Loss: {:.2}%\n",
                    b.source_node,
                    b.target,
                    b.tcp_throughput_mbps,
                    b.udp_throughput_mbps,
                    b.rtt_ms.min,
                    b.rtt_ms.mean,
                    b.rtt_ms.p95,
                    b.rtt_ms.p99,
                    b.rtt_ms.max,
                    b.packet_loss_percent
                ));
            }
            if let Some(c) = chaos {
                md.push_str(&format!(
                    "\n## Chaos Scenario ({})\n\n- Passed: **{}**\n- Availability: {:.2}%\n- Downtime: {:.2}s | Max Recovery: {:.2}s\n- Successful / Failed Probes: {} / {}\n",
                    c.scenario_name,
                    c.passed,
                    c.availability_percent,
                    c.downtime_secs,
                    c.recovery_time_secs,
                    c.successful_requests,
                    c.failed_requests
                ));
            }
            md
        }
        ReportFormat::Html => {
            let md = export_lab_report(engine, ReportFormat::Markdown, benchmark, chaos)?;
            let escaped = md
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            format!(
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>Nero Wire Report — {}</title>\
                 <style>body{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;max-width:960px;margin:2rem auto;padding:0 1rem;background:#0f172a;color:#e2e8f0;}}pre{{white-space:pre-wrap;line-height:1.5;}}</style>\
                 </head><body><pre>{escaped}</pre></body></html>",
                engine.topology.project.name
            )
        }
    };

    // Mandatory secret redaction pass before returning any report
    Ok(SecretRedactor::redact(&raw))
}

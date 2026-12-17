//! Network Chaos Engineering runner with declarative YAML/JSON scenarios,
//! fault injection, assertions, resource limits, and Emergency Stop.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use wire_core::{Bandwidth, PacketLoss, SimDuration, WireError, WireResult};
use wire_simulator::{PacketRequest, SimulationEngine};
use wire_topology::{Link, ServiceSpec, Topology};

/// Top-level chaos scenario YAML/JSON file wrapper (`scenario: { ... }`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ChaosScenarioFile {
    pub scenario: ChaosScenario,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ChaosScenario {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub duration: SimDuration,
    #[serde(default)]
    pub probe_source: Option<String>,
    #[serde(default)]
    pub probe_target: Option<String>,
    #[serde(default)]
    pub probe_protocol: Option<String>,
    #[serde(default)]
    pub probe_port: Option<u16>,
    #[serde(default)]
    pub probe_qname: Option<String>,
    #[serde(default = "default_probe_interval")]
    pub probe_interval: SimDuration,
    #[serde(default)]
    pub events: Vec<ChaosEventSpec>,
    #[serde(default)]
    pub assertions: Vec<ChaosAssertion>,
}

fn default_probe_interval() -> SimDuration {
    SimDuration::from_secs(5)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChaosAction {
    Disconnect,
    Reconnect,
    SetLatency,
    SetBandwidth,
    SetPacketLoss,
    SetCorruption,
    StopNode,
    StartNode,
    StopService,
    StartService,
    Partition,
    Restore,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ChaosEventSpec {
    pub at: SimDuration,
    pub action: ChaosAction,
    #[serde(default)]
    pub link: Option<String>,
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ChaosAssertion {
    MinAvailabilityPercent { threshold: f64 },
    MaxDowntimeSecs { threshold: f64 },
    MaxRecoveryTimeSecs { threshold: f64 },
    MustRecoverAtEnd,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ChaosTimelineEntry {
    pub at_secs: f64,
    pub kind: String,
    pub detail: String,
    pub probe_ok: Option<bool>,
    pub probe_rtt_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ChaosReport {
    pub scenario_name: String,
    pub duration_secs: f64,
    pub emergency_stopped: bool,
    pub recovery_time_secs: f64,
    pub downtime_secs: f64,
    pub availability_percent: f64,
    pub successful_requests: usize,
    pub failed_requests: usize,
    pub baseline_rtt_ms: f64,
    pub peak_rtt_ms: f64,
    pub performance_degradation_percent: f64,
    pub connection_stability_percent: f64,
    pub failed_assertions: Vec<String>,
    pub passed: bool,
    pub timeline: Vec<ChaosTimelineEntry>,
}

/// Chaos Engineering scenario executor with hard safety bounds and Emergency Stop.
pub struct ChaosRunner;

impl ChaosRunner {
    pub fn parse_yaml(raw: &str) -> WireResult<ChaosScenario> {
        if raw.len() > 2 * 1024 * 1024 {
            return Err(WireError::ResourceLimitExceeded(
                "chaos scenario YAML exceeds 2 MiB limit".into(),
            ));
        }
        if let Ok(wrapped) = serde_yaml::from_str::<ChaosScenarioFile>(raw) {
            return Ok(wrapped.scenario);
        }
        serde_yaml::from_str::<ChaosScenario>(raw)
            .map_err(|e| WireError::ParseError(format!("invalid chaos scenario YAML: {e}")))
    }

    pub fn run(
        engine: &mut SimulationEngine,
        scenario: &ChaosScenario,
        emergency_stop: Option<Arc<AtomicBool>>,
    ) -> WireResult<ChaosReport> {
        if scenario.events.len() > 1000 {
            return Err(WireError::ResourceLimitExceeded(
                "chaos scenario exceeds limit of 1000 events".into(),
            ));
        }
        let duration_us = scenario.duration.as_us().min(3_600 * 1_000_000);
        let interval_us = scenario.probe_interval.as_us().max(1_000_000);

        // Save baseline links/nodes so `restore` and emergency stop restore cleanly
        let baseline_links: HashMap<String, Link> = engine
            .topology
            .links
            .iter()
            .map(|l| (l.id.clone(), l.clone()))
            .collect();
        let baseline_snapshot = engine.snapshot();

        let probe_src = scenario
            .probe_source
            .clone()
            .or_else(|| engine.topology.nodes.first().map(|n| n.id.clone()))
            .ok_or_else(|| {
                WireError::ValidationFailed("topology has no nodes for chaos probes".into())
            })?;
        let probe_dst = scenario
            .probe_target
            .clone()
            .or_else(|| engine.topology.nodes.last().map(|n| n.id.clone()))
            .ok_or_else(|| {
                WireError::ValidationFailed("topology has no target node for chaos probes".into())
            })?;

        // Infer probe protocol/port when explicit `probe_protocol` is omitted and scenario toggles services
        let stopped_service = scenario.events.iter().find_map(|e| {
            if matches!(e.action, ChaosAction::StopService) {
                e.service.as_deref()
            } else {
                None
            }
        });
        let probe_proto =
            scenario
                .probe_protocol
                .clone()
                .unwrap_or_else(|| match stopped_service {
                    Some("http") => "http".into(),
                    Some("dns") => "dns".into(),
                    Some("database") => "tcp".into(),
                    _ => "icmp".into(),
                });
        let probe_port = scenario.probe_port.or(match probe_proto.as_str() {
            "http" => Some(80),
            "https" => Some(443),
            "dns" => Some(53),
            "tcp" if stopped_service == Some("database") => Some(5432),
            _ => None,
        });

        // Sort chaos events by timestamp
        let mut events = scenario.events.clone();
        events.sort_by_key(|e| e.at.as_us());

        // Measure baseline RTT before faults using same probe strategy
        let (base_ok, base_rtt) = execute_chaos_probe(
            engine,
            &probe_src,
            &probe_dst,
            &probe_proto,
            probe_port,
            scenario.probe_qname.as_deref(),
        )?;
        let baseline_rtt_ms = if base_ok { base_rtt } else { 0.0 };

        let start_clock_us = engine.clock.now_us;
        let mut timeline = Vec::new();
        let mut next_ev_idx = 0usize;
        let mut successful = 0usize;
        let mut failed = 0usize;
        let mut peak_rtt_ms = baseline_rtt_ms;
        let mut in_outage_since_us: Option<u64> = None;
        let mut total_downtime_us = 0u64;
        let mut max_recovery_us = 0u64;
        let mut last_probe_ok = true;
        let mut emergency_stopped = false;

        let mut next_probe_us = 0u64;
        while next_probe_us <= duration_us || next_ev_idx < events.len() {
            let next_ev_us = events
                .get(next_ev_idx)
                .map(|e| e.at.as_us())
                .filter(|&t| t <= duration_us)
                .unwrap_or(u64::MAX);
            if next_probe_us > duration_us && next_ev_us == u64::MAX {
                break;
            }
            let step_t_us = next_probe_us.min(next_ev_us);
            engine.run_until(start_clock_us.saturating_add(step_t_us));

            if let Some(ref flag) = emergency_stop {
                if flag.load(Ordering::SeqCst) {
                    emergency_stopped = true;
                    engine.restore_snapshot(&baseline_snapshot);
                    timeline.push(ChaosTimelineEntry {
                        at_secs: step_t_us as f64 / 1_000_000.0,
                        kind: "emergency_stop".into(),
                        detail: "Emergency Stop triggered; restored baseline topology".into(),
                        probe_ok: None,
                        probe_rtt_ms: None,
                    });
                    break;
                }
            }

            // Apply all scheduled chaos events due at `step_t_us`
            while next_ev_idx < events.len() && events[next_ev_idx].at.as_us() <= step_t_us {
                let ev = &events[next_ev_idx];
                let detail =
                    apply_chaos_event(engine, ev, &baseline_links, &baseline_snapshot.topology)?;
                timeline.push(ChaosTimelineEntry {
                    at_secs: ev.at.as_secs_f64(),
                    kind: format!("{:?}", ev.action).to_ascii_lowercase(),
                    detail,
                    probe_ok: None,
                    probe_rtt_ms: None,
                });
                next_ev_idx += 1;
            }

            // Execute probe on probe tick
            if step_t_us == next_probe_us && next_probe_us <= duration_us {
                let (ok, rtt_ms) = execute_chaos_probe(
                    engine,
                    &probe_src,
                    &probe_dst,
                    &probe_proto,
                    probe_port,
                    scenario.probe_qname.as_deref(),
                )?;
                last_probe_ok = ok;
                if ok {
                    successful += 1;
                    peak_rtt_ms = peak_rtt_ms.max(rtt_ms);
                    if let Some(start_outage) = in_outage_since_us.take() {
                        let rec = step_t_us.saturating_sub(start_outage);
                        total_downtime_us = total_downtime_us.saturating_add(rec);
                        max_recovery_us = max_recovery_us.max(rec);
                    }
                } else {
                    failed += 1;
                    if in_outage_since_us.is_none() {
                        in_outage_since_us = Some(step_t_us);
                    }
                }

                timeline.push(ChaosTimelineEntry {
                    at_secs: step_t_us as f64 / 1_000_000.0,
                    kind: "probe".into(),
                    detail: format!("{probe_src} -> {probe_dst} ({probe_proto})"),
                    probe_ok: Some(ok),
                    probe_rtt_ms: if ok { Some(rtt_ms) } else { None },
                });
                next_probe_us = next_probe_us.saturating_add(interval_us);
            }
        }

        if let Some(start_outage) = in_outage_since_us {
            total_downtime_us =
                total_downtime_us.saturating_add(duration_us.saturating_sub(start_outage));
        }

        let total_probes = (successful + failed).max(1);
        let availability_percent = (successful as f64 / total_probes as f64) * 100.0;
        let downtime_secs = total_downtime_us as f64 / 1_000_000.0;
        let recovery_time_secs = max_recovery_us as f64 / 1_000_000.0;
        let degradation_pct = if baseline_rtt_ms > 0.0 {
            (((peak_rtt_ms - baseline_rtt_ms) / baseline_rtt_ms) * 100.0).max(0.0)
        } else {
            0.0
        };

        // Evaluate assertions
        let mut failed_assertions = Vec::new();
        for a in &scenario.assertions {
            match a {
                ChaosAssertion::MinAvailabilityPercent { threshold } => {
                    if availability_percent < *threshold {
                        failed_assertions.push(format!(
                            "availability {:.2}% < required {:.2}%",
                            availability_percent, threshold
                        ));
                    }
                }
                ChaosAssertion::MaxDowntimeSecs { threshold } => {
                    if downtime_secs > *threshold {
                        failed_assertions.push(format!(
                            "downtime {:.2}s > max allowed {:.2}s",
                            downtime_secs, threshold
                        ));
                    }
                }
                ChaosAssertion::MaxRecoveryTimeSecs { threshold } => {
                    if recovery_time_secs > *threshold {
                        failed_assertions.push(format!(
                            "recovery time {:.2}s > max allowed {:.2}s",
                            recovery_time_secs, threshold
                        ));
                    }
                }
                ChaosAssertion::MustRecoverAtEnd => {
                    if !last_probe_ok {
                        failed_assertions
                            .push("service did not recover by end of chaos scenario".into());
                    }
                }
            }
        }

        let passed = !emergency_stopped && failed_assertions.is_empty();
        Ok(ChaosReport {
            scenario_name: scenario.name.clone(),
            duration_secs: duration_us as f64 / 1_000_000.0,
            emergency_stopped,
            recovery_time_secs,
            downtime_secs,
            availability_percent,
            successful_requests: successful,
            failed_requests: failed,
            baseline_rtt_ms,
            peak_rtt_ms,
            performance_degradation_percent: degradation_pct,
            connection_stability_percent: availability_percent,
            failed_assertions,
            passed,
            timeline,
        })
    }
}

fn execute_chaos_probe(
    engine: &mut SimulationEngine,
    src: &str,
    dst: &str,
    proto: &str,
    port: Option<u16>,
    qname: Option<&str>,
) -> WireResult<(bool, f64)> {
    match proto {
        "http" | "https" => {
            let p = port.unwrap_or(if proto == "https" { 443 } else { 80 });
            let r = engine.http_request(src, dst, p, "/")?;
            Ok((r.success, r.total_time_ms))
        }
        "dns" => {
            let q = qname.unwrap_or("portal.corp.local");
            let r = engine.dns_lookup(src, Some(dst), q)?;
            Ok((r.resolved, r.latency_ms))
        }
        "tcp" => {
            let p = port.unwrap_or(80);
            let tr = engine.send_packet(PacketRequest {
                source_node: src.to_string(),
                destination: dst.to_string(),
                protocol: "tcp".into(),
                dst_port: Some(p),
                src_port: None,
                payload_bytes: 32,
                ttl: 64,
                http_path: None,
                dns_qname: None,
            })?;
            if !tr.delivered {
                return Ok((false, 0.0));
            }
            let svc_ok = tr
                .destination_node
                .as_deref()
                .and_then(|nid| engine.topology.node(nid))
                .map(|n| {
                    n.services.iter().any(|s| {
                        s.is_running()
                            && match s {
                                ServiceSpec::Database { port: dp, .. } => *dp == p,
                                ServiceSpec::Http { port: dp, .. } => *dp == p,
                                ServiceSpec::Custom { port: Some(dp), .. } => *dp == p,
                                _ => false,
                            }
                    })
                })
                .unwrap_or(false);
            Ok((svc_ok, (tr.total_latency_us as f64 * 2.0) / 1000.0))
        }
        _ => {
            let p = engine.ping(src, dst, 2, 64)?;
            Ok((p.received > 0, p.avg_ms))
        }
    }
}

fn apply_chaos_event(
    engine: &mut SimulationEngine,
    ev: &ChaosEventSpec,
    baseline_links: &HashMap<String, Link>,
    baseline_topo: &Topology,
) -> WireResult<String> {
    match ev.action {
        ChaosAction::Disconnect => {
            let lid = ev
                .link
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("disconnect requires 'link'".into()))?;
            engine.set_link_conditions(
                lid,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(false),
            )?;
            Ok(format!("disconnected link '{lid}'"))
        }
        ChaosAction::Reconnect => {
            let lid = ev
                .link
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("reconnect requires 'link'".into()))?;
            engine.set_link_conditions(
                lid,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(true),
            )?;
            Ok(format!("reconnected link '{lid}'"))
        }
        ChaosAction::SetLatency => {
            let lid = ev
                .link
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("set_latency requires 'link'".into()))?;
            let val = ev
                .value
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("set_latency requires 'value'".into()))?;
            let lat: SimDuration = val.parse()?;
            engine.set_link_conditions(
                lid,
                None,
                Some(lat),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )?;
            Ok(format!("set link '{lid}' latency to {lat}"))
        }
        ChaosAction::SetBandwidth => {
            let lid = ev
                .link
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("set_bandwidth requires 'link'".into()))?;
            let val = ev
                .value
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("set_bandwidth requires 'value'".into()))?;
            let bw: Bandwidth = val.parse()?;
            engine.set_link_conditions(
                lid,
                Some(bw),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )?;
            Ok(format!("set link '{lid}' bandwidth to {bw}"))
        }
        ChaosAction::SetPacketLoss => {
            let lid = ev
                .link
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("set_packet_loss requires 'link'".into()))?;
            let val = ev.value.as_deref().ok_or_else(|| {
                WireError::InvalidInput("set_packet_loss requires 'value'".into())
            })?;
            let loss: PacketLoss = val.parse()?;
            engine.set_link_conditions(
                lid,
                None,
                None,
                None,
                Some(loss),
                None,
                None,
                None,
                None,
                None,
            )?;
            Ok(format!("set link '{lid}' packet_loss to {loss}"))
        }
        ChaosAction::SetCorruption => {
            let lid = ev
                .link
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("set_corruption requires 'link'".into()))?;
            let val = ev
                .value
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("set_corruption requires 'value'".into()))?;
            let corr: PacketLoss = val.parse()?;
            engine.set_link_conditions(
                lid,
                None,
                None,
                None,
                None,
                Some(corr),
                None,
                None,
                None,
                None,
            )?;
            Ok(format!("set link '{lid}' corruption to {corr}"))
        }
        ChaosAction::StopNode => {
            let nid = ev
                .node
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("stop_node requires 'node'".into()))?;
            engine.set_node_enabled(nid, false)?;
            Ok(format!("stopped node '{nid}'"))
        }
        ChaosAction::StartNode => {
            let nid = ev
                .node
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("start_node requires 'node'".into()))?;
            engine.set_node_enabled(nid, true)?;
            Ok(format!("started node '{nid}'"))
        }
        ChaosAction::StopService => {
            let nid = ev
                .node
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("stop_service requires 'node'".into()))?;
            let svc = ev
                .service
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("stop_service requires 'service'".into()))?;
            engine.set_service_running(nid, svc, false)?;
            Ok(format!("stopped service '{svc}' on '{nid}'"))
        }
        ChaosAction::StartService => {
            let nid = ev
                .node
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("start_service requires 'node'".into()))?;
            let svc = ev.service.as_deref().ok_or_else(|| {
                WireError::InvalidInput("start_service requires 'service'".into())
            })?;
            engine.set_service_running(nid, svc, true)?;
            Ok(format!("started service '{svc}' on '{nid}'"))
        }
        ChaosAction::Partition => {
            let nid = ev
                .node
                .as_deref()
                .ok_or_else(|| WireError::InvalidInput("partition requires 'node'".into()))?;
            let link_ids: Vec<String> = engine
                .topology
                .links
                .iter()
                .filter(|l| l.source.node == nid || l.target.node == nid)
                .map(|l| l.id.clone())
                .collect();
            for lid in &link_ids {
                engine.set_link_conditions(
                    lid,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(false),
                )?;
            }
            Ok(format!(
                "partitioned node '{nid}' (disconnected {} links)",
                link_ids.len()
            ))
        }
        ChaosAction::Restore => {
            if let Some(lid) = ev.link.as_deref() {
                if let Some(base) = baseline_links.get(lid) {
                    engine.set_link_conditions(
                        lid,
                        Some(base.bandwidth),
                        Some(base.latency),
                        Some(base.jitter),
                        Some(base.packet_loss),
                        Some(base.packet_corruption),
                        Some(base.packet_duplication),
                        Some(base.packet_reordering),
                        Some(base.mtu),
                        Some(base.up),
                    )?;
                }
                Ok(format!("restored link '{lid}' to baseline"))
            } else {
                for (lid, base) in baseline_links {
                    let _ = engine.set_link_conditions(
                        lid,
                        Some(base.bandwidth),
                        Some(base.latency),
                        Some(base.jitter),
                        Some(base.packet_loss),
                        Some(base.packet_corruption),
                        Some(base.packet_duplication),
                        Some(base.packet_reordering),
                        Some(base.mtu),
                        Some(base.up),
                    );
                }
                for n in &mut engine.topology.nodes {
                    if let Some(bn) = baseline_topo.node(&n.id) {
                        n.enabled = bn.enabled;
                        for (s, bs) in n.services.iter_mut().zip(bn.services.iter()) {
                            s.set_running(bs.is_running());
                        }
                    }
                }
                engine.switch_state.detect_and_block_loops(&engine.topology);
                Ok("restored all links, nodes, and services to baseline".into())
            }
        }
    }
}

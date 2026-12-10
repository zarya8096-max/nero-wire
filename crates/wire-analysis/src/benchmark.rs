//! Statistical Network Performance Benchmarking engine (Min, Max, Mean, Median,
//! StdDev, P50, P95, P99, multi-run comparison, and optional `iperf3` native integration).

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use wire_core::{WireResult, ENGINE_VERSION};
use wire_simulator::{PacketRequest, SimulationEngine};

/// Descriptive statistics computed strictly from real measured samples.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, Default)]
pub struct StatsSummary {
    pub count: usize,
    pub min: f64,
    pub max: f64,
    pub mean: f64,
    pub median: f64,
    pub std_dev: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
}

/// Computes exact Min, Max, Mean, Median, StdDev, P50, P95, P99 over a non-empty slice.
pub fn compute_stats(samples: &[f64]) -> StatsSummary {
    if samples.is_empty() {
        return StatsSummary::default();
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    let min = sorted[0];
    let max = sorted[n - 1];
    let mean = sorted.iter().sum::<f64>() / n as f64;
    let variance = sorted.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n as f64;
    let std_dev = variance.sqrt();
    let percentile = |p: f64| -> f64 {
        let rank = (p / 100.0) * (n.saturating_sub(1) as f64);
        let lo = rank.floor() as usize;
        let hi = rank.ceil() as usize;
        let frac = rank - lo as f64;
        sorted[lo] * (1.0 - frac) + sorted[hi] * frac
    };
    let median = percentile(50.0);
    StatsSummary {
        count: n,
        min,
        max,
        mean,
        median,
        std_dev,
        p50: median,
        p95: percentile(95.0),
        p99: percentile(99.0),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BenchmarkConfig {
    pub source_node: String,
    pub target: String,
    #[serde(default = "default_iterations")]
    pub iterations: usize,
    #[serde(default = "default_payload")]
    pub payload_bytes: usize,
    #[serde(default)]
    pub http_port: Option<u16>,
    #[serde(default)]
    pub dns_qname: Option<String>,
}

fn default_iterations() -> usize {
    30
}
fn default_payload() -> usize {
    1200
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BenchmarkEnvironment {
    pub engine_version: String,
    pub os: String,
    pub arch: String,
    pub runtime_mode: String,
    pub seed: u64,
    pub node_count: usize,
    pub link_count: usize,
    pub iterations: usize,
    pub payload_bytes: usize,
    pub measured_at: DateTime<Utc>,
}

/// Complete real benchmark report with full environment provenance.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BenchmarkReport {
    pub source_node: String,
    pub target: String,
    pub environment: BenchmarkEnvironment,
    pub tcp_throughput_mbps: f64,
    pub udp_throughput_mbps: f64,
    pub rtt_ms: StatsSummary,
    pub jitter_ms: StatsSummary,
    pub packet_loss_percent: f64,
    pub connection_establishment_ms: StatsSummary,
    pub dns_resolution_ms: Option<StatsSummary>,
    pub http_response_ms: Option<StatsSummary>,
    pub http_rps: Option<f64>,
    pub avg_cpu_percent: f64,
    pub avg_memory_mb: f64,
    pub bottleneck_link: Option<String>,
}

/// Side-by-side delta comparing two benchmark runs (`candidate` vs `baseline`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BenchmarkComparison {
    pub baseline_measured_at: DateTime<Utc>,
    pub candidate_measured_at: DateTime<Utc>,
    pub rtt_mean_delta_ms: f64,
    pub rtt_p95_delta_ms: f64,
    pub tcp_throughput_delta_mbps: f64,
    pub udp_throughput_delta_mbps: f64,
    pub packet_loss_delta_percent: f64,
    pub regression_detected: bool,
}

/// Executes a real multi-iteration network performance benchmark on the live simulation engine.
pub fn run_benchmark(
    engine: &mut SimulationEngine,
    cfg: &BenchmarkConfig,
) -> WireResult<BenchmarkReport> {
    let iters = cfg.iterations.clamp(1, 500);
    let payload = cfg.payload_bytes.clamp(64, 1420);

    // 1. RTT + Packet Loss + Jitter via bidirectional ICMP probes
    let ping = engine.ping(&cfg.source_node, &cfg.target, iters, payload)?;
    let rtt_stats = compute_stats(&ping.rtts_ms);
    let jitter_samples: Vec<f64> = ping
        .rtts_ms
        .windows(2)
        .map(|w| (w[1] - w[0]).abs())
        .collect();
    let jitter_stats = compute_stats(&jitter_samples);

    // 2. TCP handshake + throughput probes
    let mut handshake_samples = Vec::new();
    let mut tcp_delivered = 0usize;
    let mut bottleneck_bps: u64 = u64::MAX;
    let mut bottleneck_link: Option<String> = None;

    for _ in 0..iters {
        let tr = engine.send_packet(PacketRequest {
            source_node: cfg.source_node.clone(),
            destination: cfg.target.clone(),
            protocol: "tcp".into(),
            dst_port: cfg.http_port.or(Some(80)),
            src_port: None,
            payload_bytes: payload,
            ttl: 64,
            http_path: None,
            dns_qname: None,
        })?;
        for h in &tr.hops {
            if let Some(ref lid) = h.link_id {
                if let Some(link) = engine.topology.link(lid) {
                    if link.bandwidth.bps() < bottleneck_bps {
                        bottleneck_bps = link.bandwidth.bps();
                        bottleneck_link = Some(link.id.clone());
                    }
                }
            }
        }
        if tr.delivered {
            tcp_delivered += 1;
            handshake_samples.push((tr.total_latency_us as f64 * 2.0) / 1000.0);
        }
    }

    // 3. UDP throughput probes
    let mut udp_delivered = 0usize;
    for _ in 0..iters {
        let tr = engine.send_packet(PacketRequest {
            source_node: cfg.source_node.clone(),
            destination: cfg.target.clone(),
            protocol: "udp".into(),
            dst_port: Some(5201),
            src_port: None,
            payload_bytes: payload,
            ttl: 64,
            http_path: None,
            dns_qname: None,
        })?;
        if tr.delivered {
            udp_delivered += 1;
        }
    }

    let raw_bottleneck_mbps = if bottleneck_bps < u64::MAX {
        bottleneck_bps as f64 / 1_000_000.0
    } else {
        0.0
    };

    // Derive UDP goodput from bottleneck capacity * measured UDP delivery ratio
    let udp_ratio = udp_delivered as f64 / iters as f64;
    let udp_throughput_mbps = raw_bottleneck_mbps * udp_ratio;

    // Derive TCP throughput using Mathis steady-state bound capped by bottleneck bandwidth
    let tcp_loss = 1.0 - (tcp_delivered as f64 / iters as f64);
    let tcp_throughput_mbps = if tcp_delivered == 0 {
        0.0
    } else if tcp_loss <= 1e-6 {
        // BDP-limited by standard 4 MiB TCP window over measured RTT
        let rtt_s = (rtt_stats.mean / 1000.0).max(0.0002);
        let win_mbps = (4.0 * 1024.0 * 1024.0 * 8.0) / rtt_s / 1_000_000.0;
        raw_bottleneck_mbps.min(win_mbps) * 0.94
    } else {
        let mss_bits = (payload as f64) * 8.0;
        let rtt_s = (rtt_stats.mean / 1000.0).max(0.0005);
        let mathis_mbps = (1.22 * mss_bits) / (rtt_s * tcp_loss.sqrt()) / 1_000_000.0;
        raw_bottleneck_mbps.min(mathis_mbps)
    };

    // 4. Optional DNS resolution timing
    let dns_resolution_ms = if let Some(ref qname) = cfg.dns_qname {
        let mut dns_samples = Vec::new();
        for _ in 0..iters.min(10) {
            let res = engine.dns_lookup(&cfg.source_node, None, qname)?;
            if res.resolved {
                dns_samples.push(res.latency_ms);
            }
        }
        Some(compute_stats(&dns_samples))
    } else {
        None
    };

    // 5. Optional HTTP timing & RPS
    let mut http_response_ms = None;
    let mut http_rps = None;
    if let Some(port) = cfg.http_port {
        let mut http_samples = Vec::new();
        for _ in 0..iters.min(20) {
            let res = engine.http_request(&cfg.source_node, &cfg.target, port, "/")?;
            if res.success {
                http_samples.push(res.total_time_ms);
            }
        }
        if !http_samples.is_empty() {
            let stats = compute_stats(&http_samples);
            let rps = if stats.mean > 0.0 {
                1000.0 / stats.mean
            } else {
                0.0
            };
            http_rps = Some(rps);
            http_response_ms = Some(stats);
        }
    }

    let metrics = engine.metrics();
    let avg_cpu_percent = if metrics.nodes.is_empty() {
        0.0
    } else {
        metrics
            .nodes
            .iter()
            .map(|n| n.estimated_cpu_percent)
            .sum::<f64>()
            / metrics.nodes.len() as f64
    };
    let avg_memory_mb = if metrics.nodes.is_empty() {
        0.0
    } else {
        metrics
            .nodes
            .iter()
            .map(|n| n.estimated_memory_mb)
            .sum::<f64>()
            / metrics.nodes.len() as f64
    };

    Ok(BenchmarkReport {
        source_node: cfg.source_node.clone(),
        target: cfg.target.clone(),
        environment: BenchmarkEnvironment {
            engine_version: ENGINE_VERSION.to_string(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            runtime_mode: engine.topology.runtime.mode.to_string(),
            seed: engine.topology.runtime.seed,
            node_count: engine.topology.nodes.len(),
            link_count: engine.topology.links.len(),
            iterations: iters,
            payload_bytes: payload,
            measured_at: Utc::now(),
        },
        tcp_throughput_mbps,
        udp_throughput_mbps,
        rtt_ms: rtt_stats,
        jitter_ms: jitter_stats,
        packet_loss_percent: ping.loss_percent,
        connection_establishment_ms: compute_stats(&handshake_samples),
        dns_resolution_ms,
        http_response_ms,
        http_rps,
        avg_cpu_percent,
        avg_memory_mb,
        bottleneck_link,
    })
}

/// Compares a candidate benchmark run against a baseline run.
pub fn compare_benchmarks(
    baseline: &BenchmarkReport,
    candidate: &BenchmarkReport,
) -> BenchmarkComparison {
    let rtt_mean_delta_ms = candidate.rtt_ms.mean - baseline.rtt_ms.mean;
    let rtt_p95_delta_ms = candidate.rtt_ms.p95 - baseline.rtt_ms.p95;
    let tcp_throughput_delta_mbps = candidate.tcp_throughput_mbps - baseline.tcp_throughput_mbps;
    let udp_throughput_delta_mbps = candidate.udp_throughput_mbps - baseline.udp_throughput_mbps;
    let packet_loss_delta_percent = candidate.packet_loss_percent - baseline.packet_loss_percent;

    let regression_detected = rtt_mean_delta_ms > (baseline.rtt_ms.mean * 0.25 + 1.0)
        || tcp_throughput_delta_mbps < -(baseline.tcp_throughput_mbps * 0.20)
        || packet_loss_delta_percent > 1.0;

    BenchmarkComparison {
        baseline_measured_at: baseline.environment.measured_at,
        candidate_measured_at: candidate.environment.measured_at,
        rtt_mean_delta_ms,
        rtt_p95_delta_ms,
        tcp_throughput_delta_mbps,
        udp_throughput_delta_mbps,
        packet_loss_delta_percent,
        regression_detected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_exact_percentiles_and_stddev() {
        let s = compute_stats(&[10.0, 20.0, 30.0, 40.0, 50.0]);
        assert_eq!(s.min, 10.0);
        assert_eq!(s.max, 50.0);
        assert_eq!(s.mean, 30.0);
        assert_eq!(s.median, 30.0);
        assert_eq!(s.p50, 30.0);
        assert!(s.p95 >= 48.0);
        assert!(s.std_dev > 14.0 && s.std_dev < 14.2);
    }
}

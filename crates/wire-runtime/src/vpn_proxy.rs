//! Isolated VPN & Proxy evaluation harness supporting WireGuard, OpenVPN, SOCKS5,
//! HTTP Proxy, Shadowsocks, Xray-core, and sing-box with strict secret redaction
//! and third-party license isolation.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use wire_core::{SecretRedactor, WireResult};
use wire_simulator::{PacketRequest, SimulationEngine};
use wire_topology::ServiceSpec;

/// Metadata & license boundary for external VPN/Proxy software integrations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct VpnIntegrationDescriptor {
    pub id: String,
    pub display_name: String,
    pub binary_name: String,
    pub upstream_license: String,
    pub integration_mode: String,
    pub tunnel_overhead_bytes: u16,
    pub handshake_rtts: f64,
}

/// Returns the catalog of supported external VPN/Proxy integrations and their license separation.
pub fn supported_vpn_proxy_integrations() -> Vec<VpnIntegrationDescriptor> {
    vec![
        VpnIntegrationDescriptor {
            id: "wireguard".into(),
            display_name: "WireGuard".into(),
            binary_name: "wg".into(),
            upstream_license: "GPL-2.0 (kernel) / MIT (userspace)".into(),
            integration_mode: "isolated external process / kernel netns interface".into(),
            tunnel_overhead_bytes: 60,
            handshake_rtts: 1.0,
        },
        VpnIntegrationDescriptor {
            id: "openvpn".into(),
            display_name: "OpenVPN".into(),
            binary_name: "openvpn".into(),
            upstream_license: "GPL-2.0".into(),
            integration_mode: "isolated external process inside lab netns".into(),
            tunnel_overhead_bytes: 69,
            handshake_rtts: 3.0,
        },
        VpnIntegrationDescriptor {
            id: "socks5".into(),
            display_name: "SOCKS5 Proxy".into(),
            binary_name: "builtin/external".into(),
            upstream_license: "MIT (Nero Wire model) / external binary".into(),
            integration_mode: "RFC 1928 handshake model or isolated lab proxy".into(),
            tunnel_overhead_bytes: 10,
            handshake_rtts: 2.0,
        },
        VpnIntegrationDescriptor {
            id: "http_proxy".into(),
            display_name: "HTTP CONNECT Proxy".into(),
            binary_name: "builtin/external".into(),
            upstream_license: "MIT (Nero Wire model) / external binary".into(),
            integration_mode: "RFC 9110 CONNECT model or isolated lab proxy".into(),
            tunnel_overhead_bytes: 24,
            handshake_rtts: 2.0,
        },
        VpnIntegrationDescriptor {
            id: "shadowsocks".into(),
            display_name: "Shadowsocks".into(),
            binary_name: "sslocal".into(),
            upstream_license: "MIT (shadowsocks-rust)".into(),
            integration_mode: "isolated external process inside lab netns".into(),
            tunnel_overhead_bytes: 34,
            handshake_rtts: 1.5,
        },
        VpnIntegrationDescriptor {
            id: "xray".into(),
            display_name: "Xray-core".into(),
            binary_name: "xray".into(),
            upstream_license: "MPL-2.0".into(),
            integration_mode: "isolated external process inside lab netns".into(),
            tunnel_overhead_bytes: 48,
            handshake_rtts: 2.0,
        },
        VpnIntegrationDescriptor {
            id: "sing_box".into(),
            display_name: "sing-box".into(),
            binary_name: "sing-box".into(),
            upstream_license: "GPL-3.0".into(),
            integration_mode: "isolated external process inside lab netns".into(),
            tunnel_overhead_bytes: 48,
            handshake_rtts: 2.0,
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct VpnProxyEvalConfig {
    pub label: String,
    pub protocol_id: String,
    pub client_node: String,
    pub gateway_node: String,
    pub target_node: String,
    #[serde(default = "default_probes")]
    pub probe_count: usize,
    #[serde(default = "default_payload")]
    pub payload_bytes: usize,
    #[serde(default)]
    pub dns_test_hostname: Option<String>,
    /// Optional raw config snippet — always redacted before logging or reporting.
    #[serde(default)]
    pub redacted_config_summary: Option<String>,
}

fn default_probes() -> usize {
    20
}
fn default_payload() -> usize {
    1200
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct VpnProxyEvalResult {
    pub label: String,
    pub protocol_id: String,
    pub tunnel_established: bool,
    pub connect_time_ms: f64,
    pub avg_latency_ms: f64,
    pub jitter_ms: f64,
    pub packet_loss_percent: f64,
    pub effective_throughput_mbps: f64,
    pub effective_mtu: u16,
    pub stability_score: f64,
    pub dns_resolved_in_lab: Option<bool>,
    pub estimated_cpu_percent: f64,
    pub estimated_memory_mb: f64,
    pub redacted_config_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct VpnProxyComparison {
    pub results: Vec<VpnProxyEvalResult>,
    pub fastest_latency_label: Option<String>,
    pub highest_throughput_label: Option<String>,
    pub most_stable_label: Option<String>,
}

/// Evaluates a VPN or Proxy tunnel configuration end-to-end inside an isolated lab simulation.
pub fn evaluate_vpn_proxy_tunnel(
    engine: &mut SimulationEngine,
    cfg: &VpnProxyEvalConfig,
) -> WireResult<VpnProxyEvalResult> {
    let descriptor = supported_vpn_proxy_integrations()
        .into_iter()
        .find(|d| d.id == cfg.protocol_id)
        .unwrap_or(VpnIntegrationDescriptor {
            id: cfg.protocol_id.clone(),
            display_name: cfg.protocol_id.clone(),
            binary_name: "external".into(),
            upstream_license: "External".into(),
            integration_mode: "isolated lab".into(),
            tunnel_overhead_bytes: 48,
            handshake_rtts: 2.0,
        });

    let probe_count = cfg.probe_count.clamp(1, 200);
    let mut rtts_ms = Vec::new();
    let mut total_bytes_delivered = 0usize;
    let mut total_time_us = 0u64;

    let gw_node = engine.topology.node(&cfg.gateway_node);
    let gw_service_running = gw_node
        .map(|n| {
            let has_vpn_or_proxy = n
                .services
                .iter()
                .any(|s| matches!(s, ServiceSpec::Vpn { .. } | ServiceSpec::Proxy { .. }));
            !has_vpn_or_proxy
                || n.services.iter().any(|s| {
                    s.is_running()
                        && matches!(
                            (cfg.protocol_id.as_str(), s),
                            ("wireguard" | "openvpn" | "ipsec", ServiceSpec::Vpn { .. })
                                | (_, ServiceSpec::Proxy { .. })
                        )
                })
        })
        .unwrap_or(false);

    // 1. Tunnel handshake to gateway
    let (tunnel_established, connect_time_ms) = if cfg.client_node == cfg.gateway_node {
        (gw_service_running, 0.0)
    } else {
        let gw_ping = engine.ping(&cfg.client_node, &cfg.gateway_node, 2, 64)?;
        let ok = gw_service_running && gw_ping.received > 0;
        let ct = if ok {
            gw_ping.avg_ms * descriptor.handshake_rtts
        } else {
            0.0
        };
        (ok, ct)
    };

    // 2. End-to-end payload probes genuinely routed through client -> gateway (encapsulated) -> target
    let encap_bytes = cfg
        .payload_bytes
        .saturating_add(descriptor.tunnel_overhead_bytes as usize);
    let tunnel_proto = match cfg.protocol_id.as_str() {
        "socks5" | "http_proxy" | "xray" | "sing_box" => "tcp",
        _ => "udp",
    };
    let tunnel_port = match cfg.protocol_id.as_str() {
        "wireguard" => 51820,
        "openvpn" => 1194,
        "socks5" => 1080,
        "http_proxy" => 8080,
        _ => 443,
    };

    let mut path_min_bw_mbps = f64::INFINITY;
    let mut path_min_mtu = u16::MAX;
    let mut traversed_links: HashSet<String> = HashSet::new();

    if tunnel_established {
        for _ in 0..probe_count {
            let mut one_way_us = 0u64;
            let mut delivered = true;

            if cfg.client_node != cfg.gateway_node {
                let leg1 = engine.send_packet(PacketRequest {
                    source_node: cfg.client_node.clone(),
                    destination: cfg.gateway_node.clone(),
                    protocol: tunnel_proto.into(),
                    dst_port: Some(tunnel_port),
                    src_port: None,
                    payload_bytes: encap_bytes,
                    ttl: 64,
                    http_path: None,
                    dns_qname: None,
                })?;
                for h in &leg1.hops {
                    if let Some(ref lid) = h.link_id {
                        if let Some(l) = engine.topology.link(lid) {
                            traversed_links.insert(lid.clone());
                            path_min_bw_mbps =
                                path_min_bw_mbps.min(l.directional_params(&h.node_id).0.mbps());
                            path_min_mtu = path_min_mtu.min(l.mtu);
                        }
                    }
                }
                if !leg1.delivered {
                    delivered = false;
                } else {
                    one_way_us = one_way_us.saturating_add(leg1.total_latency_us);
                }
            }

            if delivered && cfg.gateway_node != cfg.target_node {
                let leg2 = engine.send_packet(PacketRequest {
                    source_node: cfg.gateway_node.clone(),
                    destination: cfg.target_node.clone(),
                    protocol: "tcp".into(),
                    dst_port: Some(80),
                    src_port: None,
                    payload_bytes: cfg.payload_bytes,
                    ttl: 64,
                    http_path: None,
                    dns_qname: None,
                })?;
                for h in &leg2.hops {
                    if let Some(ref lid) = h.link_id {
                        if let Some(l) = engine.topology.link(lid) {
                            traversed_links.insert(lid.clone());
                            path_min_bw_mbps =
                                path_min_bw_mbps.min(l.directional_params(&h.node_id).0.mbps());
                            path_min_mtu = path_min_mtu.min(l.mtu);
                        }
                    }
                }
                if !leg2.delivered {
                    delivered = false;
                } else {
                    one_way_us = one_way_us.saturating_add(leg2.total_latency_us);
                }
            }

            if delivered {
                let rtt_ms = (one_way_us as f64 * 2.0) / 1000.0;
                rtts_ms.push(rtt_ms);
                total_bytes_delivered += cfg.payload_bytes;
                total_time_us += one_way_us.max(1);
            }
        }
    }

    let delivered = rtts_ms.len();
    let loss_pct = ((probe_count - delivered) as f64 / probe_count as f64) * 100.0;
    let avg_lat = if delivered > 0 {
        rtts_ms.iter().sum::<f64>() / delivered as f64
    } else {
        0.0
    };
    let jitter = if delivered > 1 {
        let diffs: f64 = rtts_ms.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        diffs / (delivered - 1) as f64
    } else {
        0.0
    };

    // Compute bottleneck bandwidth and path MTU strictly across traversed links
    let base_bw = if path_min_bw_mbps.is_finite() {
        path_min_bw_mbps
    } else {
        0.0
    };
    let payload_efficiency = cfg.payload_bytes as f64 / encap_bytes.max(1) as f64;
    let effective_throughput_mbps = if delivered > 0 && total_time_us > 0 {
        let loss_penalty = (1.0 - (loss_pct / 100.0)).max(0.0);
        base_bw * payload_efficiency * loss_penalty
    } else {
        0.0
    };

    let min_mtu = if path_min_mtu < u16::MAX {
        path_min_mtu
    } else {
        1500
    };
    let effective_mtu = min_mtu.saturating_sub(descriptor.tunnel_overhead_bytes);

    let dns_resolved = if let Some(ref host) = cfg.dns_test_hostname {
        Some(engine.dns_lookup(&cfg.client_node, None, host)?.resolved)
    } else {
        None
    };

    let stability_score = if !tunnel_established {
        0.0
    } else {
        (100.0 - loss_pct * 2.5 - (jitter * 0.5).min(30.0)).clamp(0.0, 100.0)
    };

    let redacted_note = cfg
        .redacted_config_summary
        .as_deref()
        .map(SecretRedactor::redact);

    // Protocol-specific & throughput-proportional CPU/memory model (kernel WireGuard vs userspace TLS/proxy)
    let (base_cpu, cpu_per_100mbps, base_mem_mb) = match descriptor.id.as_str() {
        "wireguard" => (0.6, 1.4, 8.0),
        "socks5" | "http_proxy" => (0.9, 1.8, 14.0),
        "shadowsocks" => (1.3, 2.6, 18.0),
        "xray" | "sing_box" => (1.8, 3.2, 34.0),
        "openvpn" => (2.4, 4.8, 28.0),
        _ => (1.5, 3.0, 22.0),
    };
    let estimated_cpu_percent = if tunnel_established {
        (base_cpu + (effective_throughput_mbps / 100.0) * cpu_per_100mbps).min(95.0)
    } else {
        0.2
    };
    let estimated_memory_mb = if tunnel_established {
        base_mem_mb + (total_bytes_delivered as f64 / (1024.0 * 1024.0)) * 0.5
    } else {
        base_mem_mb * 0.5
    };

    Ok(VpnProxyEvalResult {
        label: cfg.label.clone(),
        protocol_id: cfg.protocol_id.clone(),
        tunnel_established,
        connect_time_ms,
        avg_latency_ms: avg_lat,
        jitter_ms: jitter,
        packet_loss_percent: loss_pct,
        effective_throughput_mbps,
        effective_mtu,
        stability_score,
        dns_resolved_in_lab: dns_resolved,
        estimated_cpu_percent,
        estimated_memory_mb,
        redacted_config_note: redacted_note,
    })
}

/// Evaluates and compares multiple VPN/Proxy configurations under identical lab conditions.
pub fn compare_vpn_configs(
    engine: &mut SimulationEngine,
    configs: &[VpnProxyEvalConfig],
) -> WireResult<VpnProxyComparison> {
    let baseline = engine.snapshot();
    let mut results = Vec::with_capacity(configs.len());
    for c in configs {
        engine.restore_snapshot(&baseline);
        results.push(evaluate_vpn_proxy_tunnel(engine, c)?);
    }
    engine.restore_snapshot(&baseline);
    let fastest_latency_label = results
        .iter()
        .filter(|r| r.tunnel_established && r.packet_loss_percent < 100.0 && r.avg_latency_ms > 0.0)
        .min_by(|a, b| a.avg_latency_ms.total_cmp(&b.avg_latency_ms))
        .map(|r| r.label.clone());
    let highest_throughput_label = results
        .iter()
        .filter(|r| r.tunnel_established)
        .max_by(|a, b| {
            a.effective_throughput_mbps
                .total_cmp(&b.effective_throughput_mbps)
        })
        .map(|r| r.label.clone());
    let most_stable_label = results
        .iter()
        .max_by(|a, b| a.stability_score.total_cmp(&b.stability_score))
        .map(|r| r.label.clone());

    Ok(VpnProxyComparison {
        results,
        fastest_latency_label,
        highest_throughput_label,
        most_stable_label,
    })
}

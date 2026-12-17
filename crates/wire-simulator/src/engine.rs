//! Core Discrete-Event Simulation Engine orchestrating virtual time, statistical links,
//! L2 switching, L3 routing, firewalling, built-in network services, packet capture, and snapshots.

use crate::event::{SimClock, SimEvent, SimEventKind, SimLogEvent};
use crate::firewall::FirewallState;
use crate::router::RoutingEngine;
use crate::switch::SwitchState;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use wire_core::{
    Bandwidth, CidrAddr, DeterministicRng, InputLimits, MacAddress, PacketLoss, SimDuration,
    WireError, WireResult,
};
use wire_packet::{
    parse_ethernet_frame, PacketBuilder, PacketCaptureBuffer, PacketDirection, TcpFlags,
};
use wire_topology::{FirewallChain, LbAlgorithm, Link, Node, RouteEntry, ServiceSpec, Topology};

/// Reason a simulated packet was dropped before reaching its destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    NodeDisabled,
    LinkDown,
    NoRoute,
    RoutingLoopTtlExpired,
    FirewallBlocked,
    MtuExceeded,
    QueueFull,
    PacketLoss,
    PacketCorrupted,
    ServiceUnavailable,
    VlanMismatch,
}

/// Single hop recorded while tracing a packet through the simulated network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TraceHop {
    pub step: usize,
    pub node_id: String,
    pub interface: String,
    pub link_id: Option<String>,
    pub timestamp_us: u64,
    pub hop_latency_us: u64,
    pub action: String,
    pub detail: String,
}

/// Request specification for injecting a simulated packet/transaction.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PacketRequest {
    pub source_node: String,
    pub destination: String,
    #[serde(default = "default_proto")]
    pub protocol: String,
    #[serde(default)]
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub src_port: Option<u16>,
    #[serde(default = "default_payload_bytes")]
    pub payload_bytes: usize,
    #[serde(default = "default_ttl")]
    pub ttl: u8,
    #[serde(default)]
    pub http_path: Option<String>,
    #[serde(default)]
    pub dns_qname: Option<String>,
}

fn default_proto() -> String {
    "icmp".into()
}
fn default_payload_bytes() -> usize {
    64
}
fn default_ttl() -> u8 {
    64
}

/// Complete hop-by-hop result of sending a simulated packet.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PacketTraceResult {
    pub trace_id: u64,
    pub source_node: String,
    pub source_ip: Option<IpAddr>,
    pub destination_node: Option<String>,
    pub destination_ip: Option<IpAddr>,
    #[serde(default)]
    pub destination_port: Option<u16>,
    pub delivered: bool,
    pub total_latency_us: u64,
    pub hops: Vec<TraceHop>,
    pub drop_reason: Option<DropReason>,
    pub drop_node: Option<String>,
    pub drop_detail: Option<String>,
    pub blocking_firewall_rule: Option<String>,
    pub captured_packet_ids: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PingResult {
    pub source_node: String,
    pub target: String,
    pub target_ip: Option<IpAddr>,
    pub sent: usize,
    pub received: usize,
    pub loss_percent: f64,
    pub rtts_ms: Vec<f64>,
    #[serde(default)]
    pub probe_rtts_ms: Vec<Option<f64>>,
    pub min_ms: f64,
    pub avg_ms: f64,
    pub max_ms: f64,
    pub traces: Vec<PacketTraceResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TracerouteHop {
    pub ttl: u8,
    pub node_id: Option<String>,
    pub ip: Option<IpAddr>,
    pub rtt_ms: Option<f64>,
    pub reached_destination: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DnsLookupResult {
    pub source_node: String,
    pub dns_server: Option<String>,
    pub qname: String,
    pub resolved: bool,
    pub answers: Vec<String>,
    pub latency_ms: f64,
    pub error: Option<String>,
    pub trace: Option<PacketTraceResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HttpResponseResult {
    pub source_node: String,
    pub target: String,
    pub resolved_ip: Option<IpAddr>,
    pub status_code: Option<u16>,
    pub body: Option<String>,
    pub backend_node: Option<String>,
    pub total_time_ms: f64,
    pub handshake_time_ms: f64,
    pub success: bool,
    pub error: Option<String>,
    pub trace: Option<PacketTraceResult>,
}

/// Live runtime metrics for a single link.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct LinkMetricsSnapshot {
    pub link_id: String,
    pub up: bool,
    pub bandwidth_bps: u64,
    pub configured_latency_ms: f64,
    pub configured_jitter_ms: f64,
    pub configured_loss_percent: f64,
    pub packets_transmitted: u64,
    pub bytes_transmitted: u64,
    pub packets_dropped_loss: u64,
    pub packets_dropped_queue: u64,
    pub packets_dropped_mtu: u64,
    pub packets_corrupted: u64,
    pub packets_duplicated: u64,
    pub packets_reordered: u64,
    pub current_queue_depth: usize,
    pub last_observed_latency_us: u64,
    pub utilization_percent: f64,
}

/// Live runtime metrics for a single node.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct NodeMetricsSnapshot {
    pub node_id: String,
    pub enabled: bool,
    pub packets_tx: u64,
    pub packets_rx: u64,
    pub packets_forwarded: u64,
    pub packets_dropped: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub active_services: usize,
    pub estimated_cpu_percent: f64,
    pub estimated_memory_mb: f64,
}

/// Aggregate simulation telemetry snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SimulationMetrics {
    pub clock: SimClock,
    pub total_packets_sent: u64,
    pub total_packets_delivered: u64,
    pub total_packets_dropped: u64,
    pub pending_queue_events: usize,
    pub captured_packets: usize,
    pub conntrack_entries: usize,
    pub blocked_stp_ports: Vec<String>,
    pub links: Vec<LinkMetricsSnapshot>,
    pub nodes: Vec<NodeMetricsSnapshot>,
}

/// Serializable full Simulation Runtime Snapshot (for deterministic restore/replay/diff).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationSnapshot {
    pub topology: Topology,
    pub clock: SimClock,
    pub seed: u64,
    #[serde(default)]
    pub rng_word_pos: u128,
    pub next_seq: u64,
    pub next_packet_id: u64,
    pub next_trace_id: u64,
    pub switch_state: SwitchState,
    pub firewall_state: FirewallState,
    pub link_runtime: BTreeMap<String, LinkRuntimeState>,
    pub node_runtime: BTreeMap<String, NodeRuntimeState>,
    pub dhcp_leases: BTreeMap<String, String>,
    pub event_log: Vec<SimLogEvent>,
    #[serde(default)]
    pub pending_events: Vec<SimEvent>,
    #[serde(default)]
    pub total_sent: u64,
    #[serde(default)]
    pub total_delivered: u64,
    #[serde(default)]
    pub total_dropped: u64,
    #[serde(default)]
    pub lb_cursor: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinkRuntimeState {
    pub busy_until_us: u64,
    #[serde(default)]
    pub fwd_busy_until_us: u64,
    #[serde(default)]
    pub rev_busy_until_us: u64,
    pub queue_depth: usize,
    #[serde(default)]
    pub fwd_departures_us: Vec<u64>,
    #[serde(default)]
    pub rev_departures_us: Vec<u64>,
    #[serde(default)]
    pub fwd_queued_bytes: usize,
    #[serde(default)]
    pub rev_queued_bytes: usize,
    pub packets_transmitted: u64,
    pub bytes_transmitted: u64,
    pub packets_dropped_loss: u64,
    pub packets_dropped_queue: u64,
    pub packets_dropped_mtu: u64,
    pub packets_corrupted: u64,
    pub packets_duplicated: u64,
    pub packets_reordered: u64,
    pub last_observed_latency_us: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeRuntimeState {
    pub packets_tx: u64,
    pub packets_rx: u64,
    pub packets_forwarded: u64,
    pub packets_dropped: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

/// Deterministic Discrete-Event Simulation Engine.
#[derive(Debug, Clone)]
pub struct SimulationEngine {
    pub topology: Topology,
    pub clock: SimClock,
    rng: DeterministicRng,
    queue: BinaryHeap<SimEvent>,
    next_seq: u64,
    next_packet_id: u64,
    next_trace_id: u64,
    pub switch_state: SwitchState,
    pub firewall_state: FirewallState,
    pub capture: PacketCaptureBuffer,
    link_runtime: BTreeMap<String, LinkRuntimeState>,
    node_runtime: BTreeMap<String, NodeRuntimeState>,
    pub dhcp_leases: BTreeMap<String, String>,
    lb_cursor: HashMap<String, usize>,
    pub event_log: Vec<SimLogEvent>,
    total_sent: u64,
    total_delivered: u64,
    total_dropped: u64,
}

impl SimulationEngine {
    /// Creates a new deterministic simulation engine from a validated [`Topology`].
    pub fn new(mut topology: Topology) -> Self {
        topology.normalize();
        let seed = topology.runtime.seed;
        let time_scale = topology.runtime.time_scale.max(0.01);
        let mut engine = Self {
            rng: DeterministicRng::new(seed),
            clock: SimClock {
                now_us: 0,
                running: false,
                paused: false,
                time_scale,
                events_processed: 0,
            },
            queue: BinaryHeap::new(),
            next_seq: 1,
            next_packet_id: 1,
            next_trace_id: 1,
            switch_state: SwitchState::new(),
            firewall_state: FirewallState::new(),
            capture: PacketCaptureBuffer::new(&InputLimits::default()),
            link_runtime: BTreeMap::new(),
            node_runtime: BTreeMap::new(),
            dhcp_leases: BTreeMap::new(),
            lb_cursor: HashMap::new(),
            event_log: Vec::new(),
            total_sent: 0,
            total_delivered: 0,
            total_dropped: 0,
            topology,
        };
        engine.init_runtime_tables();
        engine
    }

    fn init_runtime_tables(&mut self) {
        for n in &self.topology.nodes {
            self.node_runtime.entry(n.id.clone()).or_default();
        }
        let scheduled_changes: Vec<(u64, SimEventKind)> = self
            .topology
            .links
            .iter()
            .flat_map(|l| {
                self.link_runtime.entry(l.id.clone()).or_default();
                l.schedule.iter().map(|s| {
                    (
                        s.at.as_us(),
                        SimEventKind::LinkConditionChange {
                            link_id: l.id.clone(),
                            bandwidth: s.bandwidth,
                            latency: s.latency,
                            jitter: s.jitter,
                            packet_loss: s.packet_loss,
                            up: s.up,
                        },
                    )
                })
            })
            .collect();

        for (at_us, kind) in scheduled_changes {
            self.schedule_event(at_us, kind);
        }

        let blocked = self.switch_state.detect_and_block_loops(&self.topology);
        for port in blocked {
            self.log_event(
                "stp_loop_blocked",
                None,
                None,
                format!("L2 loop detected; placed switch port '{port}' in blocking state"),
                serde_json::json!({ "port": port }),
            );
        }
    }

    pub fn start(&mut self) {
        self.clock.running = true;
        self.clock.paused = false;
        self.log_event(
            "sim_started",
            None,
            None,
            format!(
                "simulation started (seed={}, nodes={}, links={})",
                self.topology.runtime.seed,
                self.topology.nodes.len(),
                self.topology.links.len()
            ),
            serde_json::json!({ "seed": self.topology.runtime.seed }),
        );
    }

    pub fn stop(&mut self) {
        self.clock.running = false;
        self.clock.paused = false;
        self.log_event(
            "sim_stopped",
            None,
            None,
            "simulation stopped".into(),
            serde_json::json!({}),
        );
    }

    pub fn pause(&mut self) {
        self.clock.paused = true;
        self.log_event(
            "sim_paused",
            None,
            None,
            "simulation paused".into(),
            serde_json::json!({}),
        );
    }

    pub fn resume(&mut self) {
        self.clock.paused = false;
        self.clock.running = true;
        self.log_event(
            "sim_resumed",
            None,
            None,
            "simulation resumed".into(),
            serde_json::json!({}),
        );
    }

    pub fn set_time_scale(&mut self, scale: f64) -> WireResult<()> {
        if !scale.is_finite() || scale <= 0.0 || scale > 10_000.0 {
            return Err(WireError::InvalidInput(
                "time_scale must be within (0.0, 10000.0]".into(),
            ));
        }
        self.clock.time_scale = scale;
        Ok(())
    }

    pub fn schedule_event(&mut self, time_us: u64, kind: SimEventKind) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.queue.push(SimEvent { time_us, seq, kind });
        seq
    }

    /// Executes exactly one event from the discrete-event priority queue.
    pub fn step(&mut self) -> Option<SimLogEvent> {
        let ev = self.queue.pop()?;
        if ev.time_us > self.clock.now_us {
            self.clock.now_us = ev.time_us;
        }
        self.clock.events_processed += 1;
        match ev.kind {
            SimEventKind::LinkConditionChange {
                link_id,
                bandwidth,
                latency,
                jitter,
                packet_loss,
                up,
            } => {
                if let Some(link) = self.topology.link_mut(&link_id) {
                    if let Some(b) = bandwidth {
                        link.bandwidth = b;
                    }
                    if let Some(l) = latency {
                        link.latency = l;
                    }
                    if let Some(j) = jitter {
                        link.jitter = j;
                    }
                    if let Some(p) = packet_loss {
                        link.packet_loss = p;
                    }
                    if let Some(u) = up {
                        link.up = u;
                    }
                }
                self.switch_state.detect_and_block_loops(&self.topology);
                Some(self.log_event(
                    "link_updated",
                    None,
                    Some(link_id.clone()),
                    format!("scheduled link update applied on '{link_id}'"),
                    serde_json::json!({ "up": up }),
                ))
            }
            SimEventKind::NodeStateChange { node_id, enabled } => {
                if let Some(n) = self.topology.node_mut(&node_id) {
                    n.enabled = enabled;
                }
                self.switch_state.detect_and_block_loops(&self.topology);
                Some(self.log_event(
                    "node_state",
                    Some(node_id.clone()),
                    None,
                    format!("node '{node_id}' enabled={enabled}"),
                    serde_json::json!({ "enabled": enabled }),
                ))
            }
            SimEventKind::ServiceStateChange {
                node_id,
                service_kind,
                running,
            } => {
                if let Some(n) = self.topology.node_mut(&node_id) {
                    for s in &mut n.services {
                        if s.kind_name() == service_kind {
                            s.set_running(running);
                        }
                    }
                }
                Some(self.log_event(
                    "service_state",
                    Some(node_id.clone()),
                    None,
                    format!("service '{service_kind}' on '{node_id}' running={running}"),
                    serde_json::json!({ "service": service_kind, "running": running }),
                ))
            }
            SimEventKind::PacketArrive {
                trace_id,
                to_node,
                to_iface,
                link_id,
                raw_frame,
                ..
            } => {
                let pkt_id = self.next_packet_id;
                self.next_packet_id += 1;
                let parsed = parse_ethernet_frame(
                    pkt_id,
                    self.clock.now_us,
                    &to_node,
                    &to_iface,
                    PacketDirection::Inbound,
                    &raw_frame,
                );
                self.capture.push(parsed);
                Some(self.log_event(
                    "packet_arrive",
                    Some(to_node),
                    Some(link_id),
                    format!("trace #{trace_id} arrived on {to_iface}"),
                    serde_json::json!({ "trace_id": trace_id }),
                ))
            }
        }
    }

    /// Advances virtual clock up to `target_us`, processing all scheduled events up to that time.
    pub fn run_until(&mut self, target_us: u64) -> usize {
        let mut count = 0usize;
        while let Some(peek) = self.queue.peek() {
            if peek.time_us > target_us {
                break;
            }
            self.step();
            count += 1;
        }
        if target_us > self.clock.now_us {
            self.clock.now_us = target_us;
        }
        count
    }

    /// Live mutation of link impairment parameters.
    #[allow(clippy::too_many_arguments)]
    pub fn set_link_conditions(
        &mut self,
        link_id: &str,
        bandwidth: Option<Bandwidth>,
        latency: Option<SimDuration>,
        jitter: Option<SimDuration>,
        packet_loss: Option<PacketLoss>,
        corruption: Option<PacketLoss>,
        duplication: Option<PacketLoss>,
        reordering: Option<PacketLoss>,
        mtu: Option<u16>,
        up: Option<bool>,
    ) -> WireResult<Link> {
        let link = self
            .topology
            .link_mut(link_id)
            .ok_or_else(|| WireError::NotFound(format!("link '{link_id}' not found")))?;
        if let Some(b) = bandwidth {
            link.bandwidth = b;
        }
        if let Some(l) = latency {
            link.latency = l;
        }
        if let Some(j) = jitter {
            link.jitter = j;
        }
        if let Some(p) = packet_loss {
            link.packet_loss = p;
        }
        if let Some(c) = corruption {
            link.packet_corruption = c;
        }
        if let Some(d) = duplication {
            link.packet_duplication = d;
        }
        if let Some(r) = reordering {
            link.packet_reordering = r;
        }
        if let Some(m) = mtu {
            link.mtu = m;
        }
        if let Some(u) = up {
            link.up = u;
        }
        let cloned = link.clone();
        self.switch_state.detect_and_block_loops(&self.topology);
        self.log_event(
            "link_updated",
            None,
            Some(link_id.to_string()),
            format!(
                "link '{link_id}' updated: bw={}, latency={}, jitter={}, loss={}, up={}",
                cloned.bandwidth, cloned.latency, cloned.jitter, cloned.packet_loss, cloned.up
            ),
            serde_json::json!({
                "bandwidth": cloned.bandwidth.to_string(),
                "latency_ms": cloned.latency.as_ms_f64(),
                "loss_percent": cloned.packet_loss.percent(),
                "up": cloned.up,
            }),
        );
        Ok(cloned)
    }

    pub fn set_node_enabled(&mut self, node_id: &str, enabled: bool) -> WireResult<()> {
        let node = self
            .topology
            .node_mut(node_id)
            .ok_or_else(|| WireError::NotFound(format!("node '{node_id}' not found")))?;
        node.enabled = enabled;
        self.switch_state.detect_and_block_loops(&self.topology);
        self.log_event(
            "node_state",
            Some(node_id.to_string()),
            None,
            format!("node '{node_id}' set enabled={enabled}"),
            serde_json::json!({ "enabled": enabled }),
        );
        Ok(())
    }

    pub fn set_service_running(
        &mut self,
        node_id: &str,
        service_kind: &str,
        running: bool,
    ) -> WireResult<()> {
        let node = self
            .topology
            .node_mut(node_id)
            .ok_or_else(|| WireError::NotFound(format!("node '{node_id}' not found")))?;
        let mut found = false;
        for s in &mut node.services {
            if s.kind_name() == service_kind {
                s.set_running(running);
                found = true;
            }
        }
        if !found {
            return Err(WireError::NotFound(format!(
                "service '{service_kind}' not configured on node '{node_id}'"
            )));
        }
        self.log_event(
            "service_state",
            Some(node_id.to_string()),
            None,
            format!("service '{service_kind}' on '{node_id}' running={running}"),
            serde_json::json!({ "service": service_kind, "running": running }),
        );
        Ok(())
    }

    /// Resolves a destination string (IP address, node ID, or DNS name via configured DNS server).
    pub fn resolve_destination(&self, dst: &str) -> Option<(Option<String>, IpAddr)> {
        if let Ok(ip) = dst.parse::<IpAddr>() {
            let owner = self.topology.find_ip_owner(ip).map(|(n, _)| n.id.clone());
            return Some((owner, ip));
        }
        if let Some(ip) = self.topology.primary_ip(dst) {
            return Some((Some(dst.to_string()), ip));
        }
        // Check authoritative DNS records in topology
        for node in &self.topology.nodes {
            if !node.enabled {
                continue;
            }
            for svc in &node.services {
                if let ServiceSpec::Dns {
                    records, running, ..
                } = svc
                {
                    if *running {
                        if let Some(addrs) = records.get(dst) {
                            if let Some(first) = addrs.first() {
                                if let Ok(ip) = first.parse::<IpAddr>() {
                                    let owner =
                                        self.topology.find_ip_owner(ip).map(|(n, _)| n.id.clone());
                                    return Some((owner, ip));
                                }
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// Sends a real encoded binary packet hop-by-hop through the simulated topology,
    /// enforcing L2 switching, L3 routing, stateful firewalls, NAT, link impairments,
    /// MTU, TTL, and capturing real `ParsedPacket` frames at every hop.
    pub fn send_packet(&mut self, req: PacketRequest) -> WireResult<PacketTraceResult> {
        self.send_packet_internal(req, FrameOverride::None, true)
    }

    /// Sends a simulated packet while keeping `self.clock.now_us` fixed at the burst injection
    /// timestamp, enabling concurrent FIFO queueing, burst absorption, and `QueueFull` testing.
    pub fn send_packet_burst(&mut self, req: PacketRequest) -> WireResult<PacketTraceResult> {
        self.send_packet_internal(req, FrameOverride::None, false)
    }

    fn send_packet_internal(
        &mut self,
        req: PacketRequest,
        frame_override: FrameOverride,
        advance_clock: bool,
    ) -> WireResult<PacketTraceResult> {
        // Apply any scheduled discrete events (e.g. Link.schedule) due at or before current virtual clock
        let due_clock = self.clock.now_us;
        while let Some(peek) = self.queue.peek() {
            if peek.time_us <= due_clock {
                self.step();
            } else {
                break;
            }
        }

        let src_node = self
            .topology
            .node(&req.source_node)
            .ok_or_else(|| {
                WireError::NotFound(format!("source node '{}' not found", req.source_node))
            })?
            .clone();

        let trace_id = self.next_trace_id;
        self.next_trace_id += 1;
        self.total_sent += 1;

        if !src_node.enabled {
            self.total_dropped += 1;
            return Ok(PacketTraceResult {
                trace_id,
                source_node: req.source_node.clone(),
                source_ip: self.topology.primary_ip(&req.source_node),
                destination_node: None,
                destination_ip: None,
                destination_port: req.dst_port,
                delivered: false,
                total_latency_us: 0,
                hops: vec![],
                drop_reason: Some(DropReason::NodeDisabled),
                drop_node: Some(req.source_node),
                drop_detail: Some("source node is disabled".into()),
                blocking_firewall_rule: None,
                captured_packet_ids: vec![],
            });
        }

        let Some((dst_node_opt, initial_dst_ip)) = self.resolve_destination(&req.destination)
        else {
            self.total_dropped += 1;
            return Ok(PacketTraceResult {
                trace_id,
                source_node: req.source_node.clone(),
                source_ip: self.topology.primary_ip(&req.source_node),
                destination_node: None,
                destination_ip: None,
                destination_port: req.dst_port,
                delivered: false,
                total_latency_us: 0,
                hops: vec![],
                drop_reason: Some(DropReason::NoRoute),
                drop_node: Some(req.source_node),
                drop_detail: Some(format!(
                    "unable to resolve destination '{}'",
                    req.destination
                )),
                blocking_firewall_rule: None,
                captured_packet_ids: vec![],
            });
        };

        let mut dst_ip = initial_dst_ip;
        // RFC 6724 / Linux-like source IP selection: prefer the IP of the actual egress interface
        // chosen by the routing table on multi-homed routers/hosts, falling back to first matching IP.
        let egress_iface_ip = RoutingEngine::lookup(
            &self.topology,
            &self.switch_state,
            &src_node.id,
            dst_ip,
            trace_id,
        )
        .and_then(|dec| src_node.interface(&dec.egress_interface))
        .and_then(|iface| {
            if dst_ip.is_ipv4() {
                iface.address.filter(|c| c.is_ipv4()).map(|c| c.addr())
            } else {
                iface
                    .ipv6_address
                    .map(|c| c.addr())
                    .or_else(|| iface.address.filter(|c| c.is_ipv6()).map(|c| c.addr()))
            }
        });
        let mut src_ip = egress_iface_ip
            .or_else(|| pick_matching_ip(&src_node, dst_ip))
            .or_else(|| self.topology.primary_ip(&src_node.id));
        let Some(mut cur_src_ip) = src_ip else {
            self.total_dropped += 1;
            return Ok(PacketTraceResult {
                trace_id,
                source_node: req.source_node.clone(),
                source_ip: None,
                destination_node: dst_node_opt,
                destination_ip: Some(dst_ip),
                destination_port: req.dst_port,
                delivered: false,
                total_latency_us: 0,
                hops: vec![],
                drop_reason: Some(DropReason::NoRoute),
                drop_node: Some(req.source_node),
                drop_detail: Some("source node has no configured IP address".into()),
                blocking_firewall_rule: None,
                captured_packet_ids: vec![],
            });
        };

        let proto_lower = req.protocol.to_ascii_lowercase();
        let proto_num: u8 = match proto_lower.as_str() {
            "tcp" | "http" | "https" | "tls" => 6,
            "udp" | "dns" | "dhcp" | "quic" => 17,
            "icmpv6" => 58,
            _ => {
                if dst_ip.is_ipv6() {
                    58
                } else {
                    1
                }
            }
        };
        let src_port = req.src_port.or_else(|| {
            if proto_num == 6 || proto_num == 17 {
                Some(40000 + (trace_id % 20000) as u16)
            } else {
                None
            }
        });
        let mut dst_port = req.dst_port.or(match proto_lower.as_str() {
            "http" => Some(80),
            "https" | "tls" | "quic" => Some(443),
            "dns" => Some(53),
            "dhcp" => Some(67),
            _ => None,
        });

        let mut current_node = req.source_node.clone();
        let mut ttl = req.ttl;
        let mut total_latency_us = 0u64;
        let mut sim_now_us = self.clock.now_us;
        let mut hops = Vec::new();
        let mut captured_ids = Vec::new();
        let mut step_num = 1usize;

        // Flow hash for deterministic ECMP
        let flow_hash = trace_id
            .wrapping_mul(6364136223846793005)
            .wrapping_add(dst_port.unwrap_or(0) as u64);

        // Outbound firewall check at source node
        let out_fw = self.firewall_state.evaluate(
            &self.topology,
            sim_now_us,
            &current_node,
            FirewallChain::Outbound,
            cur_src_ip,
            dst_ip,
            proto_num,
            src_port,
            dst_port,
        );
        if !out_fw.allowed {
            self.record_node_drop(&current_node);
            self.total_dropped += 1;
            return Ok(PacketTraceResult {
                trace_id,
                source_node: req.source_node,
                source_ip: Some(cur_src_ip),
                destination_node: dst_node_opt,
                destination_ip: Some(dst_ip),
                destination_port: dst_port,
                delivered: false,
                total_latency_us: 0,
                hops: vec![TraceHop {
                    step: 1,
                    node_id: current_node.clone(),
                    interface: "outbound".into(),
                    link_id: None,
                    timestamp_us: sim_now_us,
                    hop_latency_us: 0,
                    action: "dropped_firewall".into(),
                    detail: out_fw.reason.clone(),
                }],
                drop_reason: Some(DropReason::FirewallBlocked),
                drop_node: Some(current_node),
                drop_detail: Some(out_fw.reason),
                blocking_firewall_rule: out_fw.matched_rule_id,
                captured_packet_ids: captured_ids,
            });
        }

        // Hop-by-hop forwarding loop (bounded by TTL / 64 hops)
        for _ in 0..64 {
            // Check DNAT / Reverse-SNAT BEFORE checking local IP ownership so PortForward to a router WAN IP
            // translates into the internal backend instead of terminating on the router itself.
            if current_node != req.source_node {
                let cur_node_ref = self.topology.node(&current_node).cloned();
                if let Some(ref cn) = cur_node_ref {
                    if !cn.enabled {
                        self.total_dropped += 1;
                        return Ok(self.dropped_result(
                            trace_id,
                            &req.source_node,
                            src_ip,
                            dst_node_opt,
                            Some(dst_ip),
                            total_latency_us,
                            hops,
                            DropReason::NodeDisabled,
                            &current_node,
                            "transit node is disabled".into(),
                            None,
                            captured_ids,
                        ));
                    }
                }

                // Reverse SNAT for return traffic destined to a masqueraded WAN IP
                if let Some(orig_client_ip) = self.firewall_state.reverse_snat(
                    &current_node,
                    cur_src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                ) {
                    dst_ip = orig_client_ip;
                    hops.push(TraceHop {
                        step: step_num,
                        node_id: current_node.clone(),
                        interface: "nat".into(),
                        link_id: None,
                        timestamp_us: sim_now_us,
                        hop_latency_us: 0,
                        action: "un_snat".into(),
                        detail: format!("Reverse SNAT translated destination back to {dst_ip}"),
                    });
                    step_num += 1;
                }

                // Apply DNAT/PortForward if configured (checked against pre-NAT local ownership)
                let dst_is_local = self
                    .topology
                    .find_ip_owner(dst_ip)
                    .map(|(owner, _)| owner.id == current_node)
                    .unwrap_or(false);
                let (new_dst, new_dport, dnat_rule) = self.firewall_state.apply_dnat(
                    &self.topology,
                    &current_node,
                    cur_src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    dst_is_local,
                );
                if let Some(r_id) = dnat_rule {
                    dst_ip = new_dst;
                    dst_port = new_dport;
                    hops.push(TraceHop {
                        step: step_num,
                        node_id: current_node.clone(),
                        interface: "nat".into(),
                        link_id: None,
                        timestamp_us: sim_now_us,
                        hop_latency_us: 0,
                        action: "dnat".into(),
                        detail: format!("DNAT rule '{r_id}' translated destination to {dst_ip}"),
                    });
                    step_num += 1;
                }
            }

            // Arrived at destination IP owner?
            let arrived_iface = self
                .topology
                .find_ip_owner(dst_ip)
                .filter(|(owner, _)| owner.id == current_node)
                .map(|(_, iface)| iface.name.clone());
            if let Some(owner_iface_name) = arrived_iface {
                {
                    // Inbound firewall check on destination
                    let in_fw = self.firewall_state.evaluate(
                        &self.topology,
                        sim_now_us,
                        &current_node,
                        FirewallChain::Inbound,
                        cur_src_ip,
                        dst_ip,
                        proto_num,
                        src_port,
                        dst_port,
                    );
                    if !in_fw.allowed {
                        self.record_node_drop(&current_node);
                        self.total_dropped += 1;
                        hops.push(TraceHop {
                            step: step_num,
                            node_id: current_node.clone(),
                            interface: owner_iface_name,
                            link_id: None,
                            timestamp_us: sim_now_us,
                            hop_latency_us: 0,
                            action: "dropped_firewall".into(),
                            detail: in_fw.reason.clone(),
                        });
                        return Ok(PacketTraceResult {
                            trace_id,
                            source_node: req.source_node,
                            source_ip: src_ip,
                            destination_node: Some(current_node.clone()),
                            destination_ip: Some(dst_ip),
                            destination_port: dst_port,
                            delivered: false,
                            total_latency_us,
                            hops,
                            drop_reason: Some(DropReason::FirewallBlocked),
                            drop_node: Some(current_node),
                            drop_detail: Some(in_fw.reason),
                            blocking_firewall_rule: in_fw.matched_rule_id,
                            captured_packet_ids: captured_ids,
                        });
                    }

                    // Delivered!
                    self.total_delivered += 1;
                    hops.push(TraceHop {
                        step: step_num,
                        node_id: current_node.clone(),
                        interface: owner_iface_name.clone(),
                        link_id: None,
                        timestamp_us: sim_now_us,
                        hop_latency_us: 0,
                        action: "delivered".into(),
                        detail: format!(
                            "delivered to {}:{} ({})",
                            current_node, owner_iface_name, dst_ip
                        ),
                    });
                    self.log_event(
                        "packet_delivered",
                        Some(current_node.clone()),
                        None,
                        format!(
                            "trace #{trace_id} delivered {} -> {} in {:.2}ms",
                            cur_src_ip,
                            dst_ip,
                            total_latency_us as f64 / 1000.0
                        ),
                        serde_json::json!({
                            "trace_id": trace_id,
                            "latency_us": total_latency_us,
                            "hops": hops.len(),
                        }),
                    );
                    return Ok(PacketTraceResult {
                        trace_id,
                        source_node: req.source_node,
                        source_ip: src_ip,
                        destination_node: Some(current_node),
                        destination_ip: Some(dst_ip),
                        destination_port: dst_port,
                        delivered: true,
                        total_latency_us,
                        hops,
                        drop_reason: None,
                        drop_node: None,
                        drop_detail: None,
                        blocking_firewall_rule: None,
                        captured_packet_ids: captured_ids,
                    });
                }
            }

            // If transit node, verify L3 forwarding capability, Forward firewall chain, and TTL
            if current_node != req.source_node {
                let cur_node_ref = self.topology.node(&current_node).cloned();
                if let Some(ref cn) = cur_node_ref {
                    if !cn.node_type.forwards_l3() {
                        self.record_node_drop(&current_node);
                        self.total_dropped += 1;
                        return Ok(self.dropped_result(
                            trace_id,
                            &req.source_node,
                            src_ip,
                            dst_node_opt,
                            Some(dst_ip),
                            total_latency_us,
                            hops,
                            DropReason::NoRoute,
                            &current_node,
                            format!(
                                "node '{}' (type {}) does not perform Layer 3 IP forwarding",
                                current_node, cn.node_type
                            ),
                            None,
                            captured_ids,
                        ));
                    }
                }

                // Forward firewall evaluation
                let fwd_fw = self.firewall_state.evaluate(
                    &self.topology,
                    sim_now_us,
                    &current_node,
                    FirewallChain::Forward,
                    cur_src_ip,
                    dst_ip,
                    proto_num,
                    src_port,
                    dst_port,
                );
                if !fwd_fw.allowed {
                    self.record_node_drop(&current_node);
                    self.total_dropped += 1;
                    hops.push(TraceHop {
                        step: step_num,
                        node_id: current_node.clone(),
                        interface: "forward".into(),
                        link_id: None,
                        timestamp_us: sim_now_us,
                        hop_latency_us: 0,
                        action: "dropped_firewall".into(),
                        detail: fwd_fw.reason.clone(),
                    });
                    self.log_event(
                        "firewall_drop",
                        Some(current_node.clone()),
                        None,
                        fwd_fw.reason.clone(),
                        serde_json::json!({
                            "rule_id": fwd_fw.matched_rule_id,
                            "src_ip": cur_src_ip.to_string(),
                            "dst_ip": dst_ip.to_string(),
                        }),
                    );
                    return Ok(self.dropped_result(
                        trace_id,
                        &req.source_node,
                        src_ip,
                        dst_node_opt,
                        Some(dst_ip),
                        total_latency_us,
                        hops,
                        DropReason::FirewallBlocked,
                        &current_node,
                        fwd_fw.reason,
                        fwd_fw.matched_rule_id,
                        captured_ids,
                    ));
                }

                // Decrement TTL
                if ttl <= 1 {
                    self.record_node_drop(&current_node);
                    self.total_dropped += 1;
                    hops.push(TraceHop {
                        step: step_num,
                        node_id: current_node.clone(),
                        interface: "ttl".into(),
                        link_id: None,
                        timestamp_us: sim_now_us,
                        hop_latency_us: 0,
                        action: "dropped_ttl".into(),
                        detail: format!("TTL expired at '{current_node}' (possible routing loop)"),
                    });
                    return Ok(self.dropped_result(
                        trace_id,
                        &req.source_node,
                        src_ip,
                        dst_node_opt,
                        Some(dst_ip),
                        total_latency_us,
                        hops,
                        DropReason::RoutingLoopTtlExpired,
                        &current_node,
                        format!("TTL expired at transit node '{current_node}'"),
                        None,
                        captured_ids,
                    ));
                }
                ttl -= 1;
            }

            // Route lookup
            let Some(decision) = RoutingEngine::lookup(
                &self.topology,
                &self.switch_state,
                &current_node,
                dst_ip,
                flow_hash,
            ) else {
                self.record_node_drop(&current_node);
                self.total_dropped += 1;
                hops.push(TraceHop {
                    step: step_num,
                    node_id: current_node.clone(),
                    interface: "rib".into(),
                    link_id: None,
                    timestamp_us: sim_now_us,
                    hop_latency_us: 0,
                    action: "dropped_no_route".into(),
                    detail: format!("no active route on '{current_node}' towards {dst_ip}"),
                });
                return Ok(self.dropped_result(
                    trace_id,
                    &req.source_node,
                    src_ip,
                    dst_node_opt,
                    Some(dst_ip),
                    total_latency_us,
                    hops,
                    DropReason::NoRoute,
                    &current_node,
                    format!("no active route on '{current_node}' to {dst_ip}"),
                    None,
                    captured_ids,
                ));
            };

            // Apply Reverse-DNAT for backend replies, otherwise SNAT/Masquerade on egress
            let mut active_src_port = src_port;
            let mut dnat_reversed = false;
            if let Some((orig_wan_ip, orig_wan_port)) = self.firewall_state.reverse_dnat(
                &current_node,
                cur_src_ip,
                dst_ip,
                active_src_port,
                dst_port,
            ) {
                cur_src_ip = orig_wan_ip;
                active_src_port = orig_wan_port;
                src_ip = Some(cur_src_ip);
                dnat_reversed = true;
                hops.push(TraceHop {
                    step: step_num,
                    node_id: current_node.clone(),
                    interface: "nat".into(),
                    link_id: None,
                    timestamp_us: sim_now_us,
                    hop_latency_us: 0,
                    action: "un_dnat".into(),
                    detail: format!(
                        "Reverse DNAT restored reply source to {cur_src_ip}:{}",
                        active_src_port.unwrap_or(0)
                    ),
                });
                step_num += 1;
            }
            if !dnat_reversed {
                let (translated_src, snat_rule) = self.firewall_state.apply_snat(
                    &self.topology,
                    &current_node,
                    &decision.egress_interface,
                    cur_src_ip,
                    dst_ip,
                    active_src_port,
                    dst_port,
                );
                if let Some(ref srule) = snat_rule {
                    cur_src_ip = translated_src;
                    src_ip = Some(cur_src_ip);
                    hops.push(TraceHop {
                        step: step_num,
                        node_id: current_node.clone(),
                        interface: decision.egress_interface.clone(),
                        link_id: None,
                        timestamp_us: sim_now_us,
                        hop_latency_us: 0,
                        action: "snat".into(),
                        detail: format!("SNAT rule '{srule}' translated source to {cur_src_ip}"),
                    });
                    step_num += 1;
                }
            }

            // Build real binary Ethernet frame for this L3 hop
            let src_mac = self
                .topology
                .node(&current_node)
                .and_then(|n| n.interface(&decision.egress_interface))
                .and_then(|i| i.mac)
                .unwrap_or_else(|| {
                    MacAddress::deterministic(&current_node, &decision.egress_interface)
                });
            let dst_mac = self
                .topology
                .node(&decision.next_l3_node)
                .and_then(|n| n.interface(&decision.next_l3_interface))
                .and_then(|i| i.mac)
                .unwrap_or_else(|| {
                    MacAddress::deterministic(&decision.next_l3_node, &decision.next_l3_interface)
                });
            let egress_vlan = self
                .topology
                .node(&current_node)
                .and_then(|n| n.interface(&decision.egress_interface))
                .and_then(|i| i.vlan_id);

            // Account for VPN tunnel overhead when traversing a VPN Gateway
            let vpn_overhead = self
                .topology
                .node(&current_node)
                .map(|n| {
                    n.services
                        .iter()
                        .filter_map(|s| match s {
                            ServiceSpec::Vpn {
                                overhead_bytes,
                                running: true,
                                ..
                            } => Some(*overhead_bytes as usize),
                            _ => None,
                        })
                        .sum::<usize>()
                })
                .unwrap_or(0);

            let raw_frame = build_frame_for_request(
                &req,
                &frame_override,
                src_mac,
                dst_mac,
                egress_vlan,
                cur_src_ip,
                dst_ip,
                proto_num,
                ttl,
                active_src_port,
                dst_port,
                req.payload_bytes + vpn_overhead,
                trace_id,
            );

            // Capture TX packet on egress interface
            let tx_pkt_id = self.capture_frame_at(
                sim_now_us,
                &current_node,
                &decision.egress_interface,
                if current_node == req.source_node {
                    PacketDirection::Outbound
                } else {
                    PacketDirection::Forwarded
                },
                &raw_frame,
            );
            captured_ids.push(tx_pkt_id);

            if let Some(nr) = self.node_runtime.get_mut(&current_node) {
                if current_node == req.source_node {
                    nr.packets_tx += 1;
                } else {
                    nr.packets_forwarded += 1;
                }
                nr.bytes_tx += raw_frame.len() as u64;
            }

            // Traverse first physical link + any intermediate L2 switch links (with accurate ingress port & VLAN FDB learning)
            type TransitSegment = (String, String, String, Option<(String, String, u16)>);
            let mut segments: Vec<TransitSegment> = vec![(
                current_node.clone(),
                decision.egress_interface.clone(),
                decision.link_id.clone(),
                None,
            )];
            if !decision.l2_hops.is_empty() {
                for l2h in &decision.l2_hops {
                    segments.push((
                        l2h.switch_node.clone(),
                        l2h.egress_interface.clone(),
                        l2h.link_id.clone(),
                        Some((
                            l2h.switch_node.clone(),
                            l2h.ingress_interface.clone(),
                            l2h.vlan_id,
                        )),
                    ));
                }
            } else {
                for (sw, eif, lid) in &decision.l2_transit_hops {
                    segments.push((
                        sw.clone(),
                        eif.clone(),
                        lid.clone(),
                        Some((sw.clone(), eif.clone(), egress_vlan.unwrap_or(1))),
                    ));
                }
            }

            for (from_n, from_if, lid, l2_meta) in segments {
                let Some(link) = self.topology.link(&lid).cloned() else {
                    self.total_dropped += 1;
                    return Ok(self.dropped_result(
                        trace_id,
                        &req.source_node,
                        src_ip,
                        dst_node_opt,
                        Some(dst_ip),
                        total_latency_us,
                        hops,
                        DropReason::LinkDown,
                        &from_n,
                        format!("link '{lid}' missing"),
                        None,
                        captured_ids,
                    ));
                };

                // Learn source MAC on intermediate switch ingress port + effective VLAN + record switch forwarding
                if let Some((sw_id, in_if, vid)) = l2_meta {
                    let learned = self
                        .switch_state
                        .learn_mac(&sw_id, vid, src_mac, &in_if, sim_now_us);
                    if learned {
                        self.log_event(
                            "switch_fdb_learn",
                            Some(sw_id.clone()),
                            Some(lid.clone()),
                            format!("switch '{sw_id}' learned {src_mac} on port {in_if} (VLAN {vid})"),
                            serde_json::json!({ "mac": src_mac.to_string(), "port": in_if, "vlan": vid }),
                        );
                    }
                    if let Some(snr) = self.node_runtime.get_mut(&sw_id) {
                        snr.packets_forwarded += 1;
                        snr.bytes_rx += raw_frame.len() as u64;
                        snr.bytes_tx += raw_frame.len() as u64;
                    }
                    let sw_pkt = self.capture_frame_at(
                        sim_now_us,
                        &sw_id,
                        &from_if,
                        PacketDirection::Forwarded,
                        &raw_frame,
                    );
                    captured_ids.push(sw_pkt);
                }

                // Evaluate physical link impairments
                match self.traverse_link(&link, &from_n, &from_if, sim_now_us, &raw_frame) {
                    Ok((hop_lat_us, duplicated, reordered)) => {
                        total_latency_us = total_latency_us.saturating_add(hop_lat_us);
                        sim_now_us = sim_now_us.saturating_add(hop_lat_us);
                        if advance_clock {
                            self.clock.now_us = sim_now_us;
                        }
                        let peer_ep = link
                            .peer_of(&from_n, &from_if)
                            .map(|ep| ep.to_string())
                            .unwrap_or_else(|| decision.next_l3_node.clone());
                        let mut extra = String::new();
                        if duplicated {
                            extra.push_str(" [duplicated]");
                            let dup_id = self.capture_frame_at(
                                sim_now_us,
                                &from_n,
                                &from_if,
                                PacketDirection::Forwarded,
                                &raw_frame,
                            );
                            captured_ids.push(dup_id);
                        }
                        if reordered {
                            extra.push_str(" [reordered]");
                        }
                        hops.push(TraceHop {
                            step: step_num,
                            node_id: from_n.clone(),
                            interface: from_if.clone(),
                            link_id: Some(lid.clone()),
                            timestamp_us: sim_now_us,
                            hop_latency_us: hop_lat_us,
                            action: "forwarded".into(),
                            detail: format!(
                                "via {lid} -> {peer_ep} (prefix {}, metric {}, {:.2}ms){extra}",
                                decision.matched_prefix,
                                decision.metric,
                                hop_lat_us as f64 / 1000.0
                            ),
                        });
                        step_num += 1;
                    }
                    Err((reason, msg)) => {
                        self.record_node_drop(&from_n);
                        self.total_dropped += 1;
                        hops.push(TraceHop {
                            step: step_num,
                            node_id: from_n.clone(),
                            interface: from_if.clone(),
                            link_id: Some(lid.clone()),
                            timestamp_us: sim_now_us,
                            hop_latency_us: 0,
                            action: format!("dropped_{reason:?}").to_ascii_lowercase(),
                            detail: msg.clone(),
                        });
                        return Ok(self.dropped_result(
                            trace_id,
                            &req.source_node,
                            src_ip,
                            dst_node_opt,
                            Some(dst_ip),
                            total_latency_us,
                            hops,
                            reason,
                            &from_n,
                            msg,
                            None,
                            captured_ids,
                        ));
                    }
                }
            }

            // Capture RX on next L3 node interface
            let rx_pkt_id = self.capture_frame_at(
                sim_now_us,
                &decision.next_l3_node,
                &decision.next_l3_interface,
                PacketDirection::Inbound,
                &raw_frame,
            );
            captured_ids.push(rx_pkt_id);
            if let Some(nr) = self.node_runtime.get_mut(&decision.next_l3_node) {
                nr.packets_rx += 1;
                nr.bytes_rx += raw_frame.len() as u64;
            }

            current_node = decision.next_l3_node;
        }

        // Loop safety exit
        self.total_dropped += 1;
        Ok(self.dropped_result(
            trace_id,
            &req.source_node,
            src_ip,
            dst_node_opt,
            Some(dst_ip),
            total_latency_us,
            hops,
            DropReason::RoutingLoopTtlExpired,
            &current_node,
            "exceeded maximum 64 forwarding hops (routing loop detected)".into(),
            None,
            captured_ids,
        ))
    }

    fn traverse_link(
        &mut self,
        link: &Link,
        from_node: &str,
        from_iface: &str,
        now_us: u64,
        frame: &[u8],
    ) -> Result<(u64, bool, bool), (DropReason, String)> {
        if !link.up {
            return Err((DropReason::LinkDown, format!("link '{}' is down", link.id)));
        }

        // Enforce effective path MTU: link.mtu + both endpoint interface MTUs, accounting for 802.1Q tag
        let egress_mtu = self
            .topology
            .node(from_node)
            .and_then(|n| n.interface(from_iface))
            .map(|i| i.mtu)
            .unwrap_or(u16::MAX);
        let peer_mtu = link
            .peer_of(from_node, from_iface)
            .and_then(|ep| {
                self.topology
                    .node(&ep.node)
                    .and_then(|n| n.interface(&ep.interface))
            })
            .map(|i| i.mtu)
            .unwrap_or(u16::MAX);
        let effective_mtu = link.mtu.min(egress_mtu).min(peer_mtu);

        let l2_hdr_len = if frame.len() >= 18 && frame[12..14] == [0x81, 0x00] {
            18
        } else {
            14
        };
        let ip_len = frame.len().saturating_sub(l2_hdr_len);

        let is_forward = from_node == link.source.node;
        let lr = self.link_runtime.entry(link.id.clone()).or_default();

        if ip_len > effective_mtu as usize {
            lr.packets_dropped_mtu += 1;
            return Err((
                DropReason::MtuExceeded,
                format!(
                    "packet payload {} bytes exceeds link '{}' effective MTU {} bytes",
                    ip_len, link.id, effective_mtu
                ),
            ));
        }

        // Full-duplex directional FIFO queue with real departure-time draining & burst absorption
        let (dir_busy, dir_departures, dir_queued_bytes) = if is_forward {
            (
                &mut lr.fwd_busy_until_us,
                &mut lr.fwd_departures_us,
                &mut lr.fwd_queued_bytes,
            )
        } else {
            (
                &mut lr.rev_busy_until_us,
                &mut lr.rev_departures_us,
                &mut lr.rev_queued_bytes,
            )
        };
        dir_departures.retain(|&dep| dep > now_us);
        if dir_departures.is_empty() {
            *dir_queued_bytes = 0;
        }
        if dir_departures.len() >= link.queue_size {
            lr.queue_depth = lr.fwd_departures_us.len().max(lr.rev_departures_us.len());
            lr.packets_dropped_queue += 1;
            return Err((
                DropReason::QueueFull,
                format!(
                    "link '{}' directional FIFO queue full ({} packets)",
                    link.id, link.queue_size
                ),
            ));
        }

        let (bw, base_lat, jitter, loss) = link.directional_params(from_node);

        // Statistical packet loss
        if self.rng.bernoulli(loss.probability()) {
            lr.packets_dropped_loss += 1;
            return Err((
                DropReason::PacketLoss,
                format!(
                    "packet dropped on link '{}' by loss model ({})",
                    link.id, loss
                ),
            ));
        }

        // Statistical bit corruption
        if self.rng.bernoulli(link.packet_corruption.probability()) {
            lr.packets_corrupted += 1;
            return Err((
                DropReason::PacketCorrupted,
                format!(
                    "packet corrupted on link '{}' ({}) and failed checksum",
                    link.id, link.packet_corruption
                ),
            ));
        }

        let duplicated = self.rng.bernoulli(link.packet_duplication.probability());
        if duplicated {
            lr.packets_duplicated += 1;
        }

        let reordered = self.rng.bernoulli(link.packet_reordering.probability());
        if reordered {
            lr.packets_reordered += 1;
        }

        // Compute total hop delay: burst-aware queuing + serialization + propagation + jitter
        let ser_us = bw.serialization_delay_us(frame.len());
        let burst_absorbed = link
            .burst_capacity_bytes
            .map(|b| dir_queued_bytes.saturating_add(frame.len()) <= b)
            .unwrap_or(false);

        let queue_wait_us = if burst_absorbed {
            0
        } else {
            dir_busy.saturating_sub(now_us)
        };
        let new_busy = if burst_absorbed {
            now_us.saturating_add(ser_us)
        } else {
            now_us.max(*dir_busy).saturating_add(ser_us)
        };
        *dir_busy = new_busy;
        *dir_queued_bytes = dir_queued_bytes.saturating_add(frame.len());
        dir_departures.push(new_busy);

        lr.busy_until_us = lr.fwd_busy_until_us.max(lr.rev_busy_until_us);
        lr.queue_depth = lr.fwd_departures_us.len().max(lr.rev_departures_us.len());

        let jitter_offset_us: i64 = if jitter.as_us() > 0 {
            let z = self.rng.bounded_gaussian() / 3.0; // scaled into [-1.0, 1.0]
            (z * jitter.as_us() as f64).round() as i64
        } else {
            0
        };
        let reorder_extra_us = if reordered {
            self.rng.range_u64(500, 5_000)
        } else {
            0
        };
        let prop_us = (base_lat.as_us() as i64 + jitter_offset_us).max(1) as u64;
        let total_hop_us = queue_wait_us
            .saturating_add(ser_us)
            .saturating_add(prop_us)
            .saturating_add(reorder_extra_us);

        lr.packets_transmitted += 1;
        lr.bytes_transmitted += frame.len() as u64;
        lr.last_observed_latency_us = total_hop_us;

        Ok((total_hop_us, duplicated, reordered))
    }

    fn capture_frame_at(
        &mut self,
        timestamp_us: u64,
        node_id: &str,
        iface: &str,
        direction: PacketDirection,
        raw: &[u8],
    ) -> u64 {
        let id = self.next_packet_id;
        self.next_packet_id += 1;
        let parsed = parse_ethernet_frame(id, timestamp_us, node_id, iface, direction, raw);
        self.capture.push(parsed);
        id
    }

    fn record_node_drop(&mut self, node_id: &str) {
        if let Some(nr) = self.node_runtime.get_mut(node_id) {
            nr.packets_dropped += 1;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dropped_result(
        &self,
        trace_id: u64,
        src_node: &str,
        src_ip: Option<IpAddr>,
        dst_node: Option<String>,
        dst_ip: Option<IpAddr>,
        total_latency_us: u64,
        hops: Vec<TraceHop>,
        reason: DropReason,
        drop_node: &str,
        detail: String,
        blocking_rule: Option<String>,
        captured_packet_ids: Vec<u64>,
    ) -> PacketTraceResult {
        PacketTraceResult {
            trace_id,
            source_node: src_node.to_string(),
            source_ip: src_ip,
            destination_node: dst_node,
            destination_ip: dst_ip,
            destination_port: None,
            delivered: false,
            total_latency_us,
            hops,
            drop_reason: Some(reason),
            drop_node: Some(drop_node.to_string()),
            drop_detail: Some(detail),
            blocking_firewall_rule: blocking_rule,
            captured_packet_ids,
        }
    }

    /// Executes real bidirectional ICMP/ICMPv6 ping probes (echo request + echo reply).
    pub fn ping(
        &mut self,
        source_node: &str,
        target: &str,
        count: usize,
        payload_bytes: usize,
    ) -> WireResult<PingResult> {
        let count = count.clamp(1, 200);
        let mut rtts_ms = Vec::new();
        let mut probe_rtts_ms = Vec::with_capacity(count);
        let mut traces = Vec::with_capacity(count);
        let mut target_ip = None;

        for idx in 0..count {
            let mut fwd = self.send_packet_internal(
                PacketRequest {
                    source_node: source_node.to_string(),
                    destination: target.to_string(),
                    protocol: "icmp".into(),
                    dst_port: None,
                    src_port: None,
                    payload_bytes,
                    ttl: 64,
                    http_path: None,
                    dns_qname: None,
                },
                FrameOverride::None,
                true,
            )?;
            target_ip = fwd.destination_ip.or(target_ip);
            let mut probe_rtt = None;
            if fwd.delivered {
                if let (Some(dst_n), Some(src_ip)) = (fwd.destination_node.clone(), fwd.source_ip) {
                    let rev = self.send_packet_internal(
                        PacketRequest {
                            source_node: dst_n,
                            destination: src_ip.to_string(),
                            protocol: "icmp".into(),
                            dst_port: None,
                            src_port: None,
                            payload_bytes,
                            ttl: 64,
                            http_path: None,
                            dns_qname: None,
                        },
                        FrameOverride::IcmpEchoReply {
                            seq: (idx + 1) as u16,
                        },
                        true,
                    )?;
                    if rev.delivered {
                        let rtt_ms = (fwd.total_latency_us + rev.total_latency_us) as f64 / 1000.0;
                        rtts_ms.push(rtt_ms);
                        probe_rtt = Some(rtt_ms);
                    } else {
                        fwd.delivered = false;
                        fwd.drop_reason = rev.drop_reason;
                        fwd.drop_node = rev.drop_node;
                        fwd.drop_detail = Some(format!(
                            "echo reply dropped: {}",
                            rev.drop_detail.as_deref().unwrap_or("unreachable")
                        ));
                    }
                }
            }
            probe_rtts_ms.push(probe_rtt);
            traces.push(fwd);
        }

        let received = rtts_ms.len();
        let loss_percent = ((count - received) as f64 / count as f64) * 100.0;
        let min_ms = rtts_ms.iter().copied().fold(f64::INFINITY, f64::min);
        let max_ms = rtts_ms.iter().copied().fold(0.0_f64, f64::max);
        let avg_ms = if received > 0 {
            rtts_ms.iter().sum::<f64>() / received as f64
        } else {
            0.0
        };

        Ok(PingResult {
            source_node: source_node.to_string(),
            target: target.to_string(),
            target_ip,
            sent: count,
            received,
            loss_percent,
            rtts_ms,
            probe_rtts_ms,
            min_ms: if received > 0 { min_ms } else { 0.0 },
            avg_ms,
            max_ms,
            traces,
        })
    }

    /// Executes real TTL-incrementing traceroute probes (`ttl = 1..=max_hops`) with actual return ICMP replies.
    pub fn traceroute(
        &mut self,
        source_node: &str,
        target: &str,
        max_hops: u8,
    ) -> WireResult<Vec<TracerouteHop>> {
        let mut out = Vec::new();
        for ttl in 1..=max_hops.clamp(1, 32) {
            let trace = self.send_packet(PacketRequest {
                source_node: source_node.to_string(),
                destination: target.to_string(),
                protocol: "icmp".into(),
                dst_port: None,
                src_port: None,
                payload_bytes: 32,
                ttl,
                http_path: None,
                dns_qname: None,
            })?;
            if trace.delivered {
                let mut rtt_ms = None;
                let mut note = "destination reached".to_string();
                if let (Some(dst_n), Some(src_ip)) =
                    (trace.destination_node.clone(), trace.source_ip)
                {
                    let rev = self.send_packet_internal(
                        PacketRequest {
                            source_node: dst_n,
                            destination: src_ip.to_string(),
                            protocol: "icmp".into(),
                            dst_port: None,
                            src_port: None,
                            payload_bytes: 32,
                            ttl: 64,
                            http_path: None,
                            dns_qname: None,
                        },
                        FrameOverride::IcmpEchoReply {
                            seq: u16::from(ttl),
                        },
                        true,
                    )?;
                    if rev.delivered {
                        rtt_ms =
                            Some((trace.total_latency_us + rev.total_latency_us) as f64 / 1000.0);
                    } else {
                        note = format!(
                            "destination reached; reply dropped: {}",
                            rev.drop_detail.as_deref().unwrap_or("unreachable")
                        );
                    }
                }
                out.push(TracerouteHop {
                    ttl,
                    node_id: trace.destination_node.clone(),
                    ip: trace.destination_ip,
                    rtt_ms,
                    reached_destination: true,
                    note,
                });
                break;
            }
            let drop_node = trace.drop_node.clone();
            let hop_ip = drop_node
                .as_deref()
                .and_then(|nid| self.topology.primary_ip(nid));
            let mut rtt = None;
            let mut note = trace
                .drop_detail
                .unwrap_or_else(|| format!("{:?}", trace.drop_reason));
            if trace.drop_reason == Some(DropReason::RoutingLoopTtlExpired) {
                if let (Some(ref dn), Some(src_ip)) = (&drop_node, trace.source_ip) {
                    if let Ok(rev) = self.send_packet_internal(
                        PacketRequest {
                            source_node: dn.clone(),
                            destination: src_ip.to_string(),
                            protocol: "icmp".into(),
                            dst_port: None,
                            src_port: None,
                            payload_bytes: 32,
                            ttl: 64,
                            http_path: None,
                            dns_qname: None,
                        },
                        FrameOverride::IcmpTimeExceeded,
                        true,
                    ) {
                        if rev.delivered {
                            rtt = Some(
                                (trace.total_latency_us + rev.total_latency_us) as f64 / 1000.0,
                            );
                        } else {
                            note = format!("{note} (ICMP time-exceeded reply blocked)");
                        }
                    }
                }
            }
            out.push(TracerouteHop {
                ttl,
                node_id: drop_node,
                ip: hop_ip,
                rtt_ms: rtt,
                reached_destination: false,
                note,
            });
            if trace.drop_reason != Some(DropReason::RoutingLoopTtlExpired) {
                break;
            }
        }
        Ok(out)
    }

    /// Performs a simulated UDP/53 DNS lookup through the network to a configured DNS server.
    pub fn dns_lookup(
        &mut self,
        source_node: &str,
        dns_server: Option<&str>,
        qname: &str,
    ) -> WireResult<DnsLookupResult> {
        // Locate DNS server node
        let dns_node_id = if let Some(ds) = dns_server {
            if self.topology.node(ds).is_some() {
                Some(ds.to_string())
            } else if let Ok(ip) = ds.parse::<IpAddr>() {
                self.topology.find_ip_owner(ip).map(|(n, _)| n.id.clone())
            } else {
                None
            }
        } else {
            self.topology
                .nodes
                .iter()
                .find(|n| {
                    n.services
                        .iter()
                        .any(|s| matches!(s, ServiceSpec::Dns { .. }))
                })
                .map(|n| n.id.clone())
        };

        let Some(dns_id) = dns_node_id else {
            return Ok(DnsLookupResult {
                source_node: source_node.to_string(),
                dns_server: None,
                qname: qname.to_string(),
                resolved: false,
                answers: vec![],
                latency_ms: 0.0,
                error: Some("no DNS server found in topology".into()),
                trace: None,
            });
        };

        let trace = self.send_packet(PacketRequest {
            source_node: source_node.to_string(),
            destination: dns_id.clone(),
            protocol: "dns".into(),
            dst_port: Some(53),
            src_port: None,
            payload_bytes: 48,
            ttl: 64,
            http_path: None,
            dns_qname: Some(qname.to_string()),
        })?;

        if !trace.delivered {
            return Ok(DnsLookupResult {
                source_node: source_node.to_string(),
                dns_server: Some(dns_id),
                qname: qname.to_string(),
                resolved: false,
                answers: vec![],
                latency_ms: trace.total_latency_us as f64 / 1000.0,
                error: trace.drop_detail.clone(),
                trace: Some(trace),
            });
        }

        // Check DNS service running & record lookup
        let dns_node = self.topology.node(&dns_id).cloned();
        let mut service_running = false;
        let mut answers = Vec::new();
        if let Some(dn) = dns_node {
            for svc in &dn.services {
                if let ServiceSpec::Dns {
                    records, running, ..
                } = svc
                {
                    if *running {
                        service_running = true;
                        if let Some(vals) = records.get(qname) {
                            answers = vals.clone();
                        }
                    }
                }
            }
        }

        if !service_running {
            return Ok(DnsLookupResult {
                source_node: source_node.to_string(),
                dns_server: Some(dns_id),
                qname: qname.to_string(),
                resolved: false,
                answers: vec![],
                latency_ms: trace.total_latency_us as f64 / 1000.0,
                error: Some("DNS service is stopped on target server".into()),
                trace: Some(trace),
            });
        }

        // Send real paired DNS response packet back through the topology (QR=1, matching txid, rcode & answers)
        let resolved = !answers.is_empty();
        let query_txid = (trace.trace_id & 0xffff) as u16;
        let query_sp = (40000 + (trace.trace_id % 20000)) as u16;
        let mut total_us = trace.total_latency_us;
        if let Some(src_ip) = trace.source_ip {
            let rcode = if resolved { 0 } else { 3 }; // NOERROR vs NXDOMAIN
            let resp_dns = PacketBuilder::build_dns_payload_with_rcode(
                query_txid,
                true,
                qname,
                answers.len() as u16,
                rcode,
            );
            let rev = self.send_packet_internal(
                PacketRequest {
                    source_node: dns_id.clone(),
                    destination: src_ip.to_string(),
                    protocol: "udp".into(),
                    dst_port: Some(query_sp),
                    src_port: Some(53),
                    payload_bytes: resp_dns.len(),
                    ttl: 64,
                    http_path: None,
                    dns_qname: Some(qname.to_string()),
                },
                FrameOverride::UdpCustom { payload: resp_dns },
                true,
            )?;
            total_us = total_us.saturating_add(rev.total_latency_us);
            if !rev.delivered {
                return Ok(DnsLookupResult {
                    source_node: source_node.to_string(),
                    dns_server: Some(dns_id),
                    qname: qname.to_string(),
                    resolved: false,
                    answers: vec![],
                    latency_ms: total_us as f64 / 1000.0,
                    error: Some(format!(
                        "DNS response dropped: {}",
                        rev.drop_detail.as_deref().unwrap_or("unreachable")
                    )),
                    trace: Some(rev),
                });
            }
        }
        self.log_event(
            "dns_lookup",
            Some(source_node.to_string()),
            None,
            format!("DNS query '{qname}' via '{dns_id}' -> {:?}", answers),
            serde_json::json!({ "qname": qname, "resolved": resolved, "answers": answers }),
        );

        Ok(DnsLookupResult {
            source_node: source_node.to_string(),
            dns_server: Some(dns_id),
            qname: qname.to_string(),
            resolved,
            answers,
            latency_ms: total_us as f64 / 1000.0,
            error: if resolved {
                None
            } else {
                Some(format!("NXDOMAIN: no record for '{qname}'"))
            },
            trace: Some(trace),
        })
    }

    /// Executes an end-to-end simulated HTTP request (DNS if hostname + TCP handshake + HTTP GET + Load Balancer backend dispatch).
    pub fn http_request(
        &mut self,
        source_node: &str,
        target: &str,
        port: u16,
        path: &str,
    ) -> WireResult<HttpResponseResult> {
        // Resolve hostname via DNS if not IP and not a direct node ID
        let mut resolved_target = target.to_string();
        let mut dns_latency_ms = 0.0;
        if target.parse::<IpAddr>().is_err() && self.topology.node(target).is_none() {
            let dns = self.dns_lookup(source_node, None, target)?;
            dns_latency_ms = dns.latency_ms;
            if let Some(ip_str) = dns.answers.first() {
                resolved_target = ip_str.clone();
            } else {
                return Ok(HttpResponseResult {
                    source_node: source_node.to_string(),
                    target: target.to_string(),
                    resolved_ip: None,
                    status_code: None,
                    body: None,
                    backend_node: None,
                    total_time_ms: dns_latency_ms,
                    handshake_time_ms: 0.0,
                    success: false,
                    error: dns.error.or_else(|| Some("DNS resolution failed".into())),
                    trace: dns.trace,
                });
            }
        }

        // 1. Ephemeral client port & TCP 3-way handshake SYN -> SYN-ACK before application data
        let client_port = 49152 + (self.next_trace_id % 14000) as u16;
        let syn_trace = self.send_packet_internal(
            PacketRequest {
                source_node: source_node.to_string(),
                destination: resolved_target.clone(),
                protocol: "tcp".into(),
                dst_port: Some(port),
                src_port: Some(client_port),
                payload_bytes: 0,
                ttl: 64,
                http_path: None,
                dns_qname: None,
            },
            FrameOverride::TcpCustom {
                flags: TcpFlags {
                    syn: true,
                    ..Default::default()
                },
                seq: 1000,
                ack: 0,
                payload: Vec::new(),
            },
            true,
        )?;

        if !syn_trace.delivered {
            return Ok(HttpResponseResult {
                source_node: source_node.to_string(),
                target: target.to_string(),
                resolved_ip: syn_trace.destination_ip,
                status_code: None,
                body: None,
                backend_node: None,
                total_time_ms: dns_latency_ms + syn_trace.total_latency_us as f64 / 1000.0,
                handshake_time_ms: 0.0,
                success: false,
                error: syn_trace.drop_detail.clone(),
                trace: Some(syn_trace),
            });
        }

        let Some(mut target_node_id) = syn_trace.destination_node.clone() else {
            return Ok(HttpResponseResult {
                source_node: source_node.to_string(),
                target: target.to_string(),
                resolved_ip: syn_trace.destination_ip,
                status_code: None,
                body: None,
                backend_node: None,
                total_time_ms: dns_latency_ms + syn_trace.total_latency_us as f64 / 1000.0,
                handshake_time_ms: 0.0,
                success: false,
                error: Some("destination node unknown".into()),
                trace: Some(syn_trace),
            });
        };
        // Respect any PortForward/DNAT translation that rewrote destination port
        let service_port = syn_trace.destination_port.unwrap_or(port);

        // Return SYN-ACK on actual path from destination node to client IP
        let mut synack_us = syn_trace.total_latency_us;
        if let Some(src_ip) = syn_trace.source_ip {
            let synack = self.send_packet_internal(
                PacketRequest {
                    source_node: target_node_id.clone(),
                    destination: src_ip.to_string(),
                    protocol: "tcp".into(),
                    dst_port: Some(client_port),
                    src_port: Some(service_port),
                    payload_bytes: 0,
                    ttl: 64,
                    http_path: None,
                    dns_qname: None,
                },
                FrameOverride::TcpCustom {
                    flags: TcpFlags {
                        syn: true,
                        ack: true,
                        ..Default::default()
                    },
                    seq: 2000,
                    ack: 1001,
                    payload: Vec::new(),
                },
                true,
            )?;
            if !synack.delivered {
                return Ok(HttpResponseResult {
                    source_node: source_node.to_string(),
                    target: target.to_string(),
                    resolved_ip: syn_trace.destination_ip,
                    status_code: None,
                    body: None,
                    backend_node: Some(target_node_id),
                    total_time_ms: dns_latency_ms
                        + (syn_trace.total_latency_us + synack.total_latency_us) as f64 / 1000.0,
                    handshake_time_ms: 0.0,
                    success: false,
                    error: Some(format!(
                        "TCP SYN-ACK dropped: {}",
                        synack.drop_detail.as_deref().unwrap_or("unreachable")
                    )),
                    trace: Some(synack),
                });
            }
            synack_us = synack.total_latency_us;
        }
        let handshake_ms = (syn_trace.total_latency_us + synack_us) as f64 / 1000.0;

        // 2. Application HTTP GET / HTTPS TLS ClientHello request on the same 4-tuple
        let req_trace = self.send_packet_internal(
            PacketRequest {
                source_node: source_node.to_string(),
                destination: resolved_target.clone(),
                protocol: if port == 443 {
                    "https".into()
                } else {
                    "http".into()
                },
                dst_port: Some(port),
                src_port: Some(client_port),
                payload_bytes: 120,
                ttl: 64,
                http_path: Some(path.to_string()),
                dns_qname: Some(target.to_string()),
            },
            FrameOverride::None,
            true,
        )?;
        if !req_trace.delivered {
            return Ok(HttpResponseResult {
                source_node: source_node.to_string(),
                target: target.to_string(),
                resolved_ip: req_trace.destination_ip,
                status_code: None,
                body: None,
                backend_node: Some(target_node_id),
                total_time_ms: dns_latency_ms
                    + handshake_ms
                    + req_trace.total_latency_us as f64 / 1000.0,
                handshake_time_ms: handshake_ms,
                success: false,
                error: req_trace.drop_detail.clone(),
                trace: Some(req_trace),
            });
        }

        // Check if target is a LoadBalancer -> forward to a healthy backend with active HTTP service
        let mut backend_extra_us = 0u64;
        if let Some(lb_node) = self.topology.node(&target_node_id).cloned() {
            for svc in &lb_node.services {
                if let ServiceSpec::LoadBalancer {
                    listen_port,
                    backends,
                    algorithm,
                    running,
                    ..
                } = svc
                {
                    if *listen_port == service_port && *running && !backends.is_empty() {
                        let start_idx = match algorithm {
                            LbAlgorithm::RoundRobin => {
                                let cursor =
                                    self.lb_cursor.entry(target_node_id.clone()).or_insert(0);
                                let cur = *cursor % backends.len();
                                *cursor = (cur + 1) % backends.len();
                                cur
                            }
                            LbAlgorithm::IpHash => {
                                let h = syn_trace
                                    .source_ip
                                    .map(|ip| {
                                        ip.to_string()
                                            .bytes()
                                            .fold(0usize, |a, b| a.wrapping_add(b as usize))
                                    })
                                    .unwrap_or(0);
                                h % backends.len()
                            }
                            LbAlgorithm::LeastConnections => (0..backends.len())
                                .min_by_key(|&idx| {
                                    self.node_runtime
                                        .get(&backends[idx])
                                        .map(|nr| nr.packets_rx)
                                        .unwrap_or(0)
                                })
                                .unwrap_or(0),
                        };

                        let mut selected_backend: Option<(String, u64)> = None;
                        let mut last_err: Option<String> = None;
                        for attempt in 0..backends.len() {
                            let idx = (start_idx + attempt) % backends.len();
                            let cand = &backends[idx];
                            let healthy = self
                                .topology
                                .node(cand)
                                .map(|n| {
                                    n.enabled
                                        && n.services.iter().any(|s| {
                                            matches!(s, ServiceSpec::Http { port: p, running: true, .. } if *p == service_port)
                                        })
                                })
                                .unwrap_or(false);
                            if !healthy {
                                continue;
                            }
                            let btrace = self.send_packet(PacketRequest {
                                source_node: target_node_id.clone(),
                                destination: cand.clone(),
                                protocol: "http".into(),
                                dst_port: Some(service_port),
                                src_port: None,
                                payload_bytes: 120,
                                ttl: 64,
                                http_path: Some(path.to_string()),
                                dns_qname: None,
                            })?;
                            if btrace.delivered {
                                selected_backend =
                                    Some((cand.clone(), btrace.total_latency_us * 2));
                                break;
                            } else {
                                last_err = btrace.drop_detail;
                            }
                        }

                        if let Some((backend, extra_us)) = selected_backend {
                            backend_extra_us = extra_us;
                            target_node_id = backend;
                        } else if let Some(err) = last_err {
                            return Ok(HttpResponseResult {
                                source_node: source_node.to_string(),
                                target: target.to_string(),
                                resolved_ip: req_trace.destination_ip,
                                status_code: Some(502),
                                body: Some("502 Bad Gateway".into()),
                                backend_node: None,
                                total_time_ms: dns_latency_ms
                                    + handshake_ms
                                    + req_trace.total_latency_us as f64 / 1000.0,
                                handshake_time_ms: handshake_ms,
                                success: false,
                                error: Some(err),
                                trace: Some(req_trace),
                            });
                        } else {
                            return Ok(HttpResponseResult {
                                source_node: source_node.to_string(),
                                target: target.to_string(),
                                resolved_ip: req_trace.destination_ip,
                                status_code: Some(503),
                                body: Some("503 Service Unavailable: no healthy backends".into()),
                                backend_node: None,
                                total_time_ms: dns_latency_ms
                                    + handshake_ms
                                    + req_trace.total_latency_us as f64 / 1000.0,
                                handshake_time_ms: handshake_ms,
                                success: false,
                                error: Some("all load balancer backends unavailable".into()),
                                trace: Some(req_trace),
                            });
                        }
                    }
                }
            }
        }

        // Check HTTP service on target node
        let http_service = self.topology.node(&target_node_id).and_then(|n| {
            n.services.iter().find_map(|s| match s {
                ServiceSpec::Http {
                    port: p,
                    status_code,
                    body,
                    response_delay_ms,
                    running,
                } if *p == service_port && *running => {
                    Some((*status_code, body.clone(), *response_delay_ms))
                }
                _ => None,
            })
        });

        let Some((status_code, body, resp_delay_ms)) = http_service else {
            return Ok(HttpResponseResult {
                source_node: source_node.to_string(),
                target: target.to_string(),
                resolved_ip: req_trace.destination_ip,
                status_code: None,
                body: None,
                backend_node: Some(target_node_id.clone()),
                total_time_ms: dns_latency_ms
                    + handshake_ms
                    + req_trace.total_latency_us as f64 / 1000.0,
                handshake_time_ms: handshake_ms,
                success: false,
                error: Some(format!(
                    "connection refused: no running HTTP service on '{target_node_id}:{service_port}'"
                )),
                trace: Some(req_trace),
            });
        };

        // 3. Return HTTP response + graceful FIN-ACK over actual topology interfaces
        let mut return_us = synack_us;
        if let Some(src_ip) = req_trace.source_ip {
            let reply_origin = req_trace
                .destination_node
                .clone()
                .unwrap_or_else(|| target_node_id.clone());
            let preview = &body[..body.len().min(256)];
            let http_resp = format!(
                "HTTP/1.1 {status_code} OK\r\nServer: nerowire-sim\r\nX-Backend: {target_node_id}\r\nContent-Length: {}\r\n\r\n{preview}",
                body.len()
            );
            let rev = self.send_packet_internal(
                PacketRequest {
                    source_node: reply_origin,
                    destination: src_ip.to_string(),
                    protocol: "http".into(),
                    dst_port: Some(client_port),
                    src_port: Some(service_port),
                    payload_bytes: http_resp.len(),
                    ttl: 64,
                    http_path: None,
                    dns_qname: None,
                },
                FrameOverride::TcpCustom {
                    flags: TcpFlags {
                        psh: true,
                        ack: true,
                        ..Default::default()
                    },
                    seq: 2001,
                    ack: 1121,
                    payload: http_resp.as_bytes().to_vec(),
                },
                true,
            )?;
            if !rev.delivered {
                return Ok(HttpResponseResult {
                    source_node: source_node.to_string(),
                    target: target.to_string(),
                    resolved_ip: req_trace.destination_ip,
                    status_code: None,
                    body: None,
                    backend_node: Some(target_node_id),
                    total_time_ms: dns_latency_ms
                        + handshake_ms
                        + (req_trace.total_latency_us + rev.total_latency_us) as f64 / 1000.0,
                    handshake_time_ms: handshake_ms,
                    success: false,
                    error: Some(format!(
                        "return HTTP response dropped: {}",
                        rev.drop_detail.unwrap_or_default()
                    )),
                    trace: Some(req_trace),
                });
            }
            return_us = rev.total_latency_us;
            let _ = self.send_packet_internal(
                PacketRequest {
                    source_node: source_node.to_string(),
                    destination: resolved_target.clone(),
                    protocol: "tcp".into(),
                    dst_port: Some(port),
                    src_port: Some(client_port),
                    payload_bytes: 0,
                    ttl: 64,
                    http_path: None,
                    dns_qname: None,
                },
                FrameOverride::TcpCustom {
                    flags: TcpFlags {
                        fin: true,
                        ack: true,
                        ..Default::default()
                    },
                    seq: 1121,
                    ack: 2001 + http_resp.len() as u32,
                    payload: Vec::new(),
                },
                true,
            );
        }

        let tls_bonus_ms = if port == 443 { handshake_ms } else { 0.0 };
        let total_ms = dns_latency_ms
            + handshake_ms
            + tls_bonus_ms
            + (req_trace.total_latency_us + return_us + backend_extra_us) as f64 / 1000.0
            + resp_delay_ms as f64;

        Ok(HttpResponseResult {
            source_node: source_node.to_string(),
            target: target.to_string(),
            resolved_ip: req_trace.destination_ip,
            status_code: Some(status_code),
            body: Some(body),
            backend_node: Some(target_node_id),
            total_time_ms: total_ms,
            handshake_time_ms: handshake_ms,
            success: (200..400).contains(&status_code),
            error: None,
            trace: Some(req_trace),
        })
    }

    /// Simulates a reachability-verified DHCP lease negotiation (`DISCOVER` -> `OFFER` -> `REQUEST` -> `ACK`),
    /// enforcing L2 VLAN/link reachability or L3 relay reachability, respecting `pool_start..=pool_end`,
    /// avoiding already-assigned/leased IPs, and applying the lease + default gateway to `client_node`.
    pub fn dhcp_request(&mut self, client_node: &str) -> WireResult<String> {
        let client_ref = self
            .topology
            .node(client_node)
            .ok_or_else(|| WireError::NotFound(format!("node '{client_node}' not found")))?
            .clone();
        if !client_ref.enabled {
            return Err(WireError::InvalidInput(format!(
                "node '{client_node}' is disabled"
            )));
        }
        let client_iface = client_ref
            .interfaces
            .iter()
            .find(|i| i.enabled)
            .ok_or_else(|| {
                WireError::InvalidInput(format!("node '{client_node}' has no active interfaces"))
            })?
            .name
            .clone();

        // Collect all nodes reachable in L2 same-VLAN broadcast domain from client's interfaces
        let l2_domain = self.collect_l2_broadcast_domain(client_node);

        // Find a reachable enabled node hosting a running DHCP server
        let mut chosen: Option<(String, Ipv4Addr, Ipv4Addr, IpAddr, u8)> = None;
        let nodes_snapshot = self.topology.nodes.clone();
        for n in &nodes_snapshot {
            if !n.enabled {
                continue;
            }
            for s in &n.services {
                if let ServiceSpec::Dhcp {
                    pool_start: IpAddr::V4(start_v4),
                    pool_end: IpAddr::V4(end_v4),
                    gateway,
                    running: true,
                    ..
                } = s
                {
                    let reachable_l2 = l2_domain.contains(&n.id);
                    let reachable_l3 = self
                        .topology
                        .primary_ip(&n.id)
                        .and_then(|srv_ip| {
                            RoutingEngine::lookup(
                                &self.topology,
                                &self.switch_state,
                                client_node,
                                srv_ip,
                                1,
                            )
                        })
                        .is_some();
                    if reachable_l2 || reachable_l3 {
                        let prefix_len = self
                            .topology
                            .nodes
                            .iter()
                            .flat_map(|node| node.interfaces.iter())
                            .find_map(|i| {
                                i.address
                                    .filter(|c| c.contains(*gateway))
                                    .map(|c| c.prefix_len())
                            })
                            .unwrap_or(24);
                        chosen = Some((n.id.clone(), *start_v4, *end_v4, *gateway, prefix_len));
                        break;
                    }
                }
            }
            if chosen.is_some() {
                break;
            }
        }

        let Some((srv_id, start_v4, end_v4, gw, prefix_len)) = chosen else {
            return Err(WireError::NotFound(
                "no reachable running DHCP server found for this client segment".into(),
            ));
        };

        // Reuse existing lease if client already holds one within [pool_start..=pool_end]
        let existing_ip = self.dhcp_leases.get(client_node).and_then(|s| {
            s.split('/')
                .next()
                .and_then(|ip_str| ip_str.parse::<Ipv4Addr>().ok())
                .filter(|ip| {
                    u32::from(*ip) >= u32::from(start_v4) && u32::from(*ip) <= u32::from(end_v4)
                })
        });

        let leased_ip = if let Some(ip) = existing_ip {
            ip
        } else {
            let mut in_use: HashSet<Ipv4Addr> = HashSet::new();
            for n in &self.topology.nodes {
                for i in &n.interfaces {
                    if let Some(IpAddr::V4(v4)) = i.address.map(|c| c.addr()) {
                        in_use.insert(v4);
                    }
                }
            }
            for (holder, lease) in &self.dhcp_leases {
                if holder != client_node {
                    if let Some(Ok(v4)) = lease.split('/').next().map(|x| x.parse::<Ipv4Addr>()) {
                        in_use.insert(v4);
                    }
                }
            }
            let start_u = u32::from(start_v4);
            let end_u = u32::from(end_v4).max(start_u);
            let mut found = None;
            for raw_u in start_u..=end_u {
                let cand = Ipv4Addr::from(raw_u);
                if !in_use.contains(&cand) {
                    found = Some(cand);
                    break;
                }
            }
            found.ok_or_else(|| {
                WireError::ResourceLimitExceeded(format!(
                    "DHCP pool {start_v4}..={end_v4} on '{srv_id}' exhausted"
                ))
            })?
        };

        // Emit real DHCP DISCOVER and DHCP ACK frames for Packet Inspector
        let xid = (self.next_trace_id & 0xffff_ffff) as u32;
        self.next_trace_id += 1;
        let cmac = client_ref
            .interface(&client_iface)
            .and_then(|i| i.mac)
            .unwrap_or_else(|| MacAddress::deterministic(client_node, &client_iface));
        let srv_iface = self
            .topology
            .node(&srv_id)
            .and_then(|n| n.interfaces.first().map(|i| i.name.clone()))
            .unwrap_or_else(|| "eth0".into());
        let smac = self
            .topology
            .node(&srv_id)
            .and_then(|n| n.interface(&srv_iface))
            .and_then(|i| i.mac)
            .unwrap_or_else(|| MacAddress::deterministic(&srv_id, &srv_iface));
        let srv_ip = self
            .topology
            .primary_ip(&srv_id)
            .unwrap_or(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)));

        let disc_payload = PacketBuilder::build_dhcp_payload(1, xid, 1, Ipv4Addr::UNSPECIFIED);
        let disc_frame = PacketBuilder::build_udp(
            cmac,
            MacAddress::BROADCAST,
            None,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            64,
            68,
            67,
            &disc_payload,
        );
        self.capture_frame_at(
            self.clock.now_us,
            client_node,
            &client_iface,
            PacketDirection::Outbound,
            &disc_frame,
        );

        let ack_payload = PacketBuilder::build_dhcp_payload(2, xid, 5, leased_ip);
        let ack_frame = PacketBuilder::build_udp(
            smac,
            cmac,
            None,
            srv_ip,
            IpAddr::V4(leased_ip),
            64,
            67,
            68,
            &ack_payload,
        );
        self.capture_frame_at(
            self.clock.now_us,
            client_node,
            &client_iface,
            PacketDirection::Inbound,
            &ack_frame,
        );

        // Apply leased IP/CIDR + gateway default route to client node
        let cidr_s = format!("{leased_ip}/{prefix_len}");
        if let Ok(cidr) = cidr_s.parse::<CidrAddr>() {
            let has_global_default = self.topology.routes.iter().any(|r| {
                r.node == client_node && r.destination.prefix_len() == 0 && r.destination.is_ipv4()
            });
            if let Some(n) = self.topology.node_mut(client_node) {
                if let Some(iface) = n.interface_mut(&client_iface) {
                    iface.address = Some(cidr);
                }
                let has_default = has_global_default
                    || n.routes
                        .iter()
                        .any(|r| r.destination.prefix_len() == 0 && r.destination.is_ipv4());
                if !has_default && gw.is_ipv4() {
                    if let Ok(def_cidr) = "0.0.0.0/0".parse::<CidrAddr>() {
                        n.routes.push(RouteEntry {
                            destination: def_cidr,
                            gateway: Some(gw),
                            interface: Some(client_iface.clone()),
                            metric: 100,
                        });
                    }
                }
            }
        }

        self.dhcp_leases.insert(
            client_node.to_string(),
            format!("{leased_ip}/{prefix_len} via {gw}"),
        );
        self.log_event(
            "dhcp_lease",
            Some(client_node.to_string()),
            None,
            format!("DHCP server '{srv_id}' leased {leased_ip}/{prefix_len} (gw {gw}) to '{client_node}'"),
            serde_json::json!({ "server": srv_id, "ip": leased_ip.to_string(), "gateway": gw.to_string() }),
        );
        Ok(format!("{leased_ip} (gateway {gw}, server {srv_id})"))
    }

    fn collect_l2_broadcast_domain(&self, start_node: &str) -> HashSet<String> {
        let mut reachable = HashSet::new();
        let Some(sn) = self.topology.node(start_node) else {
            return reachable;
        };
        if !sn.enabled {
            return reachable;
        }
        let mut visited_switches: HashSet<(String, u16)> = HashSet::new();
        let mut queue: VecDeque<(String, String, Option<u16>)> = VecDeque::new();

        for iface in &sn.interfaces {
            if !iface.enabled || self.switch_state.is_port_blocked(start_node, &iface.name) {
                continue;
            }
            if let Some(link) =
                RoutingEngine::active_link_for(&self.topology, start_node, &iface.name)
            {
                if let Some(peer) = link.peer_of(start_node, &iface.name) {
                    if let Some(pn) = self.topology.node(&peer.node) {
                        if let Some(pi) = pn.interface(&peer.interface) {
                            if pn.enabled
                                && pi.enabled
                                && !self
                                    .switch_state
                                    .is_port_blocked(&peer.node, &peer.interface)
                            {
                                reachable.insert(peer.node.clone());
                                if pn.node_type.is_l2_switch() {
                                    if let Some(vid) = SwitchState::ingress_vlan(pi, iface.vlan_id)
                                    {
                                        if visited_switches.insert((peer.node.clone(), vid)) {
                                            queue.push_back((
                                                peer.node.clone(),
                                                peer.interface.clone(),
                                                Some(vid),
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        while let Some((sw_id, in_iface, maybe_vid)) = queue.pop_front() {
            let Some(vid) = maybe_vid else {
                continue;
            };
            let Some(sw_node) = self.topology.node(&sw_id) else {
                continue;
            };
            for out_iface in &sw_node.interfaces {
                if !out_iface.enabled
                    || out_iface.name == in_iface
                    || self.switch_state.is_port_blocked(&sw_id, &out_iface.name)
                {
                    continue;
                }
                let Some(egress_tag) = SwitchState::egress_allowed(out_iface, vid) else {
                    continue;
                };
                let Some(link) =
                    RoutingEngine::active_link_for(&self.topology, &sw_id, &out_iface.name)
                else {
                    continue;
                };
                let Some(peer) = link.peer_of(&sw_id, &out_iface.name) else {
                    continue;
                };
                let Some(pnode) = self.topology.node(&peer.node) else {
                    continue;
                };
                let Some(piface) = pnode.interface(&peer.interface) else {
                    continue;
                };
                if !pnode.enabled
                    || !piface.enabled
                    || self
                        .switch_state
                        .is_port_blocked(&peer.node, &peer.interface)
                {
                    continue;
                }
                if pnode.node_type.is_l2_switch() {
                    if let Some(next_vid) = SwitchState::ingress_vlan(piface, egress_tag) {
                        if visited_switches.insert((peer.node.clone(), next_vid)) {
                            reachable.insert(peer.node.clone());
                            queue.push_back((
                                peer.node.clone(),
                                peer.interface.clone(),
                                Some(next_vid),
                            ));
                        }
                    }
                } else {
                    if let Some(pv) = piface.vlan_id {
                        if pv != vid {
                            continue;
                        }
                    }
                    reachable.insert(peer.node.clone());
                }
            }
        }
        reachable
    }

    /// Returns a live telemetry snapshot derived strictly from real engine counters.
    pub fn metrics(&self) -> SimulationMetrics {
        let links: Vec<LinkMetricsSnapshot> = self
            .topology
            .links
            .iter()
            .map(|l| {
                let lr = self.link_runtime.get(&l.id).cloned().unwrap_or_default();
                let elapsed_s = (self.clock.now_us as f64 / 1_000_000.0).max(1.0);
                let throughput_bps = (lr.bytes_transmitted as f64 * 8.0) / elapsed_s;
                let util = if l.bandwidth.bps() > 0 {
                    ((throughput_bps / l.bandwidth.bps() as f64) * 100.0).min(100.0)
                } else {
                    0.0
                };
                LinkMetricsSnapshot {
                    link_id: l.id.clone(),
                    up: l.up,
                    bandwidth_bps: l.bandwidth.bps(),
                    configured_latency_ms: l.latency.as_ms_f64(),
                    configured_jitter_ms: l.jitter.as_ms_f64(),
                    configured_loss_percent: l.packet_loss.percent(),
                    packets_transmitted: lr.packets_transmitted,
                    bytes_transmitted: lr.bytes_transmitted,
                    packets_dropped_loss: lr.packets_dropped_loss,
                    packets_dropped_queue: lr.packets_dropped_queue,
                    packets_dropped_mtu: lr.packets_dropped_mtu,
                    packets_corrupted: lr.packets_corrupted,
                    packets_duplicated: lr.packets_duplicated,
                    packets_reordered: lr.packets_reordered,
                    current_queue_depth: lr.queue_depth,
                    last_observed_latency_us: lr.last_observed_latency_us,
                    utilization_percent: util,
                }
            })
            .collect();

        let nodes: Vec<NodeMetricsSnapshot> = self
            .topology
            .nodes
            .iter()
            .map(|n| {
                let nr = self.node_runtime.get(&n.id).cloned().unwrap_or_default();
                let active_services = n.services.iter().filter(|s| s.is_running()).count();
                let total_pkts = nr.packets_tx + nr.packets_rx + nr.packets_forwarded;
                let cpu = if !n.enabled {
                    0.0
                } else {
                    ((active_services as f64 * 1.5) + (total_pkts as f64 * 0.05).min(60.0))
                        .min(100.0)
                };
                let mem = if !n.enabled {
                    0.0
                } else {
                    (16.0 + active_services as f64 * 12.0 + (total_pkts as f64 * 0.01))
                        .min(n.resources.memory_mb as f64)
                };
                NodeMetricsSnapshot {
                    node_id: n.id.clone(),
                    enabled: n.enabled,
                    packets_tx: nr.packets_tx,
                    packets_rx: nr.packets_rx,
                    packets_forwarded: nr.packets_forwarded,
                    packets_dropped: nr.packets_dropped,
                    bytes_tx: nr.bytes_tx,
                    bytes_rx: nr.bytes_rx,
                    active_services,
                    estimated_cpu_percent: cpu,
                    estimated_memory_mb: mem,
                }
            })
            .collect();

        let mut blocked: Vec<String> = self.switch_state.blocked_ports.iter().cloned().collect();
        blocked.sort();

        SimulationMetrics {
            clock: self.clock,
            total_packets_sent: self.total_sent,
            total_packets_delivered: self.total_delivered,
            total_packets_dropped: self.total_dropped,
            pending_queue_events: self.queue.len(),
            captured_packets: self.capture.all_packets().len(),
            conntrack_entries: self.firewall_state.active_conntrack_count(),
            blocked_stp_ports: blocked,
            links,
            nodes,
        }
    }

    /// Takes a complete Simulation Runtime Snapshot (including RNG position, pending event queue, and counters).
    pub fn snapshot(&self) -> SimulationSnapshot {
        SimulationSnapshot {
            topology: self.topology.clone(),
            clock: self.clock,
            seed: self.rng.seed(),
            rng_word_pos: self.rng.word_pos(),
            next_seq: self.next_seq,
            next_packet_id: self.next_packet_id,
            next_trace_id: self.next_trace_id,
            switch_state: self.switch_state.clone(),
            firewall_state: self.firewall_state.clone(),
            link_runtime: self.link_runtime.clone(),
            node_runtime: self.node_runtime.clone(),
            dhcp_leases: self.dhcp_leases.clone(),
            event_log: self.event_log.clone(),
            pending_events: self.queue.iter().cloned().collect(),
            total_sent: self.total_sent,
            total_delivered: self.total_delivered,
            total_dropped: self.total_dropped,
            lb_cursor: self
                .lb_cursor
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
        }
    }

    /// Restores full Simulation Runtime state from a snapshot.
    pub fn restore_snapshot(&mut self, snap: &SimulationSnapshot) {
        self.topology = snap.topology.clone();
        self.clock = snap.clock;
        self.rng = DeterministicRng::from_seed_and_pos(snap.seed, snap.rng_word_pos);
        self.next_seq = snap.next_seq;
        self.next_packet_id = snap.next_packet_id;
        self.next_trace_id = snap.next_trace_id;
        self.switch_state = snap.switch_state.clone();
        self.firewall_state = snap.firewall_state.clone();
        self.link_runtime = snap.link_runtime.clone();
        self.node_runtime = snap.node_runtime.clone();
        self.dhcp_leases = snap.dhcp_leases.clone();
        self.event_log = snap.event_log.clone();
        self.queue.clear();
        for ev in &snap.pending_events {
            self.queue.push(ev.clone());
        }
        self.total_sent = snap.total_sent;
        self.total_delivered = snap.total_delivered;
        self.total_dropped = snap.total_dropped;
        self.lb_cursor = snap
            .lb_cursor
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        self.log_event(
            "snapshot_restored",
            None,
            None,
            format!(
                "simulation restored to virtual clock {}us",
                self.clock.now_us
            ),
            serde_json::json!({ "clock_us": self.clock.now_us }),
        );
    }

    pub fn log_event(
        &mut self,
        category: &str,
        node_id: Option<String>,
        link_id: Option<String>,
        message: String,
        metadata: serde_json::Value,
    ) -> SimLogEvent {
        let seq = self.next_seq;
        self.next_seq += 1;
        let ev = SimLogEvent {
            seq,
            timestamp_us: self.clock.now_us,
            category: category.to_string(),
            node_id,
            link_id,
            message,
            metadata,
        };
        if self.event_log.len() >= 10_000 {
            self.event_log.drain(0..1000);
        }
        self.event_log.push(ev.clone());
        ev
    }
}

fn pick_matching_ip(node: &Node, target: IpAddr) -> Option<IpAddr> {
    for iface in &node.interfaces {
        if target.is_ipv4() {
            if let Some(c) = iface.address {
                if c.is_ipv4() {
                    return Some(c.addr());
                }
            }
        } else if let Some(c6) = iface.ipv6_address {
            return Some(c6.addr());
        } else if let Some(c) = iface.address {
            if c.is_ipv6() {
                return Some(c.addr());
            }
        }
    }
    None
}

enum FrameOverride {
    None,
    IcmpEchoReply {
        seq: u16,
    },
    IcmpTimeExceeded,
    TcpCustom {
        flags: TcpFlags,
        seq: u32,
        ack: u32,
        payload: Vec<u8>,
    },
    UdpCustom {
        payload: Vec<u8>,
    },
}

#[allow(clippy::too_many_arguments)]
fn build_frame_for_request(
    req: &PacketRequest,
    override_frame: &FrameOverride,
    src_mac: MacAddress,
    dst_mac: MacAddress,
    vlan: Option<u16>,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto_num: u8,
    ttl: u8,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    payload_bytes: usize,
    trace_id: u64,
) -> Vec<u8> {
    let sp = src_port.unwrap_or(50000);
    let dp = dst_port.unwrap_or(80);
    match override_frame {
        FrameOverride::IcmpEchoReply { seq } => {
            return PacketBuilder::build_icmp_echo(
                src_mac,
                dst_mac,
                vlan,
                src_ip,
                dst_ip,
                ttl,
                true,
                *seq,
                payload_bytes.min(9200),
            );
        }
        FrameOverride::IcmpTimeExceeded => {
            return PacketBuilder::build_icmp_time_exceeded(
                src_mac, dst_mac, vlan, src_ip, dst_ip, ttl,
            );
        }
        FrameOverride::TcpCustom {
            flags,
            seq,
            ack,
            payload,
        } => {
            return PacketBuilder::build_tcp(
                src_mac, dst_mac, vlan, src_ip, dst_ip, ttl, sp, dp, *seq, *ack, *flags, payload,
            );
        }
        FrameOverride::UdpCustom { payload } => {
            return PacketBuilder::build_udp(
                src_mac, dst_mac, vlan, src_ip, dst_ip, ttl, sp, dp, payload,
            );
        }
        FrameOverride::None => {}
    }

    match req.protocol.to_ascii_lowercase().as_str() {
        "dns" => {
            let qname = req.dns_qname.as_deref().unwrap_or("service.local");
            let payload =
                PacketBuilder::build_dns_payload((trace_id & 0xffff) as u16, false, qname, 0);
            PacketBuilder::build_udp(
                src_mac, dst_mac, vlan, src_ip, dst_ip, ttl, sp, 53, &payload,
            )
        }
        "http" => {
            let path = req.http_path.as_deref().unwrap_or("/");
            let http = format!(
                "GET {path} HTTP/1.1\r\nHost: {dst_ip}\r\nUser-Agent: nerowire-sim\r\n\r\n"
            );
            PacketBuilder::build_tcp(
                src_mac,
                dst_mac,
                vlan,
                src_ip,
                dst_ip,
                ttl,
                sp,
                dp,
                (trace_id * 100) as u32,
                1,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                http.as_bytes(),
            )
        }
        "https" | "tls" => {
            let sni_host = req
                .dns_qname
                .as_deref()
                .map(str::to_string)
                .unwrap_or_else(|| dst_ip.to_string());
            let ch = PacketBuilder::build_tls_client_hello(&sni_host);
            PacketBuilder::build_tcp(
                src_mac,
                dst_mac,
                vlan,
                src_ip,
                dst_ip,
                ttl,
                sp,
                dp,
                (trace_id * 100) as u32,
                1,
                TcpFlags {
                    psh: true,
                    ack: true,
                    ..Default::default()
                },
                &ch,
            )
        }
        "tcp" => {
            let data = vec![0x41u8; payload_bytes.min(9200)];
            PacketBuilder::build_tcp(
                src_mac,
                dst_mac,
                vlan,
                src_ip,
                dst_ip,
                ttl,
                sp,
                dp,
                (trace_id * 100) as u32,
                0,
                TcpFlags {
                    syn: true,
                    ..Default::default()
                },
                &data,
            )
        }
        "udp" | "quic" => {
            let data = vec![0x55u8; payload_bytes.min(9200)];
            PacketBuilder::build_udp(src_mac, dst_mac, vlan, src_ip, dst_ip, ttl, sp, dp, &data)
        }
        _ => {
            let _ = proto_num;
            PacketBuilder::build_icmp_echo(
                src_mac,
                dst_mac,
                vlan,
                src_ip,
                dst_ip,
                ttl,
                false,
                (trace_id & 0xffff) as u16,
                payload_bytes.min(9200),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_topology::{FirewallAction, FirewallProtocol, FirewallRule, PortSpec};

    fn sample_topo() -> Topology {
        let yaml = r#"
version: "1"
project:
  name: sim-test
runtime:
  mode: simulation
  seed: 42
nodes:
  - id: client
    type: computer
    interfaces:
      - name: eth0
        address: 10.0.1.2/24
  - id: router
    type: router
    interfaces:
      - name: eth0
        address: 10.0.1.1/24
      - name: eth1
        address: 10.0.2.1/24
  - id: server
    type: web_server
    interfaces:
      - name: eth0
        address: 10.0.2.2/24
    services:
      - kind: http
        port: 80
        status_code: 200
        body: "Hello from Nero Wire"
links:
  - id: l1
    source: client:eth0
    target: router:eth0
    bandwidth: 100mbps
    latency: 10ms
  - id: l2
    source: router:eth1
    target: server:eth0
    bandwidth: 1gbps
    latency: 5ms
routes:
  - node: client
    destination: 0.0.0.0/0
    gateway: 10.0.1.1
  - node: server
    destination: 0.0.0.0/0
    gateway: 10.0.2.1
"#;
        Topology::from_yaml_str(yaml).unwrap().0
    }

    #[test]
    fn routes_multi_hop_and_reproduces_deterministically_with_seed() {
        let mut sim1 = SimulationEngine::new(sample_topo());
        let mut sim2 = SimulationEngine::new(sample_topo());
        sim1.set_link_conditions(
            "l1",
            None,
            None,
            Some(SimDuration::from_ms(3)),
            Some(PacketLoss::from_percent(15.0).unwrap()),
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        sim2.set_link_conditions(
            "l1",
            None,
            None,
            Some(SimDuration::from_ms(3)),
            Some(PacketLoss::from_percent(15.0).unwrap()),
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();

        let p1 = sim1.ping("client", "10.0.2.2", 20, 64).unwrap();
        let p2 = sim2.ping("client", "10.0.2.2", 20, 64).unwrap();
        assert_eq!(p1.received, p2.received);
        assert_eq!(p1.rtts_ms, p2.rtts_ms);
        assert!(p1.received > 0);
        assert!(!sim1.capture.all_packets().is_empty());
    }

    #[test]
    fn enforces_firewall_drop_and_identifies_blocking_rule() {
        let mut topo = sample_topo();
        topo.node_mut("router")
            .unwrap()
            .firewall_rules
            .push(FirewallRule {
                id: "block-http".into(),
                chain: FirewallChain::Forward,
                action: FirewallAction::Deny,
                protocol: FirewallProtocol::Tcp,
                src_cidr: None,
                dst_cidr: Some("10.0.2.0/24".parse().unwrap()),
                src_port: None,
                dst_port: Some(PortSpec::Single(80)),
                stateful: true,
                priority: 10,
                description: "deny HTTP".into(),
                enabled: true,
            });
        let mut sim = SimulationEngine::new(topo);
        let resp = sim.http_request("client", "10.0.2.2", 80, "/").unwrap();
        assert!(!resp.success);
        let trace = resp.trace.unwrap();
        assert_eq!(trace.drop_reason, Some(DropReason::FirewallBlocked));
        assert_eq!(trace.blocking_firewall_rule.as_deref(), Some("block-http"));
    }

    #[test]
    fn snapshot_and_restore_preserves_clock_and_topology() {
        let mut sim = SimulationEngine::new(sample_topo());
        sim.start();
        sim.ping("client", "server", 3, 64).unwrap();
        let snap = sim.snapshot();
        let saved_clock = snap.clock.now_us;
        sim.set_link_conditions(
            "l1",
            None,
            Some(SimDuration::from_ms(250)),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        sim.restore_snapshot(&snap);
        assert_eq!(sim.clock.now_us, saved_clock);
        assert_eq!(
            sim.topology.link("l1").unwrap().latency,
            SimDuration::from_ms(10)
        );
    }

    #[test]
    fn enforces_fifo_queue_burst_overflow_and_exact_snapshot_rng_replay() {
        let mut topo = sample_topo();
        if let Some(l1) = topo.link_mut("l1") {
            l1.bandwidth = Bandwidth::from_mbps(10);
            l1.latency = SimDuration::from_ms(50);
            l1.queue_size = 2;
            l1.burst_capacity_bytes = Some(200);
        }
        let mut sim = SimulationEngine::new(topo);
        sim.start();

        // Snapshot before stochastic probes, run noisy trace twice after restoring snapshot
        sim.set_link_conditions(
            "l1",
            None,
            None,
            Some(SimDuration::from_ms(5)),
            Some(PacketLoss::from_percent(25.0).unwrap()),
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let snap = sim.snapshot();
        let first = sim.ping("client", "10.0.2.2", 12, 64).unwrap();
        sim.restore_snapshot(&snap);
        let replay = sim.ping("client", "10.0.2.2", 12, 64).unwrap();
        assert_eq!(first.received, replay.received);
        assert_eq!(first.probe_rtts_ms, replay.probe_rtts_ms);

        // Tight queue/burst drop under sustained burst load
        sim.set_link_conditions(
            "l1",
            None,
            None,
            None,
            Some(PacketLoss::ZERO),
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        if let Some(l1) = sim.topology.link_mut("l1") {
            l1.queue_size = 1;
            l1.burst_capacity_bytes = Some(200);
        }
        let mut burst_drops = 0;
        for _ in 0..8 {
            let tr = sim
                .send_packet_burst(PacketRequest {
                    source_node: "client".into(),
                    destination: "10.0.2.2".into(),
                    protocol: "udp".into(),
                    dst_port: Some(9000),
                    src_port: None,
                    payload_bytes: 1200,
                    ttl: 64,
                    http_path: None,
                    dns_qname: None,
                })
                .unwrap();
            if !tr.delivered && tr.drop_reason == Some(DropReason::QueueFull) {
                burst_drops += 1;
            }
        }
        assert!(
            burst_drops > 0,
            "expected burst capacity / queue_size=1 to drop tail packets cleanly"
        );
    }
}

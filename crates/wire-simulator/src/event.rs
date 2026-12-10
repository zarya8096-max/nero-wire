//! Virtual clock, deterministic priority queue events, and observable simulation log events.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use wire_core::{Bandwidth, PacketLoss, SimDuration};

/// Microsecond-resolution virtual clock for deterministic discrete-event simulation.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SimClock {
    pub now_us: u64,
    pub running: bool,
    pub paused: bool,
    pub time_scale: f64,
    pub events_processed: u64,
}

impl Default for SimClock {
    fn default() -> Self {
        Self {
            now_us: 0,
            running: false,
            paused: false,
            time_scale: 1.0,
            events_processed: 0,
        }
    }
}

/// Internal scheduled event kinds executed by the discrete-event priority queue.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SimEventKind {
    /// Scheduled link impairment mutation (from `Link.schedule` or chaos scenarios).
    LinkConditionChange {
        link_id: String,
        bandwidth: Option<Bandwidth>,
        latency: Option<SimDuration>,
        jitter: Option<SimDuration>,
        packet_loss: Option<PacketLoss>,
        up: Option<bool>,
    },
    /// Packet arriving at a node interface over a link.
    PacketArrive {
        trace_id: u64,
        from_node: String,
        from_iface: String,
        to_node: String,
        to_iface: String,
        link_id: String,
        raw_frame: Vec<u8>,
        corrupted: bool,
        duplicate: bool,
    },
    /// Node power / operational state change.
    NodeStateChange { node_id: String, enabled: bool },
    /// Service start/stop event on a node.
    ServiceStateChange {
        node_id: String,
        service_kind: String,
        running: bool,
    },
}

/// Scheduled priority queue entry ordered strictly by `(time_us ASC, seq ASC)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimEvent {
    pub time_us: u64,
    pub seq: u64,
    pub kind: SimEventKind,
}

impl PartialEq for SimEvent {
    fn eq(&self, other: &Self) -> bool {
        self.time_us == other.time_us && self.seq == other.seq
    }
}
impl Eq for SimEvent {}

impl Ord for SimEvent {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reversed for Rust's max-heap BinaryHeap so earliest (time_us, seq) pops first.
        other
            .time_us
            .cmp(&self.time_us)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl PartialOrd for SimEvent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Observable simulation event emitted for UI visualization, live streaming, and replay logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SimLogEvent {
    pub seq: u64,
    pub timestamp_us: u64,
    pub category: String,
    pub node_id: Option<String>,
    pub link_id: Option<String>,
    pub message: String,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

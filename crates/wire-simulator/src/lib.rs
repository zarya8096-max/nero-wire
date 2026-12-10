//! Deterministic discrete-event network simulation engine for **Nero Wire**.
//!
//! Runs completely unprivileged on Linux, macOS, Windows, and Android using a
//! microsecond virtual clock (`SimClock`) and seeded `ChaCha8Rng` streams.

pub mod console;
pub mod engine;
pub mod event;
pub mod firewall;
pub mod router;
pub mod switch;

pub use console::{execute_console_command, ConsoleResult};
pub use engine::{
    DnsLookupResult, DropReason, HttpResponseResult, LinkMetricsSnapshot, NodeMetricsSnapshot,
    PacketRequest, PacketTraceResult, PingResult, SimulationEngine, SimulationMetrics,
    SimulationSnapshot, TraceHop, TracerouteHop,
};
pub use event::{SimClock, SimEvent, SimEventKind, SimLogEvent};
pub use firewall::{FirewallDecision, FirewallLogEntry, FirewallState};
pub use router::{RouteDecision, RoutingEngine};
pub use switch::{FdbEntry, SwitchState};

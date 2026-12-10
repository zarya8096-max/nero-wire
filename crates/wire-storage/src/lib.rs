//! Persistent sandboxed storage for Nero Wire snapshots (explicitly separating
//! Configuration Snapshots from Simulation Runtime Snapshots), snapshot diffs,
//! and structured security audit logs.

pub mod audit;
pub mod snapshot;

pub use audit::{AuditEntry, AuditLogger};
pub use snapshot::{
    diff_snapshots, LabSnapshot, SnapshotDiff, SnapshotKind, SnapshotMeta, SnapshotStore,
};

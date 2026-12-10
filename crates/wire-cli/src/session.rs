//! Persistent multi-session local state so sequential `nerowire` CLI invocations
//! operate against the same live simulation engine, packet capture buffer, and snapshots.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use wire_core::{validate_safe_identifier, validate_safe_relative_path, WireError, WireResult};
use wire_packet::ParsedPacket;
use wire_simulator::{SimulationEngine, SimulationSnapshot};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedSession {
    pub session_name: String,
    pub lab_id: String,
    pub source_file: Option<String>,
    pub started_at: DateTime<Utc>,
    pub snapshot: SimulationSnapshot,
    pub captured_packets: Vec<ParsedPacket>,
    #[serde(default)]
    pub total_captured: u64,
    #[serde(default)]
    pub dropped_backpressure: u64,
    pub capture_active: bool,
    pub capture_nodes: Vec<String>,
}

impl PersistedSession {
    pub fn session_path(state_dir: &Path, session_name: &str) -> WireResult<PathBuf> {
        validate_safe_identifier(session_name, "session")?;
        validate_safe_relative_path(
            state_dir,
            Path::new(&format!("sessions/{session_name}.json")),
        )
    }

    pub fn load(state_dir: &Path, session_name: &str) -> WireResult<(Self, SimulationEngine)> {
        let path = Self::session_path(state_dir, session_name)?;
        if !path.exists() {
            return Err(WireError::NotFound(format!(
                "no active lab session '{session_name}' found; run `nerowire up <network.yaml>` first"
            )));
        }
        let raw = std::fs::read_to_string(&path)?;
        let sess: PersistedSession =
            serde_json::from_str(&raw).map_err(|e| WireError::ParseError(e.to_string()))?;
        let mut engine = SimulationEngine::new(sess.snapshot.topology.clone());
        engine.restore_snapshot(&sess.snapshot);
        engine.capture.restore_state(
            sess.captured_packets.clone(),
            sess.total_captured,
            sess.dropped_backpressure,
        );
        if sess.capture_active {
            engine.capture.start(sess.capture_nodes.clone());
        } else {
            engine.capture.stop();
        }
        Ok((sess, engine))
    }

    pub fn save(
        state_dir: &Path,
        session_name: &str,
        lab_id: &str,
        source_file: Option<String>,
        started_at: DateTime<Utc>,
        engine: &SimulationEngine,
        capture_nodes: Vec<String>,
    ) -> WireResult<()> {
        let path = Self::session_path(state_dir, session_name)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let sess = PersistedSession {
            session_name: session_name.to_string(),
            lab_id: lab_id.to_string(),
            source_file,
            started_at,
            snapshot: engine.snapshot(),
            captured_packets: engine.capture.all_packets(),
            total_captured: engine.capture.total_captured(),
            dropped_backpressure: engine.capture.dropped_backpressure(),
            capture_active: engine.capture.is_active(),
            capture_nodes,
        };
        let encoded = serde_json::to_string_pretty(&sess)
            .map_err(|e| WireError::Serialization(e.to_string()))?;
        std::fs::write(&path, encoded)?;
        Ok(())
    }

    pub fn remove(state_dir: &Path, session_name: &str) -> WireResult<()> {
        let path = Self::session_path(state_dir, session_name)?;
        if path.exists() {
            std::fs::remove_file(&path)?;
        }
        Ok(())
    }
}

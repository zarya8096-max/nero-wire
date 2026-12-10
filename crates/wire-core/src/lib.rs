//! Canonical domain primitives, typed network units, security controls,
//! deterministic RNG, and versioned project manifests for **Nero Wire**.

pub mod error;
pub mod manifest;
pub mod rng;
pub mod security;
pub mod units;

pub use error::{WireError, WireResult};
pub use manifest::{
    migrate_raw_manifest, preflight_manifest_str, ProjectMetadata, RuntimeConfig, RuntimeMode,
    CURRENT_MANIFEST_VERSION,
};
pub use rng::DeterministicRng;
pub use security::{
    validate_safe_identifier, validate_safe_relative_path, InputLimits, PermissionScope,
    SecretRedactor,
};
pub use units::{Bandwidth, CidrAddr, MacAddress, PacketLoss, SimDuration};

/// Current Nero Wire engine version string.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

//! Unified lab runtime uniting Simulation Mode and isolated Linux Real Network Mode,
//! platform capability detection, pure-Rust Netlink encoding, crash-safe resource ledger,
//! and VPN/Proxy evaluation harness.

pub mod capabilities;
pub mod helper;
pub mod manager;
pub mod netlink;
pub mod vpn_proxy;

pub use capabilities::{CapabilityStatus, PlatformCapabilityMatrix};
pub use helper::{
    validate_lab_resource_name, NetHelperRequest, NetHelperResponse, ResourceLedger,
    TrackedResource,
};
pub use manager::{LabInfo, LabInstance, LabManager, LabState};
pub use netlink::{NetlinkAttr, NetlinkMessage, RtNetlinkBuilder};
pub use vpn_proxy::{
    compare_vpn_configs, evaluate_vpn_proxy_tunnel, VpnIntegrationDescriptor, VpnProxyComparison,
    VpnProxyEvalConfig, VpnProxyEvalResult,
};

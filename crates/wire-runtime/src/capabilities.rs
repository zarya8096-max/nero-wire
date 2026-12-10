//! Runtime platform capability detection producing an honest Platform Capability Matrix.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CapabilityStatus {
    pub available: bool,
    pub detail: String,
}

/// Live capability probe results for the current host OS and privilege level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PlatformCapabilityMatrix {
    pub os: String,
    pub arch: String,
    pub simulation_mode: CapabilityStatus,
    pub real_network_namespaces: CapabilityStatus,
    pub netlink_route: CapabilityStatus,
    pub traffic_control_tc: CapabilityStatus,
    pub nftables: CapabilityStatus,
    pub cgroups_v2: CapabilityStatus,
    pub iperf3: CapabilityStatus,
    pub wireguard_tools: CapabilityStatus,
    pub openvpn: CapabilityStatus,
    pub xray_or_singbox: CapabilityStatus,
}

impl PlatformCapabilityMatrix {
    /// Probes the current machine safely without making any system mutations.
    pub fn detect() -> Self {
        let os = std::env::consts::OS.to_string();
        let arch = std::env::consts::ARCH.to_string();

        let has_cap_net_admin = check_cap_net_admin();
        let real_netns = if cfg!(target_os = "linux") && has_cap_net_admin {
            CapabilityStatus {
                available: true,
                detail: "Linux kernel with CAP_NET_ADMIN detected".into(),
            }
        } else if cfg!(target_os = "android") {
            CapabilityStatus {
                available: false,
                detail: "Non-root Android sandbox blocks CLONE_NEWNET (EPERM); use Simulation Mode or rooted/Linux host".into(),
            }
        } else if cfg!(target_os = "windows") {
            CapabilityStatus {
                available: false,
                detail: "Windows host requires optional WSL2 Linux backend for Real Network Mode"
                    .into(),
            }
        } else if cfg!(target_os = "macos") {
            CapabilityStatus {
                available: false,
                detail: "macOS host requires optional Linux VM backend for Real Network Mode"
                    .into(),
            }
        } else {
            CapabilityStatus {
                available: false,
                detail: "CAP_NET_ADMIN not present in current process; configure wire-nethelper or run privileged Linux CI".into(),
            }
        };

        let netlink = probe_netlink_socket();
        let tc = probe_binary("tc");
        let nft = probe_binary("nft");
        let cgroups_v2 = CapabilityStatus {
            available: Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),
            detail: if Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
                "cgroups v2 unified hierarchy mounted".into()
            } else {
                "cgroups v2 hierarchy not accessible".into()
            },
        };
        let iperf3 = probe_binary("iperf3");
        let wg = probe_binary("wg");
        let openvpn = probe_binary("openvpn");
        let xray = if probe_binary("xray").available {
            probe_binary("xray")
        } else {
            probe_binary("sing-box")
        };

        Self {
            os,
            arch,
            simulation_mode: CapabilityStatus {
                available: true,
                detail:
                    "Native deterministic discrete-event simulation engine ready (unprivileged)"
                        .into(),
            },
            real_network_namespaces: real_netns,
            netlink_route: netlink,
            traffic_control_tc: tc,
            nftables: nft,
            cgroups_v2,
            iperf3,
            wireguard_tools: wg,
            openvpn,
            xray_or_singbox: xray,
        }
    }
}

fn check_cap_net_admin() -> bool {
    // CAP_NET_ADMIN is bit 12 (0x1000) in Linux /proc/self/status CapEff hex mask
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(hex_val) = line.strip_prefix("CapEff:") {
                if let Ok(mask) = u64::from_str_radix(hex_val.trim(), 16) {
                    return (mask & (1u64 << 12)) != 0;
                }
            }
        }
    }
    false
}

fn probe_netlink_socket() -> CapabilityStatus {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: socket/close syscall with standard AF_NETLINK constants
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE) };
        if fd >= 0 {
            unsafe { libc::close(fd) };
            return CapabilityStatus {
                available: true,
                detail: "AF_NETLINK NETLINK_ROUTE socket accessible (read operations permitted; write requires CAP_NET_ADMIN)".into(),
            };
        }
        let err = std::io::Error::last_os_error();
        CapabilityStatus {
            available: false,
            detail: format!("AF_NETLINK unavailable: {err}"),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        CapabilityStatus {
            available: false,
            detail: "AF_NETLINK is Linux-specific".into(),
        }
    }
}

fn probe_binary(name: &str) -> CapabilityStatus {
    let ok = Command::new("which")
        .arg(name)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if ok {
        CapabilityStatus {
            available: true,
            detail: format!("'{name}' binary found on PATH"),
        }
    } else {
        CapabilityStatus {
            available: false,
            detail: format!("'{name}' not installed on host PATH"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_matrix_always_reports_simulation_mode_available() {
        let cap = PlatformCapabilityMatrix::detect();
        assert!(cap.simulation_mode.available);
        assert!(!cap.os.is_empty());
    }
}

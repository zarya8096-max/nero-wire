//! Scoped privileged helper protocol (`wire-nethelper`), strict `nw-<lab8>-*` resource naming,
//! crash-safe orphan resource ledger, and safe argv-only `tc`/`nftables` builders.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use wire_core::{WireError, WireResult};
use wire_topology::{FirewallAction, FirewallChain, FirewallProtocol, FirewallRule, Link};

/// Enforces strict Nero Wire namespace/interface/bridge/table prefixing (`nw-<lab8>-<suffix>`)
/// so privileged operations and crash cleanup can NEVER touch host resources.
pub fn validate_lab_resource_name(name: &str) -> WireResult<()> {
    if !name.starts_with("nw-") {
        return Err(WireError::SecurityViolation(format!(
            "refusing privileged operation on non-Nero-Wire resource '{name}': must start with 'nw-'"
        )));
    }
    if name.len() < 12 || name.len() > 48 {
        return Err(WireError::SecurityViolation(format!(
            "resource name '{name}' length must be 12..=48 characters"
        )));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(WireError::SecurityViolation(format!(
            "resource name '{name}' contains disallowed characters"
        )));
    }
    Ok(())
}

/// Typed operation accepted by `wire-nethelper` over a local Unix domain socket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum NetHelperRequest {
    CreateNetns {
        lab_id: String,
        netns_name: String,
    },
    DeleteNetns {
        lab_id: String,
        netns_name: String,
    },
    CreateVeth {
        lab_id: String,
        local_name: String,
        peer_name: String,
        mtu: u16,
    },
    CreateBridge {
        lab_id: String,
        bridge_name: String,
        mtu: u16,
    },
    DeleteLink {
        lab_id: String,
        link_name: String,
    },
    ApplyNetem {
        lab_id: String,
        netns_name: String,
        iface: String,
        delay_ms: f64,
        jitter_ms: f64,
        loss_percent: f64,
        rate_kbps: u64,
    },
    ApplyNftables {
        lab_id: String,
        netns_name: String,
        table_name: String,
        ruleset: String,
    },
    CleanupLab {
        lab_id: String,
    },
}

impl NetHelperRequest {
    /// Validates every resource identifier against Nero Wire's strict `nw-*` policy.
    pub fn validate_security(&self) -> WireResult<()> {
        match self {
            NetHelperRequest::CreateNetns { netns_name, .. }
            | NetHelperRequest::DeleteNetns { netns_name, .. } => {
                validate_lab_resource_name(netns_name)
            }
            NetHelperRequest::CreateVeth {
                local_name,
                peer_name,
                ..
            } => {
                validate_lab_resource_name(local_name)?;
                validate_lab_resource_name(peer_name)
            }
            NetHelperRequest::CreateBridge { bridge_name, .. } => {
                validate_lab_resource_name(bridge_name)
            }
            NetHelperRequest::DeleteLink { link_name, .. } => validate_lab_resource_name(link_name),
            NetHelperRequest::ApplyNetem { netns_name, .. } => {
                validate_lab_resource_name(netns_name)
            }
            NetHelperRequest::ApplyNftables {
                netns_name,
                table_name,
                ..
            } => {
                validate_lab_resource_name(netns_name)?;
                validate_lab_resource_name(table_name)
            }
            NetHelperRequest::CleanupLab { lab_id } => {
                wire_core::validate_safe_identifier(lab_id, "lab_id")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NetHelperResponse {
    pub ok: bool,
    pub message: String,
}

/// Safe non-shell `tc qdisc replace` argv list derived from a [`Link`].
pub fn build_tc_netem_argv(iface: &str, link: &Link) -> WireResult<Vec<String>> {
    validate_lab_resource_name(iface)?;
    let mut args = vec![
        "qdisc".into(),
        "replace".into(),
        "dev".into(),
        iface.to_string(),
        "root".into(),
        "netem".into(),
    ];
    if link.latency.as_us() > 0 {
        args.push("delay".into());
        args.push(format!("{}us", link.latency.as_us()));
        if link.jitter.as_us() > 0 {
            args.push(format!("{}us", link.jitter.as_us()));
        }
    }
    if link.packet_loss.percent() > 0.0 {
        args.push("loss".into());
        args.push(format!("{:.3}%", link.packet_loss.percent()));
    }
    if link.packet_duplication.percent() > 0.0 {
        args.push("duplicate".into());
        args.push(format!("{:.3}%", link.packet_duplication.percent()));
    }
    if link.packet_corruption.percent() > 0.0 {
        args.push("corrupt".into());
        args.push(format!("{:.3}%", link.packet_corruption.percent()));
    }
    if link.bandwidth.bps() > 0 {
        args.push("rate".into());
        args.push(format!("{}bit", link.bandwidth.bps()));
    }
    args.push("limit".into());
    args.push(link.queue_size.max(1).to_string());
    Ok(args)
}

/// Generates an isolated `nftables` ruleset strictly scoped inside `table inet nw_<lab>`.
pub fn render_nftables_ruleset(table_name: &str, rules: &[FirewallRule]) -> WireResult<String> {
    validate_lab_resource_name(table_name)?;
    let safe_table = table_name.replace('-', "_");
    let mut out = format!("table inet {safe_table} {{\n");
    for (chain_enum, hook) in [
        (FirewallChain::Inbound, "input"),
        (FirewallChain::Forward, "forward"),
        (FirewallChain::Outbound, "output"),
    ] {
        out.push_str(&format!(
            "  chain {hook} {{\n    type filter hook {hook} priority 0; policy accept;\n"
        ));
        for r in rules.iter().filter(|r| r.enabled && r.chain == chain_enum) {
            let mut parts = Vec::new();
            if let Some(sc) = r.src_cidr {
                let fam = if sc.is_ipv4() { "ip" } else { "ip6" };
                parts.push(format!("{fam} saddr {sc}"));
            }
            if let Some(dc) = r.dst_cidr {
                let fam = if dc.is_ipv4() { "ip" } else { "ip6" };
                parts.push(format!("{fam} daddr {dc}"));
            }
            match r.protocol {
                FirewallProtocol::Tcp | FirewallProtocol::Http | FirewallProtocol::Https => {
                    parts.push("meta l4proto tcp".into())
                }
                FirewallProtocol::Udp | FirewallProtocol::Dns => {
                    parts.push("meta l4proto udp".into())
                }
                FirewallProtocol::Icmp => parts.push("meta l4proto icmp".into()),
                FirewallProtocol::Icmpv6 => parts.push("meta l4proto ipv6-icmp".into()),
                FirewallProtocol::Any => {}
            }
            if let Some(dp) = r.dst_port {
                let l4 = match r.protocol {
                    FirewallProtocol::Udp | FirewallProtocol::Dns => "udp",
                    _ => "tcp",
                };
                match dp {
                    wire_topology::PortSpec::Single(p) => parts.push(format!("{l4} dport {p}")),
                    wire_topology::PortSpec::Range { start, end } => {
                        parts.push(format!("{l4} dport {start}-{end}"))
                    }
                }
            }
            let verdict = match r.action {
                FirewallAction::Allow => "accept",
                FirewallAction::Deny => "drop",
                FirewallAction::Reject => "reject",
                FirewallAction::Log => "log",
            };
            parts.push("counter".into());
            parts.push(verdict.into());
            out.push_str(&format!("    {}\n", parts.join(" ")));
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n");
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TrackedResource {
    pub lab_id: String,
    pub kind: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub owner_pid: u32,
}

/// Crash-recovery ledger tracking only Nero Wire-owned OS network resources.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResourceLedger {
    pub resources: Vec<TrackedResource>,
}

impl ResourceLedger {
    pub fn load(path: &Path) -> WireResult<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw).map_err(|e| WireError::ParseError(e.to_string()))
    }

    pub fn save(&self, path: &Path) -> WireResult<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let data = serde_json::to_string_pretty(self)
            .map_err(|e| WireError::Serialization(e.to_string()))?;
        std::fs::write(path, data)?;
        Ok(())
    }

    /// Registers a newly allocated `nw-*` OS resource. Rejects non-`nw-` names.
    pub fn record(&mut self, lab_id: &str, kind: &str, name: &str) -> WireResult<()> {
        validate_lab_resource_name(name)?;
        self.resources.push(TrackedResource {
            lab_id: lab_id.to_string(),
            kind: kind.to_string(),
            name: name.to_string(),
            created_at: Utc::now(),
            owner_pid: std::process::id(),
        });
        Ok(())
    }

    /// Returns orphaned resources belonging to dead PIDs (strictly validated `nw-*` names)
    /// and removes them from the ledger once reclaimed.
    pub fn reclaim_orphans_for_dead_pids(
        &mut self,
        is_pid_alive: impl Fn(u32) -> bool,
    ) -> Vec<TrackedResource> {
        let mut reclaimed = Vec::new();
        self.resources.retain(|r| {
            if !is_pid_alive(r.owner_pid) && validate_lab_resource_name(&r.name).is_ok() {
                reclaimed.push(r.clone());
                false
            } else {
                true
            }
        });
        reclaimed
    }

    pub fn remove_lab(&mut self, lab_id: &str) -> Vec<TrackedResource> {
        let mut removed = Vec::new();
        self.resources.retain(|r| {
            if r.lab_id == lab_id {
                removed.push(r.clone());
                false
            } else {
                true
            }
        });
        removed
    }
}

/// Deterministic `nw-<lab8>-<suffix>` OS resource identifier generator complying strictly
/// with [`validate_lab_resource_name`] (12..=48 lowercase alphanumeric/dash chars).
pub fn scoped_resource_name(lab_id: &str, suffix: &str) -> String {
    let clean_lab: String = lab_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(8)
        .collect();
    let padded_lab = format!("{clean_lab:0<8}");
    let clean_suf: String = suffix
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(24)
        .collect();
    let suf = if clean_suf.is_empty() {
        "res".to_string()
    } else {
        clean_suf
    };
    format!("nw-{padded_lab}-{suf}")
}

/// Unix Domain Socket IPC client for talking to the scoped `wire-nethelper` daemon
/// when executing `RuntimeMode::Real` labs on Linux without running the API/UI as root.
#[derive(Debug, Clone)]
pub struct NetHelperClient {
    pub socket_path: PathBuf,
}

impl NetHelperClient {
    pub fn default_socket() -> Self {
        let path = std::env::var("NEROWIRE_NETHELPER_SOCK")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/nerowire/nethelper.sock"));
        Self { socket_path: path }
    }

    pub fn is_available(&self) -> bool {
        self.socket_path.exists()
    }

    #[cfg(unix)]
    pub fn send(&self, req: &NetHelperRequest) -> WireResult<NetHelperResponse> {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        req.validate_security()?;
        let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            WireError::Runtime(format!(
                "cannot connect to wire-nethelper at {}: {e}",
                self.socket_path.display()
            ))
        })?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let payload =
            serde_json::to_string(req).map_err(|e| WireError::Serialization(e.to_string()))?;
        writeln!(stream, "{payload}")?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let resp: NetHelperResponse = serde_json::from_str(line.trim())
            .map_err(|e| WireError::ParseError(format!("invalid wire-nethelper reply: {e}")))?;
        if !resp.ok {
            return Err(WireError::Runtime(format!(
                "wire-nethelper rejected request: {}",
                resp.message
            )));
        }
        Ok(resp)
    }

    #[cfg(not(unix))]
    pub fn send(&self, _req: &NetHelperRequest) -> WireResult<NetHelperResponse> {
        Err(WireError::UnsupportedPlatform(
            "wire-nethelper Unix domain socket IPC is supported on Linux/Unix hosts only".into(),
        ))
    }
}

#[allow(dead_code)]
fn _keep_imports(_: IpAddr, _: PathBuf) {}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_topology::{LinkEndpoint, PortSpec};

    #[test]
    fn blocks_host_interfaces_and_allows_nw_scoped_resources() {
        assert!(validate_lab_resource_name("eth0").is_err());
        assert!(validate_lab_resource_name("docker0").is_err());
        assert!(validate_lab_resource_name("nw-a1b2c3d4-eth0").is_ok());
        assert!(NetHelperRequest::DeleteLink {
            lab_id: "lab1".into(),
            link_name: "wlan0".into()
        }
        .validate_security()
        .is_err());
    }

    #[test]
    fn ledger_reclaims_only_dead_pid_nw_resources() {
        let mut ledger = ResourceLedger::default();
        ledger.record("lab1", "veth", "nw-11223344-v0").unwrap();
        assert!(ledger.record("lab1", "veth", "eth0").is_err());
        let orphans = ledger.reclaim_orphans_for_dead_pids(|_| false);
        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0].name, "nw-11223344-v0");
        assert!(ledger.resources.is_empty());
    }

    #[test]
    fn renders_tc_and_nftables_safely() {
        let link = Link::new(
            "l1",
            LinkEndpoint::new("a", "eth0"),
            LinkEndpoint::new("b", "eth0"),
        );
        let argv = build_tc_netem_argv("nw-11223344-v0", &link).unwrap();
        assert!(argv.contains(&"netem".to_string()));
        let nft = render_nftables_ruleset(
            "nw-11223344-fw",
            &[FirewallRule {
                id: "r1".into(),
                chain: FirewallChain::Forward,
                action: FirewallAction::Deny,
                protocol: FirewallProtocol::Tcp,
                src_cidr: None,
                dst_cidr: None,
                src_port: None,
                dst_port: Some(PortSpec::Single(22)),
                stateful: true,
                priority: 10,
                description: "".into(),
                enabled: true,
            }],
        )
        .unwrap();
        assert!(nft.contains("table inet nw_11223344_fw"));
        assert!(nft.contains("tcp dport 22 counter drop"));
    }
}

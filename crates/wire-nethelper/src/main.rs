//! `wire-nethelper` — Least-privilege Linux network provisioning helper for **Nero Wire**.
//!
//! Security invariants:
//! - Listens exclusively on a local Unix domain socket (default `/run/nerowire/nethelper.sock`, mode `0660`).
//! - Never executes a shell (`sh -c`). Every operation uses either direct `NETLINK_ROUTE` sockets
//!   or strictly typed argv arrays (`ip`, `tc`, `nft`).
//! - Rejects ANY namespace, veth, bridge, or nftables table whose name does not match `nw-*`.
//! - Persists every allocated OS object in a crash-recovery ledger (`ResourceLedger`) so
//!   `--reconcile-orphans` removes only Nero Wire-owned resources left behind after a crash.

use clap::Parser;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use wire_core::{WireError, WireResult, ENGINE_VERSION};
use wire_runtime::{
    validate_lab_resource_name, NetHelperRequest, NetHelperResponse, PlatformCapabilityMatrix,
    ResourceLedger,
};

#[derive(Parser, Debug)]
#[command(
    name = "wire-nethelper",
    version = ENGINE_VERSION,
    about = "Scoped least-privilege Linux network isolation helper for Nero Wire"
)]
struct Args {
    /// Local Unix domain socket path to listen on.
    #[arg(long, default_value = "/run/nerowire/nethelper.sock")]
    socket: PathBuf,

    /// Path to persistent crash-recovery resource ledger JSON.
    #[arg(long, default_value = "/var/lib/nerowire/ledger.json")]
    ledger: PathBuf,

    /// Print host CAP_NET_ADMIN / Netlink / tc / nft capability probe and exit.
    #[arg(long)]
    check: bool,

    /// Reconcile and clean up any orphaned `nw-*` lab resources from dead PIDs and exit.
    #[arg(long)]
    reconcile_orphans: bool,

    /// Dry-run mode: validate security policy & ledger mutations without invoking kernel commands.
    #[arg(long)]
    dry_run: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("info")
        .with_writer(std::io::stderr)
        .try_init();

    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wire-nethelper error: {e}");
            ExitCode::from(e.exit_code().clamp(1, 255) as u8)
        }
    }
}

fn run(args: Args) -> WireResult<()> {
    if args.check {
        let caps = PlatformCapabilityMatrix::detect();
        println!(
            "{}",
            serde_json::to_string_pretty(&caps).unwrap_or_default()
        );
        return Ok(());
    }

    if args.reconcile_orphans {
        let mut ledger = ResourceLedger::load(&args.ledger)?;
        let orphans = ledger.reclaim_orphans_for_dead_pids(is_pid_alive);
        for res in &orphans {
            if !args.dry_run {
                let _ = cleanup_single_resource(&res.kind, &res.name);
            }
            tracing::info!(lab = %res.lab_id, kind = %res.kind, name = %res.name, "reclaimed orphan resource");
        }
        ledger.save(&args.ledger)?;
        println!(
            "{}",
            serde_json::json!({ "reclaimed": orphans.len(), "dry_run": args.dry_run })
        );
        return Ok(());
    }

    serve_unix_socket(&args.socket, &args.ledger, args.dry_run)
}

#[cfg(unix)]
fn serve_unix_socket(socket_path: &Path, ledger_path: &Path, dry_run: bool) -> WireResult<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if socket_path.exists() {
        std::fs::remove_file(socket_path)?;
    }

    let listener = UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660))?;
    tracing::info!(socket = %socket_path.display(), dry_run, "wire-nethelper listening");

    let mut ledger = ResourceLedger::load(ledger_path)?;

    for stream in listener.incoming() {
        match stream {
            Ok(mut sock) => {
                let mut reader = BufReader::new(sock.try_clone()?);
                let mut line = String::new();
                while reader.read_line(&mut line)? > 0 {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        let resp = process_request_line(trimmed, &mut ledger, ledger_path, dry_run);
                        let out = serde_json::to_string(&resp).unwrap_or_else(|_| {
                            r#"{"ok":false,"message":"serialization error"}"#.to_string()
                        });
                        let _ = writeln!(sock, "{out}");
                        let _ = sock.flush();
                    }
                    line.clear();
                }
            }
            Err(e) => tracing::warn!(error = %e, "unix socket accept error"),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn serve_unix_socket(_socket_path: &Path, _ledger_path: &Path, _dry_run: bool) -> WireResult<()> {
    Err(WireError::UnsupportedPlatform(
        "wire-nethelper Unix domain socket server is supported on Linux/Unix hosts only".into(),
    ))
}

/// Validates security invariants and executes one JSON [`NetHelperRequest`].
pub fn process_request_line(
    raw: &str,
    ledger: &mut ResourceLedger,
    ledger_path: &Path,
    dry_run: bool,
) -> NetHelperResponse {
    let req: NetHelperRequest = match serde_json::from_str(raw) {
        Ok(r) => r,
        Err(e) => {
            return NetHelperResponse {
                ok: false,
                message: format!("invalid helper JSON request: {e}"),
            }
        }
    };

    if let Err(e) = req.validate_security() {
        return NetHelperResponse {
            ok: false,
            message: format!("security violation: {e}"),
        };
    }

    match execute_validated_request(&req, ledger, ledger_path, dry_run) {
        Ok(msg) => NetHelperResponse {
            ok: true,
            message: msg,
        },
        Err(e) => NetHelperResponse {
            ok: false,
            message: e.to_string(),
        },
    }
}

fn execute_validated_request(
    req: &NetHelperRequest,
    ledger: &mut ResourceLedger,
    ledger_path: &Path,
    dry_run: bool,
) -> WireResult<String> {
    match req {
        NetHelperRequest::CreateNetns { lab_id, netns_name } => {
            ledger.record(lab_id, "netns", netns_name)?;
            ledger.save(ledger_path)?;
            if !dry_run {
                run_argv("ip", &["netns", "add", netns_name])?;
                let _ = run_argv(
                    "ip",
                    &["netns", "exec", netns_name, "ip", "link", "set", "lo", "up"],
                );
            }
            Ok(format!("created netns '{netns_name}'"))
        }
        NetHelperRequest::DeleteNetns { netns_name, .. } => {
            if !dry_run {
                run_argv("ip", &["netns", "del", netns_name])?;
            }
            ledger.resources.retain(|r| r.name != *netns_name);
            ledger.save(ledger_path)?;
            Ok(format!("deleted netns '{netns_name}'"))
        }
        NetHelperRequest::CreateVeth {
            lab_id,
            local_name,
            peer_name,
            mtu,
        } => {
            ledger.record(lab_id, "veth", local_name)?;
            ledger.save(ledger_path)?;
            if !dry_run {
                let mtu_s = mtu.to_string();
                run_argv(
                    "ip",
                    &[
                        "link", "add", local_name, "mtu", &mtu_s, "type", "veth", "peer", "name",
                        peer_name, "mtu", &mtu_s,
                    ],
                )?;
            }
            Ok(format!("created veth '{local_name}' <-> '{peer_name}'"))
        }
        NetHelperRequest::CreateBridge {
            lab_id,
            bridge_name,
            mtu,
        } => {
            ledger.record(lab_id, "bridge", bridge_name)?;
            ledger.save(ledger_path)?;
            if !dry_run {
                let mtu_s = mtu.to_string();
                run_argv(
                    "ip",
                    &["link", "add", bridge_name, "mtu", &mtu_s, "type", "bridge"],
                )?;
                run_argv("ip", &["link", "set", bridge_name, "up"])?;
            }
            Ok(format!("created bridge '{bridge_name}'"))
        }
        NetHelperRequest::DeleteLink { link_name, .. } => {
            if !dry_run {
                run_argv("ip", &["link", "del", link_name])?;
            }
            ledger.resources.retain(|r| r.name != *link_name);
            ledger.save(ledger_path)?;
            Ok(format!("deleted link '{link_name}'"))
        }
        NetHelperRequest::ApplyNetem {
            netns_name,
            iface,
            delay_ms,
            jitter_ms,
            loss_percent,
            rate_kbps,
            ..
        } => {
            validate_lab_resource_name(netns_name)?;
            wire_core::validate_safe_identifier(iface, "iface")?;
            if !dry_run {
                let delay = format!("{delay_ms:.3}ms");
                let jitter = format!("{jitter_ms:.3}ms");
                let loss = format!("{loss_percent:.3}%");
                let rate = format!("{rate_kbps}kbit");
                run_argv(
                    "ip",
                    &[
                        "netns", "exec", netns_name, "tc", "qdisc", "replace", "dev", iface,
                        "root", "netem", "delay", &delay, &jitter, "loss", &loss, "rate", &rate,
                    ],
                )?;
            }
            Ok(format!("applied tc netem on '{netns_name}:{iface}'"))
        }
        NetHelperRequest::ApplyNftables {
            netns_name,
            table_name,
            ruleset,
            ..
        } => {
            if !dry_run {
                let mut child = Command::new("ip")
                    .args(["netns", "exec", netns_name, "nft", "-f", "-"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(ruleset.as_bytes())?;
                }
                let out = child.wait_with_output()?;
                if !out.status.success() {
                    return Err(WireError::Runtime(format!(
                        "nftables apply failed: {}",
                        String::from_utf8_lossy(&out.stderr)
                    )));
                }
            }
            Ok(format!(
                "applied nftables '{table_name}' inside '{netns_name}'"
            ))
        }
        NetHelperRequest::CleanupLab { lab_id } => {
            let removed = ledger.remove_lab(lab_id);
            if !dry_run {
                for r in &removed {
                    let _ = cleanup_single_resource(&r.kind, &r.name);
                }
            }
            ledger.save(ledger_path)?;
            Ok(format!(
                "cleaned {} resources for lab '{lab_id}'",
                removed.len()
            ))
        }
    }
}

fn cleanup_single_resource(kind: &str, name: &str) -> WireResult<()> {
    validate_lab_resource_name(name)?;
    match kind {
        "netns" => run_argv("ip", &["netns", "del", name]),
        "veth" | "bridge" => run_argv("ip", &["link", "del", name]),
        _ => Ok(()),
    }
}

fn run_argv(program: &str, args: &[&str]) -> WireResult<()> {
    let out = Command::new(program).args(args).output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(WireError::Runtime(format!(
            "{program} {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

fn is_pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        if pid == 0 {
            return false;
        }
        // SAFETY: kill(pid, 0) only checks process existence without sending a signal.
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_helper_enforces_nw_prefix_and_tracks_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let ledger_path = dir.path().join("ledger.json");
        let mut ledger = ResourceLedger::default();

        // Host interface deletion MUST be rejected
        let bad = process_request_line(
            r#"{"op":"delete_link","lab_id":"lab1","link_name":"eth0"}"#,
            &mut ledger,
            &ledger_path,
            true,
        );
        assert!(!bad.ok);
        assert!(bad.message.contains("security violation"));

        // Valid nw-* netns + cleanup works and persists ledger
        let ok = process_request_line(
            r#"{"op":"create_netns","lab_id":"lab1","netns_name":"nw-11223344-r1"}"#,
            &mut ledger,
            &ledger_path,
            true,
        );
        assert!(ok.ok);
        assert_eq!(ledger.resources.len(), 1);

        let clean = process_request_line(
            r#"{"op":"cleanup_lab","lab_id":"lab1"}"#,
            &mut ledger,
            &ledger_path,
            true,
        );
        assert!(clean.ok);
        assert!(ledger.resources.is_empty());
    }
}

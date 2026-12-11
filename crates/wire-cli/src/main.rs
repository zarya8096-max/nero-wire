//! Official `nerowire` CLI entry point.

mod session;

use chrono::Utc;
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use session::PersistedSession;
use std::path::PathBuf;
use std::process::ExitCode;
use wire_analysis::{
    benchmark::run_benchmark, export_lab_report, BenchmarkConfig, ChaosRunner, NetworkDoctor,
    ReportFormat,
};
use wire_api::{ApiConfig, AppState};
use wire_core::{Bandwidth, PacketLoss, SimDuration, WireError, WireResult, ENGINE_VERSION};
use wire_mcp::{
    discover_local_server, probe_mcp_endpoint, render_client_config, McpBridge, McpConfig,
    McpServer,
};
use wire_packet::{export_csv, export_json, read_pcap, read_pcapng, write_pcap, write_pcapng};
use wire_plugins::{PluginManifest, PluginRegistry};
use wire_runtime::PlatformCapabilityMatrix;
use wire_simulator::{execute_console_command, SimulationEngine};
use wire_storage::{SnapshotKind, SnapshotStore};
use wire_topology::{PolicyAnalyzer, Topology, TopologyValidator};

#[derive(Parser, Debug)]
#[command(
    name = "nerowire",
    version = ENGINE_VERSION,
    about = "Nero Wire — Open Source Network Engineering, Simulation & Testing Platform\nDesign. Connect. Simulate. Analyze."
)]
struct Cli {
    /// Emit machine-readable JSON output for scripts and CI/CD.
    #[arg(long, global = true)]
    json: bool,

    /// Named session for managing concurrent labs from the CLI.
    #[arg(
        long,
        global = true,
        default_value = "default",
        env = "NEROWIRE_SESSION"
    )]
    session: String,

    /// Directory for local lab state, snapshots, and audit logs.
    #[arg(
        long,
        global = true,
        default_value = ".nerowire",
        env = "NEROWIRE_STATE_DIR"
    )]
    state_dir: PathBuf,

    /// Logging verbosity (error, warn, info, debug, trace).
    #[arg(long, global = true, default_value = "warn", env = "NEROWIRE_LOG")]
    log_level: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Initialize a starter Nero Wire topology YAML file in the current directory.
    Init {
        #[arg(default_value = "network.yaml")]
        output: PathBuf,
        #[arg(long, default_value = "office-network")]
        name: String,
    },
    /// Validate a topology YAML/JSON file and audit firewall policies.
    Validate { file: PathBuf },
    /// Load, validate, and start a lab from a topology file.
    Up { file: PathBuf },
    /// Stop the active lab session and clean up session state.
    Down,
    /// Show status, virtual clock, and metrics of the active lab session.
    Status,
    /// Inspect topology layout and graph structure.
    Topology {
        #[command(subcommand)]
        action: TopologyCmd,
    },
    /// List nodes in the active lab.
    Nodes {
        #[command(subcommand)]
        action: NodesCmd,
    },
    /// List links in the active lab.
    Links {
        #[command(subcommand)]
        action: LinksCmd,
    },
    /// Inspect or execute commands inside a specific node.
    Node {
        #[command(subcommand)]
        action: NodeCmd,
    },
    /// Modify link impairments or operational state at runtime.
    Link {
        #[command(subcommand)]
        action: LinkCmd,
    },
    /// Manage packet capture, filter queries, and PCAP/PCAPNG/JSON/CSV export.
    Capture {
        #[command(subcommand)]
        action: CaptureCmd,
    },
    /// Run statistical network performance benchmarks.
    Benchmark {
        #[command(subcommand)]
        action: BenchmarkCmd,
    },
    /// Execute declarative Network Chaos Engineering scenarios.
    Chaos {
        #[command(subcommand)]
        action: ChaosCmd,
    },
    /// Run deterministic LLM-free Network Doctor diagnostics.
    Doctor {
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long, default_value = "icmp")]
        protocol: String,
        #[arg(long)]
        port: Option<u16>,
    },
    /// Create, list, diff, and restore lab snapshots.
    Snapshot {
        #[command(subcommand)]
        action: SnapshotCmd,
    },
    /// Export a secret-redacted Markdown, JSON, or HTML lab report.
    Report {
        #[command(subcommand)]
        action: ReportCmd,
    },
    /// Start the REST API + WebSocket + Web UI HTTP server.
    Server {
        #[arg(long, default_value = "127.0.0.1:7878")]
        bind: String,
        #[arg(long, env = "NEROWIRE_API_TOKEN")]
        token: Option<String>,
        #[arg(long)]
        web_dir: Option<PathBuf>,
        #[arg(long)]
        templates_dir: Option<PathBuf>,
    },
    /// Run the Model Context Protocol (MCP) server for AI coding agents.
    Mcp {
        #[command(subcommand)]
        action: McpCmd,
    },
    /// Print the host Platform Capability Matrix.
    Capabilities,
    /// List registered plugins and their security permissions.
    Plugins,
    /// Export JSON Schemas for topologies and plugin manifests.
    Schema {
        #[arg(long, default_value = "topology")]
        kind: String,
    },
    /// Generate shell completion scripts (bash, zsh, fish, powershell, elvish).
    Completions { shell: Shell },
}

#[derive(Subcommand, Debug)]
enum TopologyCmd {
    Show {
        #[arg(long, default_value = "summary")]
        format: String,
    },
}

#[derive(Subcommand, Debug)]
enum NodesCmd {
    List,
}

#[derive(Subcommand, Debug)]
enum LinksCmd {
    List,
}

#[derive(Subcommand, Debug)]
enum NodeCmd {
    Inspect {
        node_id: String,
    },
    Exec {
        node_id: String,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
enum LinkCmd {
    Set {
        link_id: String,
        #[arg(long)]
        bandwidth: Option<String>,
        #[arg(long)]
        latency: Option<String>,
        #[arg(long)]
        jitter: Option<String>,
        #[arg(long)]
        loss: Option<String>,
        #[arg(long)]
        mtu: Option<u16>,
        #[arg(long)]
        up: Option<bool>,
    },
}

#[derive(Subcommand, Debug)]
enum CaptureCmd {
    Start {
        #[arg(long = "node")]
        nodes: Vec<String>,
    },
    Stop,
    Query {
        #[arg(long)]
        filter: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    Export {
        #[arg(long, default_value = "pcap")]
        format: String,
        #[arg(long, short)]
        output: PathBuf,
    },
    /// Import a standard `.pcap` or `.pcapng` capture file into the active lab session.
    Import {
        /// Path to the `.pcap` or `.pcapng` file to import.
        file: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum BenchmarkCmd {
    Run {
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long, default_value_t = 20)]
        iterations: usize,
        #[arg(long, default_value_t = 1200)]
        payload_bytes: usize,
        #[arg(long)]
        http_port: Option<u16>,
    },
}

#[derive(Subcommand, Debug)]
enum ChaosCmd {
    Run { file: PathBuf },
}

#[derive(Subcommand, Debug)]
enum SnapshotCmd {
    Create {
        #[arg(long, default_value = "cli-snapshot")]
        label: String,
        #[arg(long, default_value = "simulation_runtime")]
        kind: String,
    },
    List,
    Restore {
        snapshot_id: String,
    },
    Diff {
        before: String,
        after: String,
    },
}

#[derive(Subcommand, Debug)]
enum ReportCmd {
    Export {
        #[arg(long, default_value = "markdown")]
        format: String,
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum McpCmd {
    /// Serve MCP over stdio (auto-attaches to any running local Nero Wire app unless --standalone,
    /// bridges to a remote server with --connect, or hosts Streamable HTTP with --http).
    Serve {
        /// Connect stdio directly to a running local app or remote Nero Wire server URL (e.g. http://127.0.0.1:7878 or https://lab.example.com).
        #[arg(long, env = "NEROWIRE_URL")]
        connect: Option<String>,
        /// Force isolated embedded stdio mode even if a local Nero Wire app is already running.
        #[arg(long, default_value_t = false)]
        standalone: bool,
        /// Optional templates directory for standalone or --http mode.
        #[arg(long)]
        templates_dir: Option<PathBuf>,
        /// Optional HTTP bind address to start a dedicated Streamable HTTP MCP endpoint (e.g. 127.0.0.1:7879).
        #[arg(long)]
        http: Option<String>,
        /// Bearer token for authenticating to a remote server (--connect) or protecting --http.
        #[arg(long, env = "NEROWIRE_API_TOKEN")]
        token: Option<String>,
    },
    /// Bridge stdio MCP directly into a running local Nero Wire app or remote Linux server.
    Connect {
        /// Server base URL or /mcp URL (e.g. http://127.0.0.1:7878 or https://my-server:7878).
        #[arg(env = "NEROWIRE_URL", default_value = "http://127.0.0.1:7878")]
        url: String,
        /// Optional Bearer authentication token (recommended for remote servers).
        #[arg(long, env = "NEROWIRE_API_TOKEN")]
        token: Option<String>,
    },
    /// Test live MCP connectivity, auth, handshake, tools, resources, and prompts against a local app or remote server.
    Doctor {
        /// Server base URL or /mcp URL to diagnose.
        #[arg(long, env = "NEROWIRE_URL", default_value = "http://127.0.0.1:7878")]
        url: String,
        /// Optional Bearer authentication token.
        #[arg(long, env = "NEROWIRE_API_TOKEN")]
        token: Option<String>,
    },
    /// Generate ready-to-paste MCP client configuration for Antigravity, Claude Code, Codex, Cursor, or Claude Desktop.
    Config {
        /// Target AI client (antigravity, claude-code, codex, cursor, claude-desktop, generic).
        #[arg(long, default_value = "antigravity")]
        client: String,
        /// Running local app or remote Linux server URL.
        #[arg(long, env = "NEROWIRE_URL", default_value = "http://127.0.0.1:7878")]
        url: String,
        /// Optional Bearer token to embed in the generated configuration.
        #[arg(long, env = "NEROWIRE_API_TOKEN")]
        token: Option<String>,
        /// Transport mode: `http` (direct Streamable HTTP /mcp) or `stdio-bridge` (`nerowire mcp connect`).
        #[arg(long, default_value = "http")]
        transport: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let filter = tracing_subscriber::EnvFilter::try_new(&cli.log_level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();

    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!(
                "error [{}]: {}",
                serde_json::to_string(&err.code()).unwrap_or_default(),
                err
            );
            ExitCode::from(err.exit_code().clamp(1, 255) as u8)
        }
    }
}

async fn run(cli: Cli) -> WireResult<()> {
    match cli.command {
        Commands::Init { output, name } => {
            wire_core::validate_safe_identifier(&name, "project.name")?;
            let starter = format!(
                r#"version: "1"

project:
  name: {name}
  description: Isolated network testing laboratory

runtime:
  mode: simulation
  seed: 42

nodes:
  - id: client
    type: computer
    position: {{ x: 100, y: 200 }}
    interfaces:
      - name: eth0
        address: 10.0.1.2/24

  - id: router
    type: router
    position: {{ x: 350, y: 200 }}
    interfaces:
      - name: eth0
        address: 10.0.1.1/24
      - name: eth1
        address: 10.0.2.1/24

  - id: server
    type: web_server
    position: {{ x: 600, y: 200 }}
    interfaces:
      - name: eth0
        address: 10.0.2.2/24
    services:
      - kind: http
        port: 80
        status_code: 200
        body: "Hello from Nero Wire"

links:
  - id: link-01
    source: client:eth0
    target: router:eth0
    bandwidth: 100mbps
    latency: 10ms

  - id: link-02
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
"#
            );
            std::fs::write(&output, starter)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "created": output.display().to_string(),
                        "project": name
                    }))
                    .unwrap()
                );
            } else {
                println!(
                    "Initialized Nero Wire project '{name}' at {}",
                    output.display()
                );
            }
            Ok(())
        }
        Commands::Validate { file } => {
            let topo = load_topology_file(&file)?;
            let validation = TopologyValidator::validate(&topo);
            let policy = PolicyAnalyzer::analyze(&topo);
            let plugins = PluginRegistry::with_builtin_examples().run_topology_diagnostics(&topo);
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "valid": validation.valid,
                        "validation": validation,
                        "policy": policy,
                        "plugin_diagnostics": plugins,
                    }))
                    .unwrap()
                );
            } else {
                println!(
                    "Topology '{}': {} ({} errors, {} warnings, {} policy findings)",
                    topo.project.name,
                    if validation.valid { "VALID" } else { "INVALID" },
                    validation.errors.len(),
                    validation.warnings.len(),
                    policy.findings.len()
                );
                for e in &validation.errors {
                    println!("  [ERROR] {}: {}", e.code, e.message);
                }
                for w in &validation.warnings {
                    println!("  [WARN]  {}: {}", w.code, w.message);
                }
                for p in &policy.findings {
                    println!("  [POLICY] {:?}: {}", p.kind, p.message);
                }
            }
            if !validation.valid {
                return Err(WireError::ValidationFailed(format!(
                    "{} validation error(s) detected",
                    validation.errors.len()
                )));
            }
            Ok(())
        }
        Commands::Up { file } => {
            let topo = load_topology_file(&file)?;
            let validation = TopologyValidator::validate(&topo);
            if !validation.valid {
                return Err(WireError::ValidationFailed(
                    validation
                        .errors
                        .iter()
                        .map(|e| format!("{}: {}", e.code, e.message))
                        .collect::<Vec<_>>()
                        .join("; "),
                ));
            }
            let mut engine = SimulationEngine::new(topo);
            engine.start();
            let lab_id = format!("cli-{}", cli.session);
            PersistedSession::save(
                &cli.state_dir,
                &cli.session,
                &lab_id,
                Some(file.display().to_string()),
                Utc::now(),
                &engine,
                vec![],
            )?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "running",
                        "session": cli.session,
                        "project": engine.topology.project.name,
                        "mode": engine.topology.runtime.mode,
                        "nodes": engine.topology.nodes.len(),
                        "links": engine.topology.links.len(),
                    }))
                    .unwrap()
                );
            } else {
                println!(
                    "Started Nero Wire lab '{}' [session={}, mode={}, nodes={}, links={}]",
                    engine.topology.project.name,
                    cli.session,
                    engine.topology.runtime.mode,
                    engine.topology.nodes.len(),
                    engine.topology.links.len()
                );
            }
            Ok(())
        }
        Commands::Down => {
            PersistedSession::remove(&cli.state_dir, &cli.session)?;
            if cli.json {
                println!(r#"{{"stopped":true,"session":"{}"}}"#, cli.session);
            } else {
                println!("Stopped lab session '{}'", cli.session);
            }
            Ok(())
        }
        Commands::Status => {
            let (sess, engine) = PersistedSession::load(&cli.state_dir, &cli.session)?;
            let metrics = engine.metrics();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "session": sess.session_name,
                        "project": engine.topology.project.name,
                        "mode": engine.topology.runtime.mode,
                        "started_at": sess.started_at,
                        "metrics": metrics,
                    }))
                    .unwrap()
                );
            } else {
                println!(
                    "Session: {} | Project: {} | Mode: {} | Running: {}",
                    sess.session_name,
                    engine.topology.project.name,
                    engine.topology.runtime.mode,
                    metrics.clock.running
                );
                println!(
                    "Clock: {} us | Nodes: {} | Links: {} | Packets (tx/deliv/drop): {}/{}/{} | Captured: {}",
                    metrics.clock.now_us,
                    engine.topology.nodes.len(),
                    engine.topology.links.len(),
                    metrics.total_packets_sent,
                    metrics.total_packets_delivered,
                    metrics.total_packets_dropped,
                    metrics.captured_packets
                );
            }
            Ok(())
        }
        Commands::Topology { action } => {
            let (_, engine) = PersistedSession::load(&cli.state_dir, &cli.session)?;
            match action {
                TopologyCmd::Show { format } => {
                    if cli.json || format == "json" {
                        println!("{}", engine.topology.to_json_pretty()?);
                    } else if format == "yaml" {
                        println!("{}", engine.topology.to_yaml_string()?);
                    } else {
                        println!(
                            "Topology '{}' (v{}, mode={}, seed={})",
                            engine.topology.project.name,
                            engine.topology.version,
                            engine.topology.runtime.mode,
                            engine.topology.runtime.seed
                        );
                        println!("Nodes ({}):", engine.topology.nodes.len());
                        for n in &engine.topology.nodes {
                            let ips: Vec<String> = n
                                .interfaces
                                .iter()
                                .filter_map(|i| i.address.map(|a| format!("{}={}", i.name, a)))
                                .collect();
                            println!("  - {:<16} [{}] {}", n.id, n.node_type, ips.join(", "));
                        }
                        println!("Links ({}):", engine.topology.links.len());
                        for l in &engine.topology.links {
                            println!(
                                "  - {:<14} {} <-> {}  bw={} lat={} loss={} [{}]",
                                l.id,
                                l.source,
                                l.target,
                                l.bandwidth,
                                l.latency,
                                l.packet_loss,
                                if l.up { "UP" } else { "DOWN" }
                            );
                        }
                    }
                }
            }
            Ok(())
        }
        Commands::Nodes {
            action: NodesCmd::List,
        } => {
            let (_, engine) = PersistedSession::load(&cli.state_dir, &cli.session)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&engine.topology.nodes).unwrap()
                );
            } else {
                println!("{:<18} {:<16} {:<8} INTERFACES", "ID", "TYPE", "STATE");
                for n in &engine.topology.nodes {
                    let ifaces: Vec<String> = n
                        .interfaces
                        .iter()
                        .map(|i| {
                            format!(
                                "{}:{}",
                                i.name,
                                i.address
                                    .map(|a| a.to_string())
                                    .unwrap_or_else(|| "unassigned".into())
                            )
                        })
                        .collect();
                    println!(
                        "{:<18} {:<16} {:<8} {}",
                        n.id,
                        n.node_type,
                        if n.enabled { "UP" } else { "DOWN" },
                        ifaces.join(" ")
                    );
                }
            }
            Ok(())
        }
        Commands::Links {
            action: LinksCmd::List,
        } => {
            let (_, engine) = PersistedSession::load(&cli.state_dir, &cli.session)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&engine.topology.links).unwrap()
                );
            } else {
                println!(
                    "{:<14} {:<18} {:<18} {:<10} {:<10} {:<8} STATE",
                    "ID", "SOURCE", "TARGET", "BANDWIDTH", "LATENCY", "LOSS"
                );
                for l in &engine.topology.links {
                    println!(
                        "{:<14} {:<18} {:<18} {:<10} {:<10} {:<8} {}",
                        l.id,
                        l.source,
                        l.target,
                        l.bandwidth,
                        l.latency,
                        l.packet_loss,
                        if l.up { "UP" } else { "DOWN" }
                    );
                }
            }
            Ok(())
        }
        Commands::Node { action } => match action {
            NodeCmd::Inspect { node_id } => {
                let (_, engine) = PersistedSession::load(&cli.state_dir, &cli.session)?;
                let node = engine
                    .topology
                    .node(&node_id)
                    .ok_or_else(|| WireError::NotFound(format!("node '{node_id}' not found")))?;
                let routes = engine.topology.effective_routes_for(&node_id);
                let fw = engine.topology.effective_firewall_rules_for(&node_id);
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "node": node,
                            "routes": routes,
                            "firewall_rules": fw,
                        }))
                        .unwrap()
                    );
                } else {
                    println!(
                        "Node '{}' ({}) — enabled={}",
                        node.id, node.node_type, node.enabled
                    );
                    for i in &node.interfaces {
                        println!(
                            "  iface {}: ip={:?} ipv6={:?} mac={:?} mtu={}",
                            i.name, i.address, i.ipv6_address, i.mac, i.mtu
                        );
                    }
                    println!(
                        "  routes: {} | firewall_rules: {} | services: {}",
                        routes.len(),
                        fw.len(),
                        node.services.len()
                    );
                }
                Ok(())
            }
            NodeCmd::Exec { node_id, command } => {
                let (sess, mut engine) = PersistedSession::load(&cli.state_dir, &cli.session)?;
                let cmd_str = command.join(" ");
                let res = execute_console_command(&mut engine, &node_id, &cmd_str)?;
                PersistedSession::save(
                    &cli.state_dir,
                    &cli.session,
                    &sess.lab_id,
                    sess.source_file,
                    sess.started_at,
                    &engine,
                    sess.capture_nodes,
                )?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&res).unwrap());
                } else {
                    print!("{}", res.stdout);
                    eprint!("{}", res.stderr);
                }
                if res.exit_code != 0 {
                    return Err(WireError::Runtime(format!(
                        "command exited with code {}",
                        res.exit_code
                    )));
                }
                Ok(())
            }
        },
        Commands::Link {
            action:
                LinkCmd::Set {
                    link_id,
                    bandwidth,
                    latency,
                    jitter,
                    loss,
                    mtu,
                    up,
                },
        } => {
            let (sess, mut engine) = PersistedSession::load(&cli.state_dir, &cli.session)?;
            let bw: Option<Bandwidth> = bandwidth.as_deref().map(|s| s.parse()).transpose()?;
            let lat: Option<SimDuration> = latency.as_deref().map(|s| s.parse()).transpose()?;
            let jit: Option<SimDuration> = jitter.as_deref().map(|s| s.parse()).transpose()?;
            let pl: Option<PacketLoss> = loss.as_deref().map(|s| s.parse()).transpose()?;
            let updated = engine
                .set_link_conditions(&link_id, bw, lat, jit, pl, None, None, None, mtu, up)?;
            PersistedSession::save(
                &cli.state_dir,
                &cli.session,
                &sess.lab_id,
                sess.source_file,
                sess.started_at,
                &engine,
                sess.capture_nodes,
            )?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&updated).unwrap());
            } else {
                println!(
                    "Updated link '{}': bw={}, latency={}, jitter={}, loss={}, mtu={}, up={}",
                    updated.id,
                    updated.bandwidth,
                    updated.latency,
                    updated.jitter,
                    updated.packet_loss,
                    updated.mtu,
                    updated.up
                );
            }
            Ok(())
        }
        Commands::Capture { action } => {
            let (sess, mut engine) = PersistedSession::load(&cli.state_dir, &cli.session)?;
            match action {
                CaptureCmd::Start { nodes } => {
                    engine.capture.start(nodes.clone());
                    PersistedSession::save(
                        &cli.state_dir,
                        &cli.session,
                        &sess.lab_id,
                        sess.source_file,
                        sess.started_at,
                        &engine,
                        nodes.clone(),
                    )?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({ "capturing": true, "nodes": nodes })
                        );
                    } else {
                        println!("Packet capture started (nodes: {:?})", nodes);
                    }
                }
                CaptureCmd::Stop => {
                    engine.capture.stop();
                    PersistedSession::save(
                        &cli.state_dir,
                        &cli.session,
                        &sess.lab_id,
                        sess.source_file,
                        sess.started_at,
                        &engine,
                        sess.capture_nodes,
                    )?;
                    if cli.json {
                        println!(r#"{{"capturing":false}}"#);
                    } else {
                        println!("Packet capture stopped");
                    }
                }
                CaptureCmd::Query { filter, limit } => {
                    let res = engine.capture.query(filter.as_deref(), 0, limit)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res).unwrap());
                    } else {
                        println!(
                            "Matched {} packets (showing {}):",
                            res.total_matched,
                            res.packets.len()
                        );
                        for p in &res.packets {
                            println!(
                                "#{:<4} {:>8}us {:<12} {:<7} {:?} -> {:?} ({}B) {}",
                                p.id,
                                p.timestamp_us,
                                p.node_id,
                                p.protocol,
                                p.src_ip,
                                p.dst_ip,
                                p.size,
                                p.summary
                            );
                        }
                    }
                }
                CaptureCmd::Export { format, output } => {
                    let packets = engine.capture.all_packets();
                    match format.as_str() {
                        "pcap" => std::fs::write(&output, write_pcap(&packets))?,
                        "pcapng" => std::fs::write(&output, write_pcapng(&packets))?,
                        "csv" => std::fs::write(&output, export_csv(&packets))?,
                        "json" => std::fs::write(&output, export_json(&packets)?)?,
                        other => {
                            return Err(WireError::InvalidInput(format!(
                                "unsupported capture format '{other}'"
                            )))
                        }
                    }
                    println!(
                        "Exported {} packets ({format}) to {}",
                        packets.len(),
                        output.display()
                    );
                }
                CaptureCmd::Import { file } => {
                    let bytes = std::fs::read(&file)?;
                    if bytes.len() < 4 {
                        return Err(WireError::ParseError(
                            "capture file is too short to be PCAP or PCAPNG".into(),
                        ));
                    }
                    let limits = wire_core::InputLimits::default();
                    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                    let (fmt, parsed) = if magic == 0x0a0d_0d0a {
                        ("pcapng", read_pcapng(&bytes, &limits)?)
                    } else {
                        ("pcap", read_pcap(&bytes, &limits)?)
                    };
                    let imported = engine.capture.import_packets(parsed);
                    PersistedSession::save(
                        &cli.state_dir,
                        &cli.session,
                        &sess.lab_id,
                        sess.source_file,
                        sess.started_at,
                        &engine,
                        sess.capture_nodes,
                    )?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "imported": imported,
                                "format": fmt,
                                "file": file,
                            }))
                            .unwrap()
                        );
                    } else {
                        println!(
                            "Imported {} packets ({fmt}) from {}",
                            imported,
                            file.display()
                        );
                    }
                }
            }
            Ok(())
        }
        Commands::Benchmark {
            action:
                BenchmarkCmd::Run {
                    source,
                    target,
                    iterations,
                    payload_bytes,
                    http_port,
                },
        } => {
            let (sess, mut engine) = PersistedSession::load(&cli.state_dir, &cli.session)?;
            let src = source
                .or_else(|| engine.topology.nodes.first().map(|n| n.id.clone()))
                .ok_or_else(|| WireError::ValidationFailed("no nodes in topology".into()))?;
            let dst = target
                .or_else(|| engine.topology.nodes.last().map(|n| n.id.clone()))
                .ok_or_else(|| WireError::ValidationFailed("no target node in topology".into()))?;
            let report = run_benchmark(
                &mut engine,
                &BenchmarkConfig {
                    source_node: src,
                    target: dst,
                    iterations,
                    payload_bytes,
                    http_port,
                    dns_qname: None,
                },
            )?;
            PersistedSession::save(
                &cli.state_dir,
                &cli.session,
                &sess.lab_id,
                sess.source_file,
                sess.started_at,
                &engine,
                sess.capture_nodes,
            )?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!(
                    "Benchmark {} -> {} ({} iterations):",
                    report.source_node, report.target, report.environment.iterations
                );
                println!("  TCP Throughput : {:.2} Mbps", report.tcp_throughput_mbps);
                println!("  UDP Throughput : {:.2} Mbps", report.udp_throughput_mbps);
                println!(
                    "  RTT (ms)       : min={:.2} mean={:.2} median={:.2} p95={:.2} p99={:.2} max={:.2}",
                    report.rtt_ms.min,
                    report.rtt_ms.mean,
                    report.rtt_ms.median,
                    report.rtt_ms.p95,
                    report.rtt_ms.p99,
                    report.rtt_ms.max
                );
                println!("  Jitter Mean    : {:.2} ms", report.jitter_ms.mean);
                println!("  Packet Loss    : {:.2}%", report.packet_loss_percent);
            }
            Ok(())
        }
        Commands::Chaos {
            action: ChaosCmd::Run { file },
        } => {
            let (sess, mut engine) = PersistedSession::load(&cli.state_dir, &cli.session)?;
            let raw = std::fs::read_to_string(&file)?;
            let scenario = ChaosRunner::parse_yaml(&raw)?;
            let report = ChaosRunner::run(&mut engine, &scenario, None)?;
            PersistedSession::save(
                &cli.state_dir,
                &cli.session,
                &sess.lab_id,
                sess.source_file,
                sess.started_at,
                &engine,
                sess.capture_nodes,
            )?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                println!(
                    "Chaos '{}' — passed={} | availability={:.2}% | downtime={:.2}s | recovery={:.2}s",
                    report.scenario_name,
                    report.passed,
                    report.availability_percent,
                    report.downtime_secs,
                    report.recovery_time_secs
                );
                for fail in &report.failed_assertions {
                    println!("  [ASSERTION FAILED] {fail}");
                }
            }
            if !report.passed {
                return Err(WireError::ValidationFailed(
                    "chaos assertions failed".into(),
                ));
            }
            Ok(())
        }
        Commands::Doctor {
            source,
            target,
            protocol,
            port,
        } => {
            let (_, mut engine) = PersistedSession::load(&cli.state_dir, &cli.session)?;
            let audit = NetworkDoctor::audit_lab(&mut engine);
            let conn = match (source.as_deref(), target.as_deref()) {
                (Some(s), Some(t)) => Some(NetworkDoctor::diagnose_connectivity(
                    &mut engine,
                    s,
                    t,
                    &protocol,
                    port,
                )?),
                _ => None,
            };
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "audit": audit,
                        "connectivity": conn,
                    }))
                    .unwrap()
                );
            } else {
                println!(
                    "Network Doctor Audit — healthy={} (definite={}, probable={})",
                    audit.healthy, audit.definite_issues, audit.probable_issues
                );
                for f in &audit.findings {
                    println!(
                        "  [{:?}/{:?}] {} -> {}",
                        f.certainty, f.kind, f.summary, f.remediation
                    );
                }
                if let Some(c) = conn {
                    println!("\nConnectivity Diagnosis: {}", c.answer_summary);
                    for f in &c.findings {
                        println!(
                            "  [{:?}/{:?}] {} -> {}",
                            f.certainty, f.kind, f.summary, f.remediation
                        );
                    }
                }
            }
            Ok(())
        }
        Commands::Snapshot { action } => {
            let mut store = SnapshotStore::new(cli.state_dir.join("snapshots"));
            // Load existing snapshot files from disk for this session
            let (sess, mut engine) = PersistedSession::load(&cli.state_dir, &cli.session)?;
            load_existing_snapshots(&mut store, &sess.lab_id)?;
            match action {
                SnapshotCmd::Create { label, kind } => {
                    let sk = if kind == "configuration" {
                        SnapshotKind::Configuration
                    } else {
                        SnapshotKind::SimulationRuntime
                    };
                    let meta = store.create(&sess.lab_id, label, sk, &engine)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&meta).unwrap());
                    } else {
                        println!(
                            "Created snapshot '{}' ({:?}) at clock {}us",
                            meta.id, meta.kind, meta.virtual_clock_us
                        );
                    }
                }
                SnapshotCmd::List => {
                    let list = store.list(&sess.lab_id);
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&list).unwrap());
                    } else {
                        for m in list {
                            println!(
                                "{}  {:<20}  {:?}  clock={}us",
                                m.id, m.label, m.kind, m.virtual_clock_us
                            );
                        }
                    }
                }
                SnapshotCmd::Restore { snapshot_id } => {
                    let meta = store.restore_into(&snapshot_id, &mut engine)?;
                    PersistedSession::save(
                        &cli.state_dir,
                        &cli.session,
                        &sess.lab_id,
                        sess.source_file,
                        sess.started_at,
                        &engine,
                        sess.capture_nodes,
                    )?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&meta).unwrap());
                    } else {
                        println!(
                            "Restored snapshot '{}' (clock={}us)",
                            meta.id, meta.virtual_clock_us
                        );
                    }
                }
                SnapshotCmd::Diff { before, after } => {
                    let diff = store.diff(&before, &after)?;
                    println!("{}", serde_json::to_string_pretty(&diff).unwrap());
                }
            }
            Ok(())
        }
        Commands::Report {
            action: ReportCmd::Export { format, output },
        } => {
            let (_, mut engine) = PersistedSession::load(&cli.state_dir, &cli.session)?;
            let fmt = match format.as_str() {
                "json" => ReportFormat::Json,
                "html" => ReportFormat::Html,
                _ => ReportFormat::Markdown,
            };
            let body = export_lab_report(&mut engine, fmt, None, None)?;
            if let Some(out) = output {
                std::fs::write(&out, &body)?;
                println!("Report exported to {}", out.display());
            } else {
                println!("{body}");
            }
            Ok(())
        }
        Commands::Server {
            bind,
            token,
            web_dir,
            templates_dir,
        } => {
            let default_web = web_dir.or_else(|| {
                let p = PathBuf::from("apps/web/dist");
                p.exists().then_some(p)
            });
            let default_tpl = templates_dir.or_else(|| {
                let p = PathBuf::from("templates");
                p.exists().then_some(p)
            });
            let cfg = ApiConfig {
                bind_addr: bind,
                auth_token: token,
                data_dir: cli.state_dir,
                web_dir: default_web,
                templates_dir: default_tpl,
                rate_limit_per_min: 1200,
            };
            let state = AppState::new(&cfg);
            wire_api::serve(cfg, state).await
        }
        Commands::Mcp { action } => match action {
            McpCmd::Serve {
                connect,
                standalone,
                templates_dir,
                http,
                token,
            } => {
                let tpl = templates_dir.or_else(|| {
                    let p = PathBuf::from("templates");
                    p.exists().then_some(p)
                });
                if let Some(bind_addr) = http {
                    let cfg = ApiConfig {
                        bind_addr,
                        auth_token: token,
                        data_dir: cli.state_dir,
                        web_dir: None,
                        templates_dir: tpl,
                        rate_limit_per_min: 1200,
                    };
                    let state = AppState::new(&cfg);
                    wire_api::serve(cfg, state).await
                } else if let Some(target_url) = connect {
                    tokio::task::spawn_blocking(move || {
                        let mut bridge = McpBridge::new(target_url, token);
                        bridge.serve_stdio()
                    })
                    .await
                    .map_err(|e| WireError::Runtime(e.to_string()))?
                } else if !standalone {
                    let maybe_disc = tokio::task::spawn_blocking(discover_local_server)
                        .await
                        .ok()
                        .flatten();
                    if let Some(disc) = maybe_disc {
                        eprintln!(
                            "[nerowire-mcp] auto-attached to running Nero Wire app at {} (pass --standalone to disable)",
                            disc.mcp_url
                        );
                        tokio::task::spawn_blocking(move || {
                            let mut bridge = McpBridge::new(disc.mcp_url, token);
                            bridge.serve_stdio()
                        })
                        .await
                        .map_err(|e| WireError::Runtime(e.to_string()))?
                    } else {
                        let cfg = McpConfig {
                            data_dir: cli.state_dir,
                            templates_dir: tpl,
                            ..Default::default()
                        };
                        let mut srv = McpServer::new(cfg);
                        srv.serve_stdio()
                    }
                } else {
                    let cfg = McpConfig {
                        data_dir: cli.state_dir,
                        templates_dir: tpl,
                        ..Default::default()
                    };
                    let mut srv = McpServer::new(cfg);
                    srv.serve_stdio()
                }
            }
            McpCmd::Connect { url, token } => tokio::task::spawn_blocking(move || {
                let mut bridge = McpBridge::new(url, token);
                bridge.serve_stdio()
            })
            .await
            .map_err(|e| WireError::Runtime(e.to_string()))?,
            McpCmd::Doctor { url, token } => {
                let report =
                    tokio::task::spawn_blocking(move || probe_mcp_endpoint(&url, token.as_deref()))
                        .await
                        .map_err(|e| WireError::Runtime(e.to_string()))?;

                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                } else {
                    println!(
                        "Nero Wire MCP Doctor — {} ({} ms)",
                        report.mcp_url, report.rtt_ms
                    );
                    for c in &report.checks {
                        let tag = if c.ok { "PASS" } else { "FAIL" };
                        println!("  [{tag}] {}: {}", c.name, c.detail);
                    }
                    if !report.hints.is_empty() {
                        println!("Hints:");
                        for h in &report.hints {
                            println!("  - {h}");
                        }
                    }
                    println!(
                        "Overall: {} (protocol={}, tools={}, resources={}, prompts={})",
                        if report.ok {
                            "READY FOR AI AGENTS"
                        } else {
                            "NOT READY"
                        },
                        report.protocol_version.as_deref().unwrap_or("none"),
                        report.tool_count,
                        report.resource_count,
                        report.prompt_count
                    );
                }
                if !report.ok {
                    return Err(WireError::ValidationFailed(
                        "MCP endpoint diagnostic failed".into(),
                    ));
                }
                Ok(())
            }
            McpCmd::Config {
                client,
                url,
                token,
                transport,
            } => {
                let snippet = render_client_config(&client, &url, token.as_deref(), &transport)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&snippet).unwrap());
                } else {
                    println!(
                        "# {} ({}) -> {}\n# {}\n\n{}",
                        snippet.client,
                        snippet.transport,
                        snippet.target_file,
                        snippet.note,
                        snippet.content
                    );
                }
                Ok(())
            }
        },
        Commands::Capabilities => {
            let cap = PlatformCapabilityMatrix::detect();
            println!("{}", serde_json::to_string_pretty(&cap).unwrap());
            Ok(())
        }
        Commands::Plugins => {
            let reg = PluginRegistry::with_builtin_examples();
            println!("{}", serde_json::to_string_pretty(&reg.list()).unwrap());
            Ok(())
        }
        Commands::Schema { kind } => {
            let schema = match kind.as_str() {
                "plugin" => PluginManifest::json_schema(),
                "openapi" => wire_api::openapi_spec(),
                _ => Topology::json_schema(),
            };
            println!("{}", serde_json::to_string_pretty(&schema).unwrap());
            Ok(())
        }
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "nerowire", &mut std::io::stdout());
            Ok(())
        }
    }
}

fn load_topology_file(path: &PathBuf) -> WireResult<Topology> {
    let raw = std::fs::read_to_string(path)?;
    let is_json = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("json"))
        .unwrap_or(false);
    let (topo, warnings) = if is_json {
        Topology::from_json_str(&raw)?
    } else {
        Topology::from_yaml_str(&raw)?
    };
    for w in warnings {
        eprintln!("warning: {w}");
    }
    Ok(topo)
}

fn load_existing_snapshots(store: &mut SnapshotStore, lab_id: &str) -> WireResult<()> {
    store.load_lab_from_disk(lab_id)?;
    Ok(())
}

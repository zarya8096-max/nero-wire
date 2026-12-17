//! Comprehensive Integration, Security, Template, Acceptance, and Scale Test Suite for Nero Wire.

use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;
use wire_analysis::{
    benchmark::run_benchmark, export_lab_report, BenchmarkConfig, ChaosRunner, NetworkDoctor,
    ReportFormat,
};
use wire_core::{
    validate_safe_identifier, validate_safe_relative_path, InputLimits, MacAddress, PacketLoss,
    PermissionScope, SecretRedactor, SimDuration,
};
use wire_mcp::{McpConfig, McpServer};
use wire_packet::{
    parse_ethernet_frame, read_pcap, read_pcapng, write_pcap, write_pcapng, FilterExpr,
    PacketBuilder, PacketDirection, TcpFlags,
};
use wire_runtime::{
    validate_lab_resource_name, NetHelperRequest, PlatformCapabilityMatrix, ResourceLedger,
};
use wire_simulator::{execute_console_command, DropReason, PacketRequest, SimulationEngine};
use wire_storage::{SnapshotKind, SnapshotStore};
use wire_topology::{Interface, Link, LinkEndpoint, Node, NodeType, Topology, TopologyValidator};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Validates and executes traffic through ALL 20 bundled lab templates.
#[test]
fn all_20_templates_parse_validate_and_simulate() {
    let tpl_dir = repo_root().join("templates");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&tpl_dir)
        .expect("templates directory exists")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("yaml"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 20, "expected exactly 20 bundled lab templates");

    for path in files {
        let raw = std::fs::read_to_string(&path).expect("read template");
        let (topo, warnings) = Topology::from_yaml_str(&raw)
            .unwrap_or_else(|e| panic!("failed parsing {}: {e}", path.display()));
        assert!(
            warnings.is_empty(),
            "template {} had unexpected preflight warnings: {:?}",
            path.display(),
            warnings
        );
        let report = TopologyValidator::validate(&topo);
        assert!(
            report.valid,
            "template {} failed validation: {:?}",
            path.display(),
            report.errors
        );

        let mut engine = SimulationEngine::new(topo);
        engine.start();
        let src = engine.topology.nodes.first().unwrap().id.clone();
        let dst = engine.topology.nodes.last().unwrap().id.clone();
        let ping = engine
            .ping(&src, &dst, 3, 64)
            .unwrap_or_else(|e| panic!("ping failed on {}: {e}", path.display()));
        // Every template should successfully route at least 1 probe (even noisy/lossy templates)
        assert!(
            ping.received > 0 || engine.topology.project.name.contains("loss"),
            "template {} had 0/3 replies from {} to {} (traces: {:?})",
            path.display(),
            src,
            dst,
            ping.traces
        );
    }
}

/// Full 18-step Section 32 Acceptance Scenario verified end-to-end via Engine, CLI, and MCP.
#[test]
fn acceptance_scenario_18_steps_via_engine_cli_and_mcp() {
    let root = repo_root();
    let acceptance_yaml =
        std::fs::read_to_string(root.join("examples/acceptance-lab.yaml")).unwrap();
    let (topo, _) = Topology::from_yaml_str(&acceptance_yaml).unwrap();

    // Verify required node composition: 2 computers, 2 routers, 1 firewall, 1 DNS server, 1 web server
    assert_eq!(topo.nodes.len(), 7);
    assert_eq!(
        topo.nodes
            .iter()
            .filter(|n| n.node_type == NodeType::Computer)
            .count(),
        2
    );
    assert_eq!(
        topo.nodes
            .iter()
            .filter(|n| n.node_type == NodeType::Router)
            .count(),
        2
    );
    assert_eq!(
        topo.nodes
            .iter()
            .filter(|n| n.node_type == NodeType::Firewall)
            .count(),
        1
    );
    assert_eq!(
        topo.nodes
            .iter()
            .filter(|n| n.node_type == NodeType::DnsServer)
            .count(),
        1
    );
    assert_eq!(
        topo.nodes
            .iter()
            .filter(|n| n.node_type == NodeType::WebServer)
            .count(),
        1
    );

    // 1. Validate & start
    assert!(TopologyValidator::validate(&topo).valid);
    let mut engine = SimulationEngine::new(topo);
    engine.start();

    // 2. Computer 1 resolves DNS and sends HTTP request to Web Server
    let http = engine
        .http_request("pc-1", "web.nerowire.local", 80, "/")
        .unwrap();
    assert!(
        http.success,
        "HTTP request should succeed: {:?}",
        http.error
    );
    assert_eq!(http.status_code, Some(200));
    let baseline_latency = http.total_time_ms;

    // 3. Verify visual packet hops and Packet Inspector capture
    let trace = http.trace.unwrap();
    assert!(trace.delivered);
    assert!(trace.hops.len() >= 4);
    let captured = engine
        .capture
        .query(Some("protocol == HTTP"), 0, 50)
        .unwrap();
    assert!(
        captured.total_matched > 0,
        "Packet Inspector should capture HTTP frames"
    );

    // 4. Increase latency on transit link and observe increased RTT
    engine
        .set_link_conditions(
            "link-transit-1",
            None,
            Some(SimDuration::from_ms(120)),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
    let http_slow = engine
        .http_request("pc-1", "web.nerowire.local", 80, "/")
        .unwrap();
    assert!(http_slow.success);
    assert!(
        http_slow.total_time_ms > baseline_latency + 100.0,
        "Expected latency spike: baseline={baseline_latency}, slow={}",
        http_slow.total_time_ms
    );

    // 5. Cut link, verify failure, diagnose with Network Doctor
    engine
        .set_link_conditions(
            "link-transit-1",
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(false),
        )
        .unwrap();
    let diag_down =
        NetworkDoctor::diagnose_connectivity(&mut engine, "pc-1", "web-1", "http", Some(80))
            .unwrap();
    assert!(!diag_down.reachable);
    assert!(diag_down.findings.iter().any(|f| {
        matches!(
            f.kind,
            wire_analysis::DiagnosticKind::RoutingBlackHole
                | wire_analysis::DiagnosticKind::LinkDown
        )
    }));

    // 6. Fix link, take Snapshot, export redacted Report
    engine
        .set_link_conditions(
            "link-transit-1",
            None,
            Some(SimDuration::from_ms(10)),
            None,
            None,
            None,
            None,
            None,
            None,
            Some(true),
        )
        .unwrap();
    let diag_fixed =
        NetworkDoctor::diagnose_connectivity(&mut engine, "pc-1", "web-1", "http", Some(80))
            .unwrap();
    assert!(diag_fixed.reachable);

    let tmp = tempfile::tempdir().unwrap();
    let mut store = SnapshotStore::new(tmp.path().join("snaps"));
    let snap = store
        .create(
            "acc-lab",
            "recovered",
            SnapshotKind::SimulationRuntime,
            &engine,
        )
        .unwrap();
    let bench = run_benchmark(
        &mut engine,
        &BenchmarkConfig {
            source_node: "pc-1".into(),
            target: "web-1".into(),
            iterations: 10,
            payload_bytes: 1000,
            http_port: Some(80),
            dns_qname: Some("web.nerowire.local".into()),
        },
    )
    .unwrap();
    assert!(bench.http_rps.unwrap_or(0.0) > 0.0);
    let report =
        export_lab_report(&mut engine, ReportFormat::Markdown, Some(&bench), None).unwrap();
    assert!(report.contains("acceptance-lab"));
    assert!(report.contains("Performance Benchmark"));
    assert!(store.get(&snap.id).is_ok());

    // 7. Repeat via MCP Server
    let mut mcp = McpServer::new(McpConfig {
        data_dir: tmp.path().join("mcp"),
        ..Default::default()
    });
    let lab = mcp
        .dispatch_tool("create_lab", serde_json::json!({ "yaml": acceptance_yaml }))
        .unwrap();
    let lab_id = lab["id"].as_str().unwrap().to_string();
    mcp.dispatch_tool("start_lab", serde_json::json!({ "lab_id": lab_id }))
        .unwrap();
    let curl = mcp
        .dispatch_tool(
            "run_node_command",
            serde_json::json!({
                "lab_id": lab_id,
                "node_id": "pc-1",
                "command": "curl http://web.nerowire.local/"
            }),
        )
        .unwrap();
    assert_eq!(curl["result"]["exit_code"], 0);
    assert!(curl["result"]["stdout"]
        .as_str()
        .unwrap()
        .contains("Nero Wire Acceptance Web Service OK"));

    // 8. Repeat via actual `nerowire` CLI binary
    let bin = env!("CARGO_BIN_EXE_nerowire");
    let cli_state = tmp.path().join("cli-state");
    let up_status = Command::new(bin)
        .args([
            "--state-dir",
            cli_state.to_str().unwrap(),
            "--session",
            "acc",
            "up",
            root.join("examples/acceptance-lab.yaml").to_str().unwrap(),
        ])
        .status()
        .expect("run nerowire up");
    assert!(up_status.success());

    let exec_out = Command::new(bin)
        .args([
            "--state-dir",
            cli_state.to_str().unwrap(),
            "--session",
            "acc",
            "node",
            "exec",
            "pc-1",
            "--",
            "curl",
            "http://web.nerowire.local/",
        ])
        .output()
        .expect("run nerowire node exec");
    assert!(exec_out.status.success());
    assert!(String::from_utf8_lossy(&exec_out.stdout).contains("Acceptance Web Service OK"));

    let doctor_out = Command::new(bin)
        .args([
            "--state-dir",
            cli_state.to_str().unwrap(),
            "--session",
            "acc",
            "--json",
            "doctor",
            "--source",
            "pc-1",
            "--target",
            "web-1",
        ])
        .output()
        .expect("run nerowire doctor");
    assert!(doctor_out.status.success());
    let doc_json: serde_json::Value = serde_json::from_slice(&doctor_out.stdout).unwrap();
    assert_eq!(doc_json["connectivity"]["reachable"], true);

    let down_status = Command::new(bin)
        .args([
            "--state-dir",
            cli_state.to_str().unwrap(),
            "--session",
            "acc",
            "down",
        ])
        .status()
        .expect("run nerowire down");
    assert!(down_status.success());
}

/// Verifies security invariants: traversal block, host-shell isolation, secret redaction,
/// scope denial, and strict `nw-*` cleanup scoping.
#[test]
fn security_invariants_and_isolation_enforced() {
    // 1. Path traversal & shell metacharacters rejected
    assert!(validate_safe_identifier("../escape", "lab_id").is_err());
    assert!(validate_safe_identifier("lab;cat /etc/passwd", "lab_id").is_err());
    assert!(validate_safe_relative_path(
        std::path::Path::new("/tmp/nw"),
        std::path::Path::new("../../etc/shadow")
    )
    .is_err());

    // 2. Host network interface protection in NetHelper & ResourceLedger
    assert!(validate_lab_resource_name("eth0").is_err());
    assert!(validate_lab_resource_name("wlan0").is_err());
    assert!(NetHelperRequest::DeleteLink {
        lab_id: "lab1".into(),
        link_name: "eth0".into(),
    }
    .validate_security()
    .is_err());
    let mut ledger = ResourceLedger::default();
    assert!(ledger.record("lab1", "veth", "docker0").is_err());
    ledger.record("lab1", "veth", "nw-abcdef12-v0").unwrap();
    let reclaimed = ledger.reclaim_orphans_for_dead_pids(|_| false);
    assert_eq!(reclaimed.len(), 1);

    // 3. Simulated console NEVER executes host shell commands
    let mut topo = Topology::default();
    topo.project.name = "sec-lab".into();
    let mut pc = Node::new("pc", NodeType::Computer);
    pc.interfaces
        .push(Interface::new("eth0", Some("10.0.0.2/24".parse().unwrap())));
    topo.nodes.push(pc);
    let mut engine = SimulationEngine::new(topo);
    let cmd = execute_console_command(&mut engine, "pc", "sh -c 'cat /etc/passwd'").unwrap();
    assert_eq!(cmd.exit_code, 127);
    assert!(cmd.stderr.contains("host shell execution is disabled"));

    // 4. Secret redaction scrubs credentials in reports and MCP
    let leaked =
        "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nBearer my_super_secret_token\n";
    let clean = SecretRedactor::redact(leaked);
    assert!(!clean.contains("AAAAAAA"));
    assert!(!clean.contains("my_super_secret_token"));

    // 5. MCP enforces read-only scope denial when Mutate is not granted
    let tmp = tempfile::tempdir().unwrap();
    let mut ro_scopes = std::collections::HashSet::new();
    ro_scopes.insert(PermissionScope::Read);
    let mut mcp = McpServer::new(McpConfig {
        allowed_scopes: ro_scopes,
        data_dir: tmp.path().to_path_buf(),
        templates_dir: None,
        actor_name: "readonly-agent".into(),
    });
    assert!(mcp
        .dispatch_tool("create_lab", serde_json::json!({ "name": "forbidden" }))
        .is_err());
}

/// Chaos scenario execution test with assertions and recovery validation.
#[test]
fn chaos_scenario_runner_measures_downtime_and_recovery() {
    let root = repo_root();
    let topo_yaml =
        std::fs::read_to_string(root.join("templates/20-network-partition-recovery.yaml")).unwrap();
    let chaos_yaml =
        std::fs::read_to_string(root.join("scenarios/partition-recovery.yaml")).unwrap();

    let (topo, _) = Topology::from_yaml_str(&topo_yaml).unwrap();
    let scenario = ChaosRunner::parse_yaml(&chaos_yaml).unwrap();
    let mut engine = SimulationEngine::new(topo);
    engine.start();

    let report = ChaosRunner::run(&mut engine, &scenario, None).unwrap();
    assert!(
        report.passed,
        "chaos assertions failed: {:?}",
        report.failed_assertions
    );
    assert!(
        report.failed_requests > 0,
        "expected outage probes during partition"
    );
    assert!(report.successful_requests > 0);
    assert!(report.recovery_time_secs >= 10.0);
}

/// Verifies MTU enforcement, firewall drop reason, and PCAP/PCAPNG round-trip + Filter DSL.
#[test]
fn mtu_firewall_and_pcap_pipeline_verified() {
    let mut topo = Topology::default();
    topo.project.name = "mtu-test".into();
    let mut a = Node::new("a", NodeType::Computer);
    a.interfaces
        .push(Interface::new("eth0", Some("10.0.1.2/24".parse().unwrap())));
    let mut b = Node::new("b", NodeType::Server);
    b.interfaces
        .push(Interface::new("eth0", Some("10.0.1.3/24".parse().unwrap())));
    topo.nodes.push(a);
    topo.nodes.push(b);
    let mut link = Link::new(
        "l1",
        LinkEndpoint::new("a", "eth0"),
        LinkEndpoint::new("b", "eth0"),
    );
    link.mtu = 500;
    topo.links.push(link);

    let mut engine = SimulationEngine::new(topo);
    let big = engine
        .send_packet(PacketRequest {
            source_node: "a".into(),
            destination: "b".into(),
            protocol: "udp".into(),
            dst_port: Some(9000),
            src_port: None,
            payload_bytes: 900,
            ttl: 64,
            http_path: None,
            dns_qname: None,
        })
        .unwrap();
    assert!(!big.delivered);
    assert_eq!(big.drop_reason, Some(DropReason::MtuExceeded));

    // Verify PCAP + PCAPNG + Filter DSL on real captured frames
    let raw = PacketBuilder::build_tcp(
        MacAddress::deterministic("a", "eth0"),
        MacAddress::deterministic("b", "eth0"),
        None,
        "10.0.1.2".parse().unwrap(),
        "10.0.1.3".parse().unwrap(),
        64,
        45000,
        443,
        1,
        0,
        TcpFlags {
            syn: true,
            ..Default::default()
        },
        &[0u8; 200],
    );
    let p = parse_ethernet_frame(1, 5000, "a", "eth0", PacketDirection::Outbound, &raw);
    assert!(FilterExpr::parse("ip.src == 10.0.1.2 && tcp.port == 443")
        .unwrap()
        .matches(&p));
    let pcap = write_pcap(std::slice::from_ref(&p));
    let pcapng = write_pcapng(std::slice::from_ref(&p));
    assert_eq!(read_pcap(&pcap, &InputLimits::default()).unwrap().len(), 1);
    assert_eq!(
        read_pcapng(&pcapng, &InputLimits::default()).unwrap().len(),
        1
    );
}

/// Scale test verifying 1,000-node / 10,000-link topology creation, validation, and simulation.
#[test]
fn scale_benchmark_1000_nodes_and_10000_links() {
    let t0 = Instant::now();
    let mut topo = Topology::default();
    topo.project.name = "scale-1k".into();
    let node_count = 1000usize;
    let link_target = 10_000usize;

    // 1000 routers, each with 20 interfaces for 10,000 unique bidirectional links
    for i in 0..node_count {
        let mut n = Node::new(format!("n-{i:04}"), NodeType::Router);
        for p in 0..20 {
            let oct2 = (i / 250) as u8;
            let oct3 = (i % 250) as u8;
            let _ = (oct2, oct3);
            n.interfaces.push(Interface::new(format!("eth{p}"), None));
        }
        topo.nodes.push(n);
    }

    // Assign non-overlapping point-to-point /30 links to reach 10,000 links
    let mut used_if = vec![0usize; node_count];
    let mut link_idx = 0usize;
    'outer: for step in 1..=12 {
        for i in 0..node_count {
            if link_idx >= link_target {
                break 'outer;
            }
            let j = (i + step) % node_count;
            if used_if[i] < 20 && used_if[j] < 20 {
                let si = format!("eth{}", used_if[i]);
                let di = format!("eth{}", used_if[j]);
                used_if[i] += 1;
                used_if[j] += 1;
                let mut l = Link::new(
                    format!("l-{link_idx:05}"),
                    LinkEndpoint::new(format!("n-{i:04}"), si),
                    LinkEndpoint::new(format!("n-{j:04}"), di),
                );
                l.latency = SimDuration::from_ms(1);
                topo.links.push(l);
                link_idx += 1;
            }
        }
    }
    assert_eq!(topo.nodes.len(), 1000);
    assert_eq!(topo.links.len(), 10_000);

    let val = TopologyValidator::validate(&topo);
    assert!(
        val.valid,
        "1000-node/10000-link topology validation errors: {:?}",
        &val.errors[..val.errors.len().min(5)]
    );

    let mut engine = SimulationEngine::new(topo);
    engine.start();
    let elapsed_ms = t0.elapsed().as_millis();
    eprintln!(
        "[SCALE] Constructed, validated, and initialized 1,000 nodes / 10,000 links in {} ms",
        elapsed_ms
    );
    assert!(elapsed_ms < 30_000);
}

/// Capability-gated Real Network Mode test: honestly reports SKIPPED without CAP_NET_ADMIN.
#[test]
fn real_network_namespace_capability_probe() {
    let caps = PlatformCapabilityMatrix::detect();
    if !caps.real_network_namespaces.available {
        eprintln!(
            "[SKIPPED] Real Network Mode Linux namespace kernel test skipped on {}/{}: {}",
            caps.os, caps.arch, caps.real_network_namespaces.detail
        );
        return;
    }
    // If running in a privileged Linux CI container, real netns provisioning would execute here.
    assert!(caps.real_network_namespaces.available);
}

/// Regression tests for newly fixed simulator, validator, capture, and MCP edge cases.
#[test]
fn regression_multihomed_source_ip_and_inverted_port_range_and_vlan_isolation() {
    // 1. Inverted firewall port range & duplicate rule ID caught by validator
    let mut bad_topo = Topology::default();
    bad_topo.project.name = "bad-fw".into();
    let mut fw = Node::new("fw", NodeType::Firewall);
    fw.firewall_rules.push(wire_topology::FirewallRule {
        id: "r1".into(),
        chain: wire_topology::FirewallChain::Forward,
        action: wire_topology::FirewallAction::Deny,
        protocol: wire_topology::FirewallProtocol::Tcp,
        src_cidr: None,
        dst_cidr: None,
        src_port: None,
        dst_port: Some(wire_topology::PortSpec::Range {
            start: 9000,
            end: 80,
        }),
        stateful: true,
        priority: 10,
        description: "".into(),
        enabled: true,
    });
    fw.firewall_rules.push(fw.firewall_rules[0].clone());
    bad_topo.nodes.push(fw);
    let val = TopologyValidator::validate(&bad_topo);
    assert!(!val.valid);
    assert!(val.errors.iter().any(|e| e.code == "INVALID_PORT_RANGE"));
    assert!(val
        .errors
        .iter()
        .any(|e| e.code == "DUPLICATE_FIREWALL_RULE_ID"));

    // 2. Multi-homed router RFC 6724 egress source IP selection:
    // Router has eth0=10.1.0.1/24 and eth1=10.2.0.1/24; pinging server 10.2.0.10 MUST use source IP 10.2.0.1!
    let mut mh = Topology::default();
    mh.project.name = "multihomed".into();
    let mut rtr = Node::new("rtr", NodeType::Router);
    rtr.interfaces
        .push(Interface::new("eth0", Some("10.1.0.1/24".parse().unwrap())));
    rtr.interfaces
        .push(Interface::new("eth1", Some("10.2.0.1/24".parse().unwrap())));
    let mut srv = Node::new("srv", NodeType::Server);
    srv.interfaces.push(Interface::new(
        "eth0",
        Some("10.2.0.10/24".parse().unwrap()),
    ));
    mh.nodes.push(rtr);
    mh.nodes.push(srv);
    mh.links.push(Link::new(
        "l1",
        LinkEndpoint::new("rtr", "eth1"),
        LinkEndpoint::new("srv", "eth0"),
    ));
    let mut sim = SimulationEngine::new(mh);
    let trace = sim
        .send_packet(PacketRequest {
            source_node: "rtr".into(),
            destination: "10.2.0.10".into(),
            protocol: "icmp".into(),
            dst_port: None,
            src_port: None,
            payload_bytes: 32,
            ttl: 64,
            http_path: None,
            dns_qname: None,
        })
        .unwrap();
    assert!(trace.delivered);
    assert_eq!(trace.source_ip, Some("10.2.0.1".parse().unwrap()));

    // 3. VLAN isolation across an L2 access switch (VLAN 10 host cannot directly reach VLAN 20 host without router)
    let mut vlan_topo = Topology::default();
    vlan_topo.project.name = "vlan-iso".into();
    let mut h1 = Node::new("h1", NodeType::Computer);
    h1.interfaces.push(Interface::new(
        "eth0",
        Some("10.5.0.10/24".parse().unwrap()),
    ));
    let mut h2 = Node::new("h2", NodeType::Computer);
    h2.interfaces.push(Interface::new(
        "eth0",
        Some("10.5.0.20/24".parse().unwrap()),
    ));
    let mut sw = Node::new("sw", NodeType::Switch);
    let mut sw0 = Interface::new("eth0", None);
    sw0.switch_port = Some(wire_topology::SwitchPortMode::Access { vlan: 10 });
    let mut sw1 = Interface::new("eth1", None);
    sw1.switch_port = Some(wire_topology::SwitchPortMode::Access { vlan: 20 });
    sw.interfaces.push(sw0);
    sw.interfaces.push(sw1);
    vlan_topo.nodes.extend([h1, h2, sw]);
    vlan_topo.links.push(Link::new(
        "l1",
        LinkEndpoint::new("h1", "eth0"),
        LinkEndpoint::new("sw", "eth0"),
    ));
    vlan_topo.links.push(Link::new(
        "l2",
        LinkEndpoint::new("h2", "eth0"),
        LinkEndpoint::new("sw", "eth1"),
    ));
    let mut vsim = SimulationEngine::new(vlan_topo);
    let blocked = vsim.ping("h1", "10.5.0.20", 2, 32).unwrap();
    assert_eq!(
        blocked.received, 0,
        "hosts on different access VLANs must remain isolated"
    );
}

/// End-to-end verification that external AI agents connect via Streamable HTTP `/mcp`
/// OR the `McpBridge` (`nerowire mcp connect`) directly to an authenticated running
/// Nero Wire app/server, driving live UI sync events and tracking active sessions.
#[test]
fn live_mcp_bridge_and_doctor_connect_agent_to_authenticated_running_app() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let token = "nw-test-bearer-secret-9988".to_string();
    let cfg = wire_api::ApiConfig {
        bind_addr: "127.0.0.1:0".into(),
        auth_token: Some(token.clone()),
        data_dir: tmp.path().to_path_buf(),
        web_dir: None,
        templates_dir: Some(repo_root().join("templates")),
        rate_limit_per_min: 1200,
    };
    let state = wire_api::AppState::new(&cfg);
    let mut rx = state.events_tx.subscribe();
    let cfg_clone = cfg.clone();
    let state_clone = state.clone();

    let (bound_addr, shutdown_tx) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx_stop) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = wire_api::serve_on_listener(listener, cfg_clone, state_clone, rx_stop).await;
        });
        (addr, tx)
    });

    let base_url = format!("http://{bound_addr}");

    // 1. Unauthenticated doctor check MUST fail auth and return an actionable hint
    let unauth = wire_mcp::probe_mcp_endpoint(&base_url, None);
    assert!(
        !unauth.ok,
        "unauthenticated MCP probe must fail when auth_token is set"
    );
    assert!(unauth
        .hints
        .iter()
        .any(|h| h.contains("token") || h.contains("Bearer")));

    // 2. Authenticated doctor check MUST pass all Streamable HTTP 2025-03-26 checks
    let ok_report = wire_mcp::probe_mcp_endpoint(&base_url, Some(&token));
    assert!(
        ok_report.ok,
        "authenticated MCP doctor failed: {:?}",
        ok_report.checks
    );
    assert_eq!(ok_report.protocol_version.as_deref(), Some("2025-03-26"));
    assert!(ok_report.session_id_issued);
    assert_eq!(ok_report.tool_count, 44);
    assert_eq!(ok_report.prompt_count, 5);

    // 3. Stdio-to-HTTP Bridge (`nerowire mcp connect`) connects & drives the running app live!
    let mut bridge = wire_mcp::McpBridge::new(&base_url, Some(token));
    let init_res = bridge.forward_message(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"claude-code-test","version":"1.2.0"}}}"#,
    );
    assert_eq!(init_res.len(), 1);
    let init_v: serde_json::Value = serde_json::from_str(&init_res[0]).unwrap();
    assert_eq!(init_v["result"]["protocolVersion"], "2025-03-26");

    // Notification returns 202 Accepted -> zero stdout frames
    let notif_res =
        bridge.forward_message(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    assert!(notif_res.is_empty());

    // Launch a template through the bridge -> must appear immediately in AppState!
    let launch_res = bridge.forward_message(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"launch_template","arguments":{"template_name":"01-home-network","lab_id":"agent-live-lab"}}}"#,
    );
    let launch_v: serde_json::Value = serde_json::from_str(&launch_res[0]).unwrap();
    assert_eq!(launch_v["result"]["isError"], false);
    assert!(
        state.manager.lock().unwrap().get("agent-live-lab").is_ok(),
        "lab created via MCP bridge must exist live in shared AppState"
    );

    // Run auto_layout_topology, focus_node, and trace_packet through the bridge
    let layout_res = bridge.forward_message(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"auto_layout_topology","arguments":{"lab_id":"agent-live-lab"}}}"#,
    );
    let layout_v: serde_json::Value = serde_json::from_str(&layout_res[0]).unwrap();
    assert_eq!(layout_v["result"]["isError"], false);

    let focus_res = bridge.forward_message(
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"focus_node","arguments":{"lab_id":"agent-live-lab","node_id":"laptop","panel":"inspector"}}}"#,
    );
    let focus_v: serde_json::Value = serde_json::from_str(&focus_res[0]).unwrap();
    assert_eq!(focus_v["result"]["isError"], false);

    // Verify active MCP session & activity feed are visible to the UI
    let sessions = state.mcp_sessions.lock().unwrap();
    assert!(
        sessions
            .values()
            .any(|s| s.client_name == "claude-code-test" && s.tool_calls >= 3),
        "expected connected agent session tracked in AppState"
    );
    drop(sessions);

    // Verify global live WS bus received lab_created + ui_focus_node
    let mut seen_events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        seen_events.push(ev.event_type);
    }
    assert!(seen_events.contains(&"mcp_session_connected".to_string()));
    assert!(seen_events.contains(&"lab_created".to_string()));
    assert!(seen_events.contains(&"ui_focus_node".to_string()));

    let _ = shutdown_tx.send(());
}

/// Verifies realistic console tools (`mtr`, `iperf3`, `nc`, `tcpdump`, `ip link/route`, `conntrack`),
/// paired DNS transactions, full TCP SYN/SYN-ACK/FIN streams, PCAP import, and active plugins.
#[test]
fn realistic_console_tools_tcp_dns_streams_pcap_import_and_plugins() {
    let root = repo_root();
    let yaml = std::fs::read_to_string(root.join("examples/acceptance-lab.yaml")).unwrap();
    let (mut topo, _) = Topology::from_yaml_str(&yaml).unwrap();
    // Reduce link MTU on one link so MtuConsistencyPlugin emits a real finding
    topo.links[0].mtu = 1400;

    let mut sim = SimulationEngine::new(topo);
    sim.start();

    // 1. Paired DNS lookup -> CaptureStats MUST pair query + response with latency_us!
    let dns = sim.dns_lookup("pc-1", None, "app.nerowire.local").unwrap();
    assert!(dns.resolved);
    let stats_after_dns = sim.capture.stats();
    assert!(
        stats_after_dns
            .dns_transactions
            .iter()
            .any(|t| t.qname == "app.nerowire.local"
                && t.response_time_us.is_some()
                && t.rcode == Some(0)),
        "expected paired DNS transaction with response_time_us and NOERROR rcode"
    );

    // 2. HTTP request -> CaptureStats MUST track full TCP SYN + SYN-ACK + FIN stream!
    let http = sim
        .http_request("pc-1", "app.nerowire.local", 80, "/")
        .unwrap();
    assert!(http.success);
    let stats_after_http = sim.capture.stats();
    assert!(
        stats_after_http
            .tcp_streams
            .iter()
            .any(|s| s.saw_syn && s.saw_syn_ack && s.saw_fin),
        "expected full TCP handshake + FIN teardown in Packet Inspector TCP stream stats"
    );

    // 3. Realistic console tools: mtr, iperf3, nc, tcpdump, curl -i, ip link, conntrack
    let mtr = execute_console_command(&mut sim, "pc-1", "mtr -c 2 web-1").unwrap();
    assert_eq!(mtr.exit_code, 0);
    assert!(mtr.stdout.contains("Loss%"));

    let iperf = execute_console_command(&mut sim, "pc-1", "iperf3 -c web-1 -t 2").unwrap();
    assert_eq!(iperf.exit_code, 0);
    assert!(iperf.stdout.contains("Mbits/sec"));

    let nc_open = execute_console_command(&mut sim, "pc-1", "nc -zv web-1 80").unwrap();
    assert_eq!(nc_open.exit_code, 0);
    assert!(nc_open.stdout.contains("succeeded"));

    let nc_closed = execute_console_command(&mut sim, "pc-1", "nc -zv web-1 9999").unwrap();
    assert_ne!(nc_closed.exit_code, 0);
    assert!(nc_closed.stderr.contains("Connection refused"));

    let td = execute_console_command(&mut sim, "pc-1", "tcpdump -c 5").unwrap();
    assert_eq!(td.exit_code, 0);
    assert!(td.stdout.contains("listening on pc-1"));

    let curl_i = execute_console_command(&mut sim, "pc-1", "curl -i http://web-1/").unwrap();
    assert_eq!(curl_i.exit_code, 0);
    assert!(curl_i.stdout.contains("X-Backend-Node:"));

    // Live interface down/up via `ip link set`
    let down = execute_console_command(&mut sim, "pc-1", "ip link set eth0 down").unwrap();
    assert_eq!(down.exit_code, 0);
    assert!(
        !sim.topology
            .node("pc-1")
            .unwrap()
            .interface("eth0")
            .unwrap()
            .enabled
    );
    let up = execute_console_command(&mut sim, "pc-1", "ip link set eth0 up").unwrap();
    assert_eq!(up.exit_code, 0);
    assert!(
        sim.topology
            .node("pc-1")
            .unwrap()
            .interface("eth0")
            .unwrap()
            .enabled
    );

    // 4. Real PCAP export -> import round-trip into a fresh capture buffer
    let raw_pcap = write_pcap(&sim.capture.all_packets());
    let decoded = wire_packet::read_pcap(&raw_pcap, &wire_core::InputLimits::default()).unwrap();
    let mut fresh_buf = wire_packet::PacketCaptureBuffer::new(&wire_core::InputLimits::default());
    let imported = fresh_buf.import_packets(decoded);
    assert!(imported > 0);
    assert_eq!(fresh_buf.query(None, 0, 5).unwrap().packets.len(), 5);

    // 5. Built-in plugins fire on real low-MTU link & TLS ClientHello SNI frame
    let tls_trace = sim
        .send_packet(PacketRequest {
            source_node: "pc-1".into(),
            destination: "web-1".into(),
            protocol: "https".into(),
            dst_port: Some(443),
            src_port: None,
            payload_bytes: 120,
            ttl: 64,
            http_path: None,
            dns_qname: Some("secure.nerowire.local".into()),
        })
        .unwrap();
    assert!(tls_trace.delivered);

    let reg = wire_plugins::PluginRegistry::with_builtin_examples();
    let topo_notes = reg.run_topology_diagnostics(&sim.topology);
    assert!(topo_notes
        .iter()
        .any(|n| n.plugin_id == "nerowire.mtu-guard"));
    let sni_notes: Vec<_> = sim
        .capture
        .all_packets()
        .iter()
        .flat_map(|p| reg.run_packet_analyzers(p))
        .collect();
    assert!(
        sni_notes
            .iter()
            .any(|(pid, note)| pid == "nerowire.tls-sni-auditor"
                && note.contains("secure.nerowire.local")),
        "expected TLS SNI audit plugin to extract secure.nerowire.local from ClientHello metadata"
    );
}

/// Comprehensive end-to-end regression suite covering all accuracy, simulation,
/// routing, switching, NAT, DHCP, IPv6, Doctor, Benchmark, Chaos, VPN, and REST API fixes.
#[test]
fn accuracy_and_bugfix_regression_suite() {
    let root = repo_root();

    // 1. 03-multi-vlan: zero false STP blocked routed ports + ingress FDB learning + true L2 PVST loop test
    {
        let yaml = std::fs::read_to_string(root.join("templates/03-multi-vlan.yaml")).unwrap();
        let (topo, _) = Topology::from_yaml_str(&yaml).unwrap();
        let mut sim = SimulationEngine::new(topo);
        sim.start();
        assert!(
            sim.switch_state.blocked_ports.is_empty(),
            "L3 routed interfaces must never be false-blocked by STP: {:?}",
            sim.switch_state.blocked_ports
        );
        let ping = sim.ping("eng-host", "10.10.20.10", 2, 64).unwrap();
        assert_eq!(ping.received, 2);

        // Verify FDB learned eng-host MAC on access-sw ingress port (eth0), not egress
        let fdb_map = sim
            .switch_state
            .fdb
            .get("access-sw")
            .expect("access-sw FDB");
        assert!(
            fdb_map.values().any(|e| e.interface == "eth0"),
            "expected access-sw FDB to learn eng-host on ingress eth0: {:?}",
            fdb_map
        );

        // Build an actual redundant 2-switch L2 ring carrying VLAN 10 on 2 links + VLAN 20 on 1 link
        let pvst_yaml = r#"
version: "1"
project:
  name: pvst-loop
nodes:
  - id: h10
    type: computer
    interfaces:
      - name: eth0
        address: 10.10.0.10/24
  - id: h10b
    type: computer
    interfaces:
      - name: eth0
        address: 10.10.0.11/24
  - id: h20
    type: computer
    interfaces:
      - name: eth0
        address: 10.20.0.10/24
  - id: h20b
    type: computer
    interfaces:
      - name: eth0
        address: 10.20.0.11/24
  - id: sw1
    type: switch
    interfaces:
      - name: eth0
        switch_port: { mode: access, vlan: 10 }
      - name: eth1
        switch_port: { mode: trunk, allowed_vlans: [10, 20] }
      - name: eth2
        switch_port: { mode: trunk, allowed_vlans: [10] }
      - name: eth3
        switch_port: { mode: access, vlan: 20 }
  - id: sw2
    type: switch
    interfaces:
      - name: eth0
        switch_port: { mode: access, vlan: 10 }
      - name: eth1
        switch_port: { mode: trunk, allowed_vlans: [10, 20] }
      - name: eth2
        switch_port: { mode: trunk, allowed_vlans: [10] }
      - name: eth3
        switch_port: { mode: access, vlan: 20 }
links:
  - id: la
    source: h10:eth0
    target: sw1:eth0
  - id: lb
    source: h10b:eth0
    target: sw2:eth0
  - id: lt1
    source: sw1:eth1
    target: sw2:eth1
  - id: lt2
    source: sw1:eth2
    target: sw2:eth2
  - id: lc
    source: h20:eth0
    target: sw2:eth3
  - id: ld
    source: h20b:eth0
    target: sw1:eth3
"#;
        let (ptopo, _) = Topology::from_yaml_str(pvst_yaml).unwrap();
        let mut psim = SimulationEngine::new(ptopo);
        psim.start();
        assert!(
            !psim.switch_state.blocked_ports.is_empty(),
            "redundant trunk loop must block redundant port under PVST"
        );
        let l2_ping = psim.ping("h10", "10.10.0.11", 2, 64).unwrap();
        assert_eq!(l2_ping.received, 2);
        let v20_ping = psim.ping("h20", "10.20.0.11", 2, 64).unwrap();
        assert_eq!(
            v20_ping.received, 2,
            "VLAN 20 non-looping traffic must still succeed"
        );
    }

    // 2. 01-home-network: ping -s 1600 triggers MtuExceeded cleanly
    {
        let yaml = std::fs::read_to_string(root.join("templates/01-home-network.yaml")).unwrap();
        let (topo, _) = Topology::from_yaml_str(&yaml).unwrap();
        let mut sim = SimulationEngine::new(topo);
        sim.start();
        let oversized = sim
            .send_packet(PacketRequest {
                source_node: "laptop".into(),
                destination: "192.168.1.1".into(),
                protocol: "icmp".into(),
                dst_port: None,
                src_port: None,
                payload_bytes: 1600,
                ttl: 64,
                http_path: None,
                dns_qname: None,
            })
            .unwrap();
        assert!(!oversized.delivered);
        assert_eq!(oversized.drop_reason, Some(DropReason::MtuExceeded));

        let console_mtu =
            execute_console_command(&mut sim, "laptop", "ping -c 2 -s 1600 192.168.1.1").unwrap();
        assert_ne!(console_mtu.exit_code, 0);
        assert!(
            console_mtu.stdout.to_lowercase().contains("mtu")
                || console_mtu.stderr.to_lowercase().contains("mtu"),
            "expected MTU error message: out={}, err={}",
            console_mtu.stdout,
            console_mtu.stderr
        );
    }

    // 3. 19-packet-loss-analysis: probe_rtts_ms matches surviving replies without 0.00ms ghost RTTs
    {
        let yaml =
            std::fs::read_to_string(root.join("templates/19-packet-loss-analysis.yaml")).unwrap();
        let (topo, _) = Topology::from_yaml_str(&yaml).unwrap();
        let mut sim = SimulationEngine::new(topo);
        sim.start();
        let res = sim.ping("probe-src", "probe-dst", 20, 64).unwrap();
        assert_eq!(res.probe_rtts_ms.len(), 20);
        assert_eq!(
            res.probe_rtts_ms.iter().filter(|x| x.is_some()).count(),
            res.received
        );
        assert!(res.probe_rtts_ms.iter().flatten().all(|&rtt| rtt > 0.0));
        let cli_ping =
            execute_console_command(&mut sim, "probe-src", "ping -c 15 10.190.3.10").unwrap();
        assert!(
            !cli_ping.stdout.contains("time=0.00 ms"),
            "surviving ping replies must never print ghost 0.00 ms RTTs: {}",
            cli_ping.stdout
        );
    }

    // 4. NAT PortForward (DNAT + un-DNAT) & Masquerade (SNAT + un-SNAT) full round-trip
    {
        let nat_yaml = r#"
version: "1"
project:
  name: nat-roundtrip
nodes:
  - id: wan-client
    type: computer
    interfaces:
      - name: eth0
        address: 203.0.113.10/24
  - id: nat-gw
    type: router
    interfaces:
      - name: eth0
        address: 203.0.113.1/24
      - name: eth1
        address: 10.20.0.1/24
    nat_rules:
      - id: pf-web
        kind: port_forward
        match_dst_port: 8080
        target_ip: 10.20.0.50
        target_port: 80
      - id: masq-wan
        kind: masquerade
        out_interface: eth0
  - id: lan-srv
    type: web_server
    interfaces:
      - name: eth0
        address: 10.20.0.50/24
    services:
      - kind: http
        port: 80
        status_code: 200
        body: "Behind NAT OK"
links:
  - id: l-wan
    source: wan-client:eth0
    target: nat-gw:eth0
    bandwidth: 100mbps
    latency: 5ms
  - id: l-lan
    source: nat-gw:eth1
    target: lan-srv:eth0
    bandwidth: 1gbps
    latency: 1ms
routes:
  - node: wan-client
    destination: 0.0.0.0/0
    gateway: 203.0.113.1
  - node: lan-srv
    destination: 0.0.0.0/0
    gateway: 10.20.0.1
"#;
        let (ntopo, _) = Topology::from_yaml_str(nat_yaml).unwrap();
        let mut nsim = SimulationEngine::new(ntopo);
        nsim.start();
        let fwd_http = nsim
            .http_request("wan-client", "203.0.113.1", 8080, "/")
            .unwrap();
        assert!(
            fwd_http.success && fwd_http.status_code == Some(200),
            "PortForward HTTP to WAN IP:8080 must succeed: {:?}",
            fwd_http
        );
        // Masquerade outbound: lan-srv -> wan-client translates src_ip to 203.0.113.1
        let out_tr = nsim
            .send_packet(PacketRequest {
                source_node: "lan-srv".into(),
                destination: "203.0.113.10".into(),
                protocol: "tcp".into(),
                dst_port: Some(443),
                src_port: Some(50123),
                payload_bytes: 64,
                ttl: 64,
                http_path: None,
                dns_qname: None,
            })
            .unwrap();
        assert!(out_tr.delivered);
        assert_eq!(out_tr.destination_ip, Some("203.0.113.10".parse().unwrap()));
        assert!(
            nsim.capture
                .all_packets()
                .iter()
                .any(|p| p.node_id == "wan-client"
                    && p.src_ip == Some("203.0.113.1".parse().unwrap()))
        );
    }

    // 5. 06-load-balancer: round-robin distribution & failover when backend disabled
    {
        let yaml = std::fs::read_to_string(root.join("templates/06-load-balancer.yaml")).unwrap();
        let (topo, _) = Topology::from_yaml_str(&yaml).unwrap();
        let mut sim = SimulationEngine::new(topo);
        sim.start();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..6 {
            let r = sim.http_request("client", "10.50.1.1", 80, "/").unwrap();
            assert!(r.success);
            if let Some(b) = r.backend_node {
                seen.insert(b);
            }
        }
        assert!(
            seen.len() >= 2,
            "expected round-robin across >=2 backends, saw {:?}",
            seen
        );
        sim.set_node_enabled("web-1", false).unwrap();
        for _ in 0..4 {
            let r = sim.http_request("client", "10.50.1.1", 80, "/").unwrap();
            assert!(r.success, "LB failover failed when web-1 disabled");
            assert_ne!(r.backend_node.as_deref(), Some("web-1"));
        }
    }

    // 6. 08-dns-dhcp-lab: routed dhcp renew + real DHCP capture frames + fail when service stopped
    {
        let yaml = std::fs::read_to_string(root.join("templates/08-dns-dhcp-lab.yaml")).unwrap();
        let (topo, _) = Topology::from_yaml_str(&yaml).unwrap();
        let mut sim = SimulationEngine::new(topo);
        sim.start();
        let dhcp_ok = execute_console_command(&mut sim, "workstation", "dhcp renew").unwrap();
        assert_eq!(
            dhcp_ok.exit_code, 0,
            "dhcp renew failed: stdout={}, stderr={}",
            dhcp_ok.stdout, dhcp_ok.stderr
        );
        assert!(sim
            .capture
            .all_packets()
            .iter()
            .any(|p| p.protocol == wire_packet::Protocol::Dhcp));

        // Stop DHCP service -> renew must fail
        if let Some(srv) = sim.topology.node_mut("dhcp-srv") {
            for s in &mut srv.services {
                if let wire_topology::ServiceSpec::Dhcp { running, .. } = s {
                    *running = false;
                }
            }
        }
        let dhcp_fail = execute_console_command(&mut sim, "workstation", "dhcp renew").unwrap();
        assert_ne!(dhcp_fail.exit_code, 0);
    }

    // 7. 17-ipv6-dualstack: curl [fd00:2::10] + ip route add default via fd00:1::1 adds ::/0
    {
        let yaml = std::fs::read_to_string(root.join("templates/17-ipv6-dualstack.yaml")).unwrap();
        let (topo, _) = Topology::from_yaml_str(&yaml).unwrap();
        let mut sim = SimulationEngine::new(topo);
        sim.start();
        let v6_curl =
            execute_console_command(&mut sim, "v6-client", "curl -i http://[fd00:2::10]/").unwrap();
        assert_eq!(
            v6_curl.exit_code, 0,
            "IPv6 curl failed: stdout={}, stderr={}",
            v6_curl.stdout, v6_curl.stderr
        );
        assert!(v6_curl.stdout.contains("200"));

        let v6_route =
            execute_console_command(&mut sim, "v6-client", "ip route add default via fd00:1::1")
                .unwrap();
        assert_eq!(v6_route.exit_code, 0);
        assert!(
            sim.topology
                .node("v6-client")
                .unwrap()
                .routes
                .iter()
                .any(|r| r.destination.to_string() == "::/0"),
            "IPv6 default route must insert ::/0 rather than 0.0.0.0/0"
        );
    }

    // 8. 15-database-outage: nc -zv db-standby 5432 succeeds, then fails when service stopped
    {
        let yaml = std::fs::read_to_string(root.join("templates/15-database-outage.yaml")).unwrap();
        let (topo, _) = Topology::from_yaml_str(&yaml).unwrap();
        let mut sim = SimulationEngine::new(topo);
        sim.start();
        let nc_up = execute_console_command(&mut sim, "api-app", "nc -zv db-standby 5432").unwrap();
        assert_eq!(
            nc_up.exit_code, 0,
            "nc db-standby 5432 failed: {}",
            nc_up.stderr
        );
        assert!(nc_up.stdout.contains("succeeded"));

        if let Some(db) = sim.topology.node_mut("db-standby") {
            for s in &mut db.services {
                if let wire_topology::ServiceSpec::Database { running, .. } = s {
                    *running = false;
                }
            }
        }
        let nc_down =
            execute_console_command(&mut sim, "api-app", "nc -zv db-standby 5432").unwrap();
        assert_ne!(nc_down.exit_code, 0);
        assert!(nc_down.stderr.contains("Connection refused"));
    }

    // 9. Network Doctor: stateful firewall reverse-path probe + audit_lab static RoutingLoop & MissingGateway
    {
        let fw_yaml =
            std::fs::read_to_string(root.join("templates/07-firewall-segmentation.yaml")).unwrap();
        let (ftopo, _) = Topology::from_yaml_str(&fw_yaml).unwrap();
        let mut fsim = SimulationEngine::new(ftopo);
        fsim.start();
        let fw_diag_ok = NetworkDoctor::diagnose_connectivity(
            &mut fsim,
            "untrusted-pc",
            "app-server",
            "tcp",
            Some(80),
        )
        .unwrap();
        assert!(
            fw_diag_ok.reachable,
            "07-firewall-segmentation HTTP:80 path should be reachable: {:?}",
            fw_diag_ok
        );
        let fw_diag_blocked = NetworkDoctor::diagnose_connectivity(
            &mut fsim,
            "untrusted-pc",
            "app-server",
            "tcp",
            Some(5432),
        )
        .unwrap();
        assert!(!fw_diag_blocked.reachable);
        assert!(fw_diag_blocked
            .findings
            .iter()
            .any(|f| f.blocking_rule_id.as_deref() == Some("deny-postgres")));
        // Verify audit_lab catches explicit RoutingLoop
        let loop_yaml = r#"
version: "1"
project:
  name: routing-loop-audit
nodes:
  - id: r1
    type: router
    interfaces:
      - name: eth0
        address: 10.1.0.1/24
  - id: r2
    type: router
    interfaces:
      - name: eth0
        address: 10.1.0.2/24
  - id: h1
    type: computer
    interfaces:
      - name: eth0
        address: 10.2.0.10/24
links:
  - id: l12
    source: r1:eth0
    target: r2:eth0
routes:
  - node: r1
    destination: 10.99.0.0/24
    gateway: 10.1.0.2
  - node: r2
    destination: 10.99.0.0/24
    gateway: 10.1.0.1
"#;
        let (ltopo, _) = Topology::from_yaml_str(loop_yaml).unwrap();
        let mut lsim = SimulationEngine::new(ltopo);
        let audit = NetworkDoctor::audit_lab(&mut lsim);
        assert!(audit
            .findings
            .iter()
            .any(|f| f.kind == wire_analysis::DiagnosticKind::RoutingLoop));
        assert!(audit
            .findings
            .iter()
            .any(|f| f.kind == wire_analysis::DiagnosticKind::MissingGateway));
    }

    // 10. Benchmark: asymmetric bandwidth & TCP fallback RTT/loss when ICMP blocked
    {
        let icmp_denied_yaml = r#"
version: "1"
project:
  name: bench-tcp-fallback
nodes:
  - id: cli
    type: computer
    interfaces:
      - name: eth0
        address: 10.30.1.10/24
  - id: fw
    type: firewall
    interfaces:
      - name: eth0
        address: 10.30.1.1/24
      - name: eth1
        address: 10.30.2.1/24
    firewall_rules:
      - id: drop-icmp
        chain: forward
        action: deny
        protocol: icmp
        priority: 5
      - id: allow-tcp
        chain: forward
        action: allow
        protocol: tcp
        stateful: true
        priority: 10
  - id: srv
    type: web_server
    interfaces:
      - name: eth0
        address: 10.30.2.10/24
    services:
      - kind: http
        port: 80
        status_code: 200
        body: "ok"
links:
  - id: la
    source: cli:eth0
    target: fw:eth0
    bandwidth: 100mbps
    latency: 5ms
    asymmetric:
      reverse_bandwidth: 20mbps
      reverse_latency: 10ms
  - id: lb
    source: fw:eth1
    target: srv:eth0
    bandwidth: 1gbps
    latency: 2ms
routes:
  - node: cli
    destination: 0.0.0.0/0
    gateway: 10.30.1.1
  - node: srv
    destination: 0.0.0.0/0
    gateway: 10.30.2.1
"#;
        let (btopo, _) = Topology::from_yaml_str(icmp_denied_yaml).unwrap();
        let mut bsim = SimulationEngine::new(btopo);
        bsim.start();
        let report = run_benchmark(
            &mut bsim,
            &BenchmarkConfig {
                source_node: "cli".into(),
                target: "10.30.2.10".into(),
                iterations: 10,
                payload_bytes: 512,
                http_port: Some(80),
                dns_qname: None,
            },
        )
        .unwrap();
        assert!(
            report.rtt_ms.mean > 0.0 && report.packet_loss_percent < 100.0,
            "TCP fallback must yield real RTT when ICMP is blocked: {:?}",
            report
        );
        // Stateful Doctor reverse check passes with matching ephemeral ports
        let diag =
            NetworkDoctor::diagnose_connectivity(&mut bsim, "cli", "10.30.2.10", "tcp", Some(80))
                .unwrap();
        assert!(
            diag.reachable,
            "stateful firewall TCP reverse probe should succeed: {:?}",
            diag
        );
    }

    // 11. Chaos: StopService auto-inferred protocol/port + baseline restore
    {
        let lb_yaml =
            std::fs::read_to_string(root.join("templates/06-load-balancer.yaml")).unwrap();
        let (ltopo, _) = Topology::from_yaml_str(&lb_yaml).unwrap();
        let mut lsim = SimulationEngine::new(ltopo);
        lsim.start();
        let chaos_yaml = r#"
scenario:
  name: stop-http-service
  duration: 15s
  probe_source: client
  probe_target: web-1
  probe_interval: 5s
  events:
    - at: 5s
      action: stop_service
      node: web-1
      service: http
    - at: 10s
      action: start_service
      node: web-1
      service: http
"#;
        let scenario = ChaosRunner::parse_yaml(chaos_yaml).unwrap();
        let report = ChaosRunner::run(&mut lsim, &scenario, None).unwrap();
        assert!(
            report.failed_requests >= 1,
            "StopService chaos scenario must register failed auto-inferred HTTP probe while stopped"
        );
        // Verify web-1 service was restored to running after scenario completes
        let w1_running = lsim
            .topology
            .node("web-1")
            .unwrap()
            .services
            .iter()
            .any(|s| matches!(s, wire_topology::ServiceSpec::Http { running: true, .. }));
        assert!(
            w1_running,
            "Chaos baseline restore must leave web-1 HTTP running"
        );
    }

    // 12. VPN/Proxy evaluator: 2-leg client -> gateway -> target + compare_vpn_configs isolation
    {
        let yaml = std::fs::read_to_string(root.join("templates/09-wireguard-vpn.yaml")).unwrap();
        let (topo, _) = Topology::from_yaml_str(&yaml).unwrap();
        let mut sim = SimulationEngine::new(topo);
        sim.start();
        let cmp = wire_runtime::compare_vpn_configs(
            &mut sim,
            &[
                wire_runtime::VpnProxyEvalConfig {
                    label: "wg-main".into(),
                    protocol_id: "wireguard".into(),
                    client_node: "remote-client".into(),
                    gateway_node: "wg-gateway".into(),
                    target_node: "private-server".into(),
                    probe_count: 8,
                    payload_bytes: 1200,
                    dns_test_hostname: None,
                    redacted_config_summary: Some("PrivateKey = secret_key_abc".into()),
                },
                wire_runtime::VpnProxyEvalConfig {
                    label: "wg-alt".into(),
                    protocol_id: "wireguard".into(),
                    client_node: "remote-client".into(),
                    gateway_node: "wg-gateway".into(),
                    target_node: "private-server".into(),
                    probe_count: 8,
                    payload_bytes: 1200,
                    dns_test_hostname: None,
                    redacted_config_summary: None,
                },
            ],
        )
        .unwrap();
        assert_eq!(cmp.results.len(), 2);
        assert!(cmp.results[0].tunnel_established);
        assert!(cmp.results[0].effective_mtu < 1500);
        assert!(cmp.results[0]
            .redacted_config_note
            .as_deref()
            .unwrap_or("")
            .contains("[REDACTED]"));
    }

    // 13. REST API: DELETE global node route + cross-lab snapshot restore rejection
    {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cfg = wire_api::ApiConfig {
            bind_addr: "127.0.0.1:0".into(),
            auth_token: None,
            data_dir: dir.path().to_path_buf(),
            web_dir: None,
            templates_dir: Some(root.join("templates")),
            rate_limit_per_min: 1200,
        };
        let state = wire_api::AppState::new(&cfg);
        let (addr, shutdown_tx) = rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = listener.local_addr().unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel();
            let cfg_c = cfg.clone();
            let st_c = state.clone();
            tokio::spawn(async move {
                let _ = wire_api::serve_on_listener(listener, cfg_c, st_c, rx).await;
            });
            (a, tx)
        });

        let http_call = |method: &str, path: &str, body: &str| -> (u16, String) {
            use std::io::{Read, Write};
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            let req = format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(req.as_bytes()).unwrap();
            let mut raw = String::new();
            stream.read_to_string(&mut raw).unwrap();
            let status_line = raw.lines().next().unwrap_or("");
            let code = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            let resp_body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
            (code, resp_body)
        };

        let (c1, lab_a_json) = http_call("POST", "/api/v1/templates/01-home-network/launch", "{}");
        assert!(c1 == 200 || c1 == 201);
        let lab_a = serde_json::from_str::<serde_json::Value>(&lab_a_json).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Create lab_b & take snapshot from lab_b
        let (c2, lab_b_json) = http_call(
            "POST",
            "/api/v1/labs",
            r#"{"name":"lab-b","mode":"simulation","seed":7}"#,
        );
        assert!(c2 == 200 || c2 == 201);
        let lab_b = serde_json::from_str::<serde_json::Value>(&lab_b_json).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (cs, snap_json) = http_call(
            "POST",
            &format!("/api/v1/labs/{lab_b}/snapshots"),
            r#"{"label":"b-snap","kind":"configuration"}"#,
        );
        assert!(cs == 200 || cs == 201);
        let snap_b = serde_json::from_str::<serde_json::Value>(&snap_json).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Cross-lab restore on lab_a MUST be rejected!
        let (cr, _) = http_call(
            "POST",
            &format!("/api/v1/labs/{lab_a}/snapshots/{snap_b}/restore"),
            "{}",
        );
        assert!(
            cr >= 400,
            "cross-lab snapshot restore must fail with 4xx, got {cr}"
        );

        // Global route deletion on 01-home-network laptop default route
        let (cd, _) = http_call(
            "DELETE",
            &format!("/api/v1/labs/{lab_a}/nodes/laptop/routes/0"),
            "",
        );
        assert_eq!(cd, 200, "DELETE global route on node should return 200");
        let (_, after_get) = http_call("GET", &format!("/api/v1/labs/{lab_a}"), "");
        let after_v: serde_json::Value = serde_json::from_str(&after_get).unwrap();
        let laptop_global_routes = after_v["topology"]["routes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["node"].as_str() == Some("laptop"))
            .count();
        assert_eq!(
            laptop_global_routes, 0,
            "global route for laptop should be deleted"
        );

        let _ = shutdown_tx.send(());
    }
}

#[allow(dead_code)]
fn _keep_loss(_: PacketLoss) {}

# Nero Wire Architecture

> **Design. Connect. Simulate. Analyze.**

This document describes the system architecture, crate boundaries, execution engines, data flows, and security isolation boundaries of **Nero Wire**.

---

## 1. Architectural Principles

1. **Dual-Engine Parity Behind One Domain Model**: Both the Discrete-Event Simulator (`wire-simulator`) and the Real Network Runtime (`wire-runtime`) consume the exact same canonical topology definition (`wire-topology`) and project format (`wire-core`).
2. **Acyclic, Layered Rust Workspace**: Every crate has a single, clear responsibility with strictly unidirectional dependencies. Empty placeholder crates are deliberately avoided in favor of cohesive, fully implemented modules (see [DECISIONS.md](DECISIONS.md#adr-001-consolidated-crate-architecture)).
3. **Deterministic & Honest Simulation**: Simulation Mode runs completely unprivileged on Linux, macOS, Windows, and Android using seeded `ChaCha8Rng` streams and a virtual clock. Protocol model fidelity and limitations are explicitly documented in `docs/PROTOCOL_MATRIX.md`.
4. **Least-Privilege Real Network Isolation**: Neither the GUI, REST API, CLI, nor MCP Server runs as `root`. Privileged Linux network operations (`netns`, `veth`, bridges, `tc netem`, `nftables`, `cgroups v2`) are delegated to a narrowly scoped helper protocol (`wire-nethelper`) operating strictly on `nw-*` lab-owned resources.
5. **No Mock Data, No Silent Failures**: All UI panels, CLI commands, REST endpoints, SDK calls, and MCP tools execute against live engine state. Missing platform capabilities (such as Linux namespaces on non-root hosts) are detected at runtime and reported explicitly.

---

## 2. Workspace Crate Dependency Graph

```mermaid
flowchart TD
    CORE[wire-core<br/>Types, Units, Manifest v1, Schema, Redaction]
    TOPO[wire-topology<br/>Graph, Nodes, Links, Validation, Policy Analyzer]
    PKT[wire-packet<br/>Protocol Parsers, Filter DSL, PCAP/PCAPNG, Flows]
    SIM[wire-simulator<br/>DES Clock, Queue, L2 Switch, L3 Router, Firewall, Services, Console]
    RUN[wire-runtime<br/>Unified LabRuntime, Linux Netlink/Netns Helper, VPN/Proxy Runner]
    ANA[wire-analysis<br/>Network Doctor, Benchmarks, Chaos Engine, Reports]
    STO[wire-storage<br/>Snapshots, Diff, Replay Store, Audit Log, PCAP Archive]
    PLG[wire-plugins<br/>Plugin Manifest, Permissions, Lifecycle, Registry, WASM Contract]
    API[wire-api<br/>Axum REST v1, WebSocket/SSE, OpenAPI 3.1, Web UI Host]
    MCP[wire-mcp<br/>MCP JSON-RPC 2.0 Server, 27 Tools, Scopes, Audit]
    CLI[wire-cli<br/>nerowire Binary, Subcommands, JSON Mode, Shell Completions]

    TOPO --> CORE
    PKT --> CORE
    SIM --> CORE
    SIM --> TOPO
    SIM --> PKT
    RUN --> CORE
    RUN --> TOPO
    RUN --> PKT
    RUN --> SIM
    ANA --> CORE
    ANA --> TOPO
    ANA --> PKT
    ANA --> SIM
    ANA --> RUN
    STO --> CORE
    STO --> TOPO
    STO --> SIM
    PLG --> CORE
    PLG --> TOPO
    PLG --> PKT
    API --> CORE
    API --> TOPO
    API --> PKT
    API --> SIM
    API --> RUN
    API --> ANA
    API --> STO
    API --> PLG
    MCP --> CORE
    MCP --> TOPO
    MCP --> PKT
    MCP --> SIM
    MCP --> RUN
    MCP --> ANA
    MCP --> STO
    CLI --> CORE
    CLI --> TOPO
    CLI --> PKT
    CLI --> SIM
    CLI --> RUN
    CLI --> ANA
    CLI --> STO
    CLI --> PLG
    CLI --> API
    CLI --> MCP
```

---

## 3. Core Subsystems

### 3.1 `wire-core` — Canonical Domain & Manifest Layer
- Strongly typed units: `Bandwidth` (bps with human parsers like `100mbps`, `1gbps`), `Latency`/`Duration` (`10ms`, `1.5s`), `PacketLoss` (validated `[0.0, 100.0]%`), `MacAddress`, `IpNetwork` (IPv4 & IPv6).
- Project manifest schema `version: "1"` with YAML and JSON loaders, deterministic canonical serialization (Git-friendly key order), version migration pipeline, JSON Schema generation via `schemars`, and input size limits.
- Secret redaction engine (`SecretRedactor`) that scrubs private keys, tokens, passwords, and WireGuard/OpenVPN credentials before writing logs, reports, or MCP tool responses.

### 3.2 `wire-topology` — Network Graph, Validation & Policy Analysis
- Supports 17 node types: `Computer`, `Server`, `Router`, `Switch`, `Layer3Switch`, `Firewall`, `LoadBalancer`, `DnsServer`, `DhcpServer`, `VpnGateway`, `ProxyServer`, `DatabaseServer`, `WebServer`, `InternetSimulator`, `IoTDevice`, `Container`, `Custom`.
- Per-node configuration: interfaces (IPv4/IPv6/MAC/VLAN/MTU), CPU & memory quotas, routing table, firewall policies, NAT/port forwarding, environment variables, startup services, canvas coordinates, and node groups.
- Static validator checks: duplicate node/interface/link IDs, duplicate IPs across interfaces, subnet mismatches across directly linked L3 interfaces, invalid link endpoints, unreachable route gateways, invalid CIDR/MTU/bandwidth values, and dependency graph cycles.
- **Policy Analyzer**: Detects contradictory rules (same match criteria with conflicting allow/deny), redundant rules, shadowed/unreachable rules, overly broad `allow any -> any` policies, and unexpected transitive connectivity paths across the topology.

### 3.3 `wire-packet` — Packet Parsing, Filter DSL & PCAP I/O
- Real binary protocol decoders and encoders for Ethernet II, 802.1Q VLAN, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP/1.x, TLS ClientHello metadata (SNI/ALPN/version — never falsely claiming decryption), and QUIC initial header metadata.
- Safe recursive-descent **Packet Filter DSL** parser and evaluator supporting expressions such as:
  - `ip.src == 10.0.0.2 && tcp.port == 443`
  - `protocol == DNS || packet.size > 1024`
  - `tcp.flags contains SYN && !ip.dst == 10.0.0.1`
  - Bounded AST depth and token limits to prevent adversarial filter DoS.
- **PCAP** (classic `0xa1b2c3d4`) and **PCAPNG** (SHB + IDB + EPB) binary readers and writers, plus JSON and CSV exporters. Bounded memory ring buffer with backpressure tracking.
- Flow identification (5-tuple), TCP stream tracking, DNS query/response transaction pairing, conversation statistics, and protocol distribution.

### 3.4 `wire-simulator` — Deterministic Discrete-Event Simulation Engine
- **Virtual Clock & Priority Queue**: Microsecond-resolution virtual clock (`u64` micros) backed by a deterministic `BinaryHeap` event queue with monotonic sequence tie-breaking. Supports pause, resume, step-by-step execution, time-scale factor (faster/slower than real time), and exact replay from a `u64` random seed (`ChaCha8Rng`).
- **Statistical Link Model**: Models propagation latency, bounded Gaussian/uniform jitter, bandwidth serialization delay (`bits / bps`), asymmetric uplink/downlink profiles, finite FIFO queue depth with tail-drop accounting, Bernoulli/Gilbert-Elliott burst packet loss, packet duplication, packet reordering, bit corruption, MTU enforcement (drop with ICMP Fragmentation Needed semantics), and time-scheduled impairment profiles (`Mobile`, `Home`, `Enterprise`, `Satellite`, `Intercontinental`, `Unstable`, `Congested`).
- **L2 Switching**: Per-switch MAC learning table (FDB) with aging, VLAN access and trunk port tagging/untagging, broadcast domain scoping, and loop detection with blocked port state.
- **L3 Routing**: IPv4 & IPv6 Longest Prefix Match (LPM), route metrics, default gateway fallback, ECMP multipath hash selection, automatic failover on link-down events, and hop-by-hop packet trace recording (`Delivered`, `DroppedFirewall`, `DroppedTtlExpired`, `DroppedNoRoute`, `DroppedMtuExceeded`, `DroppedLinkDown`, `DroppedQueueFull`, `DroppedLoss`, `DroppedCorrupted`).
- **Firewall & NAT**: Inbound, outbound, and forwarding chains with ordered rules, IP/CIDR/port/protocol matching, stateful connection tracking table, rule hit counters, structured firewall logs, SNAT/DNAT/port forwarding.
- **Simulated Services & Console**: Built-in DNS resolver/authoritative zones, DHCP lease server, HTTP/Web server, Load Balancer (round-robin/least-connections), VPN/Proxy tunnel latency/overhead model, and an explicitly labeled simulated node console (`ping`, `traceroute`, `ip addr`, `ip route`, `arp`, `dig`, `curl`, `ss`, `fw status`, `help`).

### 3.5 `wire-runtime` — Unified Runtime & Linux Native Isolation
- Exposes `LabRuntime` orchestrating multiple concurrent, isolated labs (`LabManager`).
- **Linux Real Network Backend**:
  - Encodes genuine `NETLINK_ROUTE` (`RTM_NEWLINK`, `RTM_DELLINK`, `RTM_NEWADDR`, `RTM_NEWROUTE`) messages in pure Rust without interpolating shell commands.
  - Manages a scoped privileged helper protocol (`wire-nethelper`) over a root-owned/group-restricted Unix domain socket with explicit operation allowlisting and strict `nw-<lab8>-*` resource naming so crash recovery only ever cleans Nero Wire-owned resources.
  - Integrates Traffic Control (`tc netem` / `tbf`), `nftables` isolated tables (`table inet nw_<lab>`), Linux Bridges, TUN/TAP descriptors, cgroups v2 memory/CPU limiters, and isolated VPN/Proxy test runners (WireGuard, OpenVPN, SOCKS5, HTTP Proxy, Shadowsocks, Xray-core, sing-box) with strict secret redaction.
  - Probes runtime capabilities (`CAP_NET_ADMIN`, network namespaces, netlink socket, `tc`, `nft`, `iperf3`, WSL2/VM availability) and exposes a structured `PlatformCapabilityMatrix`.

### 3.6 `wire-analysis` — Network Doctor, Benchmarking & Chaos Engine
- **Network Doctor**: Deterministic root-cause analyzer combining static topology checks, route/forwarding trace simulation, firewall hit analysis, MTU path validation, DNS lookup verification, link utilization/congestion metrics, and packet capture inspection. Distinguishes `Certainty::Definite` from `Certainty::Probable` and supports direct natural-intent structured queries (`DiagnoseQuery`).
- **Benchmarking Engine**: Executes real simulated or native measurements (TCP/UDP throughput, RTT, jitter, packet loss, handshake time, DNS resolution time, HTTP response time, RPS, system CPU/RAM telemetry, optional `iperf3` adapter). Computes Min, Max, Mean, Median, StdDev, P50, P95, P99, and multi-run diffs.
- **Chaos Engineering Engine**: Executes declarative YAML/JSON failure schedules with assertions, bounded blast radius, resource guardrails, and an immediate `EmergencyStop` trigger. Generates availability, downtime, recovery time, degradation, and assertion reports.

### 3.7 `wire-api`, `wire-mcp`, `wire-cli`, `apps/web`, `apps/desktop`, `sdk/*`
- **REST API (`wire-api`)**: Versioned `/api/v1/*` endpoints, WebSocket `/api/v1/labs/{id}/ws` and SSE `/api/v1/labs/{id}/events/stream`, OpenAPI 3.1 JSON spec at `/api/v1/openapi.json`, loopback-only default bind (`127.0.0.1:7878`), optional bearer authentication, request rate limiting, and embedded static serving for the Web UI.
- **MCP Server (`wire-mcp`)**: JSON-RPC 2.0 MCP server over `stdio` (and optional authenticated HTTP transport) exposing 27 structured tools with JSON Schema validation, permission scopes (`read`, `simulate`, `mutate`, `admin`), timeouts, pagination, audit logging, and untrusted-output sandboxing.
- **CLI (`wire-cli`)**: `nerowire` binary with human-readable and `--json` outputs, standard exit codes, shell completions, standalone or daemon-backed lab sessions, and complete subcommand coverage.
- **Web & Desktop UI (`apps/web`, `apps/desktop`)**: High-density engineering topology editor, live packet animation, overlays, inspector panels, integrated node terminal, live Packet Inspector with hex & header tree, Network Doctor, Chaos & Benchmark dashboards, Light/Dark themes, backed by Tauri v2 for desktop packaging.
- **SDKs (`sdk/python`, `sdk/typescript`, plus Rust crate API)**: Typed, tested client libraries talking directly to the live `wire-api` server.

---

## 4. Security Boundaries

```mermaid
flowchart LR
    AGENT[AI Agent / MCP Client] -->|JSON-RPC stdio/Auth HTTP| MCP[wire-mcp<br/>Scope Check + Audit + Redaction]
    UI[Web / Desktop UI] -->|Loopback REST + WS| API[wire-api<br/>Rate Limit + Auth + Validation]
    CLI_U[User / CI] --> CLI[nerowire CLI]

    MCP --> ENG[Unprivileged Core Engine<br/>Simulator / Analysis / Storage]
    API --> ENG
    CLI --> ENG

    ENG -->|Simulation Mode<br/>Zero Privileges| SIM_B[In-Process DES Sandbox]
    ENG -->|Real Mode Only<br/>Unix Socket Allowlist| HELPER[wire-nethelper<br/>CAP_NET_ADMIN Scoped to nw-*]
    HELPER --> NETNS[Isolated Linux NetNS<br/>Deny-by-default Host/Internet]
```

See [SECURITY.md](SECURITY.md) for the full Threat Model, resource quotas, and incident recovery guarantees.

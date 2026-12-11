<p align="center">
  <img src="assets/logo.svg" alt="Nero Wire — Design. Connect. Simulate. Analyze." width="360" />
</p>

# Nero Wire

**Design. Connect. Simulate. Analyze.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust Workspace](https://img.shields.io/badge/Rust-Workspace%2012%20Crates-orange.svg)](Cargo.toml)

**Nero Wire** is an open-source, self-hosted network engineering, simulation, packet analysis, chaos engineering, and testing platform written in Rust.

It lets network engineers, backend developers, security researchers, students, and MCP-enabled AI coding agents build, run, inspect, break, diagnose, and benchmark complex multi-node virtual networks locally — without purchasing physical switches/routers, without cloud lock-in, without paid LLM APIs, and without telemetry.

---

## Why Nero Wire?

Traditional network testing workflows split across disconnected tools: one tool for topology diagrams, another for packet capture, custom shell scripts for `tc netem` chaos, and manual SSH sessions to diagnose failures. **Nero Wire** unifies these behind one versioned YAML/JSON manifest and two honest execution engines:

1. **Simulation Mode (Zero Privileges, Cross-Platform)** — A deterministic discrete-event network simulator (`SimClock` + seeded `ChaCha8Rng`) running on Linux, macOS, Windows, and Android without `root`. Supports L2 VLAN switching with MAC learning & STP loop blocking, L3 IPv4/IPv6 longest-prefix routing with metrics/ECMP/failover, stateful firewalls & NAT, statistical link impairments, built-in DNS/DHCP/HTTP/LoadBalancer/VPN models, full binary frame generation, PCAP/PCAPNG capture, and bit-for-bit reproducible snapshots.
2. **Real Network Mode (Linux Isolated Runtime)** — Designed around pure-Rust `NETLINK_ROUTE` encoding and a least-privilege Unix-socket helper (`wire-nethelper`) scoped strictly to `nw-*` lab namespaces, `veth` pairs, bridges, `tc netem`, `nftables`, and `cgroups v2` — never running the GUI, API, CLI, or MCP server as `root`.

---

## Implemented Capabilities

| Subsystem | Status | Notes |
|---|---|---|
| **Core & Topology (`wire-core`, `wire-topology`)** | Implemented & Tested | Manifest `version: "1"` (YAML/JSON), JSON Schema, 17 node types, validator, firewall Policy Analyzer |
| **Packet Inspector (`wire-packet`)** | Implemented & Tested | Binary decoders/encoders (Ethernet, VLAN, ARP, IPv4/v6, ICMP/v6, TCP, UDP, DNS, DHCP, HTTP, TLS/QUIC metadata), Filter DSL, PCAP & PCAPNG I/O, CSV/JSON export |
| **Discrete-Event Simulator (`wire-simulator`)** | Implemented & Tested | Virtual clock, pause/step/speed, seeded reproducibility, statistical links, L2 switching, L3 routing, stateful firewall/NAT, DNS/DHCP/HTTP/LB services, isolated console |
| **Native Runtime & Linux Helper (`wire-runtime`, `wire-nethelper`)** | Implemented & Packaged | Pure-Rust `NETLINK_ROUTE` codec, standalone `wire-nethelper` daemon (`CAP_NET_ADMIN` scoped to `nw-*`), hardened `systemd` units, `.deb` & tarball Linux server installers |
| **Network Doctor, Benchmark & Chaos (`wire-analysis`)** | Implemented & Tested | Deterministic LLM-free root-cause diagnostics (`Definite` vs `Probable`), Min/Max/Mean/Median/StdDev/P50/P95/P99 benchmarks, YAML Chaos Runner + Emergency Stop, redacted reports |
| **Snapshots & Plugins (`wire-storage`, `wire-plugins`)** | Implemented & Tested | Configuration vs Simulation Runtime snapshots, diff/restore, append-only audit logs, permission-checked plugin registry |
| **REST API + WebSocket/SSE (`wire-api`)** | Implemented & Tested | Axum `/api/v1/*`, OpenAPI 3.1, loopback default, optional Bearer auth, rate limiter, live WebSocket/SSE |
| **MCP Server & Live App Bridge (`wire-mcp`)** | Implemented & Live-Tested | Full **MCP `2025-03-26` Streamable HTTP** (`POST`/`GET` SSE/`DELETE /mcp` + `Mcp-Session-Id`) + **stdio-to-app bridge** (`nerowire mcp connect` / auto-attach `nerowire mcp serve`) connecting agents directly to your running local app or remote Linux server with **44 annotated tools**, live UI sync, Resources, 5 Prompts, `mcp doctor`, and `mcp config` |
| **CLI (`nerowire`)** | Implemented & Tested | Full subcommand suite, persistent multi-session state, `--json`, shell completions |
| **Web UI & Desktop (`apps/web`, `apps/desktop`)** | Web UI Built & Served / Tauri v2 Shell Ready | Minimal Dark/Light workbench in **9 languages (English, فارسی RTL, العربية RTL, Türkçe, Deutsch, Français, Español, Русский, 中文)**, drag/drop canvas, zoom/pan, minimap, packet animation, overlays, isolated console, Packet Inspector + PCAP import, Doctor, Chaos, Benchmark |
| **SDKs (`sdk/python`, `sdk/typescript`)** | Implemented & Live-Tested | Zero-dependency Python (`nerowire`) and TypeScript (`@nerowire/sdk`) clients verified against live `nerowire server` |
| **Lab Templates (`templates/`)** | 20 Validated Templates | All 20 templates validated and simulated automatically in CI |

For honest boundaries and environment notes, see [KNOWN_ISSUES.md](KNOWN_ISSUES.md), [docs/PROTOCOL_MATRIX.md](docs/PROTOCOL_MATRIX.md), and [docs/PLATFORM_MATRIX.md](docs/PLATFORM_MATRIX.md).

---

## Quick Start

### 1. Install on Linux Desktops & Servers (Ubuntu, Debian, Fedora, Arch, Alpine)

```bash
# One-line Linux installer (installs nerowire, wire-nethelper, Web UI, 20 templates & systemd units)
curl -fsSL https://raw.githubusercontent.com/zarya8096-max/nero-wire/main/packaging/linux/install.sh | sudo bash
sudo systemctl enable --now nerowire-server nerowire-nethelper
```

Or install via native `.deb` package (`amd64` / `arm64`) or Docker Compose — see [docs/LINUX_INSTALL.md](docs/LINUX_INSTALL.md).

### 1b. Build from Source

```bash
git clone https://github.com/zarya8096-max/nero-wire.git
cd nero-wire

# Build the nerowire CLI, REST/WebSocket server, and MCP server
cargo build --release -p wire-cli

# Optional: build the Web UI bundle served automatically by `nerowire server`
cd apps/web && npm install && npm run build && cd ../..
```

### 2. Launch Your First Lab (CLI)

```bash
./target/release/nerowire init network.yaml
./target/release/nerowire validate network.yaml
./target/release/nerowire up network.yaml

# Run isolated commands inside simulated nodes
./target/release/nerowire node exec client -- ping -c 4 10.0.2.2
./target/release/nerowire node exec client -- curl http://10.0.2.2/

# Inspect captured packets with the Packet Filter DSL
./target/release/nerowire capture query --filter "protocol == HTTP || protocol == ICMP"

# Inject live link latency and diagnose connectivity
./target/release/nerowire link set link-01 --latency 120ms --loss 2%
./target/release/nerowire doctor --source client --target server

# Benchmark, snapshot, export redacted report, and tear down
./target/release/nerowire benchmark run --source client --target server
./target/release/nerowire snapshot create --label after-test
./target/release/nerowire report export --format markdown --output report.md
./target/release/nerowire down
```

### 3. Open the Graphical Engineering Workbench

```bash
./target/release/nerowire server \
  --bind 127.0.0.1:7878 \
  --web-dir apps/web/dist \
  --templates-dir templates
```

Then open **http://127.0.0.1:7878** in your browser (or build the native Tauri v2 desktop shell in `apps/desktop`).

### 4. Connect AI Coding Agents to Your Local App or Remote Server via MCP

Connect **Antigravity**, **Claude Code**, **OpenAI Codex**, **Cursor**, or **Claude Desktop** directly to the Nero Wire app running on your workstation OR on your remote Linux server — with **real-time canvas sync** (every lab created, node focused, auto-layout, or packet traced by your AI agent animates live in the UI!):

```bash
# Option A: Direct Streamable HTTP (Claude Code -> local app or remote Linux server)
claude mcp add --transport http nero-wire http://127.0.0.1:7878/mcp
# Remote server with Bearer auth:
claude mcp add --transport http nero-wire https://lab.example.com/mcp \
  --header "Authorization: Bearer $NEROWIRE_API_TOKEN"

# Option B: Stdio-to-App Bridge (works in Claude Desktop & any stdio MCP client)
nerowire mcp connect https://lab.example.com --token "$NEROWIRE_API_TOKEN"

# Verify connectivity & generate copy-paste configs for any client:
nerowire mcp doctor --url http://127.0.0.1:7878
nerowire mcp config --client antigravity --url https://lab.example.com --token "$NEROWIRE_API_TOKEN"
```

You can also click **MCP Connect** inside the top bar of the Nero Wire workbench to copy ready-to-use configs, test `/mcp`, and watch connected AI agents execute tools live. See [docs/MCP_INTEGRATION.md](docs/MCP_INTEGRATION.md) for full instructions.

---

## Documentation Index

- [Architecture Overview](ARCHITECTURE.md) & [ADRs](DECISIONS.md)
- [Quick Start & Installation Guide](docs/QUICKSTART.md)
- [Linux Desktop & Server Installation Guide](docs/LINUX_INSTALL.md)
- [User Manual & 20 Lab Templates](docs/USER_MANUAL.md)
- [CLI Reference](docs/CLI_REFERENCE.md)
- [REST API & Streaming Reference](docs/API_REFERENCE.md)
- [MCP Integration Guide (Antigravity, Claude Code, Codex)](docs/MCP_INTEGRATION.md)
- [Protocol Support Matrix](docs/PROTOCOL_MATRIX.md)
- [Platform Capability Matrix](docs/PLATFORM_MATRIX.md)
- [Plugin Development Guide](docs/PLUGIN_GUIDE.md)
- [Troubleshooting Guide](docs/TROUBLESHOOTING.md)
- [Security Policy & Threat Model](SECURITY.md)
- [Measured Benchmarks](BENCHMARKS.md) & [Test Report](TEST_REPORT.md)
- [Roadmap](ROADMAP.md), [Progress](PROGRESS.md), [Known Issues](KNOWN_ISSUES.md)

---

## License

Licensed under the [MIT License](LICENSE). Third-party external network tools integrated in Real Network Mode (such as WireGuard, OpenVPN, Xray-core, or sing-box) remain strictly separate external binaries under their respective licenses.

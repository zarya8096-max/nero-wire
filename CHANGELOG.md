# Changelog

All notable changes to **Nero Wire** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.1] - 2026-12-17

### Fixed & Improved
- **Simulation, Switching, Routing, NAT, DHCP & IPv6 Accuracy (`wire-simulator`, `wire-core`)**:
  - Enforced real MTU limits across links, interfaces, and 802.1Q VLAN headers (fixing `ping -s 1600` clamping), and aligned `ping` per-probe RTTs (`probe_rtts_ms`) so surviving replies never display `time=0.00 ms` ghost RTTs under packet loss.
  - Upgraded L2 loop protection to Per-VLAN Spanning Tree (PVST) that ignores disabled ports and L3 routed interfaces (fixing false STP blocking on `Layer3Switch` SVIs), and fixed MAC FDB learning to bind `src_mac` to `ingress_interface`.
  - Implemented full bidirectional NAT `PortForward` (DNAT + un-DNAT) and `Masquerade` (SNAT + un-SNAT) with post-DNAT `destination_port` propagation across `http_request` and `nc`, and separated reverse-DNAT replies from outbound SNAT sessions.
  - Added multi-backend `LoadBalancer` algorithm dispatch and automatic failover on unhealthy backends; reachability-verified routed/L2 `dhcp renew` with real `Protocol::Dhcp` frames and lease/route assignment; IPv6 bracketed `curl http://[fd00:2::10]/`, `dig AAAA`, `ip route add default via <ipv6>` (`::/0`), `nc -zv` database/DHCP support; full-duplex directional FIFO queues with `burst_capacity_bytes`; and RNG `word_pos` checkpointing for exact Snapshot replay.
- **Topology, Policy & Packet Engine (`wire-topology`, `wire-packet`)**:
  - Added `DUPLICATE_MAC`, `HOST_NETWORK_OR_BROADCAST_IP`, `ZERO_BANDWIDTH`, and `ROUTE_FAMILY_MISMATCH` validation; isolated IPv4/IPv6 CIDR coverage and L7 `Tcp`→`Http`/`Https` shadowing in `PolicyAnalyzer`.
  - Unified TCP/HTTP/TLS `flow_id` on matching 5-tuples, expanded Filter DSL with CIDR matching, `udp.srcport`/`dstport`, `dns.rcode`, `http.status`, `direction`, and `flow_id`, and added nanosecond PCAP magics, PCAPNG endianness handling, and `max_capture_packets` enforcement.
- **Diagnostics, Benchmarking, Chaos, VPN, Storage, REST API & MCP (`wire-analysis`, `wire-runtime`, `wire-storage`, `wire-api`, `wire-mcp`)**:
  - Matched ephemeral ports in stateful firewall reverse-path Network Doctor probes and added static RIB `RoutingLoop` and multi-subnet `MissingGateway` detection in `audit_lab`.
  - Added asymmetric directional throughput and TCP fallback RTT/loss in Benchmarks when ICMP is blocked; auto-inferred protocol/port probing and clean service restoration for `StopService` Chaos scenarios; 2-leg `client -> gateway -> target` VPN evaluation with snapshot isolation in `compare_vpn_configs`.
  - Fixed global `topology.routes` deletion on `DELETE /api/v1/labs/{id}/nodes/{nid}/routes/{idx}`, enforced lab-scoped snapshot restore (`restore_for_lab`), and kept PVST recomputed after API/MCP topology mutations.
- **Web Workbench Usability & Stability (`apps/web`)**:
  - Eliminated WebSocket reconnect storms on filter/node selection via `useRef`, switched report and PCAP/PCAPNG/CSV downloads to authenticated `fetch` + Blob downloads, made filter chips apply immediately, fixed RTL spacing (`marginInlineStart`/`marginInlineEnd`/`borderInlineStart`), added `resumeLab`, effective global+node route deletion, clickable service toggles, IPv6 inspector input, and dynamic Minimap `viewBox`.

## [0.5.0] - 2026-12-11

### Added
- **Full Multi-Lingual Workbench with Native RTL & LTR Support (`apps/web/src/i18n`)**:
  - Instant language switcher in the header (`localStorage`-persisted + browser auto-detect) supporting **9 complete languages**: **English (`EN`)**, **Persian / فارسی (`FA`, RTL)**, **Arabic / العربية (`AR`, RTL)**, **Turkish (`TR`)**, **German (`DE`)**, **French (`FR`)**, **Spanish (`ES`)**, **Russian (`RU`)**, and **Chinese (`ZH`)**.
  - Automatic `document.documentElement.dir` (`rtl` / `ltr`) and logical CSS layout mirroring for popovers, sidebars, and diagnostic cards, while preserving strict `LTR` isolation (`unicode-bidi: isolate`) on IPv4/IPv6 addresses, CIDRs, packet hex dumps, YAML manifests, isolated node terminals, and SVG schematic coordinates.

## [0.4.0] - 2026-12-11

### Added
- **Realistic Network Engineering Console (`wire-simulator`)**: Expanded the isolated node console with `mtr [-c N]`, `iperf3 -c <target> [-t N] [-l BYTES] [-u]`, `nc [-u] -zv <host> <port>`, `tcpdump [-c N] [filter]`, `ip link [set <if> up|down]`, `ip route add/del`, `bridge fdb`, `conntrack`, `wg`, `curl -i/-I`, and `clear`.
- **Wire-Accurate Protocol Streams**: Paired DNS queries with matching-TXID DNS responses (`NOERROR`/`NXDOMAIN`) for live DNS Transaction latency tracking; full TCP `SYN` → `SYN-ACK` → `HTTP GET` → `HTTP 200` → `FIN-ACK` streams on matching ephemeral ports for Packet Inspector TCP Stream Analysis; RFC 8446 TLS `ClientHello` SNI metadata framing (never decrypting application payloads).
- **PCAP/PCAPNG Import, Benchmark History Comparison & Active Plugin Hooks**: Added `POST /api/v1/labs/{id}/packets/import`, `nerowire capture import <file>`, `GET /api/v1/labs/{id}/benchmarks` (automatic run-over-run regression delta), and live `PluginRegistry` wiring into Network Doctor (`plugin_findings`) and Packet Inspector (`plugin_annotations`).
- **Real Network Mode `wire-nethelper` IPC Wiring (`wire-runtime`)**: Added `NetHelperClient` Unix domain socket client and wired `LabManager::start_lab` / `stop_lab` / `delete_lab` to provision and clean up scoped `nw-*` Linux netns/veth/nftables resources via `wire-nethelper`.
- **Minimal, Calm Workbench UI Redesign (`apps/web`)**: Streamlined 46px single-row header with unified `+ New / Templates` and `⋯` menus (Snapshot, Report, Plugin toggles, Dark/Light), collapsible Left/Right/Bottom drawers (`[`/`]`/`` ` ``), searchable Equipment rail, live PCAP Import, Plugin Diagnostics, and Benchmark delta comparison.

### Changed & Optimized
- **O(N + L) Topology Validator (`wire-topology`)**: Replaced 5 quadratic `O(N×L)` / `O(N×R)` linear scans with hash-indexed lookups (`node_map`, `connected_nodes`, `seen_ips`, `global_routes_by_node`), cutting 1,000-node / 10,000-link validation + init to **364 ms even in unoptimized debug builds**.
- **Zero-Waste Packet Capture Query (`wire-packet`)**: Replaced clone-all-then-slice pagination with single-pass window cloning.
- **Protocol-Accurate VPN Resource Modeling (`wire-runtime`)**: Replaced static VPN CPU/RAM constants with protocol-specific, throughput-proportional models (WireGuard kernel vs OpenVPN/Xray/sing-box/SOCKS5).

## [0.3.0] - 2026-12-11

### Added
- **Direct Agent-to-App MCP Connectivity (Local App & Remote Linux Servers)**:
  - Full **MCP `2025-03-26` Streamable HTTP** on `/mcp` and `/api/v1/mcp`: `POST /mcp` (`Mcp-Session-Id`, `MCP-Protocol-Version` negotiation, `202 Accepted` on notifications), `GET /mcp` (live SSE notification stream), `DELETE /mcp` (clean session teardown), Bearer / `X-API-Key` auth, and live session + activity registry (`GET /api/v1/mcp/status`).
  - **Stdio-to-App Bridge (`nerowire mcp connect <URL>`) & Zero-Flag Auto-Attach (`nerowire mcp serve`)**: Pure-Rust `rustls` HTTP/HTTPS bridge connecting stdio-only AI agents (Claude Desktop, Codex, Cursor, Claude Code, Antigravity) directly into a running local Desktop/Web app (auto-discovered via `~/.nerowire/server.json`) or remote Linux server with zero state split.
  - **Agent Diagnostics & Setup CLI**: Added `nerowire mcp doctor` (6-step live handshake & auth checker) and `nerowire mcp config` (ready-to-paste config generator for Antigravity, Claude Code, Codex, Cursor, and Claude Desktop).
  - **44 Annotated MCP Tools (4 New Live App-Control Tools)**: Added `get_active_lab`, `focus_lab`, `focus_node`, and `auto_layout_topology`, plus live `packet_traced` animation broadcast over the new **Global WebSocket `/api/v1/ws`**.
  - **In-App `MCP Connect` Modal (`apps/web`)**: One-click config generator (Local App vs Remote Linux Server, Direct HTTP vs Stdio Bridge), live `/mcp` handshake test button, Bearer token support for remote UI sessions, and real-time Connected AI Agents & Tool Activity stream.

## [0.2.0] - 2026-12-10

### Added
- **Redesigned Industrial Engineering Workbench (`apps/web`)**: Modularized into `DeviceGlyph`, `TopologyCanvas`, `RightPanels`, and `BottomDock`. Replaced raw JSON views with structured visual Network Doctor diagnosis & hop steppers, calibrated SVG Benchmark latency percentile charts, Chaos visual probe timelines, custom SVG hardware schematics for all 17 node types, rubber-band link wiring, inline interface/route/firewall editors, Wireshark-grade Packet Inspector, and live editable YAML manifest sync.
- **Supercharged MCP Server (`wire-mcp`)**: Expanded from 27 to **40 annotated tools** including atomic `batch_operations` (with automatic rollback on validation failure), `launch_template`, `trace_packet`, `run_http_request`, `run_dns_lookup`, `evaluate_vpn_proxy`, `analyze_policies`, `diff_snapshots`, and `export_topology_yaml`; added live MCP **Resources** (`nerowire://...`), **5 Engineering Prompts**, auto-detected NDJSON & `Content-Length` stdio framing, and shared **Streamable HTTP `/mcp`** integrated directly into `wire-api` for real-time Web UI sync.
- **Linux Server Distribution & `wire-nethelper`**: Added standalone `wire-nethelper` binary (`crates/wire-nethelper`) with Unix socket IPC, `nw-*` enforcement, and `--reconcile-orphans` crash cleanup; added hardened `systemd` unit files, universal Linux `install.sh` / `uninstall.sh`, `.deb` package builder (`build-deb.sh`), release tarball builder, `docker-compose.yml`, and multi-arch Linux (`x86_64` & `arm64`) GitHub Release packaging workflow.

### Fixed
- **RFC 6724 Multi-Homed Source IP Selection**: `SimulationEngine::send_packet` now selects the IP address of the actual routing-chosen egress interface on multi-homed routers/hosts instead of always picking `eth0`.
- **Scheduled Link Events**: Due `Link.schedule` discrete events are now automatically drained before packet transmission.
- **Packet Duplication Capture**: Duplicated packets are now recorded in `PacketCaptureBuffer` for Packet Inspector visibility.
- **CLI Session Capture Counters**: Added `PacketCaptureBuffer::restore_state` so reloading CLI sessions preserves exact `total_captured` and backpressure counts without double-counting.
- **Validator & API Hardening**: Added validation for inverted firewall port ranges (`start > end`), duplicate firewall rule IDs, and `queue_size == 0`; cleaned up per-lab benchmark/chaos maps on `DELETE /api/v1/labs/{id}`; added `DELETE` endpoints for node routes and firewall rules.

## [0.1.0] - 2026-12-10

### Added
- **Core & Topology (`wire-core`, `wire-topology`)**: Versioned YAML/JSON project format (`version: "1"`), JSON Schema generation, 17 node types, link impairment & scheduled condition profiles, topology validator, and firewall Policy Analyzer.
- **Packet Analysis (`wire-packet`)**: Binary parsers/encoders for Ethernet, 802.1Q VLAN, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP, TLS/QUIC metadata; safe recursive-descent Filter DSL; PCAP & PCAPNG reader/writer; JSON/CSV export; flow and DNS transaction tracking.
- **Simulation Engine (`wire-simulator`)**: Deterministic seeded discrete-event simulator with virtual clock, step/pause/speed controls, statistical link impairments, L2 switching (MAC learning, VLANs, loop detection), L3 IPv4/IPv6 routing (LPM, metrics, failover, ECMP), stateful firewall/NAT, simulated DNS/DHCP/HTTP/LB/VPN services, and interactive simulated node console.
- **Native Runtime (`wire-runtime`)**: Unified `LabRuntime` manager, pure-Rust `NETLINK_ROUTE` encoder/decoder, scoped `wire-nethelper` Unix socket protocol with `nw-*` resource ledger and crash recovery, Platform Capability Matrix, and isolated VPN/Proxy test adapters.
- **Analysis Suite (`wire-analysis`)**: Deterministic LLM-free Network Doctor, statistical Benchmarking Engine (Min/Max/Mean/Median/StdDev/P50/P95/P99 + `iperf3` integration), Chaos Engineering Runner with assertions and Emergency Stop, and redacted Markdown/JSON/HTML Report Exporter.
- **Storage & Plugins (`wire-storage`, `wire-plugins`)**: Configuration and Simulation Runtime snapshots with diff/replay, audit logs, and permission-checked Plugin Registry with example plugins.
- **Automation (`wire-api`, `wire-mcp`, `wire-cli`, `sdk/python`, `sdk/typescript`)**: Axum REST `/api/v1` API with WebSocket/SSE and OpenAPI 3.1 spec, 27-tool MCP JSON-RPC 2.0 server, full `nerowire` CLI with JSON output & shell completions, and typed Python & TypeScript SDKs.
- **UI & Templates (`apps/web`, `apps/desktop`, `templates/`, `scenarios/`)**: Engineering-focused React + TypeScript + Vite topology workbench (Dark/Light modes, live packet animation, overlays, terminal, Packet Inspector, Network Doctor), Tauri v2 desktop wrapper, and 20 executable lab templates.

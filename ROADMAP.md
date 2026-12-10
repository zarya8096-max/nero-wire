# Nero Wire Roadmap

This roadmap tracks implementation phases from initial foundation through production hardening. Items are checked off only after real implementation, compilation, and automated verification pass.

---

## Phase 1 — Foundation
- [x] Workspace architecture & ADR documentation (`ARCHITECTURE.md`, `DECISIONS.md`)
- [x] `wire-core`: domain primitives, units, manifest v1 (YAML/JSON), schema export, secret redaction
- [x] `wire-topology`: 17 node types, interfaces, links, VLANs, routes, firewall policies, topology validator, Policy Analyzer
- [x] `wire-cli`: foundational `init`, `validate`, `topology show` commands + unit tests

## Phase 2 — Simulation Engine
- [x] `wire-packet`: binary protocol parsers/encoders (Ethernet, VLAN, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP, TLS/QUIC metadata), Filter DSL, PCAP/PCAPNG I/O
- [x] `wire-simulator`: DES virtual clock, deterministic seeded `ChaCha8Rng`, priority event queue, pause/resume/step/speed control
- [x] Statistical link impairment model (bandwidth, latency, jitter, loss, duplication, reordering, corruption, MTU, queue depth, asymmetric links, scheduled changes)
- [x] L2 Switching (MAC learning, FDB, VLAN access/trunk, broadcast domains, loop detection)
- [x] L3 Routing (IPv4/IPv6 LPM, metrics, default gateway, failover, ECMP multipath, hop-by-hop trace)
- [x] Firewall & NAT engine (inbound/outbound/forward rules, stateful conntrack, hit counters, logs)
- [x] Built-in simulated services (DNS, DHCP, HTTP/Web, Load Balancer, VPN/Proxy tunnel model) & simulated node console

## Phase 3 — Native Runtime
- [x] `wire-runtime`: unified multi-lab manager
- [x] Pure-Rust `NETLINK_ROUTE` binary message encoder/decoder
- [x] Scoped privileged helper protocol (`wire-nethelper`) with `nw-*` resource ledger & crash-safe orphan cleanup
- [x] Platform Capability Matrix live host detection
- [x] VPN/Proxy lab integration adapters & multi-config comparator with secret redaction
- [ ] Rootful Linux CI runner executing live `CLONE_NEWNET` / `tc netem` / `nftables` kernel integration tests (tracked in CI workflow; requires Linux `CAP_NET_ADMIN` host)

## Phase 4 — Network Analysis
- [x] `wire-analysis::doctor`: deterministic LLM-free Network Doctor (`Definite` vs `Probable`, evidence traces, natural queries)
- [x] `wire-analysis::benchmark`: TCP/UDP throughput, RTT, jitter, loss, handshake, DNS, HTTP, RPS, CPU/RAM stats (Min/Max/Mean/Median/StdDev/P50/P95/P99), multi-run diff
- [x] `wire-analysis::chaos`: YAML/JSON failure scenarios, assertions, emergency stop, recovery/availability report
- [x] `wire-analysis::report`: Markdown, JSON, and HTML secret-redacted reports

## Phase 5 — Graphical Interface
- [x] `apps/web`: React + TypeScript + Vite engineering workbench (Dark/Light themes, drag/drop canvas, zoom/pan, grid snap, minimap, auto-layout, undo/redo, copy/paste, context menu, packet animation, overlays)
- [x] Live Node & Link Inspector, Network Doctor, Benchmark, and Chaos panels backed strictly by live API
- [x] Integrated Node Terminal (command history, isolated simulated console)
- [x] Live Packet Inspector (Filter DSL, Header Tree, Hex View, PCAP/PCAPNG/CSV/JSON export)
- [x] `apps/desktop`: Tauri v2 desktop wrapper configuration & Rust entry shell (built on Linux/macOS/Windows desktop runners)

## Phase 6 — Automation
- [x] `wire-api`: Axum REST `/api/v1/*`, WebSocket & SSE live streams, OpenAPI 3.1 spec, loopback-only default, Bearer auth, rate limiting
- [x] `wire-mcp`: MCP JSON-RPC 2.0 server with all 27 tools, strict schemas, scopes, audit logs, untrusted output framing
- [x] `wire-cli`: full `nerowire` command suite, persistent multi-session state, `--json`, shell completions
- [x] `sdk/python` (`nerowire`) and `sdk/typescript` (`@nerowire/sdk`) verified against live `nerowire server`

## Phase 7 — Advanced Features
- [x] `wire-storage`: Configuration & Simulation Runtime snapshots, diff, restore, append-only audit log
- [x] `wire-plugins`: manifest validation, version compatibility, deny-by-default permissions, resource limits, lifecycle, example plugins
- [x] 20 executable, validated lab templates (`templates/`) + chaos scenarios (`scenarios/`) + acceptance lab (`examples/acceptance-lab.yaml`)
- [ ] Optional `wasmtime` guest execution feature flag for compiled `.wasm` plugins (v0.2.0)
- [ ] External routing daemon integration (`FRR` / `BIRD`) for BGP/OSPF/RIP in Real Network Mode (v0.2.0)

## Phase 8 — Production Hardening
- [x] Security invariants, Threat Model (`SECURITY.md`), input limits, path-traversal / host-isolation / secret-redaction tests
- [x] Property-based tests (`proptest`) & fuzz target (`fuzz/`)
- [x] Real measured performance benchmarks (`BENCHMARKS.md`) & test report (`TEST_REPORT.md`)
- [x] CI/CD workflows (`.github/workflows/ci.yml`, `release.yml`), packaging (`packaging/`), and complete documentation suite (`docs/`)
- [x] End-to-end verification of the 18-step Section 32 acceptance scenario across Engine, REST API, CLI, and MCP

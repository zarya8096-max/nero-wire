# Nero Wire — Engineering Progress Log

Last Updated: 2026-12-10 (`v0.2.0`)

## Environment Summary
- **Host**: Linux `5.4.289-qgki` (`aarch64` Android, 8 CPU cores, 7.0 GiB RAM)
- **Toolchains**: `rustc 1.100.1`, `cargo 1.100.1`, `rustfmt 1.11.0`, `clippy 0.1.100`, `node v24.23.0`, `npm 12.2.3`, `python3 3.14.10`, `dpkg-deb`
- **Repository**: `https://github.com/zarya8096-max/nero-wire` (public, MIT License)

## Release Milestones

### v0.1.0 — Initial Platform Foundation (Phases 1–8)
- 11-crate Rust workspace, deterministic DES engine, 20 lab templates, Network Doctor, Packet Inspector, Chaos Engine, REST/WS API, 27-tool MCP server, Python & TypeScript SDKs, Web & Tauri Desktop UI, and full documentation.
- Verified on GitHub Actions Ubuntu CI.

### v0.2.0 — Industrial Workbench, 40-Tool MCP Server & Linux Server Distribution
- **Core Bug Fixes & Regressions**: Fixed RFC 6724 egress source IP selection on multi-homed routers/hosts, automatic draining of scheduled link events before transmission, duplicated-packet capture recording, CLI capture counter persistence, validator checks for inverted port ranges / duplicate firewall rule IDs / zero queue size, disabled-interface Network Doctor diagnostics, and REST state cleanup on lab deletion.
- **Supercharged MCP Server (`wire-mcp` + `wire-api`)**: Upgraded to 40 annotated tools, atomic `batch_operations` with rollback, live MCP Resources (`nerowire://...`), 5 reusable MCP Prompts, auto-detected NDJSON & `Content-Length` stdio framing, and shared live Streamable HTTP `/mcp` mounted directly on `nerowire server` (broadcasting live updates to the Web UI over WebSocket).
- **Industrial UI Overhaul (`apps/web`)**: Rebuilt into a high-density network engineering workbench with custom schematic SVG hardware glyphs for all 17 device types, blueprint canvas with rubber-band wiring & hop-by-hop packet trace, zero raw JSON dumps (visual Network Doctor, SVG Benchmark percentile charts, Chaos timeline & assertions), Wireshark-grade Packet Inspector with Hex/ASCII + Header Tree, and live YAML editor.
- **Linux Desktop & Server Distribution (`wire-nethelper` + `packaging/`)**: Added the 12th crate `wire-nethelper` (least-privilege `CAP_NET_ADMIN` Unix-socket helper daemon enforcing `nw-*` scoping), hardened `systemd` units, universal Linux installer (`install.sh` / `uninstall.sh`), native `.deb` and `.tar.gz` builders, `docker-compose.yml`, and multi-arch (`x86_64` + `arm64`) GitHub Release CI.

## Phase Completion Status

| Phase | Scope | Status | Verified Checks |
|---|---|---|---|
| Phase 1 — Foundation | Architecture, ADRs, `wire-core`, `wire-topology`, Manifest v1, JSON Schema, Validator, Policy Analyzer | Completed | `cargo test`, `clippy -D warnings`, `rustfmt` |
| Phase 2 — Simulation Engine | `wire-packet` (parsers, Filter DSL, PCAP/PCAPNG), `wire-simulator` (DES clock, L2/L3, RFC 6724 source IP, scheduled events, firewall/NAT, services, console) | Completed | Unit + Proptest + Regressions + 20-template E2E |
| Phase 3 — Native Runtime & Linux Helper | `wire-runtime`, `wire-nethelper` (scoped `CAP_NET_ADMIN` Unix-socket daemon), pure-Rust `NETLINK_ROUTE`, `nw-*` crash ledger, capabilities, VPN/Proxy harness | Completed (kernel netns tests gated by `CAP_NET_ADMIN`) | Unit + security tests + `wire-nethelper --check`; kernel netns test explicitly reports `[SKIPPED]` on non-root Android |
| Phase 4 — Network Analysis | `wire-analysis` (LLM-free Network Doctor, Benchmarking, Chaos Runner, Redacted Reports) | Completed | Unit + Chaos + Acceptance E2E |
| Phase 5 — Graphical Interface | `apps/web` (Industrial precision workbench, 17 SVG schematic glyphs, Dark/Light, blueprint canvas, packet animation, structured Doctor/Benchmark/Chaos views, Wireshark Packet Inspector, YAML editor), `apps/desktop` (Tauri v2) | Completed | `tsc --noEmit`, `vite build`, live HTTP serving via `nerowire server` |
| Phase 6 — Automation & MCP | `wire-api` (REST v1, WS/SSE, OpenAPI 3.1, live `/mcp`), `wire-mcp` (40 annotated tools, Resources, Prompts, `batch_operations`), `wire-cli` (`nerowire`), `sdk/python`, `sdk/typescript` | Completed | Live REST/CLI/stdio+HTTP MCP + Python SDK + TS SDK integration tests |
| Phase 7 — Advanced Features | `wire-storage` (Configuration & Runtime Snapshots + diff + audit log), `wire-plugins`, 20 templates, chaos scenarios | Completed | Snapshot round-trip/diff, plugin policy checks, all 20 templates simulated |
| Phase 8 — Linux Packaging & Hardening | `systemd` units, `install.sh`, `.deb` & `.tar.gz` builders, `docker-compose.yml`, multi-arch Release CI, security suite, fuzz target, docs | Completed | `cargo clippy -D warnings`, `cargo test --workspace`, `.deb`/`.tar.gz` verified, 0 broken doc links |

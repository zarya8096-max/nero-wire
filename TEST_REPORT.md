# Nero Wire — Verification & Test Report

Date: 2026-12-12
Engine Version: `0.5.0`
Host: `Linux 5.4.289-qgki` (`aarch64` Android, non-root sandbox)

---

## Executive Summary

All automated Rust workspace checks (12 crates, 55 total tests: 54 executed passing + 1 capability-gated `CAP_NET_ADMIN` Linux namespace test explicitly reported `[SKIPPED]`), Web UI TypeScript + Vite build, Python SDK E2E, TypeScript SDK E2E, OpenAPI schema regeneration, and empirical CLI smoke probes across 7 templates completed with **zero failures** and **zero Clippy warnings**.

---

## Test Suite Breakdown

| Suite | Command | Result | Details |
|---|---|---|---|
| **Formatting** | `cargo fmt --all -- --check` | PASS | 100% formatted across workspace |
| **Static Linting** | `cargo clippy --workspace --all-targets -- -D warnings` | PASS | 0 warnings, 0 errors across all binaries, libs, and tests |
| **`wire-core` unit tests** | `cargo test --workspace` (`wire-core`) | PASS (11/11) | Bandwidth/Duration/PacketLoss/MAC/CIDR, manifest v0→v1 migration, identifier & path traversal blocking, secret redaction, deterministic RNG & `word_pos` checkpointing |
| **`wire-topology` unit tests** | `cargo test --workspace` (`wire-topology`) | PASS (7/7) | YAML parsing, duplicate IP & MAC, host/broadcast warning, zero bandwidth, IPv4/IPv6 family mismatch, unreachable gateway, Policy Analyzer IPv4/IPv6 CIDR isolation & L7 TCP→HTTP shadowing, graph Dijkstra & SPOF |
| **`wire-packet` unit tests** | `cargo test --workspace` (`wire-packet`) | PASS (8/8) | HTTP/DNS/VLAN/DHCP/ICMP Time Exceeded framing, encrypted TLS non-decryption invariant, unified TCP/HTTP/TLS `flow_id`, Filter DSL (`cidr`, `udp.srcport`/`dstport`, `dns.rcode`, `http.status`, adversarial depth limit), PCAP/PCAPNG round-trip, nanosecond PCAP magics & packet quota |
| **`wire-packet` property tests** | `cargo test --workspace` (`proptest_suite`) | PASS (3/3) | Randomized Ethernet parsing panic-freedom, randomized Filter DSL panic-freedom, randomized PCAP round-trip |
| **`wire-simulator` unit tests** | `cargo test --workspace` (`wire-simulator`) | PASS (4/4) | Seeded determinism, firewall rule attribution, snapshot & exact RNG replay, full-duplex FIFO burst absorption & `QueueFull` drop |
| **`wire-runtime` unit tests** | `cargo test --workspace` (`wire-runtime`) | PASS (5/5) | Capability detection, pure-Rust `NETLINK_ROUTE` encode/decode, `nw-*` scoping, dead-PID orphan ledger cleanup, safe `tc`/`nftables` generation |
| **`wire-nethelper` unit tests** | `cargo test --workspace` (`wire-nethelper`) | PASS (1/1) | Scoped `nw-*` prefix enforcement, path-traversal/shell-metacharacter rejection, Unix socket protocol |
| **`wire-analysis` unit tests** | `cargo test --workspace` (`wire-analysis`) | PASS (1/1) | Min/Max/Mean/Median/StdDev/P50/P95/P99 statistics |
| **`wire-storage` unit tests** | `cargo test --workspace` (`wire-storage`) | PASS (1/1) | Snapshot create, diff, and restore |
| **`wire-plugins` unit tests** | `cargo test --workspace` (`wire-plugins`) | PASS (1/1) | Deny-by-default host FS & external network permission rejection |
| **`wire-mcp` unit tests** | `cargo test --workspace` (`wire-mcp`) | PASS (2/2) | 44 annotated tools, MCP `2025-03-26`, atomic `batch_operations` rollback, `resources`/`prompts`, client config generation |
| **Integration & Regression Suite** | `cargo test --workspace` (`integration_suite`) | PASS (11/11: 10 executed + 1 `[SKIPPED]`) | All 20 templates validated & simulated; live MCP bridge + WS sync; 18-step acceptance; 1,000-node / 10,000-link scale benchmark; `accuracy_and_bugfix_regression_suite` (PVST per-VLAN loop blocking + L3 routed exemption, `ping -s 1600` MTU enforcement, `ping` loss RTT alignment, NAT `PortForward` + `Masquerade` round-trip, LB failover, routed `dhcp renew` + real DHCP frames, IPv6 `curl [fd00:2::10]` + `::/0` default route, `nc -zv db-standby 5432`, stateful FW Network Doctor + `RoutingLoop`/`MissingGateway`, asymmetric & TCP-fallback Benchmark, `StopService` Chaos auto-probe & restore, 2-leg VPN compare, REST API global route delete & cross-lab snapshot rejection) |
| **Linux NetNS Kernel Test** | `cargo test -p wire-cli --test integration_suite real_network_namespace_capability_probe -- --nocapture` | **SKIPPED** (explicit) | `[SKIPPED] Real Network Mode Linux namespace kernel test skipped on android/aarch64: Non-root Android sandbox blocks CLONE_NEWNET (EPERM)` |
| **OpenAPI Schema Export** | `nerowire schema --kind openapi > schemas/openapi-v1.json` | PASS | Regenerated `schemas/openapi-v1.json` cleanly (exit code 0) |
| **Web UI Typecheck & Build** | `cd apps/web && npm run typecheck && npm run build` | PASS | 0 TypeScript errors; built `dist/assets/index-BRtFOBA8.js` (`308.54 kB` / `95.70 kB` gzip) and `dist/assets/index-GiPjHdH2.css` (`13.66 kB` / `3.45 kB` gzip) in `2.33s` |
| **Python SDK Live E2E** | `PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v` | PASS (1/1, `0.282s`) | Full lab lifecycle, benchmark, exec, packet query, link outage, Doctor diagnosis, snapshot restore, report export against live `nerowire server` |
| **TypeScript SDK Live E2E** | `cd sdk/typescript && npm test` | PASS (1/1, `395.27ms`) | Full TypeScript SDK workflow against live `nerowire server` (`960.64ms` runner total) |
| **Empirical CLI Smoke Probes** | `./target/debug/nerowire` across 7 templates | PASS (7/7) | `01-home-network` `ping -s 1600` MTU drop (`1628 > 1500`); `03-multi-vlan` valid + healthy + `8.01ms` cross-VLAN ping; `07-firewall-segmentation` Doctor; `08-dns-dhcp-lab` `dhcp renew` → `10.70.1.100`; `15-database-outage` `nc -zv db-standby 5432` succeeded (`8.00ms`); `17-ipv6-dualstack` `curl [fd00:2::10]` HTTP 200; `19-packet-loss-analysis` 10-packet ping with real `65.50–74.28ms` RTTs and zero `0.00 ms` ghost RTTs |

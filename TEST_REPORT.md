# Nero Wire — Verification & Test Report

Date: 2026-12-10
Engine Version: `0.1.0`
Host: `Linux 5.4.289-qgki` (`aarch64` Android, 8 cores)

---

## Executive Summary

All automated Rust, Web UI, TypeScript SDK, Python SDK, CLI, REST API, and MCP verification checks passed with **zero failures** and **zero Clippy warnings**. Capability-gated Linux `CAP_NET_ADMIN` kernel namespace tests explicitly reported **SKIPPED** on the non-root host rather than being falsely counted as passed.

---

## Test Suite Breakdown

| Suite | Command | Result | Details |
|---|---|---|---|
| **Formatting** | `cargo fmt --all -- --check` | PASS | 100% formatted across 11 crates |
| **Static Linting** | `cargo clippy --workspace --all-targets -- -D warnings` | PASS | 0 warnings, 0 errors |
| **`wire-core` unit tests** | `cargo test -p wire-core` | PASS (11/11) | Bandwidth/Duration/PacketLoss/MAC/CIDR, manifest v0→v1 migration, identifier & path traversal blocking, secret redaction, deterministic RNG |
| **`wire-topology` unit tests** | `cargo test -p wire-topology` | PASS (5/5) | YAML manifest parsing, duplicate IP, unreachable gateway, Policy Analyzer (shadowed/broad/contradictory), graph Dijkstra & SPOF |
| **`wire-packet` unit tests** | `cargo test -p wire-packet` | PASS (5/5) | HTTP/DNS/VLAN binary round-trip, encrypted TLS non-decryption invariant, Filter DSL compound expressions & adversarial depth limit, PCAP & PCAPNG round-trip |
| **`wire-packet` property tests** | `cargo test -p wire-packet --test proptest_suite` | PASS (3/3) | Randomized Ethernet parsing panic-freedom, randomized Filter DSL panic-freedom, randomized PCAP round-trip |
| **`wire-simulator` unit tests** | `cargo test -p wire-simulator` | PASS (3/3) | Seeded multi-hop deterministic reproducibility, firewall block rule attribution, snapshot & restore |
| **`wire-runtime` unit tests** | `cargo test -p wire-runtime` | PASS (5/5) | Capability detection, pure-Rust `NETLINK_ROUTE` encode/decode, `nw-*` resource enforcement, dead-PID orphan ledger cleanup, safe `tc`/`nftables` generation |
| **`wire-analysis` unit tests** | `cargo test -p wire-analysis` | PASS (1/1) | Min/Max/Mean/Median/StdDev/P50/P95/P99 statistics |
| **`wire-storage` unit tests** | `cargo test -p wire-storage` | PASS (1/1) | Snapshot create, diff, and restore |
| **`wire-plugins` unit tests** | `cargo test -p wire-plugins` | PASS (1/1) | Deny-by-default host FS & external network permission rejection |
| **`wire-mcp` unit tests** | `cargo test -p wire-mcp` | PASS (1/1) | All 27 tools listed with schemas; full E2E lab workflow via JSON-RPC/tool dispatcher |
| **Integration, 20 Templates, Security, Chaos, Scale & 18-Step Acceptance** | `cargo test -p wire-cli --test integration_suite` | PASS (6 executed + 1 capability-gated SKIPPED) | All 20 bundled templates validated & simulated; full 18-step acceptance lab verified via Simulator + CLI + MCP; path traversal/shell-isolation/redaction/scope-denial verified; chaos recovery verified; 1,000-node / 10,000-link topology validated & initialized |
| **Linux NetNS Kernel Test** | `real_network_namespace_capability_probe` | **SKIPPED** (explicit) | Non-root Android sandbox blocks `CLONE_NEWNET` (`EPERM`); reported explicitly as `[SKIPPED]` |
| **Web UI Typecheck & Build** | `cd apps/web && npm run typecheck && npm run build` | PASS | Vite production bundle built (`181.60 kB` JS / `57.19 kB` gzip) and served live by `nerowire server` |
| **Python SDK Live E2E** | `python3 -m unittest discover -s sdk/python/tests -v` | PASS (1/1, 0.33s) | Full lab lifecycle, benchmark, exec, packet query, link outage, Doctor diagnosis, snapshot restore, report export against live `nerowire server` |
| **TypeScript SDK Live E2E** | `cd sdk/typescript && npm run build && npm test` | PASS (1/1, 0.56s) | Compiled via `tsc` and verified end-to-end against live `nerowire server` |
| **Live Web UI + REST API Check** | `curl` against `nerowire server --web-dir apps/web/dist --templates-dir templates` | PASS | Served Web UI (`index.html`), 20 templates, OpenAPI 3.1.0 (44 paths), launched `01-home-network` and verified HTTP 200 through NAT masquerade |

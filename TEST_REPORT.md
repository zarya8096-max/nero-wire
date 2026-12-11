# Nero Wire — Verification & Test Report

Date: 2026-12-11
Engine Version: `0.5.0`
Host: `Linux 5.4.289-qgki` (`aarch64` Android, 8 cores)

---

## Executive Summary

All automated Rust (12 crates), Web UI, TypeScript SDK, Python SDK, CLI, REST API, live Streamable HTTP + stdio MCP, Linux `.deb`/`.tar.gz` packaging, and Markdown link verification checks passed with **zero failures** and **zero Clippy warnings**. Capability-gated Linux `CAP_NET_ADMIN` kernel namespace tests explicitly reported **SKIPPED** on the non-root Android host rather than being falsely counted as passed.

---

## Test Suite Breakdown

| Suite | Command | Result | Details |
|---|---|---|---|
| **Formatting** | `cargo fmt --all -- --check` | PASS | 100% formatted across 12 crates |
| **Static Linting** | `cargo clippy --workspace --all-targets -- -D warnings` | PASS | 0 warnings, 0 errors across all binaries, libs, tests, and benches |
| **`wire-core` unit tests** | `cargo test -p wire-core` | PASS (11/11) | Bandwidth/Duration/PacketLoss/MAC/CIDR, manifest v0→v1 migration, identifier & path traversal blocking, secret redaction, deterministic RNG |
| **`wire-topology` unit tests** | `cargo test -p wire-topology` | PASS (5/5) | YAML manifest parsing, duplicate IP, unreachable gateway, inverted port ranges & duplicate firewall rule IDs, Policy Analyzer, graph Dijkstra & SPOF |
| **`wire-packet` unit tests** | `cargo test -p wire-packet` | PASS (5/5) | HTTP/DNS/VLAN binary round-trip, encrypted TLS non-decryption invariant, Filter DSL compound expressions & adversarial depth limit, PCAP & PCAPNG round-trip, capture counter restoration |
| **`wire-packet` property tests** | `cargo test -p wire-packet --test proptest_suite` | PASS (3/3) | Randomized Ethernet parsing panic-freedom, randomized Filter DSL panic-freedom, randomized PCAP round-trip |
| **`wire-simulator` unit tests** | `cargo test -p wire-simulator` | PASS (3/3) | Seeded multi-hop deterministic reproducibility, RFC 6724 egress source IP selection, scheduled link events, firewall block rule attribution, snapshot & restore |
| **`wire-runtime` unit tests** | `cargo test -p wire-runtime` | PASS (5/5) | Capability detection, pure-Rust `NETLINK_ROUTE` encode/decode, `nw-*` resource enforcement, dead-PID orphan ledger cleanup, safe `tc`/`nftables` generation |
| **`wire-nethelper` unit tests** | `cargo test -p wire-nethelper` | PASS (1/1) | Scoped `nw-*` prefix enforcement, path-traversal/shell-metacharacter rejection, Unix socket protocol handling, `--check` & `--dry-run` verified |
| **`wire-analysis` unit tests** | `cargo test -p wire-analysis` | PASS (1/1) | Min/Max/Mean/Median/StdDev/P50/P95/P99 statistics; disabled-interface Network Doctor detection |
| **`wire-storage` unit tests** | `cargo test -p wire-storage` | PASS (1/1) | Snapshot create, diff, and restore |
| **`wire-plugins` unit tests** | `cargo test -p wire-plugins` | PASS (1/1) | Deny-by-default host FS & external network permission rejection |
| **`wire-mcp` unit tests** | `cargo test -p wire-mcp` | PASS (2/2) | All 44 annotated tools, MCP `2025-03-26` negotiation, atomic `batch_operations` rollback, `resources/list`/`read`, `prompts/list`/`get`, URL normalization & client config generation for all 6 MCP clients |
| **Integration, 20 Templates, Regressions, Live MCP Bridge/Doctor, Realistic Tools/Streams/PCAP Import/Plugins, Security, Chaos, Scale & 18-Step Acceptance** | `cargo test -p wire-cli --test integration_suite` | PASS (9 executed + 1 capability-gated SKIPPED) | All 20 templates validated & simulated; multi-homed source IP, inverted port range & VLAN isolation regressions; authenticated Streamable HTTP `/mcp` + `McpBridge` + `probe_mcp_endpoint` + live WS sync; paired DNS tx, full TCP SYN/SYN-ACK/FIN streams, `mtr`/`iperf3`/`nc`/`tcpdump`/`ip link`, PCAP import, MTU & TLS SNI plugins; 1,000-node / 10,000-link topology validated & initialized in 364ms (debug) |
| **Live `nerowire mcp doctor` + `connect` + Auto-Attach E2E** | `nerowire server` + `mcp doctor` + `mcp connect` + zero-flag `mcp serve` | PASS | Verified `~/.nerowire/server.json` discovery, `2025-03-26` handshake (15ms), `Mcp-Session-Id`, HTTP `202` notification ack, 44 tools, live stdio bridge lab creation visible in REST API, zero-flag auto-attach, and clean `DELETE /mcp` teardown |
| **Linux NetNS Kernel Test** | `real_network_namespace_capability_probe` | **SKIPPED** (explicit) | Non-root Android sandbox blocks `CLONE_NEWNET` (`EPERM`); reported explicitly as `[SKIPPED]` |
| **Live Streamable HTTP `/mcp` Integration** | `curl POST /mcp` against `nerowire server` | PASS | Verified 40 tools, 5 prompts, live `launch_template` reflected immediately in REST API `/api/v1/labs/{id}`, and `resources/read` (`nerowire://labs/{id}/topology.yaml`) |
| **Multi-Lingual Web UI Typecheck & Build (v0.5.0)** | `cd apps/web && npm run typecheck && npm run build` | PASS | 9-language i18n (`EN`, `FA` RTL, `AR` RTL, `TR`, `DE`, `FR`, `ES`, `RU`, `ZH`) + RTL layout & LTR technical isolation built (`303.78 kB` JS / `94.25 kB` gzip, `13.66 kB` CSS) with zero TypeScript errors |
| **Linux Server `.tar.gz` & Debian `.deb` Packaging** | `./packaging/linux/build-linux-tarball.sh` & `build-deb.sh` | PASS | Validated `dpkg-deb --info`, `dpkg-deb --contents`, world-readable `0644`/`0755` permissions, `systemd` units, `postinst`/`prerm`, SHA256 checksums, and `bash -n` on all scripts |
| **Python SDK Live E2E** | `PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v` | PASS (1/1, 0.269s) | Full lab lifecycle, benchmark, exec, packet query, link outage, Doctor diagnosis, snapshot restore, report export against live `nerowire server` |
| **TypeScript SDK Live E2E** | `cd sdk/typescript && npm test` | PASS (1/1, 0.373s) | Verified end-to-end against live `nerowire server` |
| **Markdown Documentation Links** | Internal link checker across 23 `.md` files | PASS | 0 broken internal links |

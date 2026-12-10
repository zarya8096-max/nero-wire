# Changelog

All notable changes to **Nero Wire** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

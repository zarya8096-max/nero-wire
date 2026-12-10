# Nero Wire — Platform Capability Matrix

Run `nerowire capabilities` or `GET /api/v1/capabilities` to inspect the live probe results on your host.

| Capability | Linux (Standard User) | Linux (with `wire-nethelper` / `CAP_NET_ADMIN`) | Windows (Native / WSL2) | macOS (Native / Linux VM) | Android (Non-Root / Termux) |
|---|---|---|---|---|---|
| **Simulation Mode (DES)** | Full Native | Full Native | Full Native | Full Native | Full Native |
| **Topology Validation & Policy Analyzer** | Full Native | Full Native | Full Native | Full Native | Full Native |
| **Packet Inspector (Filter DSL, PCAP/PCAPNG)** | Full Native | Full Native | Full Native | Full Native | Full Native |
| **Network Doctor (LLM-Free Diagnostics)** | Full Native | Full Native | Full Native | Full Native | Full Native |
| **Benchmarking & Chaos Runner** | Full Native | Full Native | Full Native | Full Native | Full Native |
| **CLI (`nerowire`), REST API, WebSocket/SSE** | Full Native | Full Native | Full Native | Full Native | Full Native |
| **MCP Server (`wire-mcp`) & SDKs (Py/TS)** | Full Native | Full Native | Full Native | Full Native | Full Native |
| **Web UI (`apps/web`)** | Full Native | Full Native | Full Native | Full Native | Full Native |
| **Desktop App (`apps/desktop`, Tauri v2)** | Supported (AppImage/Deb) | Supported | Supported (NSIS) | Supported (DMG) | Not applicable (use Web UI) |
| **Real Network Mode (`netns`, `veth`, bridges)** | Unavailable (needs `wire-nethelper`) | Supported | Optional via WSL2 Linux backend | Optional via Linux VM backend | Unavailable (`CLONE_NEWNET` EPERM) |
| **Traffic Control (`tc netem`) & `nftables`** | Unavailable | Supported | Optional via WSL2 | Optional via Linux VM | Unavailable |
| **cgroups v2 Resource Quotas** | Read-only | Supported | Via WSL2 | Via Linux VM | Unavailable |

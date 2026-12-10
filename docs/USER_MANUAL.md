# Nero Wire — User Manual, Plugin Guide & Troubleshooting

## 1. The 20 Ready-to-Run Lab Templates

All 20 templates live under `templates/` and can be launched via the Web UI template dropdown, `POST /api/v1/templates/{name}/launch`, or `nerowire up templates/<file>.yaml`:

1. `01-home-network.yaml` — Residential LAN + NAT home router + broadband ISP
2. `02-enterprise-network.yaml` — Corporate LAN + perimeter firewall + DMZ web + internal DB
3. `03-multi-vlan.yaml` — 802.1Q VLAN 10 / VLAN 20 access ports + L3 switch routing
4. `04-datacenter-leaf-spine.yaml` — Two-tier Clos leaf-spine ECMP datacenter fabric
5. `05-multi-region-wan.yaml` — US-East, EU-Central, AP-Tokyo intercontinental WAN
6. `06-load-balancer.yaml` — Round-robin HTTP Load Balancer across 3 backends
7. `07-firewall-segmentation.yaml` — Stateful firewall permitting HTTP/ICMP while blocking port 5432
8. `08-dns-dhcp-lab.yaml` — Authoritative DNS + DHCP lease server + web portal
9. `09-wireguard-vpn.yaml` — WireGuard tunnel overhead & 1420-byte MTU testbed
10. `10-proxy-comparison.yaml` — Proxy gateway lab for SOCKS5/HTTP/Shadowsocks/Xray evaluation
11. `11-unstable-mobile.yaml` — High-jitter, packet-loss, scheduled degradation mobile radio link
12. `12-satellite-network.yaml` — Asymmetric 600ms RTT GEO satellite backhaul
13. `13-route-failover.yaml` — Primary (metric 10) vs Backup (metric 50) automatic route failover
14. `14-network-congestion.yaml` — 5 Mbps narrow bottleneck with 32-packet FIFO queue
15. `15-database-outage.yaml` — App tier with primary & standby PostgreSQL servers
16. `16-microservices-mesh.yaml` — API gateway fronting auth, orders, and payments containers
17. `17-ipv6-dualstack.yaml` — Native IPv6 (`fd00:1::/64` <-> `fd00:2::/64`) routing & HTTP
18. `18-dynamic-routing-ecmp.yaml` — Diamond dual-core equal-cost multipath transit
19. `19-packet-loss-analysis.yaml` — Localized 8% packet-loss + 2% corruption link diagnostic lab
20. `20-network-partition-recovery.yaml` — Inter-zone partition & chaos recovery drill

## 2. Plugin Development Guide

Plugins declare a `plugin.json` manifest validated against `schemas/plugin-manifest-v1.json`:

```json
{
  "id": "acme.custom-audit",
  "name": "Custom Topology Auditor",
  "version": "0.1.0",
  "min_engine_version": "0.1.0",
  "license": "MIT",
  "description": "Flags links exceeding 200ms latency",
  "runtime": "wasm_sandbox",
  "wasm_entrypoint": "audit.wasm",
  "capabilities": ["network_diagnostic"],
  "permissions": ["read_topology", "emit_diagnostics"],
  "limits": {
    "max_memory_mb": 32,
    "max_execution_ms": 100,
    "max_wasm_fuel": 5000000
  }
}
```

Security rules enforced by `wire-plugins`:
- `host_filesystem_read` and `external_network_access` are **denied by default**.
- Memory limits are capped at `1..=512 MiB`.
- Semantic version compatibility is verified against `wire_core::ENGINE_VERSION`.

## 3. Troubleshooting Guide

- **"Real Network Mode unavailable ... CAP_NET_ADMIN not present"**: Expected on unprivileged Linux users, Android, macOS, and Windows. Use `mode: simulation` for zero-privilege operation, or run on a Linux host with `wire-nethelper` / `CAP_NET_ADMIN`.
- **"refusing to bind REST API to a non-loopback address without an explicit auth_token"**: Pass `--token <strong-secret>` (or `NEROWIRE_API_TOKEN`) whenever binding outside `127.0.0.1`.
- **"sim-console: command '...' is not available in Simulation Mode"**: Host shell execution is deliberately blocked for security. Run `help` in the node terminal to view built-in simulated network commands.
- **Validation error `SUBNET_MISMATCH`**: Directly connected Layer 3 interfaces (when neither side is a Switch) must belong to the same IPv4/IPv6 CIDR subnet.

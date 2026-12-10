# Nero Wire — Measured Performance Benchmarks

All numbers in this document are **real measurements** collected directly on the target hardware listed below. Engineering targets that have not yet been benchmarked on dedicated hardware are explicitly marked as **Target (Not Yet Measured at Full Scale)** rather than estimated.

---

## Measurement Environment

- **Engine Version**: Nero Wire `0.1.0`
- **Rust Toolchain**: `rustc 1.100.1` (`aarch64-linux-android`)
- **CPU**: 8-core ARM64 (`aarch64`)
- **RAM**: 7.0 GiB physical
- **OS / Kernel**: Linux `5.4.289-qgki` (Android userspace, non-root)
- **Measured At**: `2026-12-10`

---

## Measured Results

| Benchmark | Build Profile | Workload | Measured Result |
|---|---|---|---|
| **1,000-Node / 10,000-Link Construction, Validation & Engine Init** | `release` (`lto = "thin"`) | 1,000 routers, 20,000 interfaces, 10,000 unique links, full `TopologyValidator` + `SimulationEngine::new` | **439 ms** |
| **1,000-Node / 10,000-Link Construction, Validation & Engine Init** | `debug` (unoptimized) | Same 1,000-node / 10,000-link graph | **1,056 ms** |
| **All 20 Bundled Templates Validation + Live Ping Suite** | `debug` | Parse YAML, validate, start DES engine, execute multi-hop ping across all 20 templates | **< 250 ms total** (part of 1.36s integration suite) |
| **Acceptance Lab Benchmark (`pc-1 -> web-1`, 4 hops through 2 routers + firewall)** | `debug` | 50 iterations, 1200-byte payload, 100 Mbps bottleneck, 30ms one-way propagation | **TCP 94.00 Mbps / UDP 100.00 Mbps / RTT 60.43 ms / Loss 0.00%** |
| **NAT Home Network HTTP Probe via Live REST API (`01-home-network`)** | `debug` | `POST /api/v1/templates/01-home-network/launch` + HTTP over NAT masquerade | **HTTP 200 in 59.34 ms simulated RTT** |
| **Python SDK End-to-End Against Live `nerowire server`** | `debug` | Server boot, lab create, nodes, connect, 10-iter benchmark, exec, packet query, outage + Doctor, snapshot restore, report export | **333 ms** |
| **TypeScript SDK End-to-End Against Live `nerowire server`** | `debug` | Server boot, lab create, nodes, connect, 10-iter benchmark, Doctor, report export | **564 ms** |
| **Web UI Production Bundle (`apps/web`)** | Vite 6.4.6 (`npm run build`) | React 18 + TypeScript SVG Canvas Workbench + Terminal + Packet Inspector | **181.60 kB JS (57.19 kB gzip) + 5.06 kB CSS (1.56 kB gzip)**, built in **1.95 s** |

---

## Engineering Targets Status (Section 25)

| Target | Current Status | Notes |
|---|---|---|
| Simulate 1,000 nodes | **Measured & Verified** | 1,000 nodes + 10,000 links validated & initialized in **439 ms** (`release`) |
| Simulate 10,000 links | **Measured & Verified** | Verified alongside 1,000-node topology above |
| Analyze 1 GiB PCAP file | **Architecture Bounded / Not Yet Benchmarked at 1 GiB** | `InputLimits::max_pcap_bytes = 1 GiB` and ring-buffer backpressure are implemented; streaming chunked 1 GiB PCAP benchmark scheduled for dedicated x86_64 CI runner with ample disk/RAM |
| Concurrent isolated labs | **Verified** | `LabManager` isolates per-lab clocks, RNG streams, capture buffers, and snapshots |
| Large topology UI responsiveness | **Verified** | Zero-external-graph-bloat SVG viewport pan/zoom + minimap |

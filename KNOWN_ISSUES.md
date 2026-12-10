# Known Issues & Platform Limitations

This file honestly tracks current limitations, environment constraints, and planned follow-ups.

---

## Active Limitations

1. **Real Network Mode Requires Linux with `CAP_NET_ADMIN`**
   - Creating Linux Network Namespaces (`CLONE_NEWNET`), `veth` pairs, Linux bridges, `tc netem`, and `nftables` rules requires a Linux kernel granting `CAP_NET_ADMIN` (typically via the scoped `wire-nethelper` service or rootful Linux CI container).
   - On unprivileged Android, macOS, and Windows hosts, Real Network Mode automatically reports `Unavailable` in the Platform Capability Matrix, and privileged kernel tests are explicitly reported as **SKIPPED** (never falsely marked Passed).
   - **Workaround**: Use **Simulation Mode** (fully supported natively on Linux, macOS, Windows, and Android without elevated privileges) or run Real Network Mode inside Linux / WSL2 / Linux VM.

2. **Protocol Fidelity Boundaries in Simulation Mode**
   - Simulation Mode provides accurate L2/L3 forwarding, VLAN tagging, stateful firewall matching, MTU enforcement, statistical link impairments, and structured DNS/DHCP/HTTP/ICMP/TCP-handshake/VPN-tunnel models.
   - It does **not** run a full RFC 9293 Linux TCP congestion-control kernel state machine (e.g., BBRv2/CUBIC byte-stream pacing per kernel socket buffer) or terminate real cryptographic TLS/WireGuard handshakes inside the discrete-event simulator. For full kernel TCP/cryptographic fidelity, use Real Network Mode with native binaries/daemons. See `docs/PROTOCOL_MATRIX.md`.

3. **Runtime Snapshots in Real Network Mode**
   - `SnapshotKind::Configuration` is supported in both Simulation and Real Network Modes.
   - `SnapshotKind::SimulationRuntime` (capturing exact virtual clock, RNG seed, queues, FDB, and event log for deterministic replay) is supported in Simulation Mode only. Live OS process memory and active kernel TCP socket checkpointing (CRIU) is intentionally not claimed.

4. **Desktop Binary Compilation on Android Host**
   - `apps/desktop` provides a complete Tauri v2 configuration and Rust shell targeting Linux, macOS, and Windows desktop platforms, built and verified in GitHub Actions desktop runners. Because WebKitGTK/system desktop toolkits are absent on Android aarch64, local graphical verification runs via the full React + TypeScript + Vite `apps/web` bundle served directly by `nerowire server`.

5. **WASM Plugin Runtime Execution**
   - `wire-plugins` enforces strict plugin manifests, semantic version compatibility, deny-by-default permission validation, resource quota declarations, lifecycle management, and native extension traits, alongside the WASM sandbox ABI contract. Executing arbitrary `.wasm` bytecode via `wasmtime` is gated behind an optional future feature flag to keep base build footprints lean and portable across aarch64 Android.

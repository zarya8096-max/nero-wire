# Architectural Decision Records (ADRs)

This file tracks key engineering decisions made during the design and implementation of **Nero Wire**.

---

## ADR-001: Consolidated Crate Architecture

- **Status**: Accepted
- **Date**: 2026-12-10
- **Context**: An initial draft proposed 25 micro-crates (`wire-router`, `wire-switch`, `wire-firewall`, `wire-dns`, `wire-dhcp`, `wire-chaos`, `wire-metrics`, etc.). Over-fragmenting tightly coupled simulation components causes circular dependency workarounds, excessive boilerplate trait objects, slow incremental builds, and risks empty placeholder crates.
- **Decision**: Consolidate into 11 cohesive, strictly acyclic crates where every crate contains substantial, tested domain logic:
  - `wire-core`, `wire-topology`, `wire-packet`, `wire-simulator` (housing modular `router`, `switch`, `firewall`, `services/{dns,dhcp,http,vpn}`, `console` submodules), `wire-runtime` (housing `namespace`, `netlink`, `helper`, `vpn_proxy`, `capabilities`), `wire-analysis` (housing `doctor`, `benchmark`, `chaos`, `metrics`, `report`), `wire-storage`, `wire-plugins`, `wire-api`, `wire-mcp`, `wire-cli`.
- **Consequences**: Clean unidirectional dependency DAG, faster workspace compilation, zero empty crates, while preserving clean internal module boundaries that can be extracted into separate crates later without breaking public APIs.

---

## ADR-002: Pure-Rust Netlink Encoding & Scoped Privileged Helper

- **Status**: Accepted
- **Date**: 2026-12-10
- **Context**: Real Network Mode on Linux requires `CAP_NET_ADMIN` for creating network namespaces, `veth` pairs, bridges, routing entries, `tc netem`, and `nftables` rules. Running the GUI, REST API, or MCP Server as `root` violates least-privilege security. Shelling out via interpolated shell strings risks command injection.
- **Decision**:
  1. Never run `wire-api`, `wire-mcp`, or the GUI as `root`.
  2. Encode `NETLINK_ROUTE` binary messages directly in Rust inside `wire-runtime::netlink` for interface/address/route operations.
  3. Define a narrow, typed JSON-over-Unix-socket helper protocol (`wire-nethelper`) that only accepts validated `nw-<labid>-*` identifiers and records every allocated OS object in a crash-recovery ledger so cleanup never touches non-Nero-Wire host networking.
- **Consequences**: Strong privilege separation, zero shell-injection surface, testable message serialization on non-Linux hosts, and safe crash recovery.

---

## ADR-003: Deterministic Simulation Using Microsecond Virtual Clock & `ChaCha8Rng`

- **Status**: Accepted
- **Date**: 2026-12-10
- **Context**: Network debugging, regression testing, and chaos replay require identical outcomes when given the same topology and random seed across CPU architectures (`x86_64`, `aarch64`) and operating systems.
- **Decision**: Represent simulation time as an integer `u64` in microseconds (`SimTime`), break priority-queue ties strictly by a monotonic `u64` event sequence ID, and drive all stochastic link models (jitter, loss, corruption, reordering, duplication) exclusively from a seeded `ChaCha8Rng`.
- **Consequences**: Bit-for-bit reproducible simulation runs across platforms, fast-forward/slow-motion execution, step-by-step debugging, and serializable simulation runtime snapshots.

---

## ADR-004: Zero-Dependency Python SDK & Pure-Fetch TypeScript SDK

- **Status**: Accepted
- **Date**: 2026-12-10
- **Context**: Users and CI pipelines should be able to adopt the Python and TypeScript SDKs immediately without fragile C-extension or transitive dependency trees.
- **Decision**: Implement `sdk/python` using Python standard library (`urllib.request`, `json`, `dataclasses`) and `sdk/typescript` using standard `fetch` (Node 18+ / modern browsers) targeting the versioned `/api/v1` REST API.
- **Consequences**: Instant installation, high reliability across OSes, trivial CI testing against a live local `nerowire server` instance.

---

## ADR-005: Dual Snapshot Classification (Configuration vs. Runtime)

- **Status**: Accepted
- **Date**: 2026-12-10
- **Context**: In Simulation Mode, full engine state (virtual clock, RNG seed/state, link conditions, firewall counters, learned MACs, event log) can be accurately snapshotted and replayed. In Real Network Mode, checkpointing arbitrary live kernel sockets and process memory is outside portable userspace scope (CRIU is kernel- and workload-fragile).
- **Decision**: Explicitly distinguish `SnapshotKind::Configuration` (topology, link parameters, routes, policies — valid in both modes) from `SnapshotKind::SimulationRuntime` (adds virtual clock, seed, event cursor, metrics, and runtime tables — valid in Simulation Mode). Never claim live OS process-memory snapshotting.
- **Consequences**: Honest engineering semantics and reliable snapshot restore/diff behavior.

---

## ADR-006: Safe Recursive-Descent Packet Filter DSL

- **Status**: Accepted
- **Date**: 2026-12-10
- **Context**: Packet Inspector needs expressive Wireshark-like filtering (`ip.src == 10.0.0.2 && tcp.port == 443`, `protocol == DNS`, `packet.size > 1024`) while handling untrusted input from REST/MCP clients safely.
- **Decision**: Build a dedicated lexer and recursive-descent parser in `wire-packet::filter` with strict token-count and AST-depth caps, zero `eval` or regex backtracking DoS, and typed field comparisons.
- **Consequences**: Fast, safe, zero-dependency filtering shared consistently by CLI, REST API, Web UI, and MCP Server.

---

## ADR-007: Native Web UI Served by `wire-api` + Tauri v2 Desktop Shell

- **Status**: Accepted
- **Date**: 2026-12-10
- **Context**: Users need both a zero-friction browser-accessible engineering UI (`nerowire server`) and a native desktop application (`apps/desktop`) across Linux, macOS, and Windows.
- **Decision**: Build a single React + TypeScript + Vite frontend in `apps/web` communicating strictly via `wire-api` REST + WebSocket, embedded/served directly by `nerowire server` and packaged via Tauri v2 in `apps/desktop`. Avoid synthetic mock state; display real backend state or explicit idle placeholders.
- **Consequences**: Single UI codebase with real-time parity across browser and desktop workflows.

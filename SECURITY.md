# Security Policy & Threat Model — Nero Wire

Security and isolation are first-class architectural invariants of **Nero Wire**.

---

## 1. Security Invariants

| Control | Enforcement Mechanism |
|---|---|
| **Least Privilege** | GUI, REST API (`wire-api`), CLI (`wire-cli`), and MCP Server (`wire-mcp`) never run as `root`. Only the narrowly scoped Linux helper (`wire-nethelper`) holds `CAP_NET_ADMIN` when Real Network Mode is explicitly invoked. |
| **Deny-by-Default Network Isolation** | All labs start completely isolated from host networking and the public internet (`allow_external_internet: false`). External egress requires explicit opt-in and audit logging. |
| **Host Filesystem Isolation** | Lab nodes never mount the host root filesystem or `/var/run/docker.sock`. Storage operations enforce strict canonical path containment (`validate_safe_relative_path`). |
| **Command Injection Prevention** | Linux network mutations encode binary `NETLINK_ROUTE` messages directly or pass strictly typed, validated structs over a local Unix socket to `wire-nethelper` — never interpolated shell commands. |
| **Secret Redaction** | Private keys, WireGuard/OpenVPN keys, tokens, and passwords are scrubbed automatically by `SecretRedactor` from logs, reports, snapshots, API errors, and MCP tool responses. |
| **Loopback-Only Default API** | `wire-api` binds to `127.0.0.1` by default. Non-loopback binding requires explicit bearer token authentication and rate limiting. |
| **Input & Memory Bounds** | YAML/JSON manifests (16 MiB default), Packet Filter DSL (256 tokens / 32 AST depth), PCAP captures (bounded ring buffers + explicit byte quotas), and lab object counts are strictly bounded. |
| **Crash-Safe Scoped Cleanup** | Every host resource created in Real Network Mode is prefixed with `nw-<lab8>-` and recorded in a crash-recovery ledger. Cleanup strictly rejects deleting any resource outside the `nw-` namespace. |
| **Untrusted Data Framing for MCP** | Logs, packet payloads, HTTP bodies, and node console outputs returned to AI agents via MCP are tagged as untrusted data and cannot escalate permission scopes or execute host commands. |

---

## 2. Threat Model

### Threat 1: AI Agent Prompt Injection via Packet Payloads or Node Logs
- **Attack Vector**: Malicious payload inside captured traffic or simulated web response contains instructions attempting to direct an MCP-connected AI agent to execute host commands or exfiltrate secrets.
- **Mitigation**:
  - `wire-mcp` provides **zero** host shell execution tools; `run_node_command` executes exclusively inside the isolated lab simulation console or isolated lab namespace.
  - Permission scopes (`read`, `simulate`, `mutate`, `capture`, `admin`) gate destructive operations.
  - All tool outputs pass through `SecretRedactor` and are structured JSON with explicit `untrusted_data` provenance metadata.
  - Audit logs record every MCP invocation with timestamp, tool name, scope, and caller identity.

### Threat 2: Privilege Escalation via Real Network Mode
- **Attack Vector**: Compromised frontend or REST API client attempts to alter host routing tables, host firewall (`nftables`), or delete host network interfaces (`eth0`, `wlan0`).
- **Mitigation**:
  - `wire-nethelper` validates every interface, namespace, bridge, and nftables table name against regex `^nw-[a-z0-9]{8}-[a-z0-9_-]{1,24}$`.
  - Helper rejects any operation referencing non-`nw-` resources.
  - Local Unix socket enforces `0660` permissions and `SO_PEERCRED` peer UID verification on Linux.

### Threat 3: Denial of Service via Malformed Topologies, PCAPs, or Filter Expressions
- **Attack Vector**: Oversized YAML bombs, deeply nested packet filter expressions, corrupted PCAP headers claiming multi-gigabyte packet lengths, or unbounded packet capture queues exhausting host RAM.
- **Mitigation**:
  - `InputLimits` enforces manifest byte size, node/link count caps, per-packet byte cap (`65535` bytes), PCAP frame count cap, filter AST depth (`<= 32`), and bounded ring-buffer capture storage with backpressure drop counters.

### Threat 4: Path Traversal in Snapshots, Captures, and Reports
- **Attack Vector**: API or CLI user supplies lab ID or snapshot name like `../../etc/passwd` or `../secret`.
- **Mitigation**:
  - All IDs pass `validate_safe_identifier` (strict `[a-zA-Z0-9_-]{1,64}`).
  - All file I/O resolves through `validate_safe_relative_path`, rejecting `..`, absolute escapes, and null bytes.

### Threat 5: Secret Leakage in Shared Topologies or Exports
- **Attack Vector**: User accidentally embeds a private key or bearer token in a YAML manifest or VPN configuration and exports a report or pushes to Git.
- **Mitigation**:
  - Manifest validator warns/flags inline secrets (`SecretRedactor::contains_secret`).
  - All exported Markdown/JSON/HTML reports, snapshots, logs, and MCP responses run through `SecretRedactor::redact`.

### Threat 6: Untrusted Plugin Escape
- **Attack Vector**: Third-party plugin attempts to read host files, open outbound network sockets, or consume infinite CPU/RAM.
- **Mitigation**:
  - Plugins declare explicit capabilities in `plugin.json` (`permissions: []` deny-by-default).
  - Plugin manifest validation rejects undeclared host/network access and enforces memory/fuel/timeout resource quotas.

---

## 3. Supported Versions & Vulnerability Reporting

- **Supported**: `0.1.x` (current active development line).
- **Reporting**: Please open a private GitHub Security Advisory on the repository or contact the maintainers directly. Do **not** publish exploit details publicly before a fix is available.
- **Third-Party Credentials**: Never commit tokens, API keys, or private keys to topology files, git history, or issue reports.

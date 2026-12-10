# Nero Wire — CLI Reference

Global flags accepted by every command:
- `--json`: Machine-readable JSON output for automation & CI/CD
- `--session <NAME>`: Isolate concurrent CLI lab sessions (default: `default`, env: `NEROWIRE_SESSION`)
- `--state-dir <DIR>`: Directory for session state, snapshots, and audit logs (default: `.nerowire`)
- `--log-level <LEVEL>`: `error | warn | info | debug | trace`

## Commands

| Command | Description |
|---|---|
| `nerowire init [FILE] --name <NAME>` | Generate a valid starter `version: "1"` topology YAML |
| `nerowire validate <FILE>` | Validate topology schema, IPs, subnets, routes, MTUs, and firewall policies |
| `nerowire up <FILE>` | Start a lab session from YAML or JSON |
| `nerowire down` | Stop and clean up the active session |
| `nerowire status` | Display clock, running state, packet counters, and capture count |
| `nerowire topology show [--format summary\|yaml\|json]` | Display active topology |
| `nerowire nodes list` / `nerowire links list` | List nodes or links |
| `nerowire node inspect <NODE>` | Inspect interfaces, routes, firewall rules, and services |
| `nerowire node exec <NODE> -- <CMD...>` | Run a command inside an isolated node console |
| `nerowire link set <LINK> [--bandwidth ...] [--latency ...] [--jitter ...] [--loss ...] [--mtu ...] [--up true\|false]` | Live-edit link conditions |
| `nerowire capture start [--node N]`, `stop`, `query [--filter EXPR]`, `export --format pcap\|pcapng\|csv\|json -o FILE` | Manage packet capture and exports |
| `nerowire benchmark run [--source A] [--target B] [--iterations N]` | Run statistical network benchmark |
| `nerowire chaos run <SCENARIO.yaml>` | Execute Chaos Engineering scenario with assertions |
| `nerowire doctor [--source A --target B --protocol icmp --port 80]` | Run deterministic Network Doctor |
| `nerowire snapshot create\|list\|restore\|diff` | Manage Configuration & Simulation Runtime snapshots |
| `nerowire report export [--format markdown\|json\|html] [-o FILE]` | Export redacted lab report |
| `nerowire server [--bind 127.0.0.1:7878] [--token SECRET] [--web-dir DIR] [--templates-dir DIR]` | Launch REST/WebSocket API & Web UI server |
| `nerowire mcp serve` | Launch JSON-RPC 2.0 MCP Server on stdio |
| `nerowire capabilities` | Print host Platform Capability Matrix |
| `nerowire plugins` | List registered plugins and permissions |
| `nerowire schema --kind topology\|plugin\|openapi` | Export official JSON Schemas |
| `nerowire completions <bash\|zsh\|fish\|powershell\|elvish>` | Generate shell completion scripts |

## Standard Exit Codes

- `0`: Success
- `1`: Runtime / I/O / conflict error
- `2`: Invalid input / parse error
- `3`: Validation or chaos assertion failure
- `4`: Resource not found
- `5`: Permission denied / security policy violation
- `6`: Unsupported on current host platform
- `7`: Resource quota exceeded
- `124`: Operation timeout

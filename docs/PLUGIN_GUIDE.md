# Nero Wire — Plugin Development Guide

Nero Wire supports third-party extensions across 8 capability hooks:
- `node_type`
- `protocol_analyzer`
- `simulation_model`
- `benchmark_type`
- `network_diagnostic`
- `chaos_scenario`
- `report_exporter`
- `visualization`

## Security & Isolation Model

- **Deny-by-default permissions**: Every plugin declares explicit permissions in `plugin.json`. `host_filesystem_read` and `external_network_access` are rejected by default.
- **Resource quotas**: `max_memory_mb` (capped `1..=512`), `max_execution_ms`, and `max_wasm_fuel` are strictly validated prior to loading.
- **Semantic version checks**: `min_engine_version` is verified against `wire_core::ENGINE_VERSION`.

## Example Manifest

See [examples/plugins/mtu-guard-plugin.json](../examples/plugins/mtu-guard-plugin.json) and the official JSON Schema at [schemas/plugin-manifest-v1.json](../schemas/plugin-manifest-v1.json).

Built-in reference plugins implemented in `crates/wire-plugins/src/lib.rs`:
1. `nerowire.mtu-guard`: Audits topologies for links with MTU < 1420 bytes.
2. `nerowire.tls-sni-auditor`: Annotates captured TLS ClientHello frames with observed SNI metadata without decrypting payloads.

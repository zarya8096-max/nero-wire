# Contributing to Nero Wire

Thank you for your interest in contributing to **Nero Wire**!

## Development Workflow

1. Fork the repository and create a feature branch from `main`.
2. Ensure the Rust workspace compiles cleanly and passes formatting, lints, and tests:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
3. If modifying the Web UI or TypeScript SDK:
   ```bash
   cd apps/web && npm ci && npm run build
   cd sdk/typescript && npm ci && npm run build
   ```
4. If modifying the Python SDK:
   ```bash
   python3 -m unittest discover -s sdk/python/tests
   ```
5. Update `CHANGELOG.md`, `DECISIONS.md` (for architectural choices), and relevant `docs/` pages.

## Engineering Standards

- **No fake or placeholder implementations**: Every claimed feature must work end-to-end and be backed by automated tests.
- **No skipped or weakened tests to make CI green**: Capability-gated Linux root tests must report explicit skip reasons on non-privileged hosts.
- **Security first**: Never introduce shell interpolation, unchecked file paths, hardcoded secrets, or host-escaping operations.
- **License**: All contributions are licensed under the [MIT License](LICENSE).

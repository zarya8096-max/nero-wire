#!/usr/bin/env bash
set -euo pipefail

echo "=== 1. Rust formatting & clippy ==="
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

echo "=== 2. Rust unit, integration, security, template & scale tests ==="
cargo test --workspace -- --nocapture

echo "=== 3. Export canonical JSON schemas ==="
mkdir -p schemas
./target/debug/nerowire schema --kind topology > schemas/topology-v1.json
./target/debug/nerowire schema --kind plugin > schemas/plugin-manifest-v1.json
./target/debug/nerowire schema --kind openapi > schemas/openapi-v1.json

echo "=== 4. Web UI typecheck & production build ==="
(cd apps/web && npm run typecheck && npm run build)

echo "=== 5. TypeScript SDK build & live integration test ==="
(cd sdk/typescript && npm run build && npm test)

echo "=== 6. Python SDK live integration test ==="
python3 -m unittest discover -s sdk/python/tests -v

echo "=== ALL CHECKS PASSED ==="

# Nero Wire — Quick Start & Installation Guide

## Prerequisites

- **Rust** 1.80+ (`cargo`, `rustc`) for building the core workspace and `nerowire` binary.
- **Node.js** 20+ (`npm`) for building `apps/web` and `sdk/typescript`.
- **Python** 3.10+ for `sdk/python` (zero third-party pip dependencies required).

## Building Everything

```bash
# 1. Build & test Rust crates and `nerowire` CLI
cargo test --workspace
cargo build --release -p wire-cli

# 2. Build the Web UI (served automatically by `nerowire server`)
cd apps/web && npm install && npm run build && cd ../..

# 3. Build TypeScript SDK
cd sdk/typescript && npm install && npm run build && cd ../..

# 4. Install Python SDK locally (optional)
pip install -e sdk/python
```

## Running the 18-Step Acceptance Lab

```bash
./target/release/nerowire validate examples/acceptance-lab.yaml
./target/release/nerowire up examples/acceptance-lab.yaml
./target/release/nerowire node exec pc-1 -- dig web.nerowire.local
./target/release/nerowire node exec pc-1 -- curl http://web.nerowire.local/
./target/release/nerowire capture query --filter "protocol == HTTP"
./target/release/nerowire link set link-transit-1 --latency 120ms
./target/release/nerowire link set link-transit-1 --up false
./target/release/nerowire doctor --source pc-1 --target web-1
./target/release/nerowire link set link-transit-1 --up true --latency 10ms
./target/release/nerowire snapshot create --label recovered
./target/release/nerowire report export --format markdown
./target/release/nerowire down
```

## Container Usage

```bash
docker build -f packaging/Dockerfile -t nerowire:0.1.0 .
docker run --rm -p 127.0.0.1:7878:7878 nerowire:0.1.0 --bind 0.0.0.0:7878 --token change-me-strong-token
```

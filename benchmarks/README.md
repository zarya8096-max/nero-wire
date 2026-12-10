# Nero Wire Benchmarks

Real hardware benchmark results are published in [BENCHMARKS.md](../BENCHMARKS.md).

## Running Benchmarks Locally

```bash
# Run release-mode scale & throughput tests
cargo test --release -p wire-cli --test integration_suite scale_benchmark_1000_nodes_and_10000_links -- --nocapture

# Run live lab network benchmark via CLI
cargo run --release -p wire-cli -- up examples/acceptance-lab.yaml
cargo run --release -p wire-cli -- benchmark run --source pc-1 --target web-1 --iterations 100
cargo run --release -p wire-cli -- down
```

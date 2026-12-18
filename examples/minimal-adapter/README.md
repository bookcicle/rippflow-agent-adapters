# Minimal Example Adapter

This example demonstrates how a community developer can build, test, validate, and locally install a portable WASI 0.2 Rippflow Agent Adapter using **only** the public `rippflow-agent-adapter-sdk` and the `rippflow:agent-adapter@1.0.0` WIT contract—without modifying Rippflow core.

## Build & Verify

```sh
cargo test -p rippflow-minimal-example-adapter
cargo build -p rippflow-minimal-example-adapter --target wasm32-wasip2 --release
rippflow agents validate examples/minimal-adapter
rippflow agents install --local examples/minimal-adapter --trust-community
```

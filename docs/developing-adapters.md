# Developing a Community Agent Adapter

You can author, test, validate, package, and install a custom Rippflow Agent Adapter using only this public repository and the `rippflow agents` CLI—no changes to Rippflow core are required.

## 1. Scaffold a New Adapter

```sh
rippflow agents init my-agent
cd my-agent
```

This creates:
- `adapter.toml` — Manifest declaring your `community.<name>` ID, executables, capabilities, and compatibility ranges.
- `Cargo.toml` — Crate configured with `crate-type = ["cdylib", "rlib"]` and `rippflow-agent-adapter-sdk`.
- `src/lib.rs` — Skeleton implementing `AgentAdapter` + `export_agent_adapter!`.
- `fixtures/` and `tests/` — Starter recorded-fixture test suite using `MockHost`.

## 2. Declare Minimal Capabilities in `adapter.toml`

Declare only the executables, read-only probes, non-secret config files, and HTTPS hosts your adapter actually needs. Note:
- Community adapters **cannot** use `official.*` or `rippflow.*` namespaces, official agent IDs (`agy`, `antigravity`, `codex`), or official/system binaries (`agy`, `codex`, `sh`, `bash`, `cmd`, `powershell`, etc.).
- Secret files (`auth.json`, `.env`, `*secret*`, `*token*`, `*key*`) are rejected by the host.

## 3. Build, Test, Validate & Install Locally

```sh
rippflow agents build
rippflow agents test
rippflow agents validate
rippflow agents install --local . --trust-community
rippflow agents doctor
```

## 4. Package & Sign for Distribution

```sh
rippflow agents package --out dist/
```

To verify your component independently without Rippflow Studio:

```sh
cargo run -p rippflow-adapter-conformance -- ./adapter.toml ./target/wasm32-wasip2/release/my_agent.wasm
```

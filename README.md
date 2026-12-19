# Rippflow Agent Adapters

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Open-source repository containing the versioned **WASI 0.2 / WebAssembly Component Model** adapter contracts (`rippflow:agent-adapter@1.0.0` and `@1.1.0`), public Rust SDK, standalone conformance & real-binary compatibility harness, Ed25519 trust-root/registry tooling, community example adapter, and the **two officially maintained Rippflow agent adapters**:

| Adapter ID | Agent | Publisher | Status |
| --- | --- | --- | --- |
| `official.agy` | Google Antigravity CLI (`agy`) + Desktop IDE handoff fallback | Rippflow Official | Officially Maintained |
| `official.codex` | OpenAI Codex CLI (`codex`) | Rippflow Official | Officially Maintained |

> **Scope Policy:** Rippflow officially maintains **only** Antigravity (`agy`) and Codex (`codex`). Claude Code, Gemini CLI, Ollama, and other upstream agent integrations are disabled by default in Rippflow core and may be authored, distributed, and installed as independent community adapters using the public SDK and WIT contract without modifying Rippflow core.

## Architecture

Every agent adapter is a portable **WASI 0.2 WebAssembly Component** (`.wasm`) implementing `world agent-adapter` (`wit/rippflow-agent-adapter-1.1.0.wit`, backward compatible with `1.0.0`).

- **Rippflow Core Owns:** Adapter lifecycle, Ed25519 signature & SHA-256 verification, versioned atomic storage & rollback, Wormhole transport & PQC E2EE, identity/authorization/approvals, OS sandboxing (`PreparedWorkspaceSandbox`), subprocess execution, resource limits, secret redaction, audit logging, and CLI/MCP/Studio UX.
- **Agent Adapters Own:** Vendor-specific executable & version detection, upstream compatibility probing, authentication interpretation, model catalog normalization, CLI argument construction, progress/result parsing, strict completion evidence verification, and recorded compatibility fixtures.
- **Zero Unrestricted Host Access:** Adapters receive NO direct filesystem, environment, raw socket, credential, or shell access. Every host call is typed, declared in `adapter.toml`, validated, bounded, and secret-redacted by the host.

## Repository Layout

```text
rippflow-agent-adapters/
├── adapters/
│   ├── agy/                  # Official Google Antigravity CLI adapter
│   └── codex/                # Official OpenAI Codex CLI adapter
├── sdk/                      # Public Apache-2.0 Rust SDK + MockHost testing harness
├── wit/                      # Canonical versioned WIT contracts (1.0.0 & 1.1.0)
├── conformance/              # Standalone Wasmtime conformance & real-binary probe runner
├── examples/
│   └── minimal-adapter/      # Working community adapter using only public SDK & WIT
├── registry/                 # Manifest validator, Ed25519 signing, and registry index CLI
├── docs/                     # Contract reference & community adapter development guide
├── CONTRIBUTING.md
├── SECURITY.md
└── LICENSE                   # Apache-2.0
```

## Quick Start (Build & Test Locally)

```sh
# 1. Run pure-Rust unit and recorded-fixture compatibility tests
cargo test --workspace --exclude rippflow-adapter-conformance

# 2. Build portable WASI 0.2 WASM adapter components
rustup target add wasm32-wasip2
cargo build --target wasm32-wasip2 --release --target-dir target \
  -p rippflow-adapter-agy \
  -p rippflow-adapter-codex \
  -p rippflow-minimal-example-adapter

# 3. Run the standalone Wasmtime Component Model conformance & security suite
cargo test -p rippflow-adapter-conformance --test conformance_suite
```

## Building a Community Adapter

Create a new adapter without modifying Rippflow core:

```sh
rippflow agents init my-agent
cd my-agent
rippflow agents build
rippflow agents test
rippflow agents validate
rippflow agents install --local . --trust-community
```

See [docs/developing-adapters.md](docs/developing-adapters.md) and [docs/contract.md](docs/contract.md) for the complete specification.

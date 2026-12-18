# Security Policy

## Threat Model & Sandbox Guarantees

Rippflow Agent Adapters execute as untrusted or semi-trusted **WASI 0.2 WebAssembly Components** inside a strictly sandboxed Wasmtime runtime:

- **No Direct Host Privileges:** Adapters have zero preopened host directories, zero inherited host environment variables, deny-all network sockets, and strict memory/fuel/epoch budgets.
- **Typed Capability Mediation:** Every executable lookup, read-only probe, JSON-RPC probe, config file read, indicator check, env-presence check, and HTTP GET must be declared in `adapter.toml` and is validated by the trusted host.
- **Credential Protection:**
  - Secret/credential files (`auth.json`, `.env*`, `*secret*`, `*token*`, `*key*`, `.ssh/*`, `.aws/*`) are rejected fail-closed for `read-declared-config`.
  - Environment variable values are never returned to WASM guests; only boolean presence or host-injected HTTPS `Authorization` headers are supported.
- **Publisher & Namespace Isolation:**
  - `official.*` and `rippflow.*` namespaces, official agent IDs (`agy`, `antigravity`, `codex`, `codex-cli`), and official executables (`agy`, `antigravity`, `codex`) cannot be claimed by community or local adapters.
  - Official releases require verified Ed25519 signatures and SHA-256 digests matching a signed registry index with monotonic anti-replay sequence protection.
  - Community adapters require explicit user trust opt-in and never gain additional permissions silently during updates.

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities. Report vulnerabilities privately via GitHub Security Advisories on `bookcicle/rippflow-agent-adapters` with reproduction details and affected adapter version(s).

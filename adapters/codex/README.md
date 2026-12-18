# Official OpenAI Codex CLI Adapter (`official.codex`)

Official Rippflow WASI 0.2 Agent Adapter for OpenAI Codex CLI (`codex`).

## Capabilities & Guarantees
- **Authentication**: Runs `codex login status` to distinguish ChatGPT subscription, OpenAI API key, OAuth, expired, and signed-out states. Never reads `~/.codex/auth.json` token contents.
- **Model Discovery**: Drives host-mediated `codex app-server` JSON-RPC 2.0 (`initialize` -> paginated `model/list`) to discover selectable models, reasoning effort tiers, modalities, and context windows. Falls back to OpenAI `GET /v1/models` **only** when API-key auth is active (with host-injected bearer auth so secrets never enter WASM memory), and reports `ConfiguredOnly` with an empty model catalog when only `~/.codex/config.toml` is available.
- **Non-Interactive Execution**: Runs `codex exec --json --skip-git-repo-check --sandbox read-only|workspace-write` with `DelegatedToAgentSandbox` (avoiding nested macOS Seatbelt conflicts while Rippflow's host enforces staged workspace read-only SHA-256 verification).
- **Strict Completion Evidence**: Exit code `0` without recognized NDJSON completion events (`item.completed` `agent_message` or `turn.completed`) returns `IndeterminateUnverified` (never false `VerifiedSuccess`).

## Testing
```sh
cargo test -p rippflow-adapter-codex
cargo build -p rippflow-adapter-codex --target wasm32-wasip2 --release
```

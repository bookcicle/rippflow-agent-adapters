# Official Google Antigravity CLI Adapter (`official.agy`)

Official Rippflow WASI 0.2 Agent Adapter for Google Antigravity CLI (`agy`) and Desktop IDE handoff fallback.

## Capabilities & Guarantees
- **Executable Discovery**: Detects `agy` (alias `antigravity`) on host PATH, plus Antigravity Desktop IDE (`Antigravity.app`, Linux `.desktop`, Windows `%LOCALAPPDATA%\Programs\Antigravity`) for honest `HandoffOnly` fallback when the CLI is absent.
- **Model Discovery**: Queries read-only `agy models` and infers model provider metadata without fabricating models.
- **Flag Ordering & Safety**: Always places `--output-format json --mode <plan|accept-edits> [--sandbox] [--model <m>]` ahead of `--print=<prompt>` attached via `=` so flags are never misparsed as prompt text and leading `-` prompts are safe.
- **Sandbox Integration**: Uses `DelegatedToAgentSandbox` so `agy --sandbox` avoids nested macOS Seatbelt failures while Rippflow's host still verifies staged workspace read-only SHA-256 integrity.
- **Strict Completion Evidence**: Exit code `0` without valid JSON completion evidence returns `IndeterminateUnverified` (never false `VerifiedSuccess`).

## Testing
```sh
cargo test -p rippflow-adapter-agy
cargo build -p rippflow-adapter-agy --target wasm32-wasip2 --release
```

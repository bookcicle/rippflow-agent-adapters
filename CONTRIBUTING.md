# Contributing to Rippflow Agent Adapters

Thank you for contributing to `bookcicle/rippflow-agent-adapters`!

## Scope

- **Official Adapters (`adapters/agy`, `adapters/codex`):** Maintained by Rippflow. Bug fixes, upstream CLI compatibility updates, and sanitized regression fixtures are welcome via pull request.
- **Community Adapters:** Build and publish your own adapters independently using `rippflow-agent-adapter-sdk` and `wit/rippflow-agent-adapter-1.0.0.wit`—no core Rippflow PR is required!

## Requirements for Pull Requests

1. **Sanitized Fixtures Only:** Never commit API keys, OAuth tokens, personal account IDs, emails, private repo paths, or internal hostnames in fixtures or tests.
2. **Preserve P0 Completion Guarantees:** Exit code `0` without valid structured completion evidence must always yield `ResultDisposition::IndeterminateUnverified` (never `VerifiedSuccess`).
3. **Pass All Checks Locally:**
   ```sh
   cargo test --workspace --exclude rippflow-adapter-conformance
   cargo build --target wasm32-wasip2 --release --target-dir target \
     -p rippflow-adapter-agy -p rippflow-adapter-codex -p rippflow-minimal-example-adapter
   cargo test -p rippflow-adapter-conformance --test conformance_suite
   ```
4. **License:** All contributions are licensed under Apache-2.0.

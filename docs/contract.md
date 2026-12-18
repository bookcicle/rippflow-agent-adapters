# Adapter Contract Reference (`rippflow:agent-adapter@1.1.0`)

Canonical WIT definitions:
- [`wit/rippflow-agent-adapter-1.1.0.wit`](../wit/rippflow-agent-adapter-1.1.0.wit) (current, adds `terminal-integration` and explicit truncation telemetry in `raw-execution-output`)
- [`wit/rippflow-agent-adapter-1.0.0.wit`](../wit/rippflow-agent-adapter-1.0.0.wit) (preserved for host backward compatibility)

## Exported Adapter Operations (`interface adapter`)

| Operation | Required / Optional | Purpose |
| --- | --- | --- |
| `describe` | Required | Static adapter metadata, identity, contract version, optional capabilities, supported upstream version range. |
| `detect-installation` | Required | Probes declared CLI aliases and desktop app bundles; returns `InstallationStatus` independently of auth/compatibility. |
| `detect-version` | Optional (`version-detection`) | Detects raw and normalized SemVer upstream version and protocol version. |
| `probe-compatibility` | Optional (`compatibility-probing`) | Evaluates upstream version range and CLI flag probes, returning `verified`, `compatible-unverified`, `degraded`, `incompatible`, or `unavailable`. |
| `discover-authentication` | Optional (`authentication-discovery`) | Determines trustworthy `AuthenticationStatus` and `AuthMethodKind` without reading raw token secrets. |
| `discover-models` | Optional (`model-discovery`) | Discovers selectable models with honest provenance (`ModelDiscoveryStatus` & `ModelDiscoveryEvidence`), separating configured defaults from enumerated catalogs. |
| `discover-capabilities` | Required | Advertises task types, execution modes, session support, and workspace restrictions. |
| `prepare-execution` | Optional (`autonomous-execution`) | Constructs a typed `ExecutionPlan` (declared executable alias, argv vector, sandbox preference, structured output expectations) validated and executed by the trusted host. |
| `parse-progress` | Optional (`progress-streaming`) | Extracts normalized `ProgressEvent`s from bounded stdout/stderr chunks. |
| `parse-result` | Required (if executable) | Validates completion evidence and returns `ResultDisposition` (`verified-success`, `verified-failure`, `indeterminate-unverified`, `cancelled`, `timed-out`). |
| `discover-sessions` | Optional (`session-discovery`) | Enumerates resumable sessions when supported cleanly without scraping private DBs. |
| `prepare-resume` | Optional (`session-resume`) | Proposes a typed `ExecutionPlan` targeting an explicit validated session ID. |
| `prepare-followup` | Optional (`followup-messages`) | Proposes a typed `ExecutionPlan` delivering a follow-up prompt to an explicit session ID. |
| `cancellation-capabilities` | Required | Declares process termination / graceful signal / protocol cancel behavior. |
| `health-check` | Optional (`health-check`) | Runs aggregated diagnostics and actionable recovery steps. |

## Exported Terminal Integration Operations (`interface terminal-integration`, `@1.1.0`)

Pure, side-effect-free operations enabling Rippflow Core to integrate any official or community adapter's terminal sessions, Doctor install guidance, transcript rendering, and session deletion without vendor-specific core code:

| Operation | Purpose |
| --- | --- |
| `describe-terminal-profile` | Declares install metadata, branding accent/SVG, matched binaries, excluded subcommands, and launch/resume/chat templates. |
| `match-terminal-command(argv)` | Recognizes an interactive or non-interactive CLI invocation, returning model, session ID, and prompt preview. |
| `extract-session-id(output-chunk)` | Extracts a vendor session/thread/conversation identifier from bounded terminal output. |
| `parse-transcript(lines)` | Separates collapsible thinking/reasoning traces from final answer lines. |
| `prepare-session-delete(session-id)` | Proposes a validated `ExecutionPlan` to delete a vendor session when supported. |

## Host-Mediated Capabilities (`interface host`)

Every host import enforces manifest allowlists in `adapter.toml` (`[executables]` and `[capabilities]`):

- `host-info()`: OS, CPU architecture, host version, contract version, timestamp.
- `which-declared-executable(alias)`: Resolves only aliases declared under `[executables]`.
- `check-declared-app-bundle(app-id)`: Checks only declared desktop app identifiers.
- `run-declared-probe(req)`: Runs bounded, non-shell, read-only subprocess probes matching `capabilities.probe_commands`.
- `jsonrpc-session-{open,send,recv,close}`: Host-bounded stdio JSON-RPC probe session matching `capabilities.jsonrpc_probes` with hard timeouts, byte caps, and guaranteed child cleanup.
- `read-declared-config(config-id)`: Reads non-secret `~/` config files matching `capabilities.config_files` (secret/credential paths are denied fail-closed).
- `check-declared-file-exists(path-id)`: Boolean existence check for `capabilities.indicator_files` without reading file contents.
- `check-declared-env-present(var-name)`: Boolean presence check for `capabilities.env_presence` without exposing values.
- `http-get-declared-endpoint(req)`: Bounded read-only HTTPS GET to `capabilities.http_hosts` with SSRF filtering and optional host-injected `auth-env-var` headers.
- `emit-diagnostic(level, code, message)`: Bounded, redacted diagnostic emission.

## Error Conditions & Upstream Compatibility (P0)

- Never infer verified completion from exit code `0` alone when `requires-structured-completion-evidence` is `true`.
- Return `ResultDisposition::IndeterminateUnverified` with `side-effects-possible: true` whenever stdout is empty, truncated, malformed, or omits expected completion fields.
- Rippflow core maps `IndeterminateUnverified` to `TaskState::ExecutionOutcomeUnknown`, preventing automatic retries and blocking dependent tasks from treating work as verified.

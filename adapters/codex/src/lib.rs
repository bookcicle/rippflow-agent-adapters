//! Official Rippflow WASI 0.2 Agent Adapter for OpenAI Codex CLI (`codex`).
//!
//! Preserved guarantees:
//! - Verifies authentication via `codex login status` distinguishing ChatGPT subscription vs
//!   OpenAI API key vs OAuth vs expired vs not logged in; NEVER reads `~/.codex/auth.json` bytes.
//! - Discovers selectable runtime models via host-mediated `codex app-server` JSON-RPC 2.0
//!   `initialize` -> `initialized` -> paginated `model/list` (`nextCursor` / `next_cursor`,
//!   reasoning efforts, input modalities, context windows, local provider locality).
//! - Falls back to OpenAI `GET /v1/models` ONLY when API-key auth is active, with the trusted
//!   host injecting `Authorization: Bearer $OPENAI_API_KEY` so credentials never enter WASM.
//! - Config-only fallback (`~/.codex/config.toml`) reports `ModelDiscoveryStatus::ConfiguredOnly`
//!   with `available_models` empty — never fabricates 1 available model from config alone.
//! - Executes via `codex exec --json --skip-git-repo-check --sandbox read-only|workspace-write
//!   -c sandbox_workspace_write.network_access=true|false [--model <m>] -C <cwd> <prompt>` with
//!   `DelegatedToAgentSandbox` (avoiding nested macOS Seatbelt while host verifies workspace
//!   read-only SHA-256 integrity).
//! - Enforces P0 completion evidence: exit code 0 without recognized NDJSON completion events
//!   yields `ResultDisposition::IndeterminateUnverified` (never false `VerifiedSuccess`).

use rippflow_agent_adapter_sdk::helpers::{
    evaluate_version_compatibility, extract_semver_token, is_safe_session_id,
    normalize_explicit_model, parse_top_level_toml_string, scrub_secrets, strip_ansi_and_spinners,
    truncate_chars,
};
use rippflow_agent_adapter_sdk::{
    export_agent_adapter, AdapterError, AdapterErrorKind, AdapterMetadata, AgentAdapter,
    AuthMethodKind, AuthReport, AuthenticationStatus, CancellationPolicy, CapabilityReport,
    CompatibilityProbeContext, CompatibilityReport, CompatibilityState, ExecutionMode,
    ExecutionPlan, ExecutionRequest, ExecutionSandboxMode, FollowupRequest, HostApi,
    HttpProbeRequest, InferenceLocality, InstallationReport, InstallationStatus, IntegrationKind,
    LogLevel, ModelAvailabilityStatus, ModelDescriptor, ModelDiscoveryContext,
    ModelDiscoveryEvidence, ModelDiscoveryOutput, ModelDiscoveryStatus, ModelSelectionSupport,
    OptionalCapability, OutputFormat, ParsedExecutionResult, ProbeCommandRequest, ProgressChunk,
    ProgressEvent, RawExecutionOutput, ResultDisposition, ResumeRequest, SessionDescriptor,
    SessionDiscoveryContext, TokenUsage, VersionReport, WorkingDirPolicy, ADAPTER_CONTRACT_VERSION,
};
use serde_json::{json, Value};
use std::collections::HashSet;

pub const ADAPTER_ID: &str = "official.codex";
pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SUPPORTED_UPSTREAM_RANGE: &str = ">=0.100.0, <2.0.0";
pub const TESTED_UPSTREAM_VERSIONS: &[&str] = &["0.172.0"];

const MAX_CODEX_MODEL_PAGES: usize = 20;
const MAX_CODEX_MODELS: usize = 500;

#[derive(Default)]
pub struct CodexWasmAdapter;

impl CodexWasmAdapter {
    fn is_cli_installed(host: &dyn HostApi) -> bool {
        host.which_declared_executable("codex")
            .map(|p| p.found)
            .unwrap_or(false)
    }

    fn configured_model_hint(host: &dyn HostApi) -> Option<String> {
        let raw = host
            .read_declared_config("~/.codex/config.toml")
            .ok()
            .flatten()?;
        let val = parse_top_level_toml_string(&raw, "model")?;
        normalize_explicit_model(Some(&val))
    }

    fn probe_app_server_models(
        host: &dyn HostApi,
        auth_status: AuthenticationStatus,
    ) -> Result<(Vec<ModelDescriptor>, bool), (String, String)> {
        let session_id = host
            .jsonrpc_session_open("codex", &["app-server".to_string()], 7_000)
            .map_err(|e| (e.code, scrub_secrets(&e.message)))?;

        let result = (|| -> Result<(Vec<ModelDescriptor>, bool), (String, String)> {
            let init_req = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "clientInfo": {
                        "name": "rippflow-adapter-codex",
                        "version": ADAPTER_VERSION
                    }
                }
            });
            let init_notif = json!({
                "jsonrpc": "2.0",
                "method": "initialized",
                "params": {}
            });
            host.jsonrpc_session_send(session_id, &init_req.to_string())
                .map_err(|e| (e.code, scrub_secrets(&e.message)))?;
            host.jsonrpc_session_send(session_id, &init_notif.to_string())
                .map_err(|e| (e.code, scrub_secrets(&e.message)))?;

            wait_for_jsonrpc_id(host, session_id, 1)?;

            let mut all_models = Vec::new();
            let mut seen_ids = HashSet::new();
            let mut cursor: Option<String> = None;
            let mut truncated = false;

            for page_idx in 0..MAX_CODEX_MODEL_PAGES {
                let req_id = 2 + page_idx as i64;
                let mut params = json!({ "includeHidden": false });
                if let Some(ref c) = cursor {
                    params["cursor"] = Value::String(c.clone());
                }
                let list_req = json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "model/list",
                    "params": params
                });
                host.jsonrpc_session_send(session_id, &list_req.to_string())
                    .map_err(|e| (e.code, scrub_secrets(&e.message)))?;
                let msg = wait_for_jsonrpc_id(host, session_id, req_id)?;
                if let Some(err) = msg.get("error") {
                    let code = err.get("code").and_then(Value::as_i64).unwrap_or(0);
                    let detail = err
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("model/list returned error");
                    let failure_code = if detail.to_ascii_lowercase().contains("auth")
                        || detail.to_ascii_lowercase().contains("login")
                    {
                        "auth_required"
                    } else if code == -32601 {
                        "unsupported"
                    } else {
                        "provider_error"
                    };
                    return Err((failure_code.to_string(), scrub_secrets(detail)));
                }
                let res = msg.get("result").cloned().unwrap_or(Value::Null);
                let items = res
                    .get("data")
                    .or_else(|| res.get("models"))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for item in items {
                    if let Some(md) = parse_codex_model_item(&item, auth_status) {
                        if seen_ids.insert(md.model_id.to_ascii_lowercase()) {
                            all_models.push(md);
                        }
                    }
                    if all_models.len() >= MAX_CODEX_MODELS {
                        truncated = true;
                        break;
                    }
                }
                if truncated {
                    break;
                }
                // Tolerate both `nextCursor` and snake_case `next_cursor` / `nextPageToken`.
                let next = res
                    .get("nextCursor")
                    .or_else(|| res.get("next_cursor"))
                    .or_else(|| res.get("nextPageToken"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                if next.is_none() {
                    break;
                }
                if page_idx + 1 == MAX_CODEX_MODEL_PAGES {
                    truncated = true;
                }
                cursor = next;
            }
            Ok((all_models, truncated))
        })();

        host.jsonrpc_session_close(session_id);
        result
    }

    /// Fallback ONLY when API-key authentication is active. Host injects `OPENAI_API_KEY`.
    fn probe_openai_api_models(
        host: &dyn HostApi,
    ) -> Result<
        (Vec<ModelDescriptor>, AuthenticationStatus),
        (String, String, Option<AuthenticationStatus>),
    > {
        let req = HttpProbeRequest {
            url: "https://api.openai.com/v1/models".to_string(),
            auth_env_var: Some("OPENAI_API_KEY".to_string()),
            auth_header_name: Some("Authorization".to_string()),
            auth_header_prefix: Some("Bearer ".to_string()),
            extra_headers: vec![],
            timeout_ms: Some(5_000),
        };
        let resp = host
            .http_get_declared_endpoint(&req)
            .map_err(|e| (e.code, scrub_secrets(&e.message), None))?;
        match resp.status {
            200 => {
                let parsed: Value = serde_json::from_str(&resp.body).map_err(|_| {
                    (
                        "malformed_catalog".to_string(),
                        "OpenAI /v1/models returned invalid JSON".to_string(),
                        None,
                    )
                })?;
                let data = parsed
                    .get("data")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        (
                            "malformed_catalog".to_string(),
                            "OpenAI /v1/models response missing `data` array".to_string(),
                            None,
                        )
                    })?;
                let mut seen = HashSet::new();
                let mut out = Vec::new();
                for item in data {
                    let Some(id) = item
                        .get("id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    if !seen.insert(id.to_ascii_lowercase()) {
                        continue;
                    }
                    out.push(ModelDescriptor {
                        model_id: id.to_string(),
                        display_name: None,
                        provider: "openai".to_string(),
                        runtime_id: Some("codex-cli".to_string()),
                        status: ModelAvailabilityStatus::AvailableForNewSessions,
                        supports_streaming: Some(true),
                        locality: InferenceLocality::HostedCloud,
                        usable: Some(true),
                        selection_support: ModelSelectionSupport::Explicit,
                        evidence: ModelDiscoveryEvidence::ProviderVerified,
                        discovery_source: Some("openai_models_api".to_string()),
                        ..Default::default()
                    });
                    if out.len() >= MAX_CODEX_MODELS {
                        break;
                    }
                }
                Ok((out, AuthenticationStatus::Authenticated))
            }
            401 => Err((
                "auth_failed".to_string(),
                "OpenAI API rejected configured API key (HTTP 401)".to_string(),
                Some(AuthenticationStatus::AuthenticationFailed),
            )),
            403 => Err((
                "auth_failed".to_string(),
                "OpenAI API denied access to /v1/models (HTTP 403)".to_string(),
                Some(AuthenticationStatus::AuthenticationFailed),
            )),
            429 => Err((
                "rate_limited".to_string(),
                "OpenAI /v1/models rate limited (HTTP 429)".to_string(),
                None,
            )),
            code => Err((
                "provider_error".to_string(),
                format!("OpenAI /v1/models returned HTTP {code}"),
                None,
            )),
        }
    }
}

fn wait_for_jsonrpc_id(
    host: &dyn HostApi,
    session_id: u64,
    target_id: i64,
) -> Result<Value, (String, String)> {
    for _ in 0..64 {
        let maybe_line = host
            .jsonrpc_session_recv(session_id, 5_000)
            .map_err(|e| (e.code, scrub_secrets(&e.message)))?;
        let Some(line) = maybe_line else {
            return Err((
                "app_server_closed".to_string(),
                "`codex app-server` closed stdout before responding".to_string(),
            ));
        };
        let trimmed = strip_ansi_and_spinners(&line);
        let trimmed = trimmed.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val.get("id").and_then(Value::as_i64) == Some(target_id) {
            return Ok(val);
        }
    }
    Err((
        "protocol_overflow".to_string(),
        "Too many unmatched JSON-RPC frames before response".to_string(),
    ))
}

pub fn parse_codex_model_item(
    item: &Value,
    auth_status: AuthenticationStatus,
) -> Option<ModelDescriptor> {
    let id = item
        .get("id")
        .or_else(|| item.get("model"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let hidden = item.get("hidden").and_then(Value::as_bool).unwrap_or(false);
    let display_name = item
        .get("displayName")
        .or_else(|| item.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let provider = item
        .get("provider")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("openai")
        .to_string();
    let is_default = item
        .get("isDefault")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let input_modalities: Vec<String> = item
        .get("inputModalities")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let supports_vision = if input_modalities.is_empty() {
        None
    } else {
        Some(
            input_modalities
                .iter()
                .any(|m| m.eq_ignore_ascii_case("image") || m.eq_ignore_ascii_case("vision")),
        )
    };
    let supports_audio = if input_modalities.is_empty() {
        None
    } else {
        Some(
            input_modalities
                .iter()
                .any(|m| m.eq_ignore_ascii_case("audio")),
        )
    };
    let supported_reasoning_levels: Vec<String> = item
        .get("supportedReasoningEfforts")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|e| {
                    e.get("reasoningEffort")
                        .and_then(Value::as_str)
                        .or_else(|| e.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                })
                .collect()
        })
        .unwrap_or_default();
    let default_reasoning_level = item
        .get("defaultReasoningEffort")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let supports_reasoning = if !supported_reasoning_levels.is_empty() {
        Some(true)
    } else {
        None
    };
    let context_window = item
        .get("contextWindow")
        .or_else(|| item.get("context_window"))
        .and_then(Value::as_u64);
    let max_output_tokens = item
        .get("maxOutputTokens")
        .or_else(|| item.get("max_output_tokens"))
        .and_then(Value::as_u64);

    let (status, usable, evidence) = match auth_status {
        AuthenticationStatus::Authenticated => (
            ModelAvailabilityStatus::AvailableForNewSessions,
            Some(true),
            ModelDiscoveryEvidence::ProviderVerified,
        ),
        AuthenticationStatus::AuthenticationRequired
        | AuthenticationStatus::AuthenticationExpired
        | AuthenticationStatus::AuthenticationFailed => (
            ModelAvailabilityStatus::RequiresAuthorization,
            Some(false),
            ModelDiscoveryEvidence::RuntimeReported,
        ),
        _ => (
            ModelAvailabilityStatus::Unknown,
            None,
            ModelDiscoveryEvidence::RuntimeReported,
        ),
    };

    let locality = if id.contains(':') || provider.eq_ignore_ascii_case("ollama") {
        InferenceLocality::LocalDevice
    } else {
        InferenceLocality::HostedCloud
    };

    Some(ModelDescriptor {
        model_id: id.to_string(),
        display_name,
        provider,
        runtime_id: Some("codex-cli".to_string()),
        status,
        context_window,
        max_output_tokens,
        input_modalities,
        supports_reasoning,
        supported_reasoning_levels,
        default_reasoning_level,
        supports_vision,
        supports_audio,
        supports_streaming: Some(true),
        supports_tools: Some(true),
        locality,
        is_default,
        usable,
        selection_support: ModelSelectionSupport::Explicit,
        evidence,
        discovery_source: Some("codex_app_server_model_list".to_string()),
        hidden,
        ..Default::default()
    })
}

fn extract_codex_confirmed_model(events: &[Value]) -> Option<String> {
    for ev in events {
        for key in ["model", "resolvedModel", "model_id"] {
            if let Some(m) = ev
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(m.to_string());
            }
        }
        if let Some(m) = ev
            .pointer("/thread/model")
            .or_else(|| ev.pointer("/turn/model"))
            .or_else(|| ev.pointer("/session/model"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(m.to_string());
        }
    }
    None
}

fn extract_codex_session_id(events: &[Value]) -> Option<String> {
    for ev in events {
        if let Some(sid) = ev
            .get("thread_id")
            .or_else(|| ev.get("session_id"))
            .or_else(|| ev.pointer("/thread/id"))
            .or_else(|| ev.pointer("/session/id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(sid.to_string());
        }
    }
    None
}

fn extract_codex_final_summary(events: &[Value]) -> Option<String> {
    for ev in events.iter().rev() {
        if ev.get("type").and_then(Value::as_str) == Some("item.completed") {
            if let Some(item) = ev.get("item") {
                let is_agent_msg = item
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t == "agent_message" || t == "message");
                if is_agent_msg {
                    if let Some(text) = item
                        .get("text")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        return Some(truncate_chars(text, 400));
                    }
                    if let Some(content) = item.get("content").and_then(Value::as_array) {
                        let joined: String = content
                            .iter()
                            .filter_map(|c| c.get("text").and_then(Value::as_str))
                            .collect::<Vec<_>>()
                            .join("\n");
                        let trimmed = joined.trim();
                        if !trimmed.is_empty() {
                            return Some(truncate_chars(trimmed, 400));
                        }
                    }
                }
            }
        }
        if let Some(msg) = ev
            .get("message")
            .or_else(|| ev.get("result"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(truncate_chars(msg, 400));
        }
    }
    None
}

fn extract_codex_usage(events: &[Value], duration_ms: u64) -> TokenUsage {
    let mut usage = TokenUsage {
        duration_ms: Some(duration_ms),
        ..Default::default()
    };
    for ev in events.iter().rev() {
        if let Some(u) = ev.get("usage") {
            usage.input_tokens = u
                .get("input_tokens")
                .or_else(|| u.get("prompt_tokens"))
                .and_then(Value::as_u64);
            usage.output_tokens = u
                .get("output_tokens")
                .or_else(|| u.get("completion_tokens"))
                .and_then(Value::as_u64);
            usage.cache_read_tokens = u.get("cached_input_tokens").and_then(Value::as_u64);
            usage.total_tokens = u.get("total_tokens").and_then(Value::as_u64);
            break;
        }
    }
    usage
}

fn extract_codex_stream_error(events: &[Value]) -> Option<String> {
    for ev in events.iter().rev() {
        let ty = ev.get("type").and_then(Value::as_str).unwrap_or("");
        if ty == "error" || ty == "turn.failed" {
            let msg = ev
                .get("message")
                .or_else(|| ev.pointer("/error/message"))
                .and_then(Value::as_str)
                .unwrap_or("Codex stream reported execution failure");
            return Some(scrub_secrets(msg));
        }
    }
    None
}

fn has_recognized_codex_completion_evidence(events: &[Value]) -> bool {
    events.iter().any(|ev| {
        let ty = ev.get("type").and_then(Value::as_str).unwrap_or("");
        match ty {
            "turn.completed" => true,
            "item.completed" => ev
                .get("item")
                .and_then(|i| i.get("type"))
                .and_then(Value::as_str)
                .is_some_and(|t| t == "agent_message" || t == "message"),
            _ => ev
                .get("result")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty()),
        }
    })
}

impl AgentAdapter for CodexWasmAdapter {
    fn describe(&self) -> AdapterMetadata {
        AdapterMetadata {
            adapter_id: ADAPTER_ID.to_string(),
            agent_id: "codex".to_string(),
            agent_aliases: vec!["codex-cli".to_string()],
            display_name: "OpenAI Codex".to_string(),
            description:
                "Official Rippflow adapter for OpenAI Codex CLI (`codex app-server` + `codex exec`)."
                    .to_string(),
            provider: "openai".to_string(),
            adapter_version: ADAPTER_VERSION.to_string(),
            contract_version: ADAPTER_CONTRACT_VERSION.to_string(),
            integration_kind: IntegrationKind::CliAgent,
            inference_locality: InferenceLocality::HostedCloud,
            supported_execution_modes: vec![
                ExecutionMode::AutonomousCliDelegation,
                ExecutionMode::StructuredSubprocessProtocol,
                ExecutionMode::Interactive,
                ExecutionMode::HandoffOnly,
            ],
            optional_capabilities: vec![
                OptionalCapability::VersionDetection,
                OptionalCapability::CompatibilityProbing,
                OptionalCapability::AuthenticationDiscovery,
                OptionalCapability::ModelDiscovery,
                OptionalCapability::AutonomousExecution,
                OptionalCapability::ProgressStreaming,
                OptionalCapability::SessionDiscovery,
                OptionalCapability::SessionResume,
                OptionalCapability::FollowupMessages,
                OptionalCapability::Cancellation,
                OptionalCapability::HealthCheck,
            ],
            declared_executables: vec!["codex".to_string()],
            declared_app_bundles: vec![],
            supported_upstream_range: SUPPORTED_UPSTREAM_RANGE.to_string(),
            tested_upstream_versions: TESTED_UPSTREAM_VERSIONS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            default_discovery_ttl_ms: 120_000,
            max_concurrency: 2,
        }
    }

    fn detect_installation(&self, host: &dyn HostApi) -> InstallationReport {
        if Self::is_cli_installed(host) {
            InstallationReport {
                status: InstallationStatus::Installed,
                active_executable_alias: Some("codex".to_string()),
                cli_installed: true,
                gui_installed: false,
                runtime_id: "codex-cli".to_string(),
                runtime_name: "Codex CLI".to_string(),
                detail: Some("Detected `codex` CLI executable.".to_string()),
                install_guidance: None,
            }
        } else {
            InstallationReport {
                status: InstallationStatus::NotInstalled,
                active_executable_alias: None,
                cli_installed: false,
                gui_installed: false,
                runtime_id: "codex-cli".to_string(),
                runtime_name: "Codex CLI".to_string(),
                detail: Some("`codex` CLI was not found on PATH.".to_string()),
                install_guidance: Some(
                    "Install OpenAI Codex CLI: npm install -g @openai/codex".to_string(),
                ),
            }
        }
    }

    fn detect_version(&self, host: &dyn HostApi) -> VersionReport {
        if !Self::is_cli_installed(host) {
            return VersionReport {
                raw_output: None,
                normalized_version: None,
                protocol_version: None,
                detected: false,
                detail: Some("`codex` CLI is not installed.".to_string()),
            };
        }
        let req = ProbeCommandRequest {
            executable_alias: "codex".to_string(),
            args: vec!["--version".to_string()],
            stdin_payload: None,
            timeout_ms: Some(3_000),
            max_output_bytes: Some(8192),
        };
        match host.run_declared_probe(&req) {
            Ok(out) if !out.timed_out && out.exit_code == Some(0) => {
                let combined = strip_ansi_and_spinners(&format!("{}\n{}", out.stdout, out.stderr));
                let first_line = combined
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .map(|l| truncate_chars(l.trim(), 80));
                let stripped = first_line.as_deref().map(|v| {
                    v.strip_prefix("codex-cli ")
                        .or_else(|| v.strip_prefix("codex "))
                        .unwrap_or(v)
                        .trim()
                });
                let normalized = stripped.and_then(extract_semver_token);
                VersionReport {
                    raw_output: first_line.clone(),
                    normalized_version: normalized.clone(),
                    protocol_version: Some("codex-exec-ndjson-v1".to_string()),
                    detected: first_line.is_some(),
                    detail: normalized.map(|v| format!("Detected Codex CLI {v}")),
                }
            }
            Ok(out) => VersionReport {
                raw_output: None,
                normalized_version: None,
                protocol_version: None,
                detected: false,
                detail: Some(format!(
                    "`codex --version` failed (exit={:?}, timed_out={})",
                    out.exit_code, out.timed_out
                )),
            },
            Err(err) => VersionReport {
                raw_output: None,
                normalized_version: None,
                protocol_version: None,
                detected: false,
                detail: Some(scrub_secrets(&err.message)),
            },
        }
    }

    fn probe_compatibility(
        &self,
        host: &dyn HostApi,
        ctx: &CompatibilityProbeContext,
    ) -> CompatibilityReport {
        if !ctx.cli_installed {
            return CompatibilityReport {
                state: CompatibilityState::Unavailable,
                autonomous_execution_compatible: false,
                handoff_fallback_available: false,
                upstream_version: None,
                protocol_negotiated: None,
                diagnostics: vec!["`codex` CLI is not installed.".to_string()],
                recovery_guidance: Some(
                    "Install Codex CLI: npm install -g @openai/codex".to_string(),
                ),
            };
        }

        let (mut state, mut diagnostics) = evaluate_version_compatibility(
            ctx.detected_version.as_deref(),
            SUPPORTED_UPSTREAM_RANGE,
            TESTED_UPSTREAM_VERSIONS,
        );
        let mut autonomous_ok = state != CompatibilityState::Incompatible;

        let help_req = ProbeCommandRequest {
            executable_alias: "codex".to_string(),
            args: vec!["exec".to_string(), "--help".to_string()],
            stdin_payload: None,
            timeout_ms: Some(3_000),
            max_output_bytes: Some(64 * 1024),
        };
        if let Ok(help_out) = host.run_declared_probe(&help_req) {
            if !help_out.timed_out && help_out.exit_code == Some(0) {
                let text =
                    strip_ansi_and_spinners(&format!("{}\n{}", help_out.stdout, help_out.stderr));
                if !text.trim().is_empty() {
                    let missing: Vec<&str> = ["--json", "--sandbox", "--skip-git-repo-check"]
                        .into_iter()
                        .filter(|f| !text.contains(f))
                        .collect();
                    if !missing.is_empty() {
                        autonomous_ok = false;
                        state = CompatibilityState::Incompatible;
                        diagnostics.push(format!(
                            "Upstream `codex exec --help` is missing required flag(s): {}",
                            missing.join(", ")
                        ));
                    }
                }
            }
        }

        CompatibilityReport {
            state,
            autonomous_execution_compatible: autonomous_ok,
            handoff_fallback_available: true,
            upstream_version: ctx.detected_version.clone(),
            protocol_negotiated: Some("codex-exec-ndjson-v1".to_string()),
            diagnostics,
            recovery_guidance: if !autonomous_ok {
                Some(
                    "Update the official Codex adapter (`rippflow agents update codex`) or use manual handoff while upstream compatibility is restored."
                        .to_string(),
                )
            } else {
                None
            },
        }
    }

    fn discover_authentication(&self, host: &dyn HostApi) -> AuthReport {
        if !Self::is_cli_installed(host) {
            return AuthReport {
                status: AuthenticationStatus::Unknown,
                method: AuthMethodKind::None,
                detail: "`codex` CLI is not installed.".to_string(),
                remediation: Some(
                    "Install OpenAI Codex CLI: npm install -g @openai/codex".to_string(),
                ),
            };
        }

        let api_key_present = host
            .check_declared_env_present("OPENAI_API_KEY")
            .unwrap_or(false);

        let req = ProbeCommandRequest {
            executable_alias: "codex".to_string(),
            args: vec!["login".to_string(), "status".to_string()],
            stdin_payload: None,
            timeout_ms: Some(3_000),
            max_output_bytes: Some(8192),
        };

        if let Ok(out) = host.run_declared_probe(&req) {
            if !out.timed_out {
                let combined = strip_ansi_and_spinners(&format!("{} {}", out.stdout, out.stderr));
                let lower = combined.to_ascii_lowercase();
                if lower.contains("expired") {
                    return AuthReport {
                        status: AuthenticationStatus::AuthenticationExpired,
                        method: AuthMethodKind::None,
                        detail:
                            "Codex login session has expired. Run `codex login` on this machine."
                                .to_string(),
                        remediation: Some("Run `codex login` on this machine.".to_string()),
                    };
                }
                if lower.contains("not logged in")
                    || lower.contains("logged out")
                    || out.exit_code == Some(1)
                {
                    if api_key_present {
                        return AuthReport {
                            status: AuthenticationStatus::Unverified,
                            method: AuthMethodKind::ApiKey,
                            detail: "OPENAI_API_KEY is set in environment; Codex login status reports not signed in."
                                .to_string(),
                            remediation: Some("Run `codex login` or verify OPENAI_API_KEY.".to_string()),
                        };
                    }
                    return AuthReport {
                        status: AuthenticationStatus::AuthenticationRequired,
                        method: AuthMethodKind::None,
                        detail: "Not signed in to Codex CLI. Run `codex login` on this machine."
                            .to_string(),
                        remediation: Some("Run `codex login` on this machine.".to_string()),
                    };
                }
                if out.exit_code == Some(0) && lower.contains("logged in") {
                    if lower.contains("chatgpt") {
                        return AuthReport {
                            status: AuthenticationStatus::Authenticated,
                            method: AuthMethodKind::Subscription,
                            detail: "Authenticated via ChatGPT subscription (`codex login status`)"
                                .to_string(),
                            remediation: None,
                        };
                    }
                    if lower.contains("api key") || lower.contains("api_key") {
                        return AuthReport {
                            status: AuthenticationStatus::Authenticated,
                            method: AuthMethodKind::ApiKey,
                            detail: "Authenticated via OpenAI API key (`codex login status`)"
                                .to_string(),
                            remediation: None,
                        };
                    }
                    return AuthReport {
                        status: AuthenticationStatus::Authenticated,
                        method: AuthMethodKind::OAuth,
                        detail: "Authenticated via Codex CLI (`codex login status`)".to_string(),
                        remediation: None,
                    };
                }
            }
        }

        if api_key_present {
            return AuthReport {
                status: AuthenticationStatus::Unverified,
                method: AuthMethodKind::ApiKey,
                detail:
                    "OPENAI_API_KEY present in environment (authentication not verified by CLI)"
                        .to_string(),
                remediation: None,
            };
        }
        if host
            .check_declared_file_exists("~/.codex/auth.json")
            .unwrap_or(false)
        {
            return AuthReport {
                status: AuthenticationStatus::Unverified,
                method: AuthMethodKind::OAuth,
                detail: "Local Codex auth file detected (status unverified; upgrade Codex CLI for `codex login status`)"
                    .to_string(),
                remediation: Some("Run `codex login status` to verify session.".to_string()),
            };
        }
        AuthReport {
            status: AuthenticationStatus::AuthenticationRequired,
            method: AuthMethodKind::None,
            detail: "No Codex authentication detected. Run `codex login` on this machine."
                .to_string(),
            remediation: Some("Run `codex login` on this machine.".to_string()),
        }
    }

    fn discover_models(
        &self,
        host: &dyn HostApi,
        ctx: &ModelDiscoveryContext,
    ) -> ModelDiscoveryOutput {
        if !ctx.cli_installed || !Self::is_cli_installed(host) {
            return ModelDiscoveryOutput {
                status: ModelDiscoveryStatus::Unavailable,
                evidence: ModelDiscoveryEvidence::Unknown,
                failure_code: Some("not_installed".to_string()),
                failure_reason: Some("`codex` CLI is not installed.".to_string()),
                ..Default::default()
            };
        }

        let configured_default = Self::configured_model_hint(host);
        let mut report = ModelDiscoveryOutput {
            configured_default_model: configured_default.clone(),
            explicit_model_selection_supported: true,
            automatic_model_selection_supported: true,
            supported_selection_mechanisms: vec![
                "cli_flag:--model".to_string(),
                "automatic".to_string(),
                "config_default".to_string(),
            ],
            requires_local_model_install: false,
            ..Default::default()
        };

        // Primary: `codex app-server` `model/list` (uses Codex's own authenticated context).
        match Self::probe_app_server_models(host, ctx.auth_status) {
            Ok((mut models, truncated)) => {
                let mut config_missing_from_catalog = false;
                if let Some(ref cfg) = configured_default {
                    let found = models.iter().any(|m| m.model_id.eq_ignore_ascii_case(cfg));
                    if found {
                        for m in &mut models {
                            m.is_default = m.model_id.eq_ignore_ascii_case(cfg);
                        }
                    } else {
                        config_missing_from_catalog = true;
                    }
                }
                if let Some(def) = models.iter().find(|m| m.is_default) {
                    report.default_resolved_model = Some(def.model_id.clone());
                } else if configured_default.is_none() {
                    report.default_selection_policy = Some("automatic".to_string());
                }
                report.source = Some("codex_app_server_model_list".to_string());
                report.verified_for_runtime = true;
                report.evidence = if ctx.auth_status == AuthenticationStatus::Authenticated {
                    ModelDiscoveryEvidence::ProviderVerified
                } else {
                    ModelDiscoveryEvidence::RuntimeReported
                };
                report.status = if !ctx.auth_status.permits_execution_attempt() {
                    ModelDiscoveryStatus::AuthenticationRequired
                } else if truncated {
                    ModelDiscoveryStatus::Partial
                } else {
                    ModelDiscoveryStatus::Complete
                };
                if config_missing_from_catalog {
                    report.limitation_note = Some(format!(
                        "Configured default '{}' in ~/.codex/config.toml is not present in the active Codex runtime catalog and is not advertised as available.",
                        configured_default.as_deref().unwrap_or("")
                    ));
                }
                report.models = models;
                return report;
            }
            Err((err_code, err_reason)) => {
                // Fallback 1: Official OpenAI API ONLY when API-key auth is explicitly active!
                // NEVER substitute OPENAI_API_KEY when signed into a ChatGPT subscription.
                if ctx.auth_method == AuthMethodKind::ApiKey
                    && host
                        .check_declared_env_present("OPENAI_API_KEY")
                        .unwrap_or(false)
                {
                    match Self::probe_openai_api_models(host) {
                        Ok((mut api_models, verified_auth)) => {
                            if let Some(ref cfg) = configured_default {
                                for m in &mut api_models {
                                    if m.model_id.eq_ignore_ascii_case(cfg) {
                                        m.is_default = true;
                                    }
                                }
                            }
                            report.source = Some("openai_models_api".to_string());
                            report.evidence = ModelDiscoveryEvidence::ProviderVerified;
                            report.status = ModelDiscoveryStatus::Partial;
                            report.verified_for_runtime = false;
                            report.observed_auth_status = Some(verified_auth);
                            report.observed_auth_detail = Some(
                                "Authenticated via OpenAI API key (verified against /v1/models)"
                                    .to_string(),
                            );
                            report.limitation_note = Some(
                                "Catalog retrieved from OpenAI /v1/models because `codex app-server` was unavailable; not every API model is necessarily supported by Codex CLI."
                                    .to_string(),
                            );
                            report.models = api_models;
                            return report;
                        }
                        Err((api_code, api_reason, maybe_auth)) => {
                            report.observed_auth_status = maybe_auth;
                            if maybe_auth.is_some() {
                                report.observed_auth_detail = Some(api_reason.clone());
                            }
                            report.failure_code = Some(api_code);
                            report.failure_reason = Some(api_reason);
                        }
                    }
                } else {
                    report.failure_code = Some(err_code);
                    report.failure_reason = Some(err_reason);
                }
            }
        }

        // Fallback 2: Config-only or unauthenticated — NEVER report "1 available model" solely from config.toml!
        if !ctx.auth_status.permits_execution_attempt() {
            report.status = ModelDiscoveryStatus::AuthenticationRequired;
            report.evidence = if configured_default.is_some() {
                ModelDiscoveryEvidence::Configured
            } else {
                ModelDiscoveryEvidence::Unknown
            };
        } else if let Some(ref cfg) = configured_default {
            report.status = ModelDiscoveryStatus::ConfiguredOnly;
            report.evidence = ModelDiscoveryEvidence::Configured;
            report.source = Some("codex_config_toml".to_string());
            report.limitation_note = Some(format!(
                "Only local ~/.codex/config.toml default ('{cfg}') is known; full model catalog could not be enumerated from Codex runtime."
            ));
        } else {
            report.status = ModelDiscoveryStatus::Unknown;
            report.evidence = ModelDiscoveryEvidence::Unknown;
            report.default_selection_policy = Some("automatic".to_string());
        }
        report
    }

    fn discover_capabilities(&self, _host: &dyn HostApi) -> CapabilityReport {
        CapabilityReport {
            capabilities: vec![
                "coding".to_string(),
                "code-review".to_string(),
                "testing".to_string(),
                "compilation".to_string(),
                "rust".to_string(),
                "typescript".to_string(),
                "python".to_string(),
                "json-output".to_string(),
            ],
            verified_capabilities: vec!["json-output".to_string()],
            supported_task_types: vec![
                "implementation".to_string(),
                "code-review".to_string(),
                "testing".to_string(),
                "compilation".to_string(),
            ],
            supported_input_types: vec!["text".to_string(), "workspace".to_string()],
            supported_output_types: vec![
                "text".to_string(),
                "json".to_string(),
                "diff".to_string(),
            ],
            supported_execution_modes: vec![
                ExecutionMode::AutonomousCliDelegation,
                ExecutionMode::StructuredSubprocessProtocol,
                ExecutionMode::Interactive,
                ExecutionMode::HandoffOnly,
            ],
            interactive: false,
            handoff_only: false,
            session_creation_supported: true,
            existing_session_targeting_supported: true,
            workspace_restrictions: vec!["enforces-codex-sandbox-mode".to_string()],
            compatibility_note: Some(
                "Uses `codex app-server` `model/list` + `codex login status` for discovery and `codex exec --json --skip-git-repo-check --sandbox read-only|workspace-write` for execution."
                    .to_string(),
            ),
        }
    }

    fn prepare_execution(
        &self,
        host: &dyn HostApi,
        req: &ExecutionRequest,
    ) -> Result<ExecutionPlan, AdapterError> {
        if !Self::is_cli_installed(host) {
            return Err(AdapterError::new(
                AdapterErrorKind::NotInstalled,
                "codex_cli_missing",
                "`codex` CLI is not installed on PATH.",
            )
            .with_guidance("Install OpenAI Codex CLI: npm install -g @openai/codex"));
        }
        let prompt = format!("Task: {}\n\n{}", req.title, req.instructions);
        let requested_model = normalize_explicit_model(req.requested_model.as_deref());

        let mut args = vec![
            "exec".to_string(),
            "--json".to_string(),
            "--skip-git-repo-check".to_string(),
            "--sandbox".to_string(),
            if req.allow_workspace_write {
                "workspace-write".to_string()
            } else {
                "read-only".to_string()
            },
            "-c".to_string(),
            format!(
                "sandbox_workspace_write.network_access={}",
                if req.allow_network_access {
                    "true"
                } else {
                    "false"
                }
            ),
        ];
        if let Some(ref m) = requested_model {
            args.push("--model".to_string());
            args.push(m.clone());
        }
        if let Some(ref effort) = req
            .reasoning_effort
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            args.push("-c".to_string());
            args.push(format!("model_reasoning_effort=\"{effort}\""));
        }
        args.push("-C".to_string());
        args.push(req.sandbox_cwd.clone());
        args.push(prompt);

        host.emit_diagnostic(
            LogLevel::Info,
            "codex_prepare_exec",
            "Prepared Codex CLI non-interactive execution plan",
        );

        Ok(ExecutionPlan {
            executable_alias: "codex".to_string(),
            args,
            stdin_payload: None,
            working_dir_policy: WorkingDirPolicy::UseSandboxCwd,
            // Avoid nested Seatbelt on macOS since `codex exec --sandbox` applies its own sandbox.
            sandbox_mode: ExecutionSandboxMode::DelegatedToAgentSandbox,
            env_overrides: vec![],
            expected_output_format: OutputFormat::NdjsonStream,
            requires_structured_completion_evidence: true,
            requested_model,
            requested_session_id: req.session_id.clone(),
            launch_summary: "Launching Codex CLI non-interactive execution".to_string(),
        })
    }

    fn discover_sessions(
        &self,
        host: &dyn HostApi,
        _ctx: &SessionDiscoveryContext,
    ) -> Result<Vec<SessionDescriptor>, AdapterError> {
        if !Self::is_cli_installed(host) {
            return Err(AdapterError::new(
                AdapterErrorKind::NotInstalled,
                "codex_cli_missing",
                "`codex` CLI is not installed on PATH.",
            ));
        }
        // Codex CLI does not currently expose a stable read-only JSON session listing subcommand
        // across all versions; return empty list honestly rather than scraping private DB files.
        Ok(Vec::new())
    }

    fn prepare_resume(
        &self,
        host: &dyn HostApi,
        req: &ResumeRequest,
    ) -> Result<ExecutionPlan, AdapterError> {
        if !Self::is_cli_installed(host) {
            return Err(AdapterError::new(
                AdapterErrorKind::NotInstalled,
                "codex_cli_missing",
                "`codex` CLI is not installed on PATH.",
            ));
        }
        if !is_safe_session_id(&req.session_id) {
            return Err(AdapterError::new(
                AdapterErrorKind::InvalidRequest,
                "invalid_session_id",
                "Codex session ID contains disallowed characters.",
            ));
        }
        let requested_model = normalize_explicit_model(req.requested_model.as_deref());
        let mut args = vec![
            "exec".to_string(),
            "resume".to_string(),
            "--json".to_string(),
            "--skip-git-repo-check".to_string(),
        ];
        if let Some(ref m) = requested_model {
            args.push("--model".to_string());
            args.push(m.clone());
        }
        args.push(req.session_id.clone());
        if let Some(ref p) = req.prompt.as_deref().filter(|s| !s.trim().is_empty()) {
            args.push((*p).to_string());
        }
        Ok(ExecutionPlan {
            executable_alias: "codex".to_string(),
            args,
            stdin_payload: None,
            working_dir_policy: WorkingDirPolicy::UseSandboxCwd,
            sandbox_mode: ExecutionSandboxMode::DelegatedToAgentSandbox,
            env_overrides: vec![],
            expected_output_format: OutputFormat::NdjsonStream,
            requires_structured_completion_evidence: true,
            requested_model,
            requested_session_id: Some(req.session_id.clone()),
            launch_summary: format!("Resuming Codex CLI session {}", req.session_id),
        })
    }

    fn prepare_followup(
        &self,
        host: &dyn HostApi,
        req: &FollowupRequest,
    ) -> Result<ExecutionPlan, AdapterError> {
        self.prepare_resume(
            host,
            &ResumeRequest {
                task_id: req.task_id.clone(),
                session_id: req.session_id.clone(),
                prompt: Some(req.message.clone()),
                requested_model: req.requested_model.clone(),
                workspace_mode: req.workspace_mode,
                allow_workspace_write: req.allow_workspace_write,
                allow_network_access: req.allow_network_access,
                sandbox_cwd: req.sandbox_cwd.clone(),
                timeout_secs: req.timeout_secs,
            },
        )
    }

    fn parse_progress(&self, chunk: &ProgressChunk) -> Vec<ProgressEvent> {
        let cleaned = strip_ansi_and_spinners(&chunk.data);
        let mut out = Vec::new();
        for line in cleaned.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(ev) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            let ty = ev
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("codex_event");
            let model_observed = extract_codex_confirmed_model(std::slice::from_ref(&ev));
            let session_id_observed = extract_codex_session_id(std::slice::from_ref(&ev));
            let (msg, pct) = match ty {
                "thread.started" => ("Codex thread started".to_string(), Some(15)),
                "turn.started" => ("Codex turn started".to_string(), Some(30)),
                "item.started" => ("Codex step in progress".to_string(), Some(55)),
                "item.completed" => (
                    extract_codex_final_summary(std::slice::from_ref(&ev))
                        .unwrap_or_else(|| "Codex step completed".to_string()),
                    Some(85),
                ),
                "turn.completed" => ("Codex turn completed".to_string(), Some(95)),
                "error" | "turn.failed" => (
                    extract_codex_stream_error(std::slice::from_ref(&ev))
                        .unwrap_or_else(|| "Codex reported an error".to_string()),
                    None,
                ),
                _ => (format!("Codex event: {ty}"), None),
            };
            out.push(ProgressEvent {
                kind: ty.to_string(),
                message: msg,
                progress_pct: pct,
                model_observed,
                session_id_observed,
                data_json: None,
            });
        }
        out
    }

    fn parse_result(&self, raw: &RawExecutionOutput) -> ParsedExecutionResult {
        let clean_out = scrub_secrets(&strip_ansi_and_spinners(&raw.stdout));
        let clean_err = scrub_secrets(&strip_ansi_and_spinners(&raw.stderr));

        if raw.cancelled {
            return ParsedExecutionResult {
                disposition: ResultDisposition::Cancelled,
                compatibility: CompatibilityState::Verified,
                summary: "Codex task cancelled".to_string(),
                confirmed_model: None,
                session_id: raw.requested_session_id.clone(),
                output_json: None,
                usage: Some(TokenUsage {
                    duration_ms: Some(raw.duration_ms),
                    ..Default::default()
                }),
                error_code: Some("cancelled".to_string()),
                error_message: Some("Cancelled by requester".to_string()),
                diagnostics: vec![],
                recovery_guidance: None,
                side_effects_possible: true,
            };
        }

        if raw.timed_out {
            return ParsedExecutionResult {
                disposition: ResultDisposition::TimedOut,
                compatibility: CompatibilityState::Verified,
                summary: "Codex task timed out".to_string(),
                confirmed_model: None,
                session_id: raw.requested_session_id.clone(),
                output_json: None,
                usage: Some(TokenUsage {
                    duration_ms: Some(raw.duration_ms),
                    ..Default::default()
                }),
                error_code: Some("timed_out".to_string()),
                error_message: Some("Timed out before completion".to_string()),
                diagnostics: vec![],
                recovery_guidance: Some("Inspect workspace state before retrying.".to_string()),
                side_effects_possible: true,
            };
        }

        let mut events_json = Vec::new();
        let mut malformed_lines = 0usize;
        for line in clean_out.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<Value>(trimmed) {
                Ok(v) if v.is_object() => events_json.push(v),
                _ => malformed_lines += 1,
            }
        }

        let confirmed_model = extract_codex_confirmed_model(&events_json);
        let session_id = extract_codex_session_id(&events_json);
        let usage = Some(extract_codex_usage(&events_json, raw.duration_ms));
        let stream_error = extract_codex_stream_error(&events_json);

        // Non-zero exit or explicit NDJSON stream error -> VerifiedFailure.
        if raw.exit_code != Some(0) || stream_error.is_some() {
            let err_msg = stream_error
                .clone()
                .or_else(|| {
                    (!clean_err.trim().is_empty()).then(|| truncate_chars(&clean_err, 2000))
                })
                .unwrap_or_else(|| format!("Codex CLI exited with status {:?}", raw.exit_code));
            return ParsedExecutionResult {
                disposition: ResultDisposition::VerifiedFailure,
                compatibility: CompatibilityState::Verified,
                summary: stream_error
                    .map(|e| truncate_chars(&e, 400))
                    .unwrap_or_else(|| format!("Codex CLI exited with status {:?}", raw.exit_code)),
                confirmed_model,
                session_id,
                output_json: Some(
                    json!({
                        "events": events_json,
                        "stdout": truncate_chars(&clean_out, 16384),
                        "stderr": truncate_chars(&clean_err, 4096),
                        "exitCode": raw.exit_code,
                    })
                    .to_string(),
                ),
                usage,
                error_code: Some("upstream_execution_failed".to_string()),
                error_message: Some(err_msg),
                diagnostics: if clean_err.trim().is_empty() {
                    vec![]
                } else {
                    vec![truncate_chars(&clean_err, 1024)]
                },
                recovery_guidance: None,
                side_effects_possible: true,
            };
        }

        // P0: Exit code 0 MUST contain recognized NDJSON completion evidence!
        if events_json.is_empty() || !has_recognized_codex_completion_evidence(&events_json) {
            return ParsedExecutionResult {
                disposition: ResultDisposition::IndeterminateUnverified,
                compatibility: CompatibilityState::Incompatible,
                summary:
                    "Codex CLI exited 0 without recognized NDJSON completion evidence; outcome is unverified."
                        .to_string(),
                confirmed_model,
                session_id,
                output_json: Some(
                    json!({
                        "indeterminate": true,
                        "exitCode": 0,
                        "parsedEventCount": events_json.len(),
                        "malformedLines": malformed_lines,
                        "stdoutSample": truncate_chars(&clean_out, 4096),
                        "stderrSample": truncate_chars(&clean_err, 2048),
                    })
                    .to_string(),
                ),
                usage,
                error_code: Some("unverified_completion_schema".to_string()),
                error_message: Some(
                    "Exit code 0 received, but Codex NDJSON stream lacked a valid `item.completed` (`agent_message`) or `turn.completed` event."
                        .to_string(),
                ),
                diagnostics: vec![
                    format!("parsed_events={} malformed_lines={}", events_json.len(), malformed_lines),
                    format!("stdout_preview: {}", truncate_chars(clean_out.trim(), 512)),
                ],
                recovery_guidance: Some(
                    "Do not auto-retry side-effecting work. Inspect workspace changes and update the official Codex adapter (`rippflow agents update codex`)."
                        .to_string(),
                ),
                side_effects_possible: true,
            };
        }

        // Refuse silent session substitution when a specific session was requested.
        if let (Some(req_sid), Some(actual_sid)) =
            (raw.requested_session_id.as_deref(), session_id.as_deref())
        {
            if !req_sid.eq_ignore_ascii_case(actual_sid) {
                return ParsedExecutionResult {
                    disposition: ResultDisposition::IndeterminateUnverified,
                    compatibility: CompatibilityState::Degraded,
                    summary: format!(
                        "Codex returned session '{actual_sid}' instead of requested '{req_sid}'; refusing silent session substitution."
                    ),
                    confirmed_model,
                    session_id: session_id.clone(),
                    output_json: Some(json!({ "events": events_json }).to_string()),
                    usage,
                    error_code: Some("session_mismatch".to_string()),
                    error_message: Some(format!(
                        "Requested session '{req_sid}', but Codex reported '{actual_sid}'."
                    )),
                    diagnostics: vec![],
                    recovery_guidance: Some(
                        "Verify Codex session history before continuing.".to_string(),
                    ),
                    side_effects_possible: true,
                };
            }
        }

        let summary = extract_codex_final_summary(&events_json)
            .unwrap_or_else(|| "Codex CLI task completed".to_string());

        ParsedExecutionResult {
            disposition: ResultDisposition::VerifiedSuccess,
            compatibility: CompatibilityState::Verified,
            summary,
            confirmed_model,
            session_id,
            output_json: Some(
                json!({
                    "events": events_json,
                    "stdout": clean_out,
                    "stderr": clean_err,
                    "exitCode": raw.exit_code,
                })
                .to_string(),
            ),
            usage,
            error_code: None,
            error_message: None,
            diagnostics: vec![],
            recovery_guidance: None,
            side_effects_possible: false,
        }
    }

    fn cancellation_capabilities(&self) -> CancellationPolicy {
        CancellationPolicy {
            supports_process_termination: true,
            supports_graceful_signal: true,
            supports_protocol_cancel: false,
            grace_period_ms: 2_000,
            note: Some(
                "Host terminates the managed `codex` process cleanly when cancelled.".to_string(),
            ),
        }
    }
}

export_agent_adapter!(CodexWasmAdapter);

#[cfg(test)]
mod tests {
    use super::*;
    use rippflow_agent_adapter_sdk::testing::MockHost;
    use rippflow_agent_adapter_sdk::{
        HttpProbeResponse, ProbeCommandResponse, WorkspaceAccessMode,
    };

    #[test]
    fn codex_app_server_paginated_discovery_and_subscription_auth() {
        let host = MockHost::new()
            .with_executable("codex", true)
            .with_config("~/.codex/config.toml", "model = \"gpt-6.3-astra\"\n[profiles]\nmodel = \"ignored\"\n")
            .with_probe(
                "codex",
                &["--version"],
                ProbeCommandResponse {
                    exit_code: Some(0),
                    stdout: "codex-cli 0.172.0\n".into(),
                    ..Default::default()
                },
            )
            .with_probe(
                "codex",
                &["login", "status"],
                ProbeCommandResponse {
                    exit_code: Some(0),
                    stdout: "Logged in using ChatGPT\n".into(),
                    ..Default::default()
                },
            )
            .with_jsonrpc_script(
                "codex",
                &["app-server"],
                vec![
                    r#"{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"codex"}}}"#.into(),
                    r#"{"jsonrpc":"2.0","id":2,"result":{"data":[{"id":"gpt-6.3-astra","displayName":"GPT-6.3 Astra","inputModalities":["text","image"],"supportedReasoningEfforts":[{"reasoningEffort":"low"},{"reasoningEffort":"high"}],"defaultReasoningEffort":"medium","contextWindow":256000}],"nextCursor":"page-2"}}"#.into(),
                    r#"{"jsonrpc":"2.0","id":3,"result":{"data":[{"id":"codex-mini","displayName":"Codex Mini"}],"nextCursor":null}}"#.into(),
                ],
            );

        let adapter = CodexWasmAdapter;
        let ver = adapter.detect_version(&host);
        assert_eq!(ver.normalized_version.as_deref(), Some("0.172.0"));

        let auth = adapter.discover_authentication(&host);
        assert_eq!(auth.status, AuthenticationStatus::Authenticated);
        assert_eq!(auth.method, AuthMethodKind::Subscription);

        let models = adapter.discover_models(
            &host,
            &ModelDiscoveryContext {
                auth_status: auth.status,
                auth_method: auth.method,
                cli_installed: true,
                gui_installed: false,
            },
        );
        assert_eq!(models.status, ModelDiscoveryStatus::Complete);
        assert_eq!(models.models.len(), 2);
        assert!(models.models[0].is_default);
        assert_eq!(models.models[0].supports_vision, Some(true));
        assert_eq!(
            models.models[0].supported_reasoning_levels,
            vec!["low", "high"]
        );
    }

    #[test]
    fn codex_config_only_never_fabricates_available_models() {
        let host = MockHost::new()
            .with_executable("codex", true)
            .with_config("~/.codex/config.toml", "model = \"gpt-6.3-astra\"\n");
        let models = CodexWasmAdapter.discover_models(
            &host,
            &ModelDiscoveryContext {
                auth_status: AuthenticationStatus::Authenticated,
                auth_method: AuthMethodKind::Subscription,
                cli_installed: true,
                gui_installed: false,
            },
        );
        assert_eq!(models.status, ModelDiscoveryStatus::ConfiguredOnly);
        assert!(models.models.is_empty());
        assert_eq!(
            models.configured_default_model.as_deref(),
            Some("gpt-6.3-astra")
        );
    }

    #[test]
    fn codex_api_key_fallback_only_for_api_key_auth() {
        let host = MockHost::new()
            .with_executable("codex", true)
            .with_env_present("OPENAI_API_KEY")
            .with_http_get(
                "https://api.openai.com/v1/models",
                HttpProbeResponse {
                    status: 200,
                    body: r#"{"data":[{"id":"gpt-5.4"}]}"#.into(),
                    retry_after_secs: None,
                    truncated: false,
                },
            );

        // Subscription auth MUST NOT fall back to OpenAI API key!
        let sub_models = CodexWasmAdapter.discover_models(
            &host,
            &ModelDiscoveryContext {
                auth_status: AuthenticationStatus::Authenticated,
                auth_method: AuthMethodKind::Subscription,
                cli_installed: true,
                gui_installed: false,
            },
        );
        assert!(sub_models.models.is_empty());

        // API key auth MAY fall back to OpenAI /v1/models via host-injected bearer token.
        let api_models = CodexWasmAdapter.discover_models(
            &host,
            &ModelDiscoveryContext {
                auth_status: AuthenticationStatus::Authenticated,
                auth_method: AuthMethodKind::ApiKey,
                cli_installed: true,
                gui_installed: false,
            },
        );
        assert_eq!(api_models.status, ModelDiscoveryStatus::Partial);
        assert_eq!(api_models.models.len(), 1);
        assert_eq!(api_models.models[0].model_id, "gpt-5.4");
    }

    #[test]
    fn codex_prepare_execution_includes_skip_git_repo_check_and_sandbox() {
        let host = MockHost::new().with_executable("codex", true);
        let plan = CodexWasmAdapter
            .prepare_execution(
                &host,
                &ExecutionRequest {
                    task_id: "t1".into(),
                    title: "Compile".into(),
                    instructions: "Run cargo test".into(),
                    requested_model: Some("gpt-6.3-astra".into()),
                    reasoning_effort: Some("high".into()),
                    workspace_mode: WorkspaceAccessMode::ReadOnly,
                    allow_workspace_write: false,
                    allow_network_access: false,
                    sandbox_cwd: "/tmp/ws".into(),
                    timeout_secs: 60,
                    session_id: None,
                    metadata_json: None,
                },
            )
            .unwrap();
        assert_eq!(
            plan.sandbox_mode,
            ExecutionSandboxMode::DelegatedToAgentSandbox
        );
        assert!(plan.args.contains(&"--skip-git-repo-check".to_string()));
        assert!(plan.args.contains(&"read-only".to_string()));
        assert!(plan
            .args
            .contains(&"sandbox_workspace_write.network_access=false".to_string()));
    }

    #[test]
    fn codex_exit_zero_with_renamed_or_missing_ndjson_is_indeterminate() {
        let adapter = CodexWasmAdapter;
        let ok = adapter.parse_result(&RawExecutionOutput {
            task_id: "t1".into(),
            exit_code: Some(0),
            stdout: "{\"type\":\"thread.started\",\"thread\":{\"id\":\"th-1\",\"model\":\"gpt-6.3-astra\"}}\n{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"WORMHOLE-CODEX-OK\"}}\n".into(),
            stderr: String::new(),
            timed_out: false,
            cancelled: false,
            duration_ms: 500,
            requested_model: Some("gpt-6.3-astra".into()),
            requested_session_id: None,
        });
        assert_eq!(ok.disposition, ResultDisposition::VerifiedSuccess);
        assert_eq!(ok.summary, "WORMHOLE-CODEX-OK");
        assert_eq!(ok.confirmed_model.as_deref(), Some("gpt-6.3-astra"));
        assert_eq!(ok.session_id.as_deref(), Some("th-1"));

        let drift = adapter.parse_result(&RawExecutionOutput {
            task_id: "t2".into(),
            exit_code: Some(0),
            stdout: "{\"type\":\"v2.opaque_event\",\"foo\":1}\n".into(),
            stderr: String::new(),
            timed_out: false,
            cancelled: false,
            duration_ms: 500,
            requested_model: None,
            requested_session_id: None,
        });
        assert_eq!(
            drift.disposition,
            ResultDisposition::IndeterminateUnverified
        );
        assert!(drift.side_effects_possible);
        assert_eq!(drift.compatibility, CompatibilityState::Incompatible);
    }
}

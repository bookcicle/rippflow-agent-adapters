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
    evaluate_version_compatibility, extract_semver_token, has_truncation_marker,
    is_safe_session_id, models_match, normalize_explicit_model, parse_top_level_toml_string,
    scrub_secrets, strip_ansi_and_spinners, truncate_chars,
};
use rippflow_agent_adapter_sdk::{
    export_agent_adapter, AdapterError, AdapterErrorKind, AdapterMetadata, AgentAdapter,
    AuthMethodKind, AuthReport, AuthenticationStatus, CancellationPolicy, CapabilityReport,
    CompatibilityProbeContext, CompatibilityReport, CompatibilityState, ExecutionMode,
    ExecutionPlan, ExecutionRequest, ExecutionSandboxMode, FollowupRequest, HostApi,
    HttpProbeRequest, InferenceLocality, InstallMetadata, InstallationReport, InstallationStatus,
    IntegrationKind, LogLevel, MatchedTerminalCommand, ModelAvailabilityStatus, ModelDescriptor,
    ModelDiscoveryContext, ModelDiscoveryEvidence, ModelDiscoveryOutput, ModelDiscoveryStatus,
    ModelSelectionSupport, OptionalCapability, OutputFormat, ParsedExecutionResult,
    ParsedTranscript, ProbeCommandRequest, ProgressChunk, ProgressEvent, RawExecutionOutput,
    ResultDisposition, ResumeRequest, SessionDescriptor, SessionDiscoveryContext, TerminalProfile,
    TokenUsage, UiBranding, VersionReport, WorkingDirPolicy, ADAPTER_CONTRACT_VERSION,
};
use serde_json::{json, Value};
use std::collections::HashSet;

pub const ADAPTER_ID: &str = "official.codex";
pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SUPPORTED_UPSTREAM_RANGE: &str = ">=0.100.0, <2.0.0";
pub const TESTED_UPSTREAM_VERSIONS: &[&str] = &["0.170.0", "0.172.0"];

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

    fn parse_auto_mode(metadata_json: Option<&str>) -> bool {
        if let Some(flag) = metadata_json
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
            .and_then(|val| val.get("autoMode").and_then(Value::as_bool))
        {
            return flag;
        }
        if let Ok(raw) = std::env::var("RIPPFLOW_WORMHOLE_AUTO_MODE") {
            let trimmed = raw.trim();
            if trimmed == "0" || trimmed.eq_ignore_ascii_case("false") {
                return false;
            }
            if trimmed == "1" || trimmed.eq_ignore_ascii_case("true") {
                return true;
            }
        }
        true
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
    #[allow(clippy::type_complexity)]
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

/// Protocol-aware execution state machine for OpenAI Codex `codex exec --json` NDJSON streams.
///
/// Explicitly distinguishes execution start, progress, intermediate agent messages, tool calls,
/// tool completions, final response, definitive terminal success (`turn.completed` with zero
/// dangling turns and zero contradictions), terminal failure, cancellation, timeout, and
/// indeterminate outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodexExecutionPhase {
    NotStarted,
    ExecutionStarted,
    Progress,
    IntermediateMessage,
    ToolCall,
    ToolCompleted,
    FinalResponse,
    TerminalSuccess,
    TerminalFailure,
    Cancelled,
    TimedOut,
    Indeterminate,
}

impl CodexExecutionPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotStarted => "not_started",
            Self::ExecutionStarted => "execution_started",
            Self::Progress => "progress",
            Self::IntermediateMessage => "intermediate_message",
            Self::ToolCall => "tool_call",
            Self::ToolCompleted => "tool_completed",
            Self::FinalResponse => "final_response",
            Self::TerminalSuccess => "terminal_success",
            Self::TerminalFailure => "terminal_failure",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::Indeterminate => "indeterminate",
        }
    }
}

#[derive(Debug, Clone)]
struct CodexStreamAnalysis {
    phase: CodexExecutionPhase,
    events: Vec<Value>,
    malformed_lines: usize,
    preamble_noise_lines: usize,
    open_turns: usize,
    turn_completed_count: usize,
    saw_failure: bool,
    contradictory_terminal: bool,
    first_error: Option<String>,
    unknown_event_types: Vec<String>,
}

fn is_codex_tool_item_type(item_type: &str) -> bool {
    matches!(
        item_type,
        "command_execution"
            | "mcp_tool_call"
            | "file_change"
            | "web_search"
            | "tool_call"
            | "tool_use"
            | "function_call"
    )
}

fn extract_event_error_message(ev: &Value) -> String {
    let raw = ev
        .get("message")
        .or_else(|| ev.pointer("/error/message"))
        .or_else(|| ev.get("error"))
        .or_else(|| ev.pointer("/item/message"))
        .or_else(|| ev.pointer("/item/error/message"))
        .or_else(|| ev.pointer("/item/error"))
        .and_then(|v| {
            v.as_str()
                .map(ToString::to_string)
                .or_else(|| v.is_object().then(|| v.to_string()))
        })
        .unwrap_or_else(|| "Codex stream reported execution failure".to_string());
    scrub_secrets(&raw)
}

fn analyze_codex_ndjson_stream(clean_out: &str) -> CodexStreamAnalysis {
    let mut analysis = CodexStreamAnalysis {
        phase: CodexExecutionPhase::NotStarted,
        events: Vec::new(),
        malformed_lines: 0,
        preamble_noise_lines: 0,
        open_turns: 0,
        turn_completed_count: 0,
        saw_failure: false,
        contradictory_terminal: false,
        first_error: None,
        unknown_event_types: Vec::new(),
    };

    for line in clean_out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(v) if v.is_object() => {
                let ty = v.get("type").and_then(Value::as_str).unwrap_or("");
                match ty {
                    "thread.started" => {
                        if analysis.phase == CodexExecutionPhase::NotStarted {
                            analysis.phase = CodexExecutionPhase::ExecutionStarted;
                        }
                    }
                    "turn.started" => {
                        analysis.open_turns += 1;
                        if !analysis.contradictory_terminal {
                            analysis.phase = CodexExecutionPhase::Progress;
                        }
                    }
                    "item.started" | "item.updated" => {
                        let item_ty = v
                            .pointer("/item/type")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if is_codex_tool_item_type(item_ty) {
                            analysis.phase = CodexExecutionPhase::ToolCall;
                        } else if analysis.phase == CodexExecutionPhase::NotStarted {
                            analysis.phase = CodexExecutionPhase::Progress;
                        }
                    }
                    "item.completed" => {
                        let item_ty = v
                            .pointer("/item/type")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let item_status = v
                            .pointer("/item/status")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if item_ty == "error"
                            || (item_status.eq_ignore_ascii_case("failed")
                                && !is_codex_tool_item_type(item_ty))
                        {
                            analysis.saw_failure = true;
                            if analysis.first_error.is_none() {
                                analysis.first_error = Some(extract_event_error_message(&v));
                            }
                            if analysis.turn_completed_count > 0 {
                                analysis.contradictory_terminal = true;
                                analysis.phase = CodexExecutionPhase::Indeterminate;
                            } else {
                                analysis.phase = CodexExecutionPhase::TerminalFailure;
                            }
                        } else if item_ty == "agent_message" || item_ty == "message" {
                            // Intermediate or pre-terminal message ONLY — NEVER terminal success!
                            if !analysis.contradictory_terminal {
                                analysis.phase = CodexExecutionPhase::IntermediateMessage;
                            }
                        } else if is_codex_tool_item_type(item_ty) {
                            if !analysis.contradictory_terminal {
                                analysis.phase = CodexExecutionPhase::ToolCompleted;
                            }
                        } else if analysis.phase == CodexExecutionPhase::NotStarted {
                            analysis.phase = CodexExecutionPhase::Progress;
                        }
                    }
                    "turn.completed" => {
                        analysis.turn_completed_count += 1;
                        analysis.open_turns = analysis.open_turns.saturating_sub(1);
                        if analysis.saw_failure {
                            analysis.contradictory_terminal = true;
                            analysis.phase = CodexExecutionPhase::Indeterminate;
                        } else {
                            analysis.phase = CodexExecutionPhase::FinalResponse;
                        }
                    }
                    "turn.failed" | "error" => {
                        analysis.saw_failure = true;
                        analysis.open_turns = analysis.open_turns.saturating_sub(1);
                        if analysis.first_error.is_none() {
                            analysis.first_error = Some(extract_event_error_message(&v));
                        }
                        if analysis.turn_completed_count > 0 {
                            analysis.contradictory_terminal = true;
                            analysis.phase = CodexExecutionPhase::Indeterminate;
                        } else {
                            analysis.phase = CodexExecutionPhase::TerminalFailure;
                        }
                    }
                    other => {
                        // Tolerate additive unknown telemetry/protocol events without treating
                        // arbitrary fields like `result` as terminal completion evidence.
                        if !other.is_empty()
                            && analysis.unknown_event_types.len() < 16
                            && !analysis.unknown_event_types.iter().any(|x| x == other)
                        {
                            analysis.unknown_event_types.push(other.to_string());
                        }
                    }
                }
                analysis.events.push(v);
            }
            _ => {
                // Any broken JSON object/array line OR any non-JSON trailing line after JSON
                // events have started indicates stream corruption/truncation.
                if trimmed.starts_with('{')
                    || trimmed.starts_with('[')
                    || !analysis.events.is_empty()
                {
                    analysis.malformed_lines += 1;
                } else {
                    analysis.preamble_noise_lines += 1;
                }
            }
        }
    }

    analysis
}

const CODEX_EXCLUDED_SUBCOMMANDS: &[&str] = &[
    "login",
    "logout",
    "mcp",
    "plugin",
    "doctor",
    "completion",
    "update",
    "debug",
    "apply",
    "sandbox",
    "migrate-rollouts",
    "migrate-nfs-db",
    "agents",
    "app",
];

fn normalize_binary_stem(token: &str) -> String {
    let base = token
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(token)
        .trim_matches('"')
        .trim_matches('\'');
    let lower = base.to_ascii_lowercase();
    lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".cmd"))
        .or_else(|| lower.strip_suffix(".bat"))
        .unwrap_or(&lower)
        .to_string()
}

fn looks_like_codex_exec_plaintext_transcript(lines: &[String]) -> bool {
    let mut saw_banner = false;
    let mut saw_meta = false;
    for line in lines.iter().take(30) {
        let t = line.trim();
        if t.starts_with("OpenAI Codex ") {
            saw_banner = true;
        } else if t.starts_with("workdir:") || t.starts_with("session id:") {
            saw_meta = true;
        }
    }
    saw_banner || saw_meta
}

fn parse_codex_exec_plaintext_transcript(lines: &[String]) -> ParsedTranscript {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CodexSection {
        Header,
        UserPrompt,
        Thinking,
        Working,
        Answer,
        TokensUsed,
    }
    let mut section = CodexSection::Header;
    let mut saw_codex_answer = false;
    let mut thinking_parts = Vec::new();
    let mut answer_lines = Vec::new();

    for line in lines {
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("user") && matches!(section, CodexSection::Header) {
            section = CodexSection::UserPrompt;
            thinking_parts.push(line.clone());
            continue;
        }
        if trimmed.eq_ignore_ascii_case("thinking") {
            section = CodexSection::Thinking;
            thinking_parts.push(line.clone());
            continue;
        }
        if trimmed.eq_ignore_ascii_case("exec")
            || trimmed.eq_ignore_ascii_case("file update")
            || trimmed.eq_ignore_ascii_case("apply_patch")
            || trimmed.starts_with("mcp startup:")
        {
            section = CodexSection::Working;
            thinking_parts.push(line.clone());
            continue;
        }
        if trimmed.eq_ignore_ascii_case("codex") {
            section = CodexSection::Answer;
            saw_codex_answer = true;
            continue;
        }
        if trimmed.eq_ignore_ascii_case("tokens used") {
            section = CodexSection::TokensUsed;
            thinking_parts.push(line.clone());
            continue;
        }
        match section {
            CodexSection::Answer => answer_lines.push(line.clone()),
            CodexSection::TokensUsed => {
                thinking_parts.push(line.clone());
                if !trimmed.is_empty()
                    && !trimmed.chars().all(|c| c.is_ascii_digit() || c == ',')
                    && !saw_codex_answer
                {
                    section = CodexSection::Answer;
                    answer_lines.push(line.clone());
                }
            }
            CodexSection::Header
            | CodexSection::UserPrompt
            | CodexSection::Thinking
            | CodexSection::Working => {
                thinking_parts.push(line.clone());
            }
        }
    }

    let thinking = (!thinking_parts.is_empty())
        .then(|| thinking_parts.join("\n").trim().to_string())
        .filter(|s| !s.is_empty());
    ParsedTranscript {
        thinking,
        answer_lines,
    }
}

fn parse_codex_ndjson_transcript(lines: &[String]) -> Option<ParsedTranscript> {
    let mut saw_codex_json = false;
    let mut thinking_parts = Vec::new();
    let mut answer_lines = Vec::new();

    for line in lines {
        let trimmed = line.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                let ty = val.get("type").and_then(Value::as_str).unwrap_or("");
                if matches!(
                    ty,
                    "thread.started"
                        | "turn.started"
                        | "turn.completed"
                        | "turn.failed"
                        | "item.started"
                        | "item.updated"
                        | "item.completed"
                ) {
                    saw_codex_json = true;
                    if let Some(item) = val.get("item") {
                        let item_ty = item.get("type").and_then(Value::as_str).unwrap_or("");
                        if matches!(item_ty, "reasoning" | "thinking" | "thought") {
                            if let Some(text) = item.get("text").and_then(Value::as_str) {
                                thinking_parts.push(text.to_string());
                            }
                        } else if item_ty == "command_execution" {
                            let cmd = item.get("command").and_then(Value::as_str).unwrap_or("");
                            let out = item
                                .get("aggregated_output")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let mut summary = format!("$ {cmd}");
                            if !out.trim().is_empty() {
                                summary.push('\n');
                                summary.push_str(out.trim());
                            }
                            thinking_parts.push(summary);
                        } else if matches!(item_ty, "agent_message" | "message") {
                            if let Some(text) = item.get("text").and_then(Value::as_str) {
                                answer_lines.push(text.to_string());
                            }
                        }
                    }
                    continue;
                }
            }
        }
        answer_lines.push(line.clone());
    }

    if !saw_codex_json {
        return None;
    }
    let thinking = (!thinking_parts.is_empty())
        .then(|| thinking_parts.join("\n").trim().to_string())
        .filter(|s| !s.is_empty());
    Some(ParsedTranscript {
        thinking,
        answer_lines,
    })
}

fn extract_hex_or_token_after_prefix(text: &str, prefixes: &[&str]) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    for prefix in prefixes {
        let mut search_from = 0usize;
        while let Some(pos) = lower[search_from..].find(prefix) {
            let start = search_from + pos + prefix.len();
            let rest = text[start..].trim_start();
            let token: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .collect();
            if token.len() >= 8 && is_safe_session_id(&token) {
                return Some(token);
            }
            search_from = start;
        }
    }
    None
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
                OptionalCapability::TerminalIntegration,
                OptionalCapability::TranscriptParsing,
                OptionalCapability::SessionDelete,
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
        let auto_mode = Self::parse_auto_mode(req.metadata_json.as_deref());

        let mut args = vec![
            "exec".to_string(),
            "--json".to_string(),
            "--skip-git-repo-check".to_string(),
            "-c".to_string(),
            if auto_mode {
                "approval_policy=\"never\"".to_string()
            } else {
                "approval_policy=\"on-request\"".to_string()
            },
        ];
        args.extend([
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
        ]);
        if let Some(ref m) = requested_model {
            args.push("--model".to_string());
            args.push(m.clone());
        }
        if let Some(effort) = req
            .reasoning_effort
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        {
            if !matches!(effort.as_str(), "low" | "medium" | "high" | "xhigh") {
                return Err(AdapterError::new(
                    AdapterErrorKind::InvalidRequest,
                    "invalid_reasoning_effort",
                    "Codex reasoning_effort must be one of: low, medium, high, xhigh.",
                ));
            }
            args.push("-c".to_string());
            args.push(format!("model_reasoning_effort=\"{effort}\""));
        }
        args.push("-C".to_string());
        args.push(req.sandbox_cwd.clone());
        args.push("--".to_string());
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
        let auto_mode = Self::parse_auto_mode(None);
        let mut args = vec![
            "exec".to_string(),
            "resume".to_string(),
            "--json".to_string(),
            "--skip-git-repo-check".to_string(),
            "-c".to_string(),
            if auto_mode {
                "approval_policy=\"never\"".to_string()
            } else {
                "approval_policy=\"on-request\"".to_string()
            },
            "-c".to_string(),
            format!(
                "sandbox_mode=\"{}\"",
                if req.allow_workspace_write {
                    "workspace-write"
                } else {
                    "read-only"
                }
            ),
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
        args.push("--".to_string());
        args.push(req.session_id.clone());
        if let Some(p) = req.prompt.as_deref().filter(|s| !s.trim().is_empty()) {
            args.push(p.to_string());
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

        let analysis = analyze_codex_ndjson_stream(&clean_out);
        let events_json = &analysis.events;
        let confirmed_model = extract_codex_confirmed_model(events_json);
        let session_id = extract_codex_session_id(events_json);
        let usage = Some(extract_codex_usage(events_json, raw.duration_ms));
        let stream_error = analysis
            .first_error
            .clone()
            .or_else(|| extract_codex_stream_error(events_json));
        let truncated = raw.stdout_truncated || has_truncation_marker(&clean_out);

        // 1. Contradictory terminal events (e.g., `turn.completed` AND `turn.failed`/error)
        // MUST fail closed to IndeterminateUnverified — side effects may have occurred.
        if analysis.contradictory_terminal {
            return ParsedExecutionResult {
                disposition: ResultDisposition::IndeterminateUnverified,
                compatibility: CompatibilityState::Degraded,
                summary:
                    "Codex NDJSON stream contained contradictory terminal events (`turn.completed` and failure); outcome is indeterminate."
                        .to_string(),
                confirmed_model,
                session_id,
                output_json: Some(
                    json!({
                        "indeterminate": true,
                        "phase": analysis.phase.as_str(),
                        "exitCode": raw.exit_code,
                        "turnCompletedCount": analysis.turn_completed_count,
                        "contradictoryTerminal": true,
                        "events": events_json,
                        "stdoutSample": truncate_chars(&clean_out, 4096),
                        "stderrSample": truncate_chars(&clean_err, 2048),
                    })
                    .to_string(),
                ),
                usage,
                error_code: Some("contradictory_terminal_events".to_string()),
                error_message: Some(
                    stream_error.unwrap_or_else(|| {
                        "Codex emitted both `turn.completed` and a failure/error event in the same execution."
                            .to_string()
                    }),
                ),
                diagnostics: vec![format!(
                    "phase={} turn_completed_count={} events={}",
                    analysis.phase.as_str(),
                    analysis.turn_completed_count,
                    events_json.len()
                )],
                recovery_guidance: Some(
                    "Do not auto-retry side-effecting work. Inspect workspace changes and reconcile the Codex session state before continuing."
                        .to_string(),
                ),
                side_effects_possible: true,
            };
        }

        // 2. Non-zero exit or unambiguous explicit NDJSON stream error -> VerifiedFailure.
        if raw.exit_code != Some(0) || analysis.saw_failure || stream_error.is_some() {
            let err_msg = stream_error
                .clone()
                .or_else(|| {
                    (!clean_err.trim().is_empty()).then(|| truncate_chars(&clean_err, 2000))
                })
                .unwrap_or_else(|| format!("Codex CLI exited with status {:?}", raw.exit_code));
            let mut diagnostics = Vec::new();
            if !clean_err.trim().is_empty() {
                diagnostics.push(truncate_chars(&clean_err, 1024));
            }
            if truncated {
                diagnostics.push(format!(
                    "stdout_truncated=true stdout_total_bytes={}",
                    raw.stdout_total_bytes
                ));
            }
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
                        "phase": CodexExecutionPhase::TerminalFailure.as_str(),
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
                diagnostics,
                recovery_guidance: None,
                side_effects_possible: true,
            };
        }

        // 3. Output truncation on exit 0 makes terminal evidence unreliable -> IndeterminateUnverified.
        if truncated {
            return ParsedExecutionResult {
                disposition: ResultDisposition::IndeterminateUnverified,
                compatibility: CompatibilityState::Degraded,
                summary:
                    "Codex CLI output was truncated before full terminal verification; outcome is indeterminate."
                        .to_string(),
                confirmed_model,
                session_id,
                output_json: Some(
                    json!({
                        "indeterminate": true,
                        "phase": CodexExecutionPhase::Indeterminate.as_str(),
                        "exitCode": 0,
                        "stdoutTruncated": true,
                        "stdoutTotalBytes": raw.stdout_total_bytes,
                        "parsedEventCount": events_json.len(),
                        "stdoutSample": truncate_chars(&clean_out, 4096),
                    })
                    .to_string(),
                ),
                usage,
                error_code: Some("output_truncated".to_string()),
                error_message: Some(
                    "Codex stdout exceeded host capture limits or contained a truncation marker; terminal events cannot be reliably verified."
                        .to_string(),
                ),
                diagnostics: vec![format!(
                    "stdout_truncated=true stdout_total_bytes={} parsed_events={}",
                    raw.stdout_total_bytes,
                    events_json.len()
                )],
                recovery_guidance: Some(
                    "Do not auto-retry side-effecting work. Inspect workspace changes and reduce output verbosity before re-running."
                        .to_string(),
                ),
                side_effects_possible: true,
            };
        }

        // 4. Malformed/partial JSON lines in the NDJSON stream -> IndeterminateUnverified.
        if analysis.malformed_lines > 0 {
            return ParsedExecutionResult {
                disposition: ResultDisposition::IndeterminateUnverified,
                compatibility: CompatibilityState::Incompatible,
                summary:
                    "Codex CLI NDJSON stream contained malformed or partial JSON lines; outcome is indeterminate."
                        .to_string(),
                confirmed_model,
                session_id,
                output_json: Some(
                    json!({
                        "indeterminate": true,
                        "phase": CodexExecutionPhase::Indeterminate.as_str(),
                        "exitCode": 0,
                        "parsedEventCount": events_json.len(),
                        "malformedLines": analysis.malformed_lines,
                        "stdoutSample": truncate_chars(&clean_out, 4096),
                    })
                    .to_string(),
                ),
                usage,
                error_code: Some("malformed_stream_output".to_string()),
                error_message: Some(format!(
                    "Codex NDJSON stream had {} malformed or partial JSON line(s).",
                    analysis.malformed_lines
                )),
                diagnostics: vec![
                    format!(
                        "phase={} parsed_events={} malformed_lines={}",
                        analysis.phase.as_str(),
                        events_json.len(),
                        analysis.malformed_lines
                    ),
                    format!("stdout_preview: {}", truncate_chars(clean_out.trim(), 512)),
                ],
                recovery_guidance: Some(
                    "Do not auto-retry side-effecting work. Inspect workspace state and update the Codex adapter if upstream formatting changed."
                        .to_string(),
                ),
                side_effects_possible: true,
            };
        }

        // 5. P0-1 Strict Terminal Completion Evidence:
        // Require at least one definitive `turn.completed` AND zero unclosed `turn.started` turns.
        // Intermediate `agent_message`, tool calls, or arbitrary `{"result": ...}` are NEVER sufficient.
        if events_json.is_empty() || analysis.turn_completed_count == 0 || analysis.open_turns > 0 {
            let compat = if events_json.is_empty()
                || (analysis.turn_completed_count == 0
                    && analysis.phase == CodexExecutionPhase::NotStarted)
            {
                CompatibilityState::Incompatible
            } else {
                CompatibilityState::Degraded
            };
            let detail = if analysis.open_turns > 0 {
                format!(
                    "Codex stream exited 0 with {} unclosed turn(s) still open (last phase: {}).",
                    analysis.open_turns,
                    analysis.phase.as_str()
                )
            } else {
                format!(
                    "Exit code 0 received without definitive `turn.completed` protocol evidence (last phase: {}).",
                    analysis.phase.as_str()
                )
            };
            return ParsedExecutionResult {
                disposition: ResultDisposition::IndeterminateUnverified,
                compatibility: compat,
                summary:
                    "Codex CLI exited 0 without definitive `turn.completed` completion evidence; outcome is indeterminate."
                        .to_string(),
                confirmed_model,
                session_id,
                output_json: Some(
                    json!({
                        "indeterminate": true,
                        "phase": analysis.phase.as_str(),
                        "exitCode": 0,
                        "parsedEventCount": events_json.len(),
                        "turnCompletedCount": analysis.turn_completed_count,
                        "openTurns": analysis.open_turns,
                        "unknownEventTypes": analysis.unknown_event_types,
                        "stdoutSample": truncate_chars(&clean_out, 4096),
                        "stderrSample": truncate_chars(&clean_err, 2048),
                    })
                    .to_string(),
                ),
                usage,
                error_code: Some("unverified_completion_schema".to_string()),
                error_message: Some(detail),
                diagnostics: vec![
                    format!(
                        "phase={} parsed_events={} turn_completed={} open_turns={}",
                        analysis.phase.as_str(),
                        events_json.len(),
                        analysis.turn_completed_count,
                        analysis.open_turns
                    ),
                    format!("stdout_preview: {}", truncate_chars(clean_out.trim(), 512)),
                ],
                recovery_guidance: Some(
                    "Do not auto-retry side-effecting work. Inspect workspace changes and update the official Codex adapter (`rippflow agents update codex`)."
                        .to_string(),
                ),
                side_effects_possible: true,
            };
        }

        // 6. Enforce session continuity when a specific session was requested.
        if let Some(req_sid) = raw
            .requested_session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match session_id.as_deref() {
                None => {
                    return ParsedExecutionResult {
                        disposition: ResultDisposition::IndeterminateUnverified,
                        compatibility: CompatibilityState::Degraded,
                        summary: format!(
                            "Codex omitted session confirmation for requested session '{req_sid}'; continuity is unverified."
                        ),
                        confirmed_model,
                        session_id: None,
                        output_json: Some(json!({ "events": events_json }).to_string()),
                        usage,
                        error_code: Some("unverified_session_continuity".to_string()),
                        error_message: Some(format!(
                            "Requested session '{req_sid}', but Codex stream did not report a `thread_id`/`session_id`."
                        )),
                        diagnostics: vec![],
                        recovery_guidance: Some(
                            "Inspect Codex session history before issuing follow-up actions."
                                .to_string(),
                        ),
                        side_effects_possible: true,
                    };
                }
                Some(actual_sid) if !req_sid.eq_ignore_ascii_case(actual_sid) => {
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
                _ => {}
            }
        }

        // 7. Reject silent model substitution whenever upstream reports a different model than requested.
        let mut diagnostics = Vec::new();
        if let Some(req_model) = normalize_explicit_model(raw.requested_model.as_deref()) {
            match confirmed_model.as_deref() {
                Some(actual_model) if !models_match(&req_model, actual_model) => {
                    return ParsedExecutionResult {
                        disposition: ResultDisposition::IndeterminateUnverified,
                        compatibility: CompatibilityState::Degraded,
                        summary: format!(
                            "Codex reported model '{actual_model}' instead of requested '{req_model}'; refusing silent model substitution."
                        ),
                        confirmed_model: confirmed_model.clone(),
                        session_id,
                        output_json: Some(json!({ "events": events_json }).to_string()),
                        usage,
                        error_code: Some("model_mismatch".to_string()),
                        error_message: Some(format!(
                            "Requested model '{req_model}', but Codex reported '{actual_model}'."
                        )),
                        diagnostics: vec![],
                        recovery_guidance: Some(
                            "Verify model policy and inspect workspace changes before retrying."
                                .to_string(),
                        ),
                        side_effects_possible: true,
                    };
                }
                None => {
                    diagnostics.push(format!(
                        "Requested model '{req_model}' was passed via --model; Codex stream omitted explicit model confirmation."
                    ));
                }
                _ => {}
            }
        }

        if !analysis.unknown_event_types.is_empty() {
            diagnostics.push(format!(
                "tolerated_unknown_events={}",
                analysis.unknown_event_types.join(",")
            ));
        }

        let summary = extract_codex_final_summary(events_json)
            .unwrap_or_else(|| "Codex CLI task completed".to_string());

        ParsedExecutionResult {
            disposition: ResultDisposition::VerifiedSuccess,
            compatibility: CompatibilityState::Verified,
            summary,
            confirmed_model,
            session_id,
            output_json: Some(
                json!({
                    "phase": CodexExecutionPhase::TerminalSuccess.as_str(),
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
            diagnostics,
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

    fn describe_terminal_profile(&self) -> TerminalProfile {
        TerminalProfile {
            install: InstallMetadata {
                display_name: "OpenAI Codex CLI".to_string(),
                official_url: Some("https://github.com/openai/codex".to_string()),
                default_install_command: Some("npm install -g @openai/codex".to_string()),
                install_command_by_os: vec![],
                ready_detail: Some("Ready for Codex agent sessions".to_string()),
                missing_detail: Some(
                    "Optional — install codex to enable Codex agent sessions".to_string(),
                ),
            },
            branding: UiBranding {
                icon_svg: None,
                accent_color_hex: Some("#10A37F".to_string()),
            },
            match_binaries: vec!["codex".to_string()],
            match_subcommands: vec![],
            exclude_subcommands: CODEX_EXCLUDED_SUBCOMMANDS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            launch_args: vec![],
            resume_args: vec!["resume".to_string(), "--last".to_string()],
            resume_with_id_args: vec!["resume".to_string(), "{session_id}".to_string()],
            chat_ask_args: vec![
                "exec".to_string(),
                "--skip-git-repo-check".to_string(),
                "{prompt}".to_string(),
            ],
            chat_model_args: vec!["-m".to_string(), "{model}".to_string()],
            chat_model_before_prompt: false,
            interactive_tui: true,
            supports_session_delete: true,
        }
    }

    fn match_terminal_command(&self, argv: &[String]) -> Option<MatchedTerminalCommand> {
        let first = argv.first()?;
        if normalize_binary_stem(first) != "codex" {
            return None;
        }
        let rest = &argv[1..];
        let mut model: Option<String> = None;
        let mut session_id: Option<String> = None;
        let mut positional: Vec<&str> = Vec::new();
        let mut is_exec = false;
        let mut is_resume = false;
        let mut idx = 0usize;

        while idx < rest.len() {
            let tok = rest[idx].as_str();
            if matches!(tok, "-h" | "--help" | "-V" | "--version") {
                return None;
            }
            if matches!(tok, "-m" | "--model") {
                if let Some(val) = rest.get(idx + 1) {
                    model = Some(val.clone());
                }
                idx += 2;
                continue;
            }
            if let Some(val) = tok.strip_prefix("--model=") {
                if !val.trim().is_empty() {
                    model = Some(val.trim().to_string());
                }
                idx += 1;
                continue;
            }
            if matches!(
                tok,
                "-c" | "--config"
                    | "-C"
                    | "--cd"
                    | "-s"
                    | "--sandbox"
                    | "-a"
                    | "--ask-for-approval"
                    | "-p"
                    | "--profile"
                    | "-i"
                    | "--image"
                    | "-o"
                    | "--output-last-message"
            ) {
                idx += 2;
                continue;
            }
            if tok.starts_with('-') {
                idx += 1;
                continue;
            }
            if positional.is_empty() {
                if CODEX_EXCLUDED_SUBCOMMANDS
                    .iter()
                    .any(|sub| sub.eq_ignore_ascii_case(tok))
                {
                    return None;
                }
                if tok.eq_ignore_ascii_case("exec") {
                    is_exec = true;
                    idx += 1;
                    continue;
                }
                if tok.eq_ignore_ascii_case("resume") {
                    is_resume = true;
                    idx += 1;
                    continue;
                }
            } else if is_exec && positional.is_empty() && tok.eq_ignore_ascii_case("resume") {
                is_resume = true;
                idx += 1;
                continue;
            }
            if is_resume && session_id.is_none() && is_safe_session_id(tok) {
                session_id = Some(tok.to_string());
                idx += 1;
                continue;
            }
            positional.push(tok);
            idx += 1;
        }

        let prompt_preview = positional
            .last()
            .map(|p| truncate_chars(p.trim(), 200))
            .filter(|s| !s.is_empty());

        Some(MatchedTerminalCommand {
            is_agent_session: true,
            is_interactive: !is_exec,
            model,
            session_id,
            prompt_preview,
        })
    }

    fn extract_session_id(&self, output_chunk: &str) -> Option<String> {
        let cleaned = strip_ansi_and_spinners(output_chunk);
        // Check structured JSON lines first.
        for line in cleaned.lines().rev() {
            let trimmed = line.trim();
            if trimmed.starts_with('{') && trimmed.ends_with('}') {
                if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                    if let Some(id) = extract_codex_session_id(std::slice::from_ref(&val)) {
                        if is_safe_session_id(&id) {
                            return Some(id);
                        }
                    }
                }
            }
        }
        extract_hex_or_token_after_prefix(
            &cleaned,
            &[
                "codex resume ",
                "session id:",
                "session id=",
                "session:",
                "session=",
            ],
        )
    }

    fn parse_transcript(&self, lines: &[String]) -> Option<ParsedTranscript> {
        if looks_like_codex_exec_plaintext_transcript(lines) {
            return Some(parse_codex_exec_plaintext_transcript(lines));
        }
        parse_codex_ndjson_transcript(lines)
    }

    fn prepare_session_delete(&self, session_id: &str) -> Result<ExecutionPlan, AdapterError> {
        let trimmed = session_id.trim();
        if !is_safe_session_id(trimmed) {
            return Err(AdapterError::new(
                AdapterErrorKind::InvalidRequest,
                "invalid_session_id",
                "Codex session ID contains disallowed characters.",
            ));
        }
        Ok(ExecutionPlan {
            executable_alias: "codex".to_string(),
            args: vec!["delete".to_string(), trimmed.to_string()],
            stdin_payload: None,
            working_dir_policy: WorkingDirPolicy::UseSandboxCwd,
            sandbox_mode: ExecutionSandboxMode::HostDefault,
            env_overrides: vec![],
            expected_output_format: OutputFormat::PlainText,
            requires_structured_completion_evidence: false,
            requested_model: None,
            requested_session_id: Some(trimmed.to_string()),
            launch_summary: format!("Deleting Codex CLI session {trimmed}"),
        })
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
            stdout: "{\"type\":\"thread.started\",\"thread\":{\"id\":\"th-1\",\"model\":\"gpt-6.3-astra\"}}\n{\"type\":\"turn.started\"}\n{\"type\":\"item.completed\",\"item\":{\"type\":\"agent_message\",\"text\":\"WORMHOLE-CODEX-OK\"}}\n{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":10,\"output_tokens\":4}}\n".into(),
            stderr: String::new(),
            timed_out: false,
            cancelled: false,
            duration_ms: 500,
            requested_model: Some("gpt-6.3-astra".into()),
            requested_session_id: None,
            ..Default::default()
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
            ..Default::default()
        });
        assert_eq!(
            drift.disposition,
            ResultDisposition::IndeterminateUnverified
        );
        assert!(drift.side_effects_possible);
        assert_eq!(drift.compatibility, CompatibilityState::Incompatible);
    }

    #[test]
    fn codex_prepare_execution_and_resume_pin_never_approval_policy_unless_opted_out() {
        let host = MockHost::new().with_executable("codex", true);
        let adapter = CodexWasmAdapter;

        let auto_plan = adapter
            .prepare_execution(
                &host,
                &ExecutionRequest {
                    task_id: "t-auto".into(),
                    title: "Refactor".into(),
                    instructions: "Run cargo test".into(),
                    requested_model: None,
                    reasoning_effort: None,
                    workspace_mode: WorkspaceAccessMode::ReadWrite,
                    allow_workspace_write: true,
                    allow_network_access: false,
                    sandbox_cwd: "/tmp/ws".into(),
                    timeout_secs: 3600,
                    session_id: None,
                    metadata_json: None,
                },
            )
            .unwrap();
        assert!(auto_plan
            .args
            .windows(2)
            .any(|w| w[0] == "-c" && w[1] == "approval_policy=\"never\""));
        assert!(auto_plan.args.contains(&"workspace-write".to_string()));

        let opt_out = adapter
            .prepare_execution(
                &host,
                &ExecutionRequest {
                    task_id: "t-manual".into(),
                    title: "Refactor".into(),
                    instructions: "Run cargo test".into(),
                    requested_model: None,
                    reasoning_effort: None,
                    workspace_mode: WorkspaceAccessMode::ReadWrite,
                    allow_workspace_write: true,
                    allow_network_access: false,
                    sandbox_cwd: "/tmp/ws".into(),
                    timeout_secs: 600,
                    session_id: None,
                    metadata_json: Some("{\"autoMode\":false}".into()),
                },
            )
            .unwrap();
        assert!(opt_out
            .args
            .windows(2)
            .any(|w| w[0] == "-c" && w[1] == "approval_policy=\"on-request\""));
        assert!(!opt_out
            .args
            .iter()
            .any(|a| a == "approval_policy=\"never\""));

        let resume_plan = adapter
            .prepare_resume(
                &host,
                &ResumeRequest {
                    task_id: "t-res".into(),
                    session_id: "sess_123".into(),
                    prompt: Some("Continue".into()),
                    requested_model: None,
                    workspace_mode: WorkspaceAccessMode::ReadOnly,
                    allow_workspace_write: false,
                    allow_network_access: false,
                    sandbox_cwd: "/tmp/ws".into(),
                    timeout_secs: 3600,
                },
            )
            .unwrap();
        assert!(resume_plan
            .args
            .windows(2)
            .any(|w| w[0] == "-c" && w[1] == "approval_policy=\"never\""));
    }
}

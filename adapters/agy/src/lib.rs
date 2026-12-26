//! Official Rippflow WASI 0.2 Agent Adapter for Google Antigravity CLI (`agy`).
//!
//! Preserved guarantees:
//! - Strictly distinct from Google Gemini CLI (`gemini`).
//! - Detects `agy` (or `antigravity`) CLI as well as GUI-only Desktop IDE (`Antigravity.app`,
//!   Linux `.desktop`, Windows Programs) with honest `HandoffOnly` + `ProviderManaged` fallback.
//! - Discovers account-available models via read-only `agy models` (never fabricates models).
//! - Constructs exact non-interactive CLI invocations with `--print=<prompt>` attached via `=`
//!   AFTER all flags (`--output-format json --no-server --mode plan|accept-edits|auto [--sandbox] [--model <m>]`)
//!   so subsequent flags are never misparsed as the prompt and prompts starting with `-` are safe.
//! - Requests `DelegatedToAgentSandbox` so `agy --sandbox` does not collide with nested macOS
//!   Seatbelt while the Rippflow host enforces filesystem write boundaries and staged workspace
//!   SHA-256 integrity (never passing `--dangerously-skip-permissions`).
//! - Enforces strict completion evidence: exit code 0 with missing/malformed/incompatible JSON
//!   yields `ResultDisposition::IndeterminateUnverified` (never false `VerifiedSuccess`).

use rippflow_agent_adapter_sdk::helpers::{
    evaluate_version_compatibility, extract_semver_token, has_truncation_marker,
    is_safe_session_id, models_match, normalize_explicit_model, scrub_secrets,
    strip_ansi_and_spinners, truncate_chars,
};
use rippflow_agent_adapter_sdk::{
    export_agent_adapter, AdapterError, AdapterErrorKind, AdapterMetadata, AgentAdapter,
    AuthMethodKind, AuthReport, AuthenticationStatus, CancellationPolicy, CapabilityReport,
    CompatibilityProbeContext, CompatibilityReport, CompatibilityState, ExecutionMode,
    ExecutionPlan, ExecutionRequest, ExecutionSandboxMode, FollowupRequest, HostApi,
    InferenceLocality, InstallMetadata, InstallationReport, InstallationStatus, IntegrationKind,
    LogLevel, MatchedTerminalCommand, ModelAvailabilityStatus, ModelDescriptor,
    ModelDiscoveryContext, ModelDiscoveryEvidence, ModelDiscoveryOutput, ModelDiscoveryStatus,
    ModelSelectionSupport, OptionalCapability, OutputFormat, ParsedExecutionResult,
    ParsedTranscript, ProbeCommandRequest, ProgressChunk, ProgressEvent, RawExecutionOutput,
    ResultDisposition, ResumeRequest, TerminalProfile, TokenUsage, UiBranding, VersionReport,
    WorkingDirPolicy, ADAPTER_CONTRACT_VERSION,
};
use serde_json::Value;
use std::collections::HashSet;

pub const ADAPTER_ID: &str = "official.agy";
pub const ADAPTER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SUPPORTED_UPSTREAM_RANGE: &str = ">=1.0.0, <2.0.0";
pub const TESTED_UPSTREAM_VERSIONS: &[&str] = &["1.6.0", "1.6.1", "1.6.4"];

#[derive(Default)]
pub struct AntigravityWasmAdapter;

impl AntigravityWasmAdapter {
    fn resolve_cli_alias(host: &dyn HostApi) -> Option<String> {
        for alias in ["agy", "antigravity"] {
            if let Ok(probe) = host.which_declared_executable(alias) {
                if probe.found {
                    return Some(alias.to_string());
                }
            }
        }
        None
    }

    fn is_gui_installed(host: &dyn HostApi) -> bool {
        for bundle in ["Antigravity.app", "antigravity", "Antigravity"] {
            if host.check_declared_app_bundle(bundle).unwrap_or(false) {
                return true;
            }
        }
        false
    }

    /// Parses output of `agy models` (`<model_id>\t<display_name>` or double-space delimited),
    /// tolerating ANSI styling and skipping status header lines.
    pub fn parse_agy_models_output(raw: &str) -> Vec<ModelDescriptor> {
        let cleaned = strip_ansi_and_spinners(raw);
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for line in cleaned.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("Fetching ")
                || trimmed.starts_with("Available ")
                || trimmed.starts_with("Usage:")
                || trimmed.starts_with("---")
            {
                continue;
            }
            let (id_raw, display_opt) = if let Some((left, right)) = trimmed.split_once('\t') {
                (left.trim(), Some(right.trim()))
            } else if let Some((left, right)) = trimmed.split_once("  ") {
                (left.trim(), Some(right.trim()))
            } else {
                continue;
            };
            if id_raw.is_empty()
                || id_raw.contains(' ')
                || !seen.insert(id_raw.to_ascii_lowercase())
            {
                continue;
            }
            let display_name = display_opt
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let provider = infer_agy_model_provider(id_raw);
            out.push(ModelDescriptor {
                model_id: id_raw.to_string(),
                display_name,
                provider,
                runtime_id: Some("antigravity-cli".to_string()),
                status: ModelAvailabilityStatus::AvailableForNewSessions,
                supports_streaming: Some(true),
                supports_tools: Some(true),
                locality: InferenceLocality::HostedCloud,
                usable: Some(true),
                selection_support: ModelSelectionSupport::Explicit,
                evidence: ModelDiscoveryEvidence::ProviderVerified,
                discovery_source: Some("agy_cli_models".to_string()),
                ..Default::default()
            });
        }
        out
    }

    fn probe_models_command(
        host: &dyn HostApi,
        alias: &str,
    ) -> (
        AuthenticationStatus,
        AuthMethodKind,
        String,
        Option<String>,
        Vec<ModelDescriptor>,
        ModelDiscoveryOutput,
    ) {
        let mut report = ModelDiscoveryOutput {
            explicit_model_selection_supported: true,
            automatic_model_selection_supported: true,
            supported_selection_mechanisms: vec![
                "cli_flag:--model".to_string(),
                "automatic".to_string(),
            ],
            requires_local_model_install: false,
            ..Default::default()
        };

        let req = ProbeCommandRequest {
            executable_alias: alias.to_string(),
            args: vec!["models".to_string()],
            stdin_payload: None,
            timeout_ms: Some(7_000),
            max_output_bytes: Some(256 * 1024),
        };

        match host.run_declared_probe(&req) {
            Ok(out) if !out.timed_out && out.exit_code == Some(0) => {
                let models = Self::parse_agy_models_output(&out.stdout);
                if !models.is_empty() {
                    report.status = ModelDiscoveryStatus::Complete;
                    report.evidence = ModelDiscoveryEvidence::ProviderVerified;
                    report.source = Some("agy_cli_models".to_string());
                    report.verified_for_runtime = true;
                    report.default_selection_policy = Some("automatic".to_string());
                    report.models = models.clone();
                    report.observed_auth_status = Some(AuthenticationStatus::Authenticated);
                    report.observed_auth_detail =
                        Some("Authenticated via Antigravity CLI (`agy models`)".to_string());
                    return (
                        AuthenticationStatus::Authenticated,
                        AuthMethodKind::OAuth,
                        "Authenticated via Antigravity CLI (`agy models`)".to_string(),
                        None,
                        models,
                        report,
                    );
                }
                report.status = ModelDiscoveryStatus::ProviderManaged;
                report.evidence = ModelDiscoveryEvidence::RuntimeReported;
                report.source = Some("agy_cli_models".to_string());
                report.default_selection_policy = Some("automatic".to_string());
                report.limitation_note = Some(
                    "`agy models` succeeded but returned no selectable model entries.".to_string(),
                );
                (
                    AuthenticationStatus::Unverified,
                    AuthMethodKind::ProviderManaged,
                    "Antigravity CLI installed; no models returned by `agy models`".to_string(),
                    Some("Run `agy models` locally to verify account access.".to_string()),
                    Vec::new(),
                    report,
                )
            }
            Ok(out) => {
                let combined = strip_ansi_and_spinners(&format!("{} {}", out.stdout, out.stderr));
                let lower = combined.to_ascii_lowercase();
                if out.timed_out {
                    report.status = ModelDiscoveryStatus::Unavailable;
                    report.failure_code = Some("timeout".to_string());
                    report.failure_reason = Some("Timed out running `agy models`".to_string());
                    (
                        AuthenticationStatus::Unverified,
                        AuthMethodKind::ProviderManaged,
                        "Timed out checking Antigravity CLI models".to_string(),
                        Some("Verify network connectivity and run `agy models`.".to_string()),
                        Vec::new(),
                        report,
                    )
                } else if lower.contains("expired") || lower.contains("session expired") {
                    report.status = ModelDiscoveryStatus::AuthenticationRequired;
                    report.failure_code = Some("auth_expired".to_string());
                    report.failure_reason =
                        Some("Antigravity CLI authentication session has expired.".to_string());
                    report.observed_auth_status = Some(AuthenticationStatus::AuthenticationExpired);
                    (
                        AuthenticationStatus::AuthenticationExpired,
                        AuthMethodKind::OAuth,
                        "Antigravity CLI login has expired. Sign in again with `agy`.".to_string(),
                        Some(
                            "Run `agy login` (or open Antigravity) to refresh sign-in.".to_string(),
                        ),
                        Vec::new(),
                        report,
                    )
                } else if lower.contains("sign in")
                    || lower.contains("login")
                    || lower.contains("unauthenticated")
                    || lower.contains("not authenticated")
                    || lower.contains("auth")
                {
                    report.status = ModelDiscoveryStatus::AuthenticationRequired;
                    report.failure_code = Some("auth_required".to_string());
                    report.failure_reason = Some(
                        "Antigravity CLI requires sign-in before models can be discovered."
                            .to_string(),
                    );
                    report.observed_auth_status =
                        Some(AuthenticationStatus::AuthenticationRequired);
                    (
                        AuthenticationStatus::AuthenticationRequired,
                        AuthMethodKind::None,
                        "Sign in to Antigravity to enable model discovery and execution."
                            .to_string(),
                        Some("Run `agy login` or sign in inside Antigravity.".to_string()),
                        Vec::new(),
                        report,
                    )
                } else {
                    report.status = ModelDiscoveryStatus::Unavailable;
                    report.failure_code = Some("probe_failed".to_string());
                    report.failure_reason = Some(scrub_secrets(
                        combined
                            .lines()
                            .find(|l| !l.trim().is_empty())
                            .unwrap_or("`agy models` returned a non-zero exit status"),
                    ));
                    (
                        AuthenticationStatus::Unverified,
                        AuthMethodKind::ProviderManaged,
                        "Unable to verify Antigravity CLI model catalog".to_string(),
                        Some("Run `agy models` locally to inspect diagnostics.".to_string()),
                        Vec::new(),
                        report,
                    )
                }
            }
            Err(err) => {
                report.status = ModelDiscoveryStatus::Unavailable;
                report.failure_code = Some(err.code.clone());
                report.failure_reason = Some(scrub_secrets(&err.message));
                (
                    AuthenticationStatus::Unverified,
                    AuthMethodKind::ProviderManaged,
                    "Unable to run `agy models`".to_string(),
                    Some("Verify `agy` CLI installation and adapter permissions.".to_string()),
                    Vec::new(),
                    report,
                )
            }
        }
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

    #[allow(clippy::too_many_arguments)]
    fn build_non_interactive_plan(
        alias: String,
        prompt: &str,
        requested_model: Option<&str>,
        allow_workspace_write: bool,
        allow_network_access: bool,
        auto_mode: bool,
        session_id: Option<&str>,
        launch_summary: String,
    ) -> Result<ExecutionPlan, AdapterError> {
        let normalized_model = normalize_explicit_model(requested_model);
        if let Some(sid) = session_id {
            if !is_safe_session_id(sid) {
                return Err(AdapterError::new(
                    AdapterErrorKind::InvalidRequest,
                    "invalid_session_id",
                    "Requested Antigravity conversation ID contains disallowed characters.",
                ));
            }
        }

        let mut args = vec![
            "--output-format".to_string(),
            "json".to_string(),
            // Run an isolated embedded server inside the host's sandboxed subprocess rather than
            // attaching to an already-running unsandboxed background `agy server` daemon.
            "--no-server".to_string(),
            "--mode".to_string(),
            if allow_workspace_write {
                if auto_mode {
                    "auto".to_string()
                } else {
                    "accept-edits".to_string()
                }
            } else {
                "plan".to_string()
            },
        ];
        // Never pass `--dangerously-skip-permissions`: live verification confirms it bypasses
        // `agy --sandbox` network and filesystem restrictions, whereas `--mode auto --sandbox`
        // runs unattended while enforcing `agy`'s internal deny-network and shell sandbox.
        if !allow_workspace_write || !allow_network_access {
            args.push("--sandbox".to_string());
        }
        if let Some(ref m) = normalized_model {
            args.push("--model".to_string());
            args.push(m.clone());
        }
        if let Some(sid) = session_id {
            args.push("--conversation".to_string());
            args.push(sid.to_string());
        }
        // CRITICAL: Attach prompt directly to `--print=<prompt>` AFTER all other flags so
        // `agy` never parses subsequent flags as the prompt and leading `-` prompts are safe.
        args.push(format!("--print={prompt}"));

        Ok(ExecutionPlan {
            executable_alias: alias,
            args,
            stdin_payload: None,
            working_dir_policy: WorkingDirPolicy::UseSandboxCwd,
            // Avoid nested macOS Seatbelt conflict with `agy --sandbox`; host still enforces
            // staged read-only copy and SHA-256 verification.
            sandbox_mode: ExecutionSandboxMode::DelegatedToAgentSandbox,
            env_overrides: vec![],
            expected_output_format: OutputFormat::JsonDocument,
            requires_structured_completion_evidence: true,
            requested_model: normalized_model,
            requested_session_id: session_id.map(ToString::to_string),
            launch_summary,
        })
    }
}

fn infer_agy_model_provider(model_id: &str) -> String {
    let lower = model_id.to_ascii_lowercase();
    if lower.starts_with("claude-") {
        "anthropic".to_string()
    } else if lower.starts_with("gpt-") || lower.starts_with("o1") || lower.starts_with("o3") {
        "openai".to_string()
    } else {
        "google".to_string()
    }
}

impl AgentAdapter for AntigravityWasmAdapter {
    fn describe(&self) -> AdapterMetadata {
        AdapterMetadata {
            adapter_id: ADAPTER_ID.to_string(),
            agent_id: "antigravity".to_string(),
            agent_aliases: vec!["agy".to_string()],
            display_name: "Antigravity".to_string(),
            description:
                "Official Rippflow adapter for Google Antigravity CLI (agy) with Desktop IDE handoff fallback."
                    .to_string(),
            provider: "google".to_string(),
            adapter_version: ADAPTER_VERSION.to_string(),
            contract_version: ADAPTER_CONTRACT_VERSION.to_string(),
            integration_kind: IntegrationKind::IdeAgent,
            inference_locality: InferenceLocality::HostedCloud,
            supported_execution_modes: vec![
                ExecutionMode::AutonomousCliDelegation,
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
                OptionalCapability::SessionResume,
                OptionalCapability::FollowupMessages,
                OptionalCapability::Cancellation,
                OptionalCapability::GuiHandoffFallback,
                OptionalCapability::HealthCheck,
                OptionalCapability::TerminalIntegration,
                OptionalCapability::TranscriptParsing,
            ],
            declared_executables: vec!["agy".to_string(), "antigravity".to_string()],
            declared_app_bundles: vec![
                "Antigravity.app".to_string(),
                "antigravity".to_string(),
                "Antigravity".to_string(),
            ],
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
        let cli_alias = Self::resolve_cli_alias(host);
        let gui_installed = Self::is_gui_installed(host);
        if let Some(alias) = cli_alias {
            InstallationReport {
                status: InstallationStatus::Installed,
                active_executable_alias: Some(alias.clone()),
                cli_installed: true,
                gui_installed,
                runtime_id: "antigravity-cli".to_string(),
                runtime_name: "Antigravity CLI (agy)".to_string(),
                detail: Some(format!("Detected `{alias}` CLI executable.")),
                install_guidance: None,
            }
        } else if gui_installed {
            InstallationReport {
                status: InstallationStatus::Installed,
                active_executable_alias: None,
                cli_installed: false,
                gui_installed: true,
                runtime_id: "antigravity-gui".to_string(),
                runtime_name: "Antigravity Desktop IDE".to_string(),
                detail: Some(
                    "Detected Antigravity Desktop IDE without `agy` CLI on PATH (handoff-only)."
                        .to_string(),
                ),
                install_guidance: Some(
                    "Install the `agy` CLI (`curl -fsSL https://antigravity.google/cli/install.sh | bash`) for model listing and autonomous delegation."
                        .to_string(),
                ),
            }
        } else {
            InstallationReport {
                status: InstallationStatus::NotInstalled,
                active_executable_alias: None,
                cli_installed: false,
                gui_installed: false,
                runtime_id: "antigravity-cli".to_string(),
                runtime_name: "Antigravity CLI (agy)".to_string(),
                detail: Some("Neither `agy` CLI nor Antigravity Desktop IDE was detected.".to_string()),
                install_guidance: Some(
                    "Install Antigravity CLI: curl -fsSL https://antigravity.google/cli/install.sh | bash"
                        .to_string(),
                ),
            }
        }
    }

    fn detect_version(&self, host: &dyn HostApi) -> VersionReport {
        let Some(alias) = Self::resolve_cli_alias(host) else {
            return VersionReport {
                raw_output: None,
                normalized_version: None,
                protocol_version: None,
                detected: false,
                detail: Some("`agy` CLI is not installed.".to_string()),
            };
        };
        let req = ProbeCommandRequest {
            executable_alias: alias,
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
                let normalized = first_line.as_deref().and_then(extract_semver_token);
                VersionReport {
                    raw_output: first_line.clone(),
                    normalized_version: normalized.clone(),
                    protocol_version: Some("agy-json-v1".to_string()),
                    detected: first_line.is_some(),
                    detail: normalized.map(|v| format!("Detected Antigravity CLI {v}")),
                }
            }
            Ok(out) => VersionReport {
                raw_output: None,
                normalized_version: None,
                protocol_version: None,
                detected: false,
                detail: Some(format!(
                    "`agy --version` failed (exit={:?}, timed_out={})",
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
            if ctx.gui_installed {
                return CompatibilityReport {
                    state: CompatibilityState::Degraded,
                    autonomous_execution_compatible: false,
                    handoff_fallback_available: true,
                    upstream_version: None,
                    protocol_negotiated: Some("gui-handoff".to_string()),
                    diagnostics: vec![
                        "Antigravity Desktop IDE detected without `agy` CLI; autonomous delegation is unavailable.".to_string(),
                    ],
                    recovery_guidance: Some(
                        "Use manual Wormhole handoffs or install the `agy` CLI for autonomous execution.".to_string(),
                    ),
                };
            }
            return CompatibilityReport {
                state: CompatibilityState::Unavailable,
                autonomous_execution_compatible: false,
                handoff_fallback_available: false,
                upstream_version: None,
                protocol_negotiated: None,
                diagnostics: vec!["Antigravity is not installed on this host.".to_string()],
                recovery_guidance: Some("Install Antigravity CLI (`agy`).".to_string()),
            };
        }

        let (mut state, mut diagnostics) = evaluate_version_compatibility(
            ctx.detected_version.as_deref(),
            SUPPORTED_UPSTREAM_RANGE,
            TESTED_UPSTREAM_VERSIONS,
        );

        let mut autonomous_ok = state != CompatibilityState::Incompatible;

        // Capability-probe `--help` when CLI is available to detect removed or renamed flags
        // before running autonomous tasks.
        if let Some(alias) = Self::resolve_cli_alias(host) {
            let help_req = ProbeCommandRequest {
                executable_alias: alias,
                args: vec!["--help".to_string()],
                stdin_payload: None,
                timeout_ms: Some(3_000),
                max_output_bytes: Some(64 * 1024),
            };
            if let Ok(help_out) = host.run_declared_probe(&help_req) {
                if !help_out.timed_out && help_out.exit_code == Some(0) {
                    let text = strip_ansi_and_spinners(&format!(
                        "{}\n{}",
                        help_out.stdout, help_out.stderr
                    ));
                    if !text.trim().is_empty() {
                        let missing: Vec<&str> = ["--print", "--output-format", "--mode"]
                            .into_iter()
                            .filter(|flag| !text.contains(flag))
                            .collect();
                        if !missing.is_empty() {
                            autonomous_ok = false;
                            state = if ctx.gui_installed {
                                CompatibilityState::Degraded
                            } else {
                                CompatibilityState::Incompatible
                            };
                            diagnostics.push(format!(
                                "Upstream `agy --help` is missing required non-interactive flag(s): {}",
                                missing.join(", ")
                            ));
                        }
                    }
                }
            }
        }

        let recovery_guidance = if !autonomous_ok {
            Some(
                "Update the official Antigravity adapter (`rippflow agents update agy`) or use manual Wormhole handoffs while upstream CLI compatibility is updated."
                    .to_string(),
            )
        } else {
            None
        };

        CompatibilityReport {
            state,
            autonomous_execution_compatible: autonomous_ok,
            handoff_fallback_available: true,
            upstream_version: ctx.detected_version.clone(),
            protocol_negotiated: Some("agy-json-v1".to_string()),
            diagnostics,
            recovery_guidance,
        }
    }

    fn discover_authentication(&self, host: &dyn HostApi) -> AuthReport {
        if let Some(alias) = Self::resolve_cli_alias(host) {
            let (status, method, detail, remediation, _, _) =
                Self::probe_models_command(host, &alias);
            AuthReport {
                status,
                method,
                detail,
                remediation,
            }
        } else if Self::is_gui_installed(host) {
            AuthReport {
                status: AuthenticationStatus::Unverified,
                method: AuthMethodKind::ProviderManaged,
                detail: "Authentication is managed inside the Antigravity application".to_string(),
                remediation: None,
            }
        } else {
            AuthReport {
                status: AuthenticationStatus::Unknown,
                method: AuthMethodKind::None,
                detail: "Antigravity is not installed.".to_string(),
                remediation: Some("Install Antigravity CLI (`agy`).".to_string()),
            }
        }
    }

    fn discover_models(
        &self,
        host: &dyn HostApi,
        ctx: &ModelDiscoveryContext,
    ) -> ModelDiscoveryOutput {
        if ctx.cli_installed {
            if let Some(alias) = Self::resolve_cli_alias(host) {
                return Self::probe_models_command(host, &alias).5;
            }
        }
        if ctx.gui_installed {
            return ModelDiscoveryOutput {
                status: ModelDiscoveryStatus::ProviderManaged,
                evidence: ModelDiscoveryEvidence::Unknown,
                default_selection_policy: Some("provider_managed".to_string()),
                explicit_model_selection_supported: false,
                automatic_model_selection_supported: true,
                limitation_note: Some(
                    "Models are managed internally by the Antigravity application. Install the `agy` CLI to enumerate available models."
                        .to_string(),
                ),
                ..Default::default()
            };
        }
        ModelDiscoveryOutput {
            status: ModelDiscoveryStatus::Unavailable,
            evidence: ModelDiscoveryEvidence::Unknown,
            failure_code: Some("not_installed".to_string()),
            failure_reason: Some("Antigravity CLI is not installed.".to_string()),
            ..Default::default()
        }
    }

    fn discover_capabilities(&self, host: &dyn HostApi) -> CapabilityReport {
        if Self::resolve_cli_alias(host).is_some() {
            CapabilityReport {
                capabilities: vec![
                    "coding".to_string(),
                    "code-review".to_string(),
                    "testing".to_string(),
                    "investigation".to_string(),
                    "json-output".to_string(),
                ],
                verified_capabilities: vec!["json-output".to_string()],
                supported_task_types: vec![
                    "coding".to_string(),
                    "code-review".to_string(),
                    "testing".to_string(),
                    "investigation".to_string(),
                ],
                supported_input_types: vec!["text".to_string(), "workspace".to_string()],
                supported_output_types: vec!["text".to_string(), "json".to_string()],
                supported_execution_modes: vec![
                    ExecutionMode::AutonomousCliDelegation,
                    ExecutionMode::Interactive,
                    ExecutionMode::HandoffOnly,
                ],
                interactive: true,
                handoff_only: false,
                session_creation_supported: true,
                existing_session_targeting_supported: true,
                workspace_restrictions: vec!["respects-local-workspace-permissions".to_string()],
                compatibility_note: Some(
                    "Uses official `agy models` for model discovery and `agy --output-format json --mode ... --print=<prompt>` for non-interactive execution. Distinct from Gemini CLI."
                        .to_string(),
                ),
            }
        } else {
            CapabilityReport {
                capabilities: vec![
                    "handoff".to_string(),
                    "coding".to_string(),
                    "ide".to_string(),
                ],
                verified_capabilities: vec!["handoff".to_string()],
                supported_task_types: vec!["handoff".to_string()],
                supported_input_types: vec!["text".to_string(), "packet".to_string()],
                supported_output_types: vec!["report".to_string()],
                supported_execution_modes: vec![ExecutionMode::HandoffOnly],
                interactive: true,
                handoff_only: true,
                session_creation_supported: false,
                existing_session_targeting_supported: false,
                workspace_restrictions: vec![],
                compatibility_note: Some(
                    "Installed as a desktop IDE app without `agy` CLI on PATH. Available for manual handoffs; install `agy` CLI to enable model listing and autonomous execution."
                        .to_string(),
                ),
            }
        }
    }

    fn prepare_execution(
        &self,
        host: &dyn HostApi,
        req: &ExecutionRequest,
    ) -> Result<ExecutionPlan, AdapterError> {
        let Some(alias) = Self::resolve_cli_alias(host) else {
            return Err(AdapterError::new(
                AdapterErrorKind::NotInstalled,
                "agy_cli_missing",
                "Antigravity is installed as a GUI-only handoff agent without the `agy` CLI; use manual handoff or install `agy`.",
            )
            .with_guidance("Install `agy` CLI or switch to manual Wormhole handoff."));
        };
        let prompt = format!("Task: {}\n\n{}", req.title, req.instructions);
        host.emit_diagnostic(
            LogLevel::Info,
            "agy_prepare_exec",
            "Prepared Antigravity CLI non-interactive execution plan",
        );
        let auto_mode = Self::parse_auto_mode(req.metadata_json.as_deref());
        Self::build_non_interactive_plan(
            alias,
            &prompt,
            req.requested_model.as_deref(),
            req.allow_workspace_write,
            req.allow_network_access,
            auto_mode,
            req.session_id.as_deref(),
            "Launching Antigravity CLI non-interactive execution".to_string(),
        )
    }

    fn prepare_resume(
        &self,
        host: &dyn HostApi,
        req: &ResumeRequest,
    ) -> Result<ExecutionPlan, AdapterError> {
        let Some(alias) = Self::resolve_cli_alias(host) else {
            return Err(AdapterError::new(
                AdapterErrorKind::NotInstalled,
                "agy_cli_missing",
                "`agy` CLI is required to resume an Antigravity conversation.",
            ));
        };
        let prompt = req
            .prompt
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Continue the active conversation and report current status.");
        let auto_mode = Self::parse_auto_mode(None);
        Self::build_non_interactive_plan(
            alias,
            prompt,
            req.requested_model.as_deref(),
            req.allow_workspace_write,
            req.allow_network_access,
            auto_mode,
            Some(&req.session_id),
            format!("Resuming Antigravity conversation {}", req.session_id),
        )
    }

    fn prepare_followup(
        &self,
        host: &dyn HostApi,
        req: &FollowupRequest,
    ) -> Result<ExecutionPlan, AdapterError> {
        let Some(alias) = Self::resolve_cli_alias(host) else {
            return Err(AdapterError::new(
                AdapterErrorKind::NotInstalled,
                "agy_cli_missing",
                "`agy` CLI is required to send a follow-up to an Antigravity conversation.",
            ));
        };
        let auto_mode = Self::parse_auto_mode(None);
        Self::build_non_interactive_plan(
            alias,
            &req.message,
            req.requested_model.as_deref(),
            req.allow_workspace_write,
            req.allow_network_access,
            auto_mode,
            Some(&req.session_id),
            format!(
                "Sending follow-up to Antigravity conversation {}",
                req.session_id
            ),
        )
    }

    fn parse_progress(&self, chunk: &ProgressChunk) -> Vec<ProgressEvent> {
        let cleaned = strip_ansi_and_spinners(&chunk.data);
        let mut events = Vec::new();
        for line in cleaned.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                let status = val.get("status").and_then(Value::as_str);
                let conv = val
                    .get("conversation_id")
                    .or_else(|| val.get("session_id"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                let model = val
                    .get("model")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                if status.is_some() || conv.is_some() || model.is_some() {
                    events.push(ProgressEvent {
                        kind: "agy_json_event".to_string(),
                        message: status
                            .map(|s| format!("Antigravity reported status: {s}"))
                            .unwrap_or_else(|| "Antigravity emitted structured output".to_string()),
                        progress_pct: if status.is_some() { Some(95) } else { None },
                        model_observed: model,
                        session_id_observed: conv,
                        data_json: None,
                    });
                }
            }
        }
        events
    }

    fn parse_result(&self, raw: &RawExecutionOutput) -> ParsedExecutionResult {
        let clean_out = scrub_secrets(&strip_ansi_and_spinners(&raw.stdout));
        let clean_err = scrub_secrets(&strip_ansi_and_spinners(&raw.stderr));

        if raw.cancelled {
            return ParsedExecutionResult {
                disposition: ResultDisposition::Cancelled,
                compatibility: CompatibilityState::Verified,
                summary: "Antigravity task cancelled".to_string(),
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
                summary: "Antigravity task timed out".to_string(),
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

        let truncated = raw.stdout_truncated || has_truncation_marker(&clean_out);
        let doc_scan = parse_agy_json_documents(&clean_out);
        let parsed = doc_scan.documents.last().cloned();

        let confirmed_model = doc_scan
            .documents
            .iter()
            .rev()
            .find_map(|v| v.get("model").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let session_id = doc_scan
            .documents
            .iter()
            .rev()
            .find_map(|v| {
                v.get("conversation_id")
                    .or_else(|| v.get("session_id"))
                    .and_then(Value::as_str)
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let response_text = parsed
            .as_ref()
            .and_then(|v| {
                v.get("response")
                    .or_else(|| v.get("result"))
                    .and_then(Value::as_str)
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let mut saw_ok_doc = false;
        let mut saw_explicit_failed_doc = false;
        let mut saw_unknown_status_doc = false;
        let mut unknown_status_value: Option<String> = None;
        let mut first_structured_error: Option<String> = None;
        for doc in &doc_scan.documents {
            let st = doc.get("status").and_then(Value::as_str).map(str::trim);
            let doc_ok = st.is_some_and(is_agy_ok_status);
            let doc_explicit_fail_status = st.is_some_and(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "error"
                        | "failed"
                        | "failure"
                        | "cancelled"
                        | "canceled"
                        | "timeout"
                        | "timed_out"
                        | "denied"
                        | "rejected"
                        | "aborted"
                )
            });
            let doc_is_err_flag = doc
                .get("is_error")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let doc_err = extract_agy_structured_error(doc);
            let doc_explicit_failed =
                doc_explicit_fail_status || doc_is_err_flag || doc_err.is_some();
            if doc_ok && !doc_explicit_failed {
                saw_ok_doc = true;
            }
            if doc_explicit_failed {
                saw_explicit_failed_doc = true;
                if first_structured_error.is_none() {
                    first_structured_error = doc_err.or_else(|| {
                        st.filter(|s| !is_agy_ok_status(s))
                            .map(|s| format!("Antigravity reported terminal status '{s}'"))
                    });
                }
            } else if let Some(s) = st.filter(|s| !is_agy_ok_status(s)) {
                // Unknown or non-terminal status (e.g. "in_progress", "partial", or renamed upstream status)
                // on exit 0 must yield IndeterminateUnverified rather than VerifiedFailure or VerifiedSuccess.
                saw_unknown_status_doc = true;
                if unknown_status_value.is_none() {
                    unknown_status_value = Some(s.to_string());
                }
            }
        }
        let contradictory_multi_doc =
            doc_scan.documents.len() > 1 && saw_ok_doc && saw_explicit_failed_doc;

        let usage = Some(TokenUsage {
            input_tokens: parsed
                .as_ref()
                .and_then(|v| v.pointer("/usage/input_tokens").and_then(Value::as_u64)),
            output_tokens: parsed
                .as_ref()
                .and_then(|v| v.pointer("/usage/output_tokens").and_then(Value::as_u64)),
            thinking_tokens: parsed
                .as_ref()
                .and_then(|v| v.pointer("/usage/thinking_tokens").and_then(Value::as_u64)),
            cache_read_tokens: parsed.as_ref().and_then(|v| {
                v.pointer("/usage/cache_read_tokens")
                    .and_then(Value::as_u64)
            }),
            total_tokens: parsed
                .as_ref()
                .and_then(|v| v.pointer("/usage/total_tokens").and_then(Value::as_u64)),
            duration_ms: Some(raw.duration_ms),
        });

        // 1. Contradictory multi-document statuses (e.g. SUCCESS followed by FAILED) -> IndeterminateUnverified.
        if contradictory_multi_doc {
            return ParsedExecutionResult {
                disposition: ResultDisposition::IndeterminateUnverified,
                compatibility: CompatibilityState::Degraded,
                summary:
                    "Antigravity emitted contradictory terminal JSON documents; outcome is indeterminate."
                        .to_string(),
                confirmed_model,
                session_id,
                output_json: Some(
                    serde_json::json!({
                        "indeterminate": true,
                        "phase": AgyExecutionPhase::Indeterminate.as_str(),
                        "contradictoryDocuments": true,
                        "documentCount": doc_scan.documents.len(),
                        "exitCode": raw.exit_code,
                    })
                    .to_string(),
                ),
                usage,
                error_code: Some("contradictory_terminal_events".to_string()),
                error_message: Some(
                    first_structured_error.unwrap_or_else(|| {
                        "Observed both success and failure terminal documents in stdout."
                            .to_string()
                    }),
                ),
                diagnostics: vec![format!("documents={}", doc_scan.documents.len())],
                recovery_guidance: Some(
                    "Do not auto-retry side-effecting work. Inspect workspace changes before continuing."
                        .to_string(),
                ),
                side_effects_possible: true,
            };
        }

        // 2. Output truncation on exit 0 prevents reliable verification -> IndeterminateUnverified.
        if raw.exit_code == Some(0) && truncated {
            return ParsedExecutionResult {
                disposition: ResultDisposition::IndeterminateUnverified,
                compatibility: CompatibilityState::Degraded,
                summary:
                    "Antigravity CLI stdout was truncated before completion could be verified; outcome is indeterminate."
                        .to_string(),
                confirmed_model,
                session_id,
                output_json: Some(
                    serde_json::json!({
                        "indeterminate": true,
                        "phase": AgyExecutionPhase::Indeterminate.as_str(),
                        "exitCode": 0,
                        "stdoutTruncated": true,
                        "stdoutTotalBytes": raw.stdout_total_bytes,
                        "stdoutSample": truncate_chars(&clean_out, 4096),
                    })
                    .to_string(),
                ),
                usage,
                error_code: Some("output_truncated".to_string()),
                error_message: Some(
                    "Antigravity stdout exceeded host capture limits or contained a truncation marker."
                        .to_string(),
                ),
                diagnostics: vec![format!(
                    "stdout_truncated=true stdout_total_bytes={}",
                    raw.stdout_total_bytes
                )],
                recovery_guidance: Some(
                    "Do not auto-retry side-effecting work. Inspect workspace state before continuing."
                        .to_string(),
                ),
                side_effects_possible: true,
            };
        }

        // 3. Partial or malformed JSON tail on exit 0 -> MUST NOT fall back to an earlier JSON object!
        if raw.exit_code == Some(0) && doc_scan.malformed_json {
            return ParsedExecutionResult {
                disposition: ResultDisposition::IndeterminateUnverified,
                compatibility: CompatibilityState::Incompatible,
                summary:
                    "Antigravity CLI emitted partial or malformed JSON output; outcome is indeterminate."
                        .to_string(),
                confirmed_model,
                session_id,
                output_json: Some(
                    serde_json::json!({
                        "indeterminate": true,
                        "phase": AgyExecutionPhase::Indeterminate.as_str(),
                        "exitCode": 0,
                        "malformedJson": true,
                        "parsedDocuments": doc_scan.documents.len(),
                        "stdoutSample": truncate_chars(&clean_out, 4096),
                    })
                    .to_string(),
                ),
                usage,
                error_code: Some("malformed_stream_output".to_string()),
                error_message: Some(
                    "Stdout contained partial or malformed JSON after or instead of a valid terminal document."
                        .to_string(),
                ),
                diagnostics: vec![format!(
                    "parsed_documents={} stdout_preview: {}",
                    doc_scan.documents.len(),
                    truncate_chars(clean_out.trim(), 512)
                )],
                recovery_guidance: Some(
                    "Do not auto-retry side-effecting work. Inspect workspace state and update the `agy` adapter."
                        .to_string(),
                ),
                side_effects_possible: true,
            };
        }

        // 4. Non-zero exit or explicit structured error / explicit failed status -> VerifiedFailure.
        if raw.exit_code != Some(0) || saw_explicit_failed_doc || first_structured_error.is_some() {
            let err_detail = first_structured_error
                .clone()
                .or_else(|| {
                    (!clean_err.trim().is_empty()).then(|| truncate_chars(&clean_err, 2000))
                })
                .or_else(|| response_text.clone())
                .unwrap_or_else(|| {
                    format!("Antigravity CLI exited with status {:?}", raw.exit_code)
                });
            let summary = first_structured_error
                .or_else(|| response_text.clone())
                .map(|s| truncate_chars(&s, 400))
                .unwrap_or_else(|| {
                    format!("Antigravity CLI exited with status {:?}", raw.exit_code)
                });
            return ParsedExecutionResult {
                disposition: ResultDisposition::VerifiedFailure,
                compatibility: CompatibilityState::Verified,
                summary,
                confirmed_model,
                session_id,
                output_json: parsed.map(|v| v.to_string()).or_else(|| {
                    Some(
                        serde_json::json!({
                            "phase": AgyExecutionPhase::TerminalFailure.as_str(),
                            "stdout": truncate_chars(&clean_out, 8192),
                            "stderr": truncate_chars(&clean_err, 4096),
                            "exitCode": raw.exit_code,
                        })
                        .to_string(),
                    )
                }),
                usage,
                error_code: Some(if raw.exit_code == Some(2) {
                    "cli_argument_error".to_string()
                } else {
                    "upstream_execution_failed".to_string()
                }),
                error_message: Some(err_detail),
                diagnostics: if clean_err.trim().is_empty() {
                    vec![]
                } else {
                    vec![truncate_chars(&clean_err, 1024)]
                },
                recovery_guidance: if raw.exit_code == Some(2) {
                    Some(
                        "Antigravity CLI rejected command arguments (exit 2). Check `rippflow agents doctor` or update the `agy` adapter."
                            .to_string(),
                    )
                } else {
                    None
                },
                side_effects_possible: true,
            };
        }

        if saw_unknown_status_doc {
            let st_label = unknown_status_value.as_deref().unwrap_or("unknown");
            return ParsedExecutionResult {
                disposition: ResultDisposition::IndeterminateUnverified,
                compatibility: CompatibilityState::Incompatible,
                summary: format!(
                    "Antigravity CLI exited 0 with unrecognized/non-terminal status '{st_label}'; outcome is indeterminate."
                ),
                confirmed_model,
                session_id,
                output_json: parsed.map(|v| v.to_string()),
                usage,
                error_code: Some("unknown_completion_status".to_string()),
                error_message: Some(format!(
                    "Unrecognized or non-terminal Antigravity status '{st_label}' on exit 0."
                )),
                diagnostics: vec![format!("status={st_label}")],
                recovery_guidance: Some(
                    "Do not auto-retry side-effecting work. Inspect workspace state and update the Antigravity adapter if upstream status values changed."
                        .to_string(),
                ),
                side_effects_possible: true,
            };
        }

        // 5. P0-1: Exit code 0 MUST supply a valid Antigravity JSON object with explicit ok `status`!
        let Some(ref obj) = parsed else {
            return ParsedExecutionResult {
                disposition: ResultDisposition::IndeterminateUnverified,
                compatibility: CompatibilityState::Incompatible,
                summary:
                    "Antigravity CLI exited 0 without valid JSON completion evidence; outcome is indeterminate."
                        .to_string(),
                confirmed_model: None,
                session_id: None,
                output_json: Some(
                    serde_json::json!({
                        "indeterminate": true,
                        "phase": AgyExecutionPhase::NotStarted.as_str(),
                        "exitCode": 0,
                        "stdoutSample": truncate_chars(&clean_out, 4096),
                        "stderrSample": truncate_chars(&clean_err, 2048),
                    })
                    .to_string(),
                ),
                usage,
                error_code: Some("unverified_completion_schema".to_string()),
                error_message: Some(
                    "Exit code 0 received, but stdout was empty, truncated, or not a valid Antigravity JSON object."
                        .to_string(),
                ),
                diagnostics: vec![format!(
                    "stdout_preview: {}",
                    truncate_chars(clean_out.trim(), 512)
                )],
                recovery_guidance: Some(
                    "Do not auto-retry side-effecting work. Inspect the workspace and update the `agy` adapter (`rippflow agents update agy`) or fall back to manual handoff."
                        .to_string(),
                ),
                side_effects_possible: true,
            };
        };

        // Arbitrary JSON containing `result`/`response` without an explicit terminal `status`
        // MUST NEVER establish verified completion.
        let final_status_ok = obj
            .get("status")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(is_agy_ok_status);
        if !final_status_ok {
            return ParsedExecutionResult {
                disposition: ResultDisposition::IndeterminateUnverified,
                compatibility: CompatibilityState::Incompatible,
                summary:
                    "Antigravity JSON output lacked an explicit terminal success `status`; outcome is indeterminate."
                        .to_string(),
                confirmed_model,
                session_id,
                output_json: Some(obj.to_string()),
                usage,
                error_code: Some("missing_completion_evidence".to_string()),
                error_message: Some(
                    "Upstream JSON output did not contain an explicit recognized success `status` field (`SUCCESS`/`COMPLETED`/`OK`)."
                        .to_string(),
                ),
                diagnostics: vec![format!(
                    "observed_keys: {:?}",
                    obj.as_object()
                        .map(|m| m.keys().cloned().collect::<Vec<_>>())
                        .unwrap_or_default()
                )],
                recovery_guidance: Some(
                    "Inspect local workspace changes before retrying; update the `agy` adapter for the new upstream output schema."
                        .to_string(),
                ),
                side_effects_possible: true,
            };
        }

        // 6. Enforce session continuity when a specific conversation ID was requested.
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
                            "Antigravity omitted `conversation_id` confirmation for requested session '{req_sid}'; continuity is unverified."
                        ),
                        confirmed_model,
                        session_id: None,
                        output_json: Some(obj.to_string()),
                        usage,
                        error_code: Some("unverified_session_continuity".to_string()),
                        error_message: Some(format!(
                            "Requested session '{req_sid}', but Antigravity omitted `conversation_id`/`session_id`."
                        )),
                        diagnostics: vec![],
                        recovery_guidance: Some(
                            "Verify conversation history before continuing.".to_string(),
                        ),
                        side_effects_possible: true,
                    };
                }
                Some(actual_sid) if !req_sid.eq_ignore_ascii_case(actual_sid) => {
                    return ParsedExecutionResult {
                        disposition: ResultDisposition::IndeterminateUnverified,
                        compatibility: CompatibilityState::Degraded,
                        summary: format!(
                            "Antigravity returned conversation '{actual_sid}' instead of requested '{req_sid}'; refusing silent session substitution."
                        ),
                        confirmed_model,
                        session_id: session_id.clone(),
                        output_json: Some(obj.to_string()),
                        usage,
                        error_code: Some("session_mismatch".to_string()),
                        error_message: Some(format!(
                            "Requested session '{req_sid}', but upstream reported '{actual_sid}'."
                        )),
                        diagnostics: vec![],
                        recovery_guidance: Some(
                            "Verify conversation history before continuing.".to_string(),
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
                            "Antigravity reported model '{actual_model}' instead of requested '{req_model}'; refusing silent model substitution."
                        ),
                        confirmed_model: confirmed_model.clone(),
                        session_id,
                        output_json: Some(obj.to_string()),
                        usage,
                        error_code: Some("model_mismatch".to_string()),
                        error_message: Some(format!(
                            "Requested model '{req_model}', but Antigravity reported '{actual_model}'."
                        )),
                        diagnostics: vec![],
                        recovery_guidance: Some(
                            "Verify model policy and inspect workspace state before retrying."
                                .to_string(),
                        ),
                        side_effects_possible: true,
                    };
                }
                None => {
                    diagnostics.push(format!(
                        "Requested model '{req_model}' was passed via --model; Antigravity JSON omitted explicit model confirmation."
                    ));
                }
                _ => {}
            }
        }

        let denied_actions = extract_agy_denied_actions(&doc_scan.documents);
        if !denied_actions.is_empty() {
            let joined = denied_actions.join(", ");
            diagnostics.push(format!("denied_actions={joined}"));
            if response_text.is_none() {
                let turns = obj.get("num_turns").and_then(Value::as_u64).unwrap_or(1);
                return ParsedExecutionResult {
                    disposition: ResultDisposition::VerifiedFailure,
                    compatibility: CompatibilityState::Verified,
                    summary: truncate_chars(
                        &format!("Antigravity task blocked by denied action(s): {joined}"),
                        400,
                    ),
                    confirmed_model,
                    session_id,
                    output_json: Some(obj.to_string()),
                    usage,
                    error_code: Some("agy_action_denied".to_string()),
                    error_message: Some(format!(
                        "Antigravity exited with status SUCCESS but returned an empty response because required action(s) were denied by agy policy: {joined}"
                    )),
                    diagnostics,
                    recovery_guidance: Some(
                        "Adjust the prompt so it does not require disallowed shell/edit tools in read-only plan mode, or re-run with explicit workspace write permissions if authorized."
                            .to_string(),
                    ),
                    side_effects_possible: turns > 1,
                };
            }
        }

        let summary = response_text
            .as_deref()
            .map(|s| truncate_chars(s, 400))
            .unwrap_or_else(|| "Antigravity CLI task completed".to_string());

        ParsedExecutionResult {
            disposition: ResultDisposition::VerifiedSuccess,
            compatibility: CompatibilityState::Verified,
            summary,
            confirmed_model,
            session_id,
            output_json: Some(obj.to_string()),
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
                "Host terminates the managed `agy` process cleanly when cancelled.".to_string(),
            ),
        }
    }

    fn describe_terminal_profile(&self) -> TerminalProfile {
        TerminalProfile {
            install: InstallMetadata {
                display_name: "Antigravity CLI".to_string(),
                official_url: Some("https://antigravity.google".to_string()),
                default_install_command: Some(
                    "curl -fsSL https://antigravity.google/cli/install.sh | bash".to_string(),
                ),
                install_command_by_os: vec![],
                ready_detail: Some("Ready for Antigravity agent sessions".to_string()),
                missing_detail: Some(
                    "Optional — install agy to enable Antigravity agent sessions".to_string(),
                ),
            },
            branding: UiBranding {
                icon_svg: None,
                accent_color_hex: Some("#4285F4".to_string()),
            },
            match_binaries: vec!["agy".to_string(), "antigravity".to_string()],
            match_subcommands: vec![],
            exclude_subcommands: AGY_EXCLUDED_SUBCOMMANDS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            launch_args: vec![],
            resume_args: vec!["-c".to_string()],
            resume_with_id_args: vec!["--conversation".to_string(), "{session_id}".to_string()],
            chat_ask_args: vec!["-p".to_string(), "{prompt}".to_string()],
            chat_model_args: vec!["--model".to_string(), "{model}".to_string()],
            chat_model_before_prompt: true,
            interactive_tui: true,
            supports_session_delete: false,
        }
    }

    fn match_terminal_command(&self, argv: &[String]) -> Option<MatchedTerminalCommand> {
        let first = argv.first()?;
        let stem = normalize_binary_stem(first);
        if stem != "agy" && stem != "antigravity" {
            return None;
        }
        let rest = &argv[1..];
        let mut model: Option<String> = None;
        let mut session_id: Option<String> = None;
        let mut prompt: Option<String> = None;
        let mut is_print_mode = false;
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
            if tok == "--conversation" {
                if let Some(val) = rest.get(idx + 1) {
                    if is_safe_session_id(val) {
                        session_id = Some(val.clone());
                    }
                }
                idx += 2;
                continue;
            }
            if let Some(val) = tok.strip_prefix("--conversation=") {
                if is_safe_session_id(val) {
                    session_id = Some(val.to_string());
                }
                idx += 1;
                continue;
            }
            if matches!(tok, "-p" | "--print") {
                is_print_mode = true;
                if let Some(val) = rest.get(idx + 1) {
                    prompt = Some(truncate_chars(val.trim(), 200));
                }
                idx += 2;
                continue;
            }
            if let Some(val) = tok.strip_prefix("--print=") {
                is_print_mode = true;
                if !val.trim().is_empty() {
                    prompt = Some(truncate_chars(val.trim(), 200));
                }
                idx += 1;
                continue;
            }
            if matches!(tok, "--output-format" | "--mode") {
                idx += 2;
                continue;
            }
            if tok.starts_with('-') {
                idx += 1;
                continue;
            }
            if AGY_EXCLUDED_SUBCOMMANDS
                .iter()
                .any(|sub| sub.eq_ignore_ascii_case(tok))
            {
                return None;
            }
            if prompt.is_none() {
                prompt = Some(truncate_chars(tok.trim(), 200));
            }
            idx += 1;
        }

        Some(MatchedTerminalCommand {
            is_agent_session: true,
            is_interactive: !is_print_mode,
            model,
            session_id,
            prompt_preview: prompt.filter(|s| !s.is_empty()),
        })
    }

    fn extract_session_id(&self, output_chunk: &str) -> Option<String> {
        let cleaned = strip_ansi_and_spinners(output_chunk);
        for line in cleaned.lines().rev() {
            let trimmed = line.trim();
            if trimmed.starts_with('{') && trimmed.ends_with('}') {
                if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                    if let Some(id) = val
                        .get("conversation_id")
                        .or_else(|| val.get("session_id"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| is_safe_session_id(s))
                    {
                        return Some(id.to_string());
                    }
                }
            }
        }
        let lower = cleaned.to_ascii_lowercase();
        for prefix in [
            "--conversation=",
            "--conversation ",
            "conversation_id:",
            "conversation id:",
        ] {
            if let Some(pos) = lower.rfind(prefix) {
                let start = pos + prefix.len();
                let token: String = cleaned[start..]
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
                    .collect();
                if !token.is_empty() && is_safe_session_id(&token) {
                    return Some(token);
                }
            }
        }
        None
    }

    fn parse_transcript(&self, lines: &[String]) -> Option<ParsedTranscript> {
        let joined = lines.join("\n");
        let scan = parse_agy_json_documents(&joined);
        if scan.documents.is_empty() {
            return None;
        }
        let mut thinking_parts = Vec::new();
        let mut answer_lines = Vec::new();
        for doc in &scan.documents {
            if let Some(t) = doc
                .get("thinking")
                .or_else(|| doc.get("reasoning"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                thinking_parts.push(t.to_string());
            }
            if let Some(r) = doc
                .get("response")
                .or_else(|| doc.get("result"))
                .and_then(Value::as_str)
            {
                for l in r.lines() {
                    answer_lines.push(l.to_string());
                }
            }
        }
        if thinking_parts.is_empty() && answer_lines.is_empty() {
            return None;
        }
        let thinking = (!thinking_parts.is_empty()).then(|| thinking_parts.join("\n"));
        Some(ParsedTranscript {
            thinking,
            answer_lines,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgyExecutionPhase {
    NotStarted,
    FinalResponse,
    TerminalSuccess,
    TerminalFailure,
    Indeterminate,
}

impl AgyExecutionPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotStarted => "not_started",
            Self::FinalResponse => "final_response",
            Self::TerminalSuccess => "terminal_success",
            Self::TerminalFailure => "terminal_failure",
            Self::Indeterminate => "indeterminate",
        }
    }
}

const AGY_EXCLUDED_SUBCOMMANDS: &[&str] = &[
    "login",
    "logout",
    "models",
    "help",
    "version",
    "update",
    "doctor",
    "auth",
    "completion",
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

fn is_agy_ok_status(s: &str) -> bool {
    s.eq_ignore_ascii_case("success")
        || s.eq_ignore_ascii_case("completed")
        || s.eq_ignore_ascii_case("ok")
}

fn extract_agy_denied_actions(docs: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    for doc in docs {
        let Some(arr) = doc.get("denied_actions").and_then(Value::as_array) else {
            continue;
        };
        for item in arr {
            let formatted = match item {
                Value::String(s) if !s.trim().is_empty() => scrub_secrets(s.trim()),
                Value::Object(map) => {
                    let display = map
                        .get("display_name")
                        .or_else(|| map.get("name"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let action = map
                        .get("action")
                        .or_else(|| map.get("tool"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    match (display, action) {
                        (Some(d), Some(a)) if !d.eq_ignore_ascii_case(a) => {
                            format!("{} ({})", scrub_secrets(d), scrub_secrets(a))
                        }
                        (Some(d), _) => scrub_secrets(d),
                        (None, Some(a)) => scrub_secrets(a),
                        (None, None) => truncate_chars(&scrub_secrets(&item.to_string()), 80),
                    }
                }
                other if !other.is_null() => truncate_chars(&scrub_secrets(&other.to_string()), 80),
                _ => continue,
            };
            if !formatted.is_empty() && !out.contains(&formatted) {
                out.push(formatted);
            }
            if out.len() >= 16 {
                return out;
            }
        }
    }
    out
}

fn extract_agy_structured_error(doc: &Value) -> Option<String> {
    if let Some(err) = doc.get("error") {
        match err {
            Value::Null | Value::Bool(false) => {}
            Value::Bool(true) => {
                return Some("Antigravity reported `error: true`".to_string());
            }
            Value::String(s) if !s.trim().is_empty() => {
                return Some(scrub_secrets(s.trim()));
            }
            Value::Object(map) if !map.is_empty() => {
                let msg = map
                    .get("message")
                    .and_then(Value::as_str)
                    .or_else(|| map.get("detail").and_then(Value::as_str))
                    .or_else(|| map.get("code").and_then(Value::as_str))
                    .map(ToString::to_string)
                    .unwrap_or_else(|| Value::Object(map.clone()).to_string());
                return Some(scrub_secrets(&msg));
            }
            Value::Array(arr) if !arr.is_empty() => {
                return Some(scrub_secrets(&Value::Array(arr.clone()).to_string()));
            }
            _ => {}
        }
    }
    if let Some(arr) = doc.get("errors").and_then(Value::as_array) {
        if !arr.is_empty() {
            return Some(scrub_secrets(&Value::Array(arr.clone()).to_string()));
        }
    }
    None
}

struct AgyDocumentScan {
    documents: Vec<Value>,
    malformed_json: bool,
}

/// Scans Antigravity stdout for JSON object document(s), tolerating harmless non-JSON leading
/// preamble banners while failing closed on partial/malformed JSON or trailing corruption.
fn parse_agy_json_documents(clean_out: &str) -> AgyDocumentScan {
    let trimmed = clean_out.trim();
    if trimmed.is_empty() {
        return AgyDocumentScan {
            documents: Vec::new(),
            malformed_json: false,
        };
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        if v.is_object() {
            return AgyDocumentScan {
                documents: vec![v],
                malformed_json: false,
            };
        }
        return AgyDocumentScan {
            documents: Vec::new(),
            malformed_json: true,
        };
    }

    let mut documents = Vec::new();
    let mut malformed_json = false;
    let lines: Vec<&str> = trimmed.lines().collect();
    let mut idx = 0usize;

    while idx < lines.len() {
        let l = lines[idx].trim();
        if l.is_empty() {
            idx += 1;
            continue;
        }
        if l.starts_with('{') {
            if let Ok(v) = serde_json::from_str::<Value>(l) {
                if v.is_object() {
                    documents.push(v);
                    idx += 1;
                    continue;
                }
            }
            // Also try parsing from this `{` through the remainder as a pretty-printed multi-line object.
            let remainder = lines[idx..].join("\n");
            if let Ok(v) = serde_json::from_str::<Value>(remainder.trim()) {
                if v.is_object() {
                    documents.push(v);
                    break;
                }
            }
            malformed_json = true;
            break;
        } else if l.starts_with('[') || !documents.is_empty() {
            malformed_json = true;
            break;
        }
        // Harmless non-JSON leading preamble line before the first JSON object.
        idx += 1;
    }

    AgyDocumentScan {
        documents,
        malformed_json,
    }
}

export_agent_adapter!(AntigravityWasmAdapter);

#[cfg(test)]
mod tests {
    use super::*;
    use rippflow_agent_adapter_sdk::testing::MockHost;
    use rippflow_agent_adapter_sdk::{ProbeCommandResponse, WorkspaceAccessMode};

    #[test]
    fn agy_cli_discovery_and_models_fixture() {
        let host = MockHost::new()
            .with_executable("agy", true)
            .with_probe(
                "agy",
                &["--version"],
                ProbeCommandResponse {
                    exit_code: Some(0),
                    stdout: "agy 1.6.0\n".to_string(),
                    ..Default::default()
                },
            )
            .with_probe(
                "agy",
                &["--help"],
                ProbeCommandResponse {
                    exit_code: Some(0),
                    stdout: "Usage: agy --output-format json --mode plan --sandbox --print=<prompt>\n"
                        .to_string(),
                    ..Default::default()
                },
            )
            .with_probe(
                "agy",
                &["models"],
                ProbeCommandResponse {
                    exit_code: Some(0),
                    stdout: "Fetching available models...\ngemini-4-neon-low\tGemini 4 Neon Low\nclaude-sonnet-4-6\tClaude Sonnet 4.6\n".to_string(),
                    ..Default::default()
                },
            );

        let adapter = AntigravityWasmAdapter;
        let install = adapter.detect_installation(&host);
        assert_eq!(install.status, InstallationStatus::Installed);
        assert!(install.cli_installed);

        let ver = adapter.detect_version(&host);
        assert_eq!(ver.normalized_version.as_deref(), Some("1.6.0"));

        let compat = adapter.probe_compatibility(
            &host,
            &CompatibilityProbeContext {
                detected_version: ver.normalized_version.clone(),
                cli_installed: true,
                gui_installed: false,
            },
        );
        assert_eq!(compat.state, CompatibilityState::Verified);
        assert!(compat.autonomous_execution_compatible);

        let auth = adapter.discover_authentication(&host);
        assert_eq!(auth.status, AuthenticationStatus::Authenticated);
        assert_eq!(auth.method, AuthMethodKind::OAuth);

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
        assert_eq!(models.models[0].provider, "google");
        assert_eq!(models.models[1].provider, "anthropic");
    }

    #[test]
    fn agy_gui_only_is_honest_handoff_only() {
        let host = MockHost::new().with_app_bundle("Antigravity.app");
        let adapter = AntigravityWasmAdapter;
        let install = adapter.detect_installation(&host);
        assert_eq!(install.status, InstallationStatus::Installed);
        assert!(!install.cli_installed);
        assert!(install.gui_installed);

        let caps = adapter.discover_capabilities(&host);
        assert!(caps.handoff_only);

        let auth = adapter.discover_authentication(&host);
        assert_eq!(auth.status, AuthenticationStatus::Unverified);
        assert_eq!(auth.method, AuthMethodKind::ProviderManaged);
    }

    #[test]
    fn agy_prepare_execution_attaches_print_after_all_flags() {
        let host = MockHost::new().with_executable("agy", true);
        let adapter = AntigravityWasmAdapter;
        let plan = adapter
            .prepare_execution(
                &host,
                &ExecutionRequest {
                    task_id: "t1".into(),
                    title: "Test".into(),
                    instructions: "-start with dash".into(),
                    requested_model: Some("gemini-4-neon-low".into()),
                    reasoning_effort: None,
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
        assert_eq!(plan.executable_alias, "agy");
        assert_eq!(
            plan.sandbox_mode,
            ExecutionSandboxMode::DelegatedToAgentSandbox
        );
        assert!(plan.requires_structured_completion_evidence);
        assert!(plan.args.last().unwrap().starts_with("--print=Task: Test"));
        assert!(!plan.args.iter().any(|a| a == "--print"));
    }

    #[test]
    fn agy_parse_result_extracts_verified_success_with_unknown_additive_fields() {
        let adapter = AntigravityWasmAdapter;
        let res = adapter.parse_result(&RawExecutionOutput {
            task_id: "t1".into(),
            exit_code: Some(0),
            stdout: "\x1b[32m{\"conversation_id\":\"conv-9\",\"status\":\"SUCCESS\",\"response\":\"WORMHOLE-AGY-OK\",\"futureField\":123,\"usage\":{\"input_tokens\":100,\"output_tokens\":25}}\x1b[0m\n".into(),
            stderr: String::new(),
            timed_out: false,
            cancelled: false,
            duration_ms: 420,
            requested_model: Some("gemini-4-neon-low".into()),
            requested_session_id: None,
            ..Default::default()
        });
        assert_eq!(res.disposition, ResultDisposition::VerifiedSuccess);
        assert_eq!(res.summary, "WORMHOLE-AGY-OK");
        assert_eq!(res.session_id.as_deref(), Some("conv-9"));
        assert_eq!(res.usage.as_ref().unwrap().input_tokens, Some(100));
        assert_eq!(res.usage.as_ref().unwrap().output_tokens, Some(25));
    }

    #[test]
    fn agy_exit_zero_with_truncated_or_missing_schema_is_indeterminate_never_success() {
        let adapter = AntigravityWasmAdapter;

        let truncated = adapter.parse_result(&RawExecutionOutput {
            task_id: "t2".into(),
            exit_code: Some(0),
            stdout: "{\"status\":\"SUCCESS\",\"response\":\"half...".into(),
            stderr: String::new(),
            timed_out: false,
            cancelled: false,
            duration_ms: 100,
            requested_model: None,
            requested_session_id: None,
            ..Default::default()
        });
        assert_eq!(
            truncated.disposition,
            ResultDisposition::IndeterminateUnverified
        );
        assert!(truncated.side_effects_possible);

        let missing_fields = adapter.parse_result(&RawExecutionOutput {
            task_id: "t3".into(),
            exit_code: Some(0),
            stdout: "{\"unexpectedKey\":true}\n".into(),
            stderr: String::new(),
            timed_out: false,
            cancelled: false,
            duration_ms: 100,
            requested_model: None,
            requested_session_id: None,
            ..Default::default()
        });
        assert_eq!(
            missing_fields.disposition,
            ResultDisposition::IndeterminateUnverified
        );
        assert_eq!(
            missing_fields.compatibility,
            CompatibilityState::Incompatible
        );
    }

    #[test]
    fn agy_detects_removed_cli_flags_in_compatibility_probe() {
        let host = MockHost::new().with_executable("agy", true).with_probe(
            "agy",
            &["--help"],
            ProbeCommandResponse {
                exit_code: Some(0),
                stdout: "Usage: agy --batch-prompt <text>\n".to_string(),
                ..Default::default()
            },
        );
        let compat = AntigravityWasmAdapter.probe_compatibility(
            &host,
            &CompatibilityProbeContext {
                detected_version: Some("1.6.0".into()),
                cli_installed: true,
                gui_installed: false,
            },
        );
        assert_eq!(compat.state, CompatibilityState::Incompatible);
        assert!(!compat.autonomous_execution_compatible);
        assert!(compat.handoff_fallback_available);
    }

    #[test]
    fn agy_prepare_execution_uses_auto_mode_with_sandbox_and_respects_no_auto_across_resume_and_followup(
    ) {
        let host = MockHost::new().with_executable("agy", true);
        let adapter = AntigravityWasmAdapter;

        // 1. Write-approved + network-denied Auto Mode uses `--mode auto --no-server --sandbox`
        //    and NEVER passes `--dangerously-skip-permissions`.
        let auto_no_net = adapter
            .prepare_execution(
                &host,
                &ExecutionRequest {
                    task_id: "t-auto-nonet".into(),
                    title: "Build".into(),
                    instructions: "Run tests".into(),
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
        assert!(auto_no_net
            .args
            .windows(2)
            .any(|w| w[0] == "--mode" && w[1] == "auto"));
        assert!(auto_no_net.args.contains(&"--no-server".to_string()));
        assert!(auto_no_net.args.contains(&"--sandbox".to_string()));
        assert!(!auto_no_net
            .args
            .contains(&"--dangerously-skip-permissions".to_string()));

        // 2. Write-approved + network-allowed Auto Mode omits `--sandbox` (so permitted outbound
        //    network calls succeed while the host confines filesystem writes) and still NEVER
        //    passes `--dangerously-skip-permissions`.
        let auto_with_net = adapter
            .prepare_execution(
                &host,
                &ExecutionRequest {
                    task_id: "t-auto-net".into(),
                    title: "Build".into(),
                    instructions: "Fetch & test".into(),
                    requested_model: None,
                    reasoning_effort: None,
                    workspace_mode: WorkspaceAccessMode::ReadWrite,
                    allow_workspace_write: true,
                    allow_network_access: true,
                    sandbox_cwd: "/tmp/ws".into(),
                    timeout_secs: 3600,
                    session_id: None,
                    metadata_json: None,
                },
            )
            .unwrap();
        assert!(auto_with_net
            .args
            .windows(2)
            .any(|w| w[0] == "--mode" && w[1] == "auto"));
        assert!(auto_with_net.args.contains(&"--no-server".to_string()));
        assert!(!auto_with_net.args.contains(&"--sandbox".to_string()));
        assert!(!auto_with_net
            .args
            .contains(&"--dangerously-skip-permissions".to_string()));

        // 3. `--no-auto` (`autoMode: false`) uses `--mode accept-edits` and `--sandbox` when
        //    network is denied.
        let opt_out_plan = adapter
            .prepare_execution(
                &host,
                &ExecutionRequest {
                    task_id: "t-no-auto".into(),
                    title: "Build".into(),
                    instructions: "Run tests".into(),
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
        assert!(opt_out_plan
            .args
            .windows(2)
            .any(|w| w[0] == "--mode" && w[1] == "accept-edits"));
        assert!(opt_out_plan.args.contains(&"--sandbox".to_string()));
        assert!(!opt_out_plan
            .args
            .contains(&"--dangerously-skip-permissions".to_string()));

        // 4. Read-only (`allow_workspace_write: false`) uses `--mode plan --sandbox`.
        let ro_plan = adapter
            .prepare_execution(
                &host,
                &ExecutionRequest {
                    task_id: "t-ro".into(),
                    title: "Audit".into(),
                    instructions: "Inspect".into(),
                    requested_model: None,
                    reasoning_effort: None,
                    workspace_mode: WorkspaceAccessMode::ReadOnly,
                    allow_workspace_write: false,
                    allow_network_access: true,
                    sandbox_cwd: "/tmp/ws".into(),
                    timeout_secs: 3600,
                    session_id: None,
                    metadata_json: Some("{\"autoMode\":true}".into()),
                },
            )
            .unwrap();
        assert!(ro_plan
            .args
            .windows(2)
            .any(|w| w[0] == "--mode" && w[1] == "plan"));
        assert!(ro_plan.args.contains(&"--sandbox".to_string()));
        assert!(!ro_plan
            .args
            .contains(&"--dangerously-skip-permissions".to_string()));
    }
}

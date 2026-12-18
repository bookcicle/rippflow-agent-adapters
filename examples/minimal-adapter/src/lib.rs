//! Minimal working community WASI 0.2 Agent Adapter built strictly with the public
//! `rippflow-agent-adapter-sdk` and `rippflow:agent-adapter@1.0.0` WIT contract.

use rippflow_agent_adapter_sdk::helpers::{
    evaluate_version_compatibility, extract_semver_token, has_truncation_marker,
    is_safe_session_id, models_match, normalize_explicit_model, scrub_secrets,
    strip_ansi_and_spinners, truncate_chars,
};
use rippflow_agent_adapter_sdk::{
    export_agent_adapter, AdapterError, AdapterErrorKind, AdapterMetadata, AgentAdapter,
    AuthMethodKind, AuthReport, AuthenticationStatus, CapabilityReport, CompatibilityProbeContext,
    CompatibilityReport, CompatibilityState, ExecutionMode, ExecutionPlan, ExecutionRequest,
    ExecutionSandboxMode, HostApi, InferenceLocality, InstallMetadata, InstallationReport,
    InstallationStatus, IntegrationKind, MatchedTerminalCommand, ModelAvailabilityStatus,
    ModelDescriptor, ModelDiscoveryContext, ModelDiscoveryEvidence, ModelDiscoveryOutput,
    ModelDiscoveryStatus, ModelSelectionSupport, OptionalCapability, OutputFormat,
    ParsedExecutionResult, ParsedTranscript, ProbeCommandRequest, ProgressChunk, ProgressEvent,
    RawExecutionOutput, ResultDisposition, ResumeRequest, TerminalProfile, TokenUsage, UiBranding,
    VersionReport, WorkingDirPolicy, ADAPTER_CONTRACT_VERSION,
};
use serde_json::Value;

#[derive(Default)]
pub struct MinimalExampleAdapter;

impl AgentAdapter for MinimalExampleAdapter {
    fn describe(&self) -> AdapterMetadata {
        AdapterMetadata {
            adapter_id: "community.minimal-example".to_string(),
            agent_id: "minimal-example".to_string(),
            agent_aliases: vec![],
            display_name: "Minimal Example Agent".to_string(),
            description: "Minimal community example adapter demonstrating the public WIT contract."
                .to_string(),
            provider: "community".to_string(),
            adapter_version: env!("CARGO_PKG_VERSION").to_string(),
            contract_version: ADAPTER_CONTRACT_VERSION.to_string(),
            integration_kind: IntegrationKind::Plugin,
            inference_locality: InferenceLocality::LocalDevice,
            supported_execution_modes: vec![
                ExecutionMode::AutonomousCliDelegation,
                ExecutionMode::HandoffOnly,
            ],
            optional_capabilities: vec![
                OptionalCapability::VersionDetection,
                OptionalCapability::CompatibilityProbing,
                OptionalCapability::AuthenticationDiscovery,
                OptionalCapability::ModelDiscovery,
                OptionalCapability::AutonomousExecution,
                OptionalCapability::SessionResume,
                OptionalCapability::Cancellation,
                OptionalCapability::HealthCheck,
                OptionalCapability::TerminalIntegration,
                OptionalCapability::TranscriptParsing,
                OptionalCapability::SessionDelete,
            ],
            declared_executables: vec!["minimal-agent-cli".to_string()],
            declared_app_bundles: vec![],
            supported_upstream_range: ">=0.1.0, <2.0.0".to_string(),
            tested_upstream_versions: vec!["1.0.0".to_string()],
            default_discovery_ttl_ms: 60_000,
            max_concurrency: 1,
        }
    }

    fn detect_installation(&self, host: &dyn HostApi) -> InstallationReport {
        let found = host
            .which_declared_executable("minimal-agent-cli")
            .map(|p| p.found)
            .unwrap_or(false);
        InstallationReport {
            status: if found {
                InstallationStatus::Installed
            } else {
                InstallationStatus::NotInstalled
            },
            active_executable_alias: found.then(|| "minimal-agent-cli".to_string()),
            cli_installed: found,
            gui_installed: false,
            runtime_id: "minimal-example-cli".to_string(),
            runtime_name: "Minimal Example CLI".to_string(),
            detail: Some(if found {
                "Found `minimal-agent-cli` on host PATH.".to_string()
            } else {
                "`minimal-agent-cli` not installed.".to_string()
            }),
            install_guidance: (!found)
                .then(|| "Install `minimal-agent-cli` and add it to PATH.".to_string()),
        }
    }

    fn detect_version(&self, host: &dyn HostApi) -> VersionReport {
        let req = ProbeCommandRequest {
            executable_alias: "minimal-agent-cli".to_string(),
            args: vec!["--version".to_string()],
            stdin_payload: None,
            timeout_ms: Some(3_000),
            max_output_bytes: Some(4096),
        };
        match host.run_declared_probe(&req) {
            Ok(out) if !out.timed_out && out.exit_code == Some(0) => {
                let raw = out.stdout.trim().to_string();
                let norm = extract_semver_token(&raw);
                VersionReport {
                    raw_output: (!raw.is_empty()).then_some(raw),
                    normalized_version: norm,
                    protocol_version: Some("minimal-json-v1".to_string()),
                    detected: true,
                    detail: None,
                }
            }
            _ => VersionReport::default(),
        }
    }

    fn probe_compatibility(
        &self,
        _host: &dyn HostApi,
        ctx: &CompatibilityProbeContext,
    ) -> CompatibilityReport {
        if !ctx.cli_installed {
            return CompatibilityReport {
                state: CompatibilityState::Unavailable,
                autonomous_execution_compatible: false,
                handoff_fallback_available: false,
                upstream_version: None,
                protocol_negotiated: None,
                diagnostics: vec!["CLI not installed".to_string()],
                recovery_guidance: None,
            };
        }
        let (state, diagnostics) = evaluate_version_compatibility(
            ctx.detected_version.as_deref(),
            ">=0.1.0, <2.0.0",
            &["1.0.0"],
        );
        CompatibilityReport {
            state,
            autonomous_execution_compatible: state != CompatibilityState::Incompatible,
            handoff_fallback_available: true,
            upstream_version: ctx.detected_version.clone(),
            protocol_negotiated: Some("minimal-json-v1".to_string()),
            diagnostics,
            recovery_guidance: None,
        }
    }

    fn discover_authentication(&self, _host: &dyn HostApi) -> AuthReport {
        AuthReport {
            status: AuthenticationStatus::NotRequired,
            method: AuthMethodKind::LocalService,
            detail: "Local minimal example CLI requires no external sign-in.".to_string(),
            remediation: None,
        }
    }

    fn discover_models(
        &self,
        host: &dyn HostApi,
        ctx: &ModelDiscoveryContext,
    ) -> ModelDiscoveryOutput {
        if !ctx.cli_installed {
            return ModelDiscoveryOutput {
                status: ModelDiscoveryStatus::Unavailable,
                ..Default::default()
            };
        }
        let req = ProbeCommandRequest {
            executable_alias: "minimal-agent-cli".to_string(),
            args: vec!["models".to_string()],
            stdin_payload: None,
            timeout_ms: Some(3_000),
            max_output_bytes: Some(32 * 1024),
        };
        let Ok(out) = host.run_declared_probe(&req) else {
            return ModelDiscoveryOutput {
                status: ModelDiscoveryStatus::Unavailable,
                ..Default::default()
            };
        };
        if out.timed_out || out.exit_code != Some(0) {
            return ModelDiscoveryOutput {
                status: ModelDiscoveryStatus::Unavailable,
                ..Default::default()
            };
        }
        let models: Vec<ModelDescriptor> = out
            .stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|id| ModelDescriptor {
                model_id: id.to_string(),
                provider: "community".to_string(),
                status: ModelAvailabilityStatus::AvailableForNewSessions,
                locality: InferenceLocality::LocalDevice,
                usable: Some(true),
                selection_support: ModelSelectionSupport::Explicit,
                evidence: ModelDiscoveryEvidence::RuntimeReported,
                discovery_source: Some("minimal_cli_models".to_string()),
                ..Default::default()
            })
            .collect();
        ModelDiscoveryOutput {
            status: if models.is_empty() {
                ModelDiscoveryStatus::Unknown
            } else {
                ModelDiscoveryStatus::Complete
            },
            evidence: ModelDiscoveryEvidence::RuntimeReported,
            source: Some("minimal_cli_models".to_string()),
            models,
            explicit_model_selection_supported: true,
            automatic_model_selection_supported: true,
            verified_for_runtime: true,
            ..Default::default()
        }
    }

    fn discover_capabilities(&self, _host: &dyn HostApi) -> CapabilityReport {
        CapabilityReport {
            capabilities: vec!["coding".to_string(), "json-output".to_string()],
            verified_capabilities: vec!["json-output".to_string()],
            supported_task_types: vec!["coding".to_string()],
            supported_input_types: vec!["text".to_string()],
            supported_output_types: vec!["json".to_string()],
            supported_execution_modes: vec![ExecutionMode::AutonomousCliDelegation],
            interactive: false,
            handoff_only: false,
            session_creation_supported: true,
            existing_session_targeting_supported: false,
            workspace_restrictions: vec![],
            compatibility_note: Some("Minimal community example adapter.".to_string()),
        }
    }

    fn prepare_execution(
        &self,
        host: &dyn HostApi,
        req: &ExecutionRequest,
    ) -> Result<ExecutionPlan, AdapterError> {
        let found = host
            .which_declared_executable("minimal-agent-cli")
            .map(|p| p.found)
            .unwrap_or(false);
        if !found {
            return Err(AdapterError::new(
                AdapterErrorKind::NotInstalled,
                "not_installed",
                "`minimal-agent-cli` is not installed.",
            ));
        }
        let model = normalize_explicit_model(req.requested_model.as_deref());
        let mut args = vec!["run".to_string(), "--json".to_string()];
        if let Some(ref m) = model {
            args.push("--model".to_string());
            args.push(m.clone());
        }
        args.push(format!("Task: {}\n\n{}", req.title, req.instructions));
        Ok(ExecutionPlan {
            executable_alias: "minimal-agent-cli".to_string(),
            args,
            stdin_payload: None,
            working_dir_policy: WorkingDirPolicy::UseSandboxCwd,
            sandbox_mode: ExecutionSandboxMode::HostDefault,
            env_overrides: vec![],
            expected_output_format: OutputFormat::JsonDocument,
            requires_structured_completion_evidence: true,
            requested_model: model,
            requested_session_id: req.session_id.clone(),
            launch_summary: "Launching minimal-agent-cli".to_string(),
        })
    }

    fn parse_progress(&self, _chunk: &ProgressChunk) -> Vec<ProgressEvent> {
        Vec::new()
    }

    fn parse_result(&self, raw: &RawExecutionOutput) -> ParsedExecutionResult {
        if raw.cancelled {
            return ParsedExecutionResult {
                disposition: ResultDisposition::Cancelled,
                compatibility: CompatibilityState::Verified,
                summary: "Cancelled".to_string(),
                confirmed_model: None,
                session_id: None,
                output_json: None,
                usage: Some(TokenUsage {
                    duration_ms: Some(raw.duration_ms),
                    ..Default::default()
                }),
                error_code: Some("cancelled".to_string()),
                error_message: Some("Cancelled".to_string()),
                diagnostics: vec![],
                recovery_guidance: None,
                side_effects_possible: true,
            };
        }
        if raw.timed_out {
            return ParsedExecutionResult {
                disposition: ResultDisposition::TimedOut,
                compatibility: CompatibilityState::Verified,
                summary: "Timed out".to_string(),
                confirmed_model: None,
                session_id: None,
                output_json: None,
                usage: Some(TokenUsage {
                    duration_ms: Some(raw.duration_ms),
                    ..Default::default()
                }),
                error_code: Some("timed_out".to_string()),
                error_message: Some("Timed out".to_string()),
                diagnostics: vec![],
                recovery_guidance: None,
                side_effects_possible: true,
            };
        }
        let clean_out = scrub_secrets(&strip_ansi_and_spinners(&raw.stdout));
        let clean_err = scrub_secrets(&strip_ansi_and_spinners(&raw.stderr));
        if raw.exit_code != Some(0) {
            return ParsedExecutionResult {
                disposition: ResultDisposition::VerifiedFailure,
                compatibility: CompatibilityState::Verified,
                summary: format!("minimal-agent-cli failed with {:?}", raw.exit_code),
                confirmed_model: None,
                session_id: None,
                output_json: None,
                usage: Some(TokenUsage {
                    duration_ms: Some(raw.duration_ms),
                    ..Default::default()
                }),
                error_code: Some("exit_nonzero".to_string()),
                error_message: Some(if clean_err.trim().is_empty() {
                    format!("Exit {:?}", raw.exit_code)
                } else {
                    clean_err
                }),
                diagnostics: vec![],
                recovery_guidance: None,
                side_effects_possible: true,
            };
        }
        if raw.stdout_truncated || has_truncation_marker(&clean_out) {
            return ParsedExecutionResult {
                disposition: ResultDisposition::IndeterminateUnverified,
                compatibility: CompatibilityState::Degraded,
                summary: "minimal-agent-cli output was truncated; outcome is indeterminate."
                    .to_string(),
                confirmed_model: None,
                session_id: None,
                output_json: None,
                usage: Some(TokenUsage {
                    duration_ms: Some(raw.duration_ms),
                    ..Default::default()
                }),
                error_code: Some("output_truncated".to_string()),
                error_message: Some("Output truncated".to_string()),
                diagnostics: vec![],
                recovery_guidance: Some("Inspect output before retrying.".to_string()),
                side_effects_possible: true,
            };
        }
        let Ok(val) = serde_json::from_str::<Value>(clean_out.trim()) else {
            return ParsedExecutionResult {
                disposition: ResultDisposition::IndeterminateUnverified,
                compatibility: CompatibilityState::Incompatible,
                summary: "minimal-agent-cli exited 0 without valid JSON completion evidence."
                    .to_string(),
                confirmed_model: None,
                session_id: None,
                output_json: None,
                usage: Some(TokenUsage {
                    duration_ms: Some(raw.duration_ms),
                    ..Default::default()
                }),
                error_code: Some("unverified_completion_schema".to_string()),
                error_message: Some("Missing or malformed JSON output".to_string()),
                diagnostics: vec![truncate_chars(&clean_out, 512)],
                recovery_guidance: Some("Inspect output before retrying.".to_string()),
                side_effects_possible: true,
            };
        };
        let status_ok = val
            .get("status")
            .and_then(Value::as_str)
            .map(|s| s.eq_ignore_ascii_case("ok") || s.eq_ignore_ascii_case("success"))
            .unwrap_or(true);
        if !status_ok {
            return ParsedExecutionResult {
                disposition: ResultDisposition::VerifiedFailure,
                compatibility: CompatibilityState::Verified,
                summary: "minimal-agent-cli reported failure status.".to_string(),
                confirmed_model: None,
                session_id: None,
                output_json: Some(val.to_string()),
                usage: Some(TokenUsage {
                    duration_ms: Some(raw.duration_ms),
                    ..Default::default()
                }),
                error_code: Some("upstream_execution_failed".to_string()),
                error_message: Some("Non-success status in JSON response".to_string()),
                diagnostics: vec![],
                recovery_guidance: None,
                side_effects_possible: true,
            };
        }
        let Some(resp) = val
            .get("response")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return ParsedExecutionResult {
                disposition: ResultDisposition::IndeterminateUnverified,
                compatibility: CompatibilityState::Incompatible,
                summary: "minimal-agent-cli JSON missing `response` field.".to_string(),
                confirmed_model: None,
                session_id: None,
                output_json: Some(val.to_string()),
                usage: Some(TokenUsage {
                    duration_ms: Some(raw.duration_ms),
                    ..Default::default()
                }),
                error_code: Some("missing_completion_evidence".to_string()),
                error_message: Some("JSON missing `response` field".to_string()),
                diagnostics: vec![],
                recovery_guidance: None,
                side_effects_possible: true,
            };
        };
        let confirmed_model = val
            .get("model")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let session_id = val
            .get("session_id")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        if let (Some(req_m), Some(actual_m)) = (
            normalize_explicit_model(raw.requested_model.as_deref()),
            confirmed_model.as_deref(),
        ) {
            if !models_match(&req_m, actual_m) {
                return ParsedExecutionResult {
                    disposition: ResultDisposition::IndeterminateUnverified,
                    compatibility: CompatibilityState::Degraded,
                    summary: "Model mismatch in minimal-agent-cli output.".to_string(),
                    confirmed_model: confirmed_model.clone(),
                    session_id,
                    output_json: Some(val.to_string()),
                    usage: Some(TokenUsage {
                        duration_ms: Some(raw.duration_ms),
                        ..Default::default()
                    }),
                    error_code: Some("model_mismatch".to_string()),
                    error_message: Some(format!("Requested '{req_m}', got '{actual_m}'")),
                    diagnostics: vec![],
                    recovery_guidance: None,
                    side_effects_possible: true,
                };
            }
        }
        ParsedExecutionResult {
            disposition: ResultDisposition::VerifiedSuccess,
            compatibility: CompatibilityState::Verified,
            summary: truncate_chars(resp, 400),
            confirmed_model,
            session_id,
            output_json: Some(val.to_string()),
            usage: Some(TokenUsage {
                duration_ms: Some(raw.duration_ms),
                ..Default::default()
            }),
            error_code: None,
            error_message: None,
            diagnostics: vec![],
            recovery_guidance: None,
            side_effects_possible: false,
        }
    }

    fn prepare_resume(
        &self,
        _host: &dyn HostApi,
        req: &ResumeRequest,
    ) -> Result<ExecutionPlan, AdapterError> {
        if !is_safe_session_id(&req.session_id) {
            return Err(AdapterError::new(
                AdapterErrorKind::InvalidRequest,
                "invalid_session_id",
                "Session ID contains disallowed characters.",
            ));
        }
        let mut args = vec![
            "resume".to_string(),
            "--json".to_string(),
            req.session_id.clone(),
        ];
        if let Some(p) = req.prompt.as_deref().filter(|s| !s.trim().is_empty()) {
            args.push(p.to_string());
        }
        Ok(ExecutionPlan {
            executable_alias: "minimal-agent-cli".to_string(),
            args,
            stdin_payload: None,
            working_dir_policy: WorkingDirPolicy::UseSandboxCwd,
            sandbox_mode: ExecutionSandboxMode::HostDefault,
            env_overrides: vec![],
            expected_output_format: OutputFormat::JsonDocument,
            requires_structured_completion_evidence: true,
            requested_model: normalize_explicit_model(req.requested_model.as_deref()),
            requested_session_id: Some(req.session_id.clone()),
            launch_summary: format!("Resuming minimal-agent-cli session {}", req.session_id),
        })
    }

    fn describe_terminal_profile(&self) -> TerminalProfile {
        TerminalProfile {
            install: InstallMetadata {
                display_name: "Minimal Example Agent".to_string(),
                official_url: Some(
                    "https://github.com/bookcicle/rippflow-agent-adapters".to_string(),
                ),
                default_install_command: Some("cargo install minimal-agent-cli".to_string()),
                install_command_by_os: vec![],
                ready_detail: Some("Ready for Minimal Example sessions".to_string()),
                missing_detail: Some(
                    "Install minimal-agent-cli to use this example adapter".to_string(),
                ),
            },
            branding: UiBranding {
                icon_svg: None,
                accent_color_hex: Some("#8B5CF6".to_string()),
            },
            match_binaries: vec!["minimal-agent-cli".to_string()],
            match_subcommands: vec![],
            exclude_subcommands: vec![
                "login".to_string(),
                "models".to_string(),
                "doctor".to_string(),
            ],
            launch_args: vec![],
            resume_args: vec!["resume".to_string(), "--last".to_string()],
            resume_with_id_args: vec!["resume".to_string(), "{session_id}".to_string()],
            chat_ask_args: vec![
                "run".to_string(),
                "--json".to_string(),
                "{prompt}".to_string(),
            ],
            chat_model_args: vec!["--model".to_string(), "{model}".to_string()],
            chat_model_before_prompt: true,
            interactive_tui: true,
            supports_session_delete: true,
        }
    }

    fn match_terminal_command(&self, argv: &[String]) -> Option<MatchedTerminalCommand> {
        let first = argv.first()?;
        let base = first.rsplit(['/', '\\']).next().unwrap_or(first);
        if !base.eq_ignore_ascii_case("minimal-agent-cli") {
            return None;
        }
        let rest = &argv[1..];
        let mut model = None;
        let mut session_id = None;
        let mut prompt_preview = None;
        let mut is_interactive = true;
        let mut i = 0;
        while i < rest.len() {
            match rest[i].as_str() {
                "-h" | "--help" | "--version" | "login" | "models" | "doctor" => return None,
                "run" => {
                    is_interactive = false;
                    i += 1;
                }
                "resume" => {
                    if let Some(id) = rest.get(i + 1) {
                        if is_safe_session_id(id) {
                            session_id = Some(id.clone());
                            i += 2;
                            continue;
                        }
                    }
                    i += 1;
                }
                "--model" => {
                    model = rest.get(i + 1).cloned();
                    i += 2;
                }
                tok if tok.starts_with('-') => {
                    i += 1;
                }
                tok => {
                    prompt_preview = Some(truncate_chars(tok, 200));
                    i += 1;
                }
            }
        }
        Some(MatchedTerminalCommand {
            is_agent_session: true,
            is_interactive,
            model,
            session_id,
            prompt_preview,
        })
    }

    fn extract_session_id(&self, output_chunk: &str) -> Option<String> {
        for line in output_chunk.lines().rev() {
            if let Some(rest) = line.trim().strip_prefix("MINIMAL_SESSION:") {
                let id = rest.trim();
                if is_safe_session_id(id) {
                    return Some(id.to_string());
                }
            }
        }
        None
    }

    fn parse_transcript(&self, lines: &[String]) -> Option<ParsedTranscript> {
        let mut thinking = Vec::new();
        let mut answer = Vec::new();
        let mut matched = false;
        for line in lines {
            if let Some(t) = line.strip_prefix("THOUGHT:") {
                matched = true;
                thinking.push(t.trim().to_string());
            } else if let Some(a) = line.strip_prefix("ANSWER:") {
                matched = true;
                answer.push(a.trim().to_string());
            }
        }
        if !matched {
            return None;
        }
        Some(ParsedTranscript {
            thinking: (!thinking.is_empty()).then(|| thinking.join("\n")),
            answer_lines: answer,
        })
    }

    fn prepare_session_delete(&self, session_id: &str) -> Result<ExecutionPlan, AdapterError> {
        if !is_safe_session_id(session_id) {
            return Err(AdapterError::new(
                AdapterErrorKind::InvalidRequest,
                "invalid_session_id",
                "Invalid session ID",
            ));
        }
        Ok(ExecutionPlan {
            executable_alias: "minimal-agent-cli".to_string(),
            args: vec!["delete".to_string(), session_id.to_string()],
            stdin_payload: None,
            working_dir_policy: WorkingDirPolicy::UseSandboxCwd,
            sandbox_mode: ExecutionSandboxMode::HostDefault,
            env_overrides: vec![],
            expected_output_format: OutputFormat::PlainText,
            requires_structured_completion_evidence: false,
            requested_model: None,
            requested_session_id: Some(session_id.to_string()),
            launch_summary: format!("Deleting minimal-agent-cli session {session_id}"),
        })
    }
}

export_agent_adapter!(MinimalExampleAdapter);

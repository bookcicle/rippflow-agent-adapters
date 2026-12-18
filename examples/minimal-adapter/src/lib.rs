//! Minimal working community WASI 0.2 Agent Adapter built strictly with the public
//! `rippflow-agent-adapter-sdk` and `rippflow:agent-adapter@1.0.0` WIT contract.

use rippflow_agent_adapter_sdk::helpers::{
    evaluate_version_compatibility, extract_semver_token, normalize_explicit_model, scrub_secrets,
    strip_ansi_and_spinners, truncate_chars,
};
use rippflow_agent_adapter_sdk::{
    export_agent_adapter, AdapterError, AdapterErrorKind, AdapterMetadata, AgentAdapter,
    AuthMethodKind, AuthReport, AuthenticationStatus, CapabilityReport, CompatibilityProbeContext,
    CompatibilityReport, CompatibilityState, ExecutionMode, ExecutionPlan, ExecutionRequest,
    ExecutionSandboxMode, HostApi, InferenceLocality, InstallationReport, InstallationStatus,
    IntegrationKind, ModelAvailabilityStatus, ModelDescriptor, ModelDiscoveryContext,
    ModelDiscoveryEvidence, ModelDiscoveryOutput, ModelDiscoveryStatus, ModelSelectionSupport,
    OptionalCapability, OutputFormat, ParsedExecutionResult, ProbeCommandRequest, ProgressChunk,
    ProgressEvent, RawExecutionOutput, ResultDisposition, TokenUsage, VersionReport,
    WorkingDirPolicy, ADAPTER_CONTRACT_VERSION,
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
                OptionalCapability::Cancellation,
                OptionalCapability::HealthCheck,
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
        ParsedExecutionResult {
            disposition: ResultDisposition::VerifiedSuccess,
            compatibility: CompatibilityState::Verified,
            summary: truncate_chars(resp, 400),
            confirmed_model: val
                .get("model")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            session_id: None,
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
}

export_agent_adapter!(MinimalExampleAdapter);

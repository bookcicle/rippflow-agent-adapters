#![cfg(target_arch = "wasm32")]

use crate::types as sdk;
use crate::{AgentAdapter, HostApi};

wit_bindgen::generate!({
    world: "agent-adapter",
    path: "../wit/rippflow-agent-adapter-1.1.0.wit",
    pub_export_macro: true,
    export_macro_name: "export_wit_adapter",
    default_bindings_module: "rippflow_agent_adapter_sdk::wasm_bindings",
});

pub use exports::rippflow::agent_adapter::adapter::Guest as WitAdapterGuest;
pub use exports::rippflow::agent_adapter::terminal_integration as wit_terminal;
pub use exports::rippflow::agent_adapter::terminal_integration::Guest as WitTerminalIntegrationGuest;
use rippflow::agent_adapter::host as wit_host;
pub use rippflow::agent_adapter::types as wit;

/// HostApi bridge delegating into the imported WIT `rippflow:agent-adapter/host@1.0.0` interface.
pub struct WasmHostBridge;

impl HostApi for WasmHostBridge {
    fn host_info(&self) -> sdk::HostEnvironment {
        let e = wit_host::host_info();
        sdk::HostEnvironment {
            operating_system: e.operating_system,
            architecture: e.architecture,
            rippflow_host_version: e.rippflow_host_version,
            contract_version: e.contract_version,
            timestamp_ms: e.timestamp_ms,
        }
    }

    fn which_declared_executable(
        &self,
        alias: &str,
    ) -> Result<sdk::ExecutableProbe, sdk::HostError> {
        wit_host::which_declared_executable(alias)
            .map(|p| sdk::ExecutableProbe {
                alias: p.alias,
                found: p.found,
                platform_kind: p.platform_kind,
            })
            .map_err(from_wit_host_error)
    }

    fn check_declared_app_bundle(&self, app_id: &str) -> Result<bool, sdk::HostError> {
        wit_host::check_declared_app_bundle(app_id).map_err(from_wit_host_error)
    }

    fn run_declared_probe(
        &self,
        req: &sdk::ProbeCommandRequest,
    ) -> Result<sdk::ProbeCommandResponse, sdk::HostError> {
        let wreq = wit::ProbeCommandRequest {
            executable_alias: req.executable_alias.clone(),
            args: req.args.clone(),
            stdin_payload: req.stdin_payload.clone(),
            timeout_ms: req.timeout_ms,
            max_output_bytes: req.max_output_bytes,
        };
        wit_host::run_declared_probe(&wreq)
            .map(|r| sdk::ProbeCommandResponse {
                exit_code: r.exit_code,
                stdout: r.stdout,
                stderr: r.stderr,
                timed_out: r.timed_out,
                truncated: r.truncated,
                duration_ms: r.duration_ms,
            })
            .map_err(from_wit_host_error)
    }

    fn jsonrpc_session_open(
        &self,
        executable_alias: &str,
        args: &[String],
        timeout_ms: u32,
    ) -> Result<u64, sdk::HostError> {
        wit_host::jsonrpc_session_open(executable_alias, args, timeout_ms)
            .map_err(from_wit_host_error)
    }

    fn jsonrpc_session_send(
        &self,
        session_id: u64,
        message_json: &str,
    ) -> Result<(), sdk::HostError> {
        wit_host::jsonrpc_session_send(session_id, message_json).map_err(from_wit_host_error)
    }

    fn jsonrpc_session_recv(
        &self,
        session_id: u64,
        timeout_ms: u32,
    ) -> Result<Option<String>, sdk::HostError> {
        wit_host::jsonrpc_session_recv(session_id, timeout_ms).map_err(from_wit_host_error)
    }

    fn jsonrpc_session_close(&self, session_id: u64) {
        wit_host::jsonrpc_session_close(session_id);
    }

    fn read_declared_config(&self, config_id: &str) -> Result<Option<String>, sdk::HostError> {
        wit_host::read_declared_config(config_id).map_err(from_wit_host_error)
    }

    fn check_declared_file_exists(&self, path_id: &str) -> Result<bool, sdk::HostError> {
        wit_host::check_declared_file_exists(path_id).map_err(from_wit_host_error)
    }

    fn check_declared_env_present(&self, var_name: &str) -> Result<bool, sdk::HostError> {
        wit_host::check_declared_env_present(var_name).map_err(from_wit_host_error)
    }

    fn http_get_declared_endpoint(
        &self,
        req: &sdk::HttpProbeRequest,
    ) -> Result<sdk::HttpProbeResponse, sdk::HostError> {
        let wreq = wit::HttpProbeRequest {
            url: req.url.clone(),
            auth_env_var: req.auth_env_var.clone(),
            auth_header_name: req.auth_header_name.clone(),
            auth_header_prefix: req.auth_header_prefix.clone(),
            extra_headers: req
                .extra_headers
                .iter()
                .map(|kv| wit::KeyValue {
                    key: kv.key.clone(),
                    value: kv.value.clone(),
                })
                .collect(),
            timeout_ms: req.timeout_ms,
        };
        wit_host::http_get_declared_endpoint(&wreq)
            .map(|r| sdk::HttpProbeResponse {
                status: r.status,
                body: r.body,
                retry_after_secs: r.retry_after_secs,
                truncated: r.truncated,
            })
            .map_err(from_wit_host_error)
    }

    fn emit_diagnostic(&self, level: sdk::LogLevel, code: &str, message: &str) {
        wit_host::emit_diagnostic(to_wit_log_level(level), code, message);
    }
}

/// Dispatch helper invoked by `export_agent_adapter!`.
pub struct AdapterComponentBridge<A: AgentAdapter + Default>(std::marker::PhantomData<A>);

impl<A: AgentAdapter + Default> AdapterComponentBridge<A> {
    pub fn describe() -> wit::AdapterMetadata {
        to_wit_metadata(A::default().describe())
    }

    pub fn detect_installation() -> wit::InstallationReport {
        to_wit_installation_report(A::default().detect_installation(&WasmHostBridge))
    }

    pub fn detect_version() -> wit::VersionReport {
        to_wit_version_report(A::default().detect_version(&WasmHostBridge))
    }

    pub fn probe_compatibility(ctx: wit::CompatibilityProbeContext) -> wit::CompatibilityReport {
        let sctx = sdk::CompatibilityProbeContext {
            detected_version: ctx.detected_version,
            cli_installed: ctx.cli_installed,
            gui_installed: ctx.gui_installed,
        };
        to_wit_compatibility_report(A::default().probe_compatibility(&WasmHostBridge, &sctx))
    }

    pub fn discover_authentication() -> wit::AuthReport {
        to_wit_auth_report(A::default().discover_authentication(&WasmHostBridge))
    }

    pub fn discover_models(ctx: wit::ModelDiscoveryContext) -> wit::ModelDiscoveryOutput {
        let sctx = sdk::ModelDiscoveryContext {
            auth_status: from_wit_auth_status(ctx.auth_status),
            auth_method: from_wit_auth_method(ctx.auth_method),
            cli_installed: ctx.cli_installed,
            gui_installed: ctx.gui_installed,
        };
        to_wit_model_discovery_output(A::default().discover_models(&WasmHostBridge, &sctx))
    }

    pub fn discover_capabilities() -> wit::CapabilityReport {
        to_wit_capability_report(A::default().discover_capabilities(&WasmHostBridge))
    }

    pub fn prepare_execution(
        req: wit::ExecutionRequest,
    ) -> Result<wit::ExecutionPlan, wit::AdapterError> {
        let sreq = sdk::ExecutionRequest {
            task_id: req.task_id,
            title: req.title,
            instructions: req.instructions,
            requested_model: req.requested_model,
            reasoning_effort: req.reasoning_effort,
            workspace_mode: from_wit_workspace_mode(req.workspace_mode),
            allow_workspace_write: req.allow_workspace_write,
            allow_network_access: req.allow_network_access,
            sandbox_cwd: req.sandbox_cwd,
            timeout_secs: req.timeout_secs,
            session_id: req.session_id,
            metadata_json: req.metadata_json,
        };
        A::default()
            .prepare_execution(&WasmHostBridge, &sreq)
            .map(to_wit_execution_plan)
            .map_err(to_wit_adapter_error)
    }

    pub fn parse_progress(chunk: wit::ProgressChunk) -> Vec<wit::ProgressEvent> {
        let schunk = sdk::ProgressChunk {
            task_id: chunk.task_id,
            stream: chunk.stream_name,
            data: chunk.data,
        };
        A::default()
            .parse_progress(&schunk)
            .into_iter()
            .map(to_wit_progress_event)
            .collect()
    }

    pub fn parse_result(raw: wit::RawExecutionOutput) -> wit::ParsedExecutionResult {
        let sraw = sdk::RawExecutionOutput {
            task_id: raw.task_id,
            exit_code: raw.exit_code,
            stdout: raw.stdout,
            stderr: raw.stderr,
            stdout_truncated: raw.stdout_truncated,
            stderr_truncated: raw.stderr_truncated,
            stdout_total_bytes: raw.stdout_total_bytes,
            stderr_total_bytes: raw.stderr_total_bytes,
            timed_out: raw.timed_out,
            cancelled: raw.cancelled,
            duration_ms: raw.duration_ms,
            requested_model: raw.requested_model,
            requested_session_id: raw.requested_session_id,
        };
        to_wit_parsed_result(A::default().parse_result(&sraw))
    }

    pub fn discover_sessions(
        ctx: wit::SessionDiscoveryContext,
    ) -> Result<Vec<wit::SessionDescriptor>, wit::AdapterError> {
        let sctx = sdk::SessionDiscoveryContext {
            workspace_cwd: ctx.workspace_cwd,
            limit: ctx.limit,
        };
        A::default()
            .discover_sessions(&WasmHostBridge, &sctx)
            .map(|list| list.into_iter().map(to_wit_session_descriptor).collect())
            .map_err(to_wit_adapter_error)
    }

    pub fn prepare_resume(
        req: wit::ResumeRequest,
    ) -> Result<wit::ExecutionPlan, wit::AdapterError> {
        let sreq = sdk::ResumeRequest {
            task_id: req.task_id,
            session_id: req.session_id,
            prompt: req.prompt,
            requested_model: req.requested_model,
            workspace_mode: from_wit_workspace_mode(req.workspace_mode),
            allow_workspace_write: req.allow_workspace_write,
            allow_network_access: req.allow_network_access,
            sandbox_cwd: req.sandbox_cwd,
            timeout_secs: req.timeout_secs,
        };
        A::default()
            .prepare_resume(&WasmHostBridge, &sreq)
            .map(to_wit_execution_plan)
            .map_err(to_wit_adapter_error)
    }

    pub fn prepare_followup(
        req: wit::FollowupRequest,
    ) -> Result<wit::ExecutionPlan, wit::AdapterError> {
        let sreq = sdk::FollowupRequest {
            task_id: req.task_id,
            session_id: req.session_id,
            message: req.message,
            requested_model: req.requested_model,
            workspace_mode: from_wit_workspace_mode(req.workspace_mode),
            allow_workspace_write: req.allow_workspace_write,
            allow_network_access: req.allow_network_access,
            sandbox_cwd: req.sandbox_cwd,
            timeout_secs: req.timeout_secs,
        };
        A::default()
            .prepare_followup(&WasmHostBridge, &sreq)
            .map(to_wit_execution_plan)
            .map_err(to_wit_adapter_error)
    }

    pub fn cancellation_capabilities() -> wit::CancellationPolicy {
        let c = A::default().cancellation_capabilities();
        wit::CancellationPolicy {
            supports_process_termination: c.supports_process_termination,
            supports_graceful_signal: c.supports_graceful_signal,
            supports_protocol_cancel: c.supports_protocol_cancel,
            grace_period_ms: c.grace_period_ms,
            note: c.note,
        }
    }

    pub fn health_check() -> wit::HealthReport {
        let h = A::default().health_check(&WasmHostBridge);
        wit::HealthReport {
            healthy: h.healthy,
            installation: to_wit_installation_status(h.installation),
            authentication: to_wit_auth_status(h.authentication),
            availability: to_wit_availability(h.availability),
            compatibility: to_wit_compatibility_state(h.compatibility),
            upstream_version: h.upstream_version,
            summary: h.summary,
            diagnostics: h.diagnostics,
            recovery_actions: h.recovery_actions,
        }
    }

    pub fn describe_terminal_profile() -> wit_terminal::TerminalProfile {
        let p = A::default().describe_terminal_profile();
        wit_terminal::TerminalProfile {
            install: wit_terminal::InstallMetadata {
                display_name: p.install.display_name,
                official_url: p.install.official_url,
                default_install_command: p.install.default_install_command,
                install_command_by_os: p
                    .install
                    .install_command_by_os
                    .into_iter()
                    .map(|kv| wit::KeyValue {
                        key: kv.key,
                        value: kv.value,
                    })
                    .collect(),
                ready_detail: p.install.ready_detail,
                missing_detail: p.install.missing_detail,
            },
            branding: wit_terminal::UiBranding {
                icon_svg: p.branding.icon_svg,
                accent_color_hex: p.branding.accent_color_hex,
            },
            match_binaries: p.match_binaries,
            match_subcommands: p.match_subcommands,
            exclude_subcommands: p.exclude_subcommands,
            launch_args: p.launch_args,
            resume_args: p.resume_args,
            resume_with_id_args: p.resume_with_id_args,
            chat_ask_args: p.chat_ask_args,
            chat_model_args: p.chat_model_args,
            chat_model_before_prompt: p.chat_model_before_prompt,
            interactive_tui: p.interactive_tui,
            supports_session_delete: p.supports_session_delete,
        }
    }

    pub fn match_terminal_command(
        argv: Vec<String>,
    ) -> Option<wit_terminal::MatchedTerminalCommand> {
        A::default()
            .match_terminal_command(&argv)
            .map(|m| wit_terminal::MatchedTerminalCommand {
                is_agent_session: m.is_agent_session,
                is_interactive: m.is_interactive,
                model: m.model,
                session_id: m.session_id,
                prompt_preview: m.prompt_preview,
            })
    }

    pub fn extract_session_id(output_chunk: String) -> Option<String> {
        A::default().extract_session_id(&output_chunk)
    }

    pub fn parse_transcript(lines: Vec<String>) -> Option<wit_terminal::ParsedTranscript> {
        A::default()
            .parse_transcript(&lines)
            .map(|t| wit_terminal::ParsedTranscript {
                thinking: t.thinking,
                answer_lines: t.answer_lines,
            })
    }

    pub fn prepare_session_delete(
        session_id: String,
    ) -> Result<wit::ExecutionPlan, wit::AdapterError> {
        A::default()
            .prepare_session_delete(&session_id)
            .map(to_wit_execution_plan)
            .map_err(to_wit_adapter_error)
    }
}

fn from_wit_host_error(e: wit::HostError) -> sdk::HostError {
    sdk::HostError {
        kind: match e.kind {
            wit::HostErrorKind::CapabilityDenied => sdk::HostErrorKind::CapabilityDenied,
            wit::HostErrorKind::InvalidRequest => sdk::HostErrorKind::InvalidRequest,
            wit::HostErrorKind::NotFound => sdk::HostErrorKind::NotFound,
            wit::HostErrorKind::Timeout => sdk::HostErrorKind::Timeout,
            wit::HostErrorKind::ResourceExceeded => sdk::HostErrorKind::ResourceExceeded,
            wit::HostErrorKind::IoError => sdk::HostErrorKind::IoError,
        },
        code: e.code,
        message: e.message,
    }
}

fn to_wit_log_level(l: sdk::LogLevel) -> wit::LogLevel {
    match l {
        sdk::LogLevel::Trace => wit::LogLevel::Trace,
        sdk::LogLevel::Debug => wit::LogLevel::Debug,
        sdk::LogLevel::Info => wit::LogLevel::Info,
        sdk::LogLevel::Warn => wit::LogLevel::Warn,
        sdk::LogLevel::Error => wit::LogLevel::Error,
    }
}

fn to_wit_adapter_error(e: sdk::AdapterError) -> wit::AdapterError {
    wit::AdapterError {
        kind: match e.kind {
            sdk::AdapterErrorKind::UnsupportedOperation => {
                wit::AdapterErrorKind::UnsupportedOperation
            }
            sdk::AdapterErrorKind::NotInstalled => wit::AdapterErrorKind::NotInstalled,
            sdk::AdapterErrorKind::AuthenticationRequired => {
                wit::AdapterErrorKind::AuthenticationRequired
            }
            sdk::AdapterErrorKind::IncompatibleUpstream => {
                wit::AdapterErrorKind::IncompatibleUpstream
            }
            sdk::AdapterErrorKind::InvalidRequest => wit::AdapterErrorKind::InvalidRequest,
            sdk::AdapterErrorKind::PolicyViolation => wit::AdapterErrorKind::PolicyViolation,
            sdk::AdapterErrorKind::ProbeFailed => wit::AdapterErrorKind::ProbeFailed,
            sdk::AdapterErrorKind::InternalError => wit::AdapterErrorKind::InternalError,
        },
        code: e.code,
        message: e.message,
        recovery_guidance: e.recovery_guidance,
    }
}

fn to_wit_execution_mode(m: sdk::ExecutionMode) -> wit::ExecutionMode {
    match m {
        sdk::ExecutionMode::Interactive => wit::ExecutionMode::Interactive,
        sdk::ExecutionMode::HandoffOnly => wit::ExecutionMode::HandoffOnly,
        sdk::ExecutionMode::AutonomousCliDelegation => wit::ExecutionMode::AutonomousCliDelegation,
        sdk::ExecutionMode::StructuredSubprocessProtocol => {
            wit::ExecutionMode::StructuredSubprocessProtocol
        }
        sdk::ExecutionMode::LocalInference => wit::ExecutionMode::LocalInference,
        sdk::ExecutionMode::ExternalModelProvider => wit::ExecutionMode::ExternalModelProvider,
    }
}

fn to_wit_optional_capability(c: sdk::OptionalCapability) -> wit::OptionalCapability {
    match c {
        sdk::OptionalCapability::VersionDetection => wit::OptionalCapability::VersionDetection,
        sdk::OptionalCapability::CompatibilityProbing => {
            wit::OptionalCapability::CompatibilityProbing
        }
        sdk::OptionalCapability::AuthenticationDiscovery => {
            wit::OptionalCapability::AuthenticationDiscovery
        }
        sdk::OptionalCapability::ModelDiscovery => wit::OptionalCapability::ModelDiscovery,
        sdk::OptionalCapability::AutonomousExecution => {
            wit::OptionalCapability::AutonomousExecution
        }
        sdk::OptionalCapability::ProgressStreaming => wit::OptionalCapability::ProgressStreaming,
        sdk::OptionalCapability::SessionDiscovery => wit::OptionalCapability::SessionDiscovery,
        sdk::OptionalCapability::SessionResume => wit::OptionalCapability::SessionResume,
        sdk::OptionalCapability::FollowupMessages => wit::OptionalCapability::FollowupMessages,
        sdk::OptionalCapability::Cancellation => wit::OptionalCapability::Cancellation,
        sdk::OptionalCapability::GuiHandoffFallback => wit::OptionalCapability::GuiHandoffFallback,
        sdk::OptionalCapability::HealthCheck => wit::OptionalCapability::HealthCheck,
        sdk::OptionalCapability::TerminalIntegration => {
            wit::OptionalCapability::TerminalIntegration
        }
        sdk::OptionalCapability::TranscriptParsing => wit::OptionalCapability::TranscriptParsing,
        sdk::OptionalCapability::SessionDelete => wit::OptionalCapability::SessionDelete,
    }
}

fn to_wit_installation_status(s: sdk::InstallationStatus) -> wit::InstallationStatus {
    match s {
        sdk::InstallationStatus::Installed => wit::InstallationStatus::Installed,
        sdk::InstallationStatus::NotInstalled => wit::InstallationStatus::NotInstalled,
        sdk::InstallationStatus::Registered => wit::InstallationStatus::Registered,
        sdk::InstallationStatus::ExternalService => wit::InstallationStatus::ExternalService,
        sdk::InstallationStatus::Unreachable => wit::InstallationStatus::Unreachable,
        sdk::InstallationStatus::Unknown => wit::InstallationStatus::Unknown,
    }
}

fn to_wit_auth_status(s: sdk::AuthenticationStatus) -> wit::AuthenticationStatus {
    match s {
        sdk::AuthenticationStatus::Authenticated => wit::AuthenticationStatus::Authenticated,
        sdk::AuthenticationStatus::AuthenticationRequired => {
            wit::AuthenticationStatus::AuthenticationRequired
        }
        sdk::AuthenticationStatus::AuthenticationExpired => {
            wit::AuthenticationStatus::AuthenticationExpired
        }
        sdk::AuthenticationStatus::AuthenticationFailed => {
            wit::AuthenticationStatus::AuthenticationFailed
        }
        sdk::AuthenticationStatus::NotRequired => wit::AuthenticationStatus::NotRequired,
        sdk::AuthenticationStatus::Unverified => wit::AuthenticationStatus::Unverified,
        sdk::AuthenticationStatus::Unknown => wit::AuthenticationStatus::Unknown,
    }
}

fn from_wit_auth_status(s: wit::AuthenticationStatus) -> sdk::AuthenticationStatus {
    match s {
        wit::AuthenticationStatus::Authenticated => sdk::AuthenticationStatus::Authenticated,
        wit::AuthenticationStatus::AuthenticationRequired => {
            sdk::AuthenticationStatus::AuthenticationRequired
        }
        wit::AuthenticationStatus::AuthenticationExpired => {
            sdk::AuthenticationStatus::AuthenticationExpired
        }
        wit::AuthenticationStatus::AuthenticationFailed => {
            sdk::AuthenticationStatus::AuthenticationFailed
        }
        wit::AuthenticationStatus::NotRequired => sdk::AuthenticationStatus::NotRequired,
        wit::AuthenticationStatus::Unverified => sdk::AuthenticationStatus::Unverified,
        wit::AuthenticationStatus::Unknown => sdk::AuthenticationStatus::Unknown,
    }
}

fn to_wit_auth_method(m: sdk::AuthMethodKind) -> wit::AuthMethodKind {
    match m {
        sdk::AuthMethodKind::Subscription => wit::AuthMethodKind::Subscription,
        sdk::AuthMethodKind::ApiKey => wit::AuthMethodKind::ApiKey,
        sdk::AuthMethodKind::OAuth => wit::AuthMethodKind::Oauth,
        sdk::AuthMethodKind::LocalService => wit::AuthMethodKind::LocalService,
        sdk::AuthMethodKind::VertexAi => wit::AuthMethodKind::VertexAi,
        sdk::AuthMethodKind::CloudGateway => wit::AuthMethodKind::CloudGateway,
        sdk::AuthMethodKind::ProviderManaged => wit::AuthMethodKind::ProviderManaged,
        sdk::AuthMethodKind::None => wit::AuthMethodKind::None,
        sdk::AuthMethodKind::Unknown => wit::AuthMethodKind::Unknown,
    }
}

fn from_wit_auth_method(m: wit::AuthMethodKind) -> sdk::AuthMethodKind {
    match m {
        wit::AuthMethodKind::Subscription => sdk::AuthMethodKind::Subscription,
        wit::AuthMethodKind::ApiKey => sdk::AuthMethodKind::ApiKey,
        wit::AuthMethodKind::Oauth => sdk::AuthMethodKind::OAuth,
        wit::AuthMethodKind::LocalService => sdk::AuthMethodKind::LocalService,
        wit::AuthMethodKind::VertexAi => sdk::AuthMethodKind::VertexAi,
        wit::AuthMethodKind::CloudGateway => sdk::AuthMethodKind::CloudGateway,
        wit::AuthMethodKind::ProviderManaged => sdk::AuthMethodKind::ProviderManaged,
        wit::AuthMethodKind::None => sdk::AuthMethodKind::None,
        wit::AuthMethodKind::Unknown => sdk::AuthMethodKind::Unknown,
    }
}

fn to_wit_availability(a: sdk::RuntimeAvailability) -> wit::RuntimeAvailability {
    match a {
        sdk::RuntimeAvailability::Available => wit::RuntimeAvailability::Available,
        sdk::RuntimeAvailability::Busy => wit::RuntimeAvailability::Busy,
        sdk::RuntimeAvailability::AtCapacity => wit::RuntimeAvailability::AtCapacity,
        sdk::RuntimeAvailability::Starting => wit::RuntimeAvailability::Starting,
        sdk::RuntimeAvailability::Offline => wit::RuntimeAvailability::Offline,
        sdk::RuntimeAvailability::Unreachable => wit::RuntimeAvailability::Unreachable,
        sdk::RuntimeAvailability::Disabled => wit::RuntimeAvailability::Disabled,
        sdk::RuntimeAvailability::Unknown => wit::RuntimeAvailability::Unknown,
    }
}

fn to_wit_compatibility_state(c: sdk::CompatibilityState) -> wit::CompatibilityState {
    match c {
        sdk::CompatibilityState::Verified => wit::CompatibilityState::Verified,
        sdk::CompatibilityState::CompatibleUnverified => {
            wit::CompatibilityState::CompatibleUnverified
        }
        sdk::CompatibilityState::Degraded => wit::CompatibilityState::Degraded,
        sdk::CompatibilityState::Incompatible => wit::CompatibilityState::Incompatible,
        sdk::CompatibilityState::Unavailable => wit::CompatibilityState::Unavailable,
    }
}

fn to_wit_inference_locality(l: sdk::InferenceLocality) -> wit::InferenceLocality {
    match l {
        sdk::InferenceLocality::LocalDevice => wit::InferenceLocality::LocalDevice,
        sdk::InferenceLocality::HostedCloud => wit::InferenceLocality::HostedCloud,
        sdk::InferenceLocality::SelfHostedNetwork => wit::InferenceLocality::SelfHostedNetwork,
        sdk::InferenceLocality::Hybrid => wit::InferenceLocality::Hybrid,
        sdk::InferenceLocality::Unknown => wit::InferenceLocality::Unknown,
    }
}

fn to_wit_integration_kind(k: sdk::IntegrationKind) -> wit::IntegrationKind {
    match k {
        sdk::IntegrationKind::CliAgent => wit::IntegrationKind::CliAgent,
        sdk::IntegrationKind::IdeAgent => wit::IntegrationKind::IdeAgent,
        sdk::IntegrationKind::GuiApp => wit::IntegrationKind::GuiApp,
        sdk::IntegrationKind::LocalModelServer => wit::IntegrationKind::LocalModelServer,
        sdk::IntegrationKind::ApiEndpoint => wit::IntegrationKind::ApiEndpoint,
        sdk::IntegrationKind::SelfRegisteredRuntime => wit::IntegrationKind::SelfRegisteredRuntime,
        sdk::IntegrationKind::Plugin => wit::IntegrationKind::Plugin,
        sdk::IntegrationKind::Unknown => wit::IntegrationKind::Unknown,
    }
}

fn from_wit_workspace_mode(m: wit::WorkspaceAccessMode) -> sdk::WorkspaceAccessMode {
    match m {
        wit::WorkspaceAccessMode::ReadOnly => sdk::WorkspaceAccessMode::ReadOnly,
        wit::WorkspaceAccessMode::ReadWrite => sdk::WorkspaceAccessMode::ReadWrite,
        wit::WorkspaceAccessMode::IsolatedWorktree => sdk::WorkspaceAccessMode::IsolatedWorktree,
    }
}

fn to_wit_metadata(m: sdk::AdapterMetadata) -> wit::AdapterMetadata {
    wit::AdapterMetadata {
        adapter_id: m.adapter_id,
        agent_id: m.agent_id,
        agent_aliases: m.agent_aliases,
        display_name: m.display_name,
        description: m.description,
        provider: m.provider,
        adapter_version: m.adapter_version,
        contract_version: m.contract_version,
        integration_kind: to_wit_integration_kind(m.integration_kind),
        inference_locality: to_wit_inference_locality(m.inference_locality),
        supported_execution_modes: m
            .supported_execution_modes
            .into_iter()
            .map(to_wit_execution_mode)
            .collect(),
        optional_capabilities: m
            .optional_capabilities
            .into_iter()
            .map(to_wit_optional_capability)
            .collect(),
        declared_executables: m.declared_executables,
        declared_app_bundles: m.declared_app_bundles,
        supported_upstream_range: m.supported_upstream_range,
        tested_upstream_versions: m.tested_upstream_versions,
        default_discovery_ttl_ms: m.default_discovery_ttl_ms,
        max_concurrency: m.max_concurrency,
    }
}

fn to_wit_installation_report(r: sdk::InstallationReport) -> wit::InstallationReport {
    wit::InstallationReport {
        status: to_wit_installation_status(r.status),
        active_executable_alias: r.active_executable_alias,
        cli_installed: r.cli_installed,
        gui_installed: r.gui_installed,
        runtime_id: r.runtime_id,
        runtime_name: r.runtime_name,
        detail: r.detail,
        install_guidance: r.install_guidance,
    }
}

fn to_wit_version_report(r: sdk::VersionReport) -> wit::VersionReport {
    wit::VersionReport {
        raw_output: r.raw_output,
        normalized_version: r.normalized_version,
        protocol_version: r.protocol_version,
        detected: r.detected,
        detail: r.detail,
    }
}

fn to_wit_compatibility_report(r: sdk::CompatibilityReport) -> wit::CompatibilityReport {
    wit::CompatibilityReport {
        state: to_wit_compatibility_state(r.state),
        autonomous_execution_compatible: r.autonomous_execution_compatible,
        handoff_fallback_available: r.handoff_fallback_available,
        upstream_version: r.upstream_version,
        protocol_negotiated: r.protocol_negotiated,
        diagnostics: r.diagnostics,
        recovery_guidance: r.recovery_guidance,
    }
}

fn to_wit_auth_report(r: sdk::AuthReport) -> wit::AuthReport {
    wit::AuthReport {
        status: to_wit_auth_status(r.status),
        method: to_wit_auth_method(r.method),
        detail: r.detail,
        remediation: r.remediation,
    }
}

fn to_wit_model_discovery_status(s: sdk::ModelDiscoveryStatus) -> wit::ModelDiscoveryStatus {
    match s {
        sdk::ModelDiscoveryStatus::Complete => wit::ModelDiscoveryStatus::Complete,
        sdk::ModelDiscoveryStatus::Partial => wit::ModelDiscoveryStatus::Partial,
        sdk::ModelDiscoveryStatus::ConfiguredOnly => wit::ModelDiscoveryStatus::ConfiguredOnly,
        sdk::ModelDiscoveryStatus::ProviderManaged => wit::ModelDiscoveryStatus::ProviderManaged,
        sdk::ModelDiscoveryStatus::AuthenticationRequired => {
            wit::ModelDiscoveryStatus::AuthenticationRequired
        }
        sdk::ModelDiscoveryStatus::PermissionDenied => wit::ModelDiscoveryStatus::PermissionDenied,
        sdk::ModelDiscoveryStatus::Unsupported => wit::ModelDiscoveryStatus::Unsupported,
        sdk::ModelDiscoveryStatus::Unavailable => wit::ModelDiscoveryStatus::Unavailable,
        sdk::ModelDiscoveryStatus::Refreshing => wit::ModelDiscoveryStatus::Refreshing,
        sdk::ModelDiscoveryStatus::Stale => wit::ModelDiscoveryStatus::Stale,
        sdk::ModelDiscoveryStatus::Unknown => wit::ModelDiscoveryStatus::Unknown,
    }
}

fn to_wit_model_discovery_evidence(e: sdk::ModelDiscoveryEvidence) -> wit::ModelDiscoveryEvidence {
    match e {
        sdk::ModelDiscoveryEvidence::ProviderVerified => {
            wit::ModelDiscoveryEvidence::ProviderVerified
        }
        sdk::ModelDiscoveryEvidence::RuntimeReported => {
            wit::ModelDiscoveryEvidence::RuntimeReported
        }
        sdk::ModelDiscoveryEvidence::InstalledLocally => {
            wit::ModelDiscoveryEvidence::InstalledLocally
        }
        sdk::ModelDiscoveryEvidence::SelfRegistered => wit::ModelDiscoveryEvidence::SelfRegistered,
        sdk::ModelDiscoveryEvidence::Configured => wit::ModelDiscoveryEvidence::Configured,
        sdk::ModelDiscoveryEvidence::Cached => wit::ModelDiscoveryEvidence::Cached,
        sdk::ModelDiscoveryEvidence::Unknown => wit::ModelDiscoveryEvidence::Unknown,
    }
}

fn to_wit_model_descriptor(m: sdk::ModelDescriptor) -> wit::ModelDescriptor {
    wit::ModelDescriptor {
        model_id: m.model_id,
        display_name: m.display_name,
        provider: m.provider,
        runtime_id: m.runtime_id,
        model_family: m.model_family,
        model_version: m.model_version,
        status: match m.status {
            sdk::ModelAvailabilityStatus::Installed => wit::ModelAvailabilityStatus::Installed,
            sdk::ModelAvailabilityStatus::AuthenticatedUsable => {
                wit::ModelAvailabilityStatus::AuthenticatedUsable
            }
            sdk::ModelAvailabilityStatus::AvailableForNewSessions => {
                wit::ModelAvailabilityStatus::AvailableForNewSessions
            }
            sdk::ModelAvailabilityStatus::ActiveInSession => {
                wit::ModelAvailabilityStatus::ActiveInSession
            }
            sdk::ModelAvailabilityStatus::RequiresAuthorization => {
                wit::ModelAvailabilityStatus::RequiresAuthorization
            }
            sdk::ModelAvailabilityStatus::Unknown => wit::ModelAvailabilityStatus::Unknown,
        },
        context_window: m.context_window,
        max_output_tokens: m.max_output_tokens,
        input_modalities: m.input_modalities,
        output_modalities: m.output_modalities,
        supports_reasoning: m.supports_reasoning,
        supported_reasoning_levels: m.supported_reasoning_levels,
        default_reasoning_level: m.default_reasoning_level,
        supports_structured_output: m.supports_structured_output,
        supports_vision: m.supports_vision,
        supports_audio: m.supports_audio,
        supports_streaming: m.supports_streaming,
        supports_tools: m.supports_tools,
        locality: to_wit_inference_locality(m.locality),
        is_default: m.is_default,
        is_alias: m.is_alias,
        resolved_model_id: m.resolved_model_id,
        usable: m.usable,
        selection_support: match m.selection_support {
            sdk::ModelSelectionSupport::Explicit => wit::ModelSelectionSupport::Explicit,
            sdk::ModelSelectionSupport::AliasOnly => wit::ModelSelectionSupport::AliasOnly,
            sdk::ModelSelectionSupport::DefaultOnly => wit::ModelSelectionSupport::DefaultOnly,
            sdk::ModelSelectionSupport::ProviderManaged => {
                wit::ModelSelectionSupport::ProviderManaged
            }
            sdk::ModelSelectionSupport::Unsupported => wit::ModelSelectionSupport::Unsupported,
            sdk::ModelSelectionSupport::Unknown => wit::ModelSelectionSupport::Unknown,
        },
        evidence: to_wit_model_discovery_evidence(m.evidence),
        discovery_source: m.discovery_source,
        hidden: m.hidden,
    }
}

fn to_wit_model_discovery_output(o: sdk::ModelDiscoveryOutput) -> wit::ModelDiscoveryOutput {
    wit::ModelDiscoveryOutput {
        status: to_wit_model_discovery_status(o.status),
        evidence: to_wit_model_discovery_evidence(o.evidence),
        source: o.source,
        models: o.models.into_iter().map(to_wit_model_descriptor).collect(),
        configured_default_model: o.configured_default_model,
        default_resolved_model: o.default_resolved_model,
        default_selection_policy: o.default_selection_policy,
        explicit_model_selection_supported: o.explicit_model_selection_supported,
        automatic_model_selection_supported: o.automatic_model_selection_supported,
        supported_selection_mechanisms: o.supported_selection_mechanisms,
        requires_local_model_install: o.requires_local_model_install,
        verified_for_runtime: o.verified_for_runtime,
        failure_code: o.failure_code,
        failure_reason: o.failure_reason,
        limitation_note: o.limitation_note,
        observed_auth_status: o.observed_auth_status.map(to_wit_auth_status),
        observed_auth_detail: o.observed_auth_detail,
    }
}

fn to_wit_capability_report(c: sdk::CapabilityReport) -> wit::CapabilityReport {
    wit::CapabilityReport {
        capabilities: c.capabilities,
        verified_capabilities: c.verified_capabilities,
        supported_task_types: c.supported_task_types,
        supported_input_types: c.supported_input_types,
        supported_output_types: c.supported_output_types,
        supported_execution_modes: c
            .supported_execution_modes
            .into_iter()
            .map(to_wit_execution_mode)
            .collect(),
        interactive: c.interactive,
        handoff_only: c.handoff_only,
        session_creation_supported: c.session_creation_supported,
        existing_session_targeting_supported: c.existing_session_targeting_supported,
        workspace_restrictions: c.workspace_restrictions,
        compatibility_note: c.compatibility_note,
    }
}

fn to_wit_execution_plan(p: sdk::ExecutionPlan) -> wit::ExecutionPlan {
    wit::ExecutionPlan {
        executable_alias: p.executable_alias,
        args: p.args,
        stdin_payload: p.stdin_payload,
        working_dir_policy: match p.working_dir_policy {
            sdk::WorkingDirPolicy::UseSandboxCwd => wit::WorkingDirPolicy::UseSandboxCwd,
            sdk::WorkingDirPolicy::None => wit::WorkingDirPolicy::None,
        },
        sandbox_mode: match p.sandbox_mode {
            sdk::ExecutionSandboxMode::HostDefault => wit::ExecutionSandboxMode::HostDefault,
            sdk::ExecutionSandboxMode::DelegatedToAgentSandbox => {
                wit::ExecutionSandboxMode::DelegatedToAgentSandbox
            }
        },
        env_overrides: p
            .env_overrides
            .into_iter()
            .map(|kv| wit::KeyValue {
                key: kv.key,
                value: kv.value,
            })
            .collect(),
        expected_output_format: match p.expected_output_format {
            sdk::OutputFormat::JsonDocument => wit::OutputFormat::JsonDocument,
            sdk::OutputFormat::NdjsonStream => wit::OutputFormat::NdjsonStream,
            sdk::OutputFormat::PlainText => wit::OutputFormat::PlainText,
        },
        requires_structured_completion_evidence: p.requires_structured_completion_evidence,
        requested_model: p.requested_model,
        requested_session_id: p.requested_session_id,
        launch_summary: p.launch_summary,
    }
}

fn to_wit_progress_event(e: sdk::ProgressEvent) -> wit::ProgressEvent {
    wit::ProgressEvent {
        kind: e.kind,
        message: e.message,
        progress_pct: e.progress_pct,
        model_observed: e.model_observed,
        session_id_observed: e.session_id_observed,
        data_json: e.data_json,
    }
}

fn to_wit_parsed_result(r: sdk::ParsedExecutionResult) -> wit::ParsedExecutionResult {
    wit::ParsedExecutionResult {
        disposition: match r.disposition {
            sdk::ResultDisposition::VerifiedSuccess => wit::ResultDisposition::VerifiedSuccess,
            sdk::ResultDisposition::VerifiedFailure => wit::ResultDisposition::VerifiedFailure,
            sdk::ResultDisposition::IndeterminateUnverified => {
                wit::ResultDisposition::IndeterminateUnverified
            }
            sdk::ResultDisposition::Cancelled => wit::ResultDisposition::Cancelled,
            sdk::ResultDisposition::TimedOut => wit::ResultDisposition::TimedOut,
        },
        compatibility: to_wit_compatibility_state(r.compatibility),
        summary: r.summary,
        confirmed_model: r.confirmed_model,
        session_id: r.session_id,
        output_json: r.output_json,
        usage: r.usage.map(|u| wit::TokenUsage {
            input_tokens: u.input_tokens,
            output_tokens: u.output_tokens,
            thinking_tokens: u.thinking_tokens,
            cache_read_tokens: u.cache_read_tokens,
            total_tokens: u.total_tokens,
            duration_ms: u.duration_ms,
        }),
        error_code: r.error_code,
        error_message: r.error_message,
        diagnostics: r.diagnostics,
        recovery_guidance: r.recovery_guidance,
        side_effects_possible: r.side_effects_possible,
    }
}

fn to_wit_session_descriptor(s: sdk::SessionDescriptor) -> wit::SessionDescriptor {
    wit::SessionDescriptor {
        session_id: s.session_id,
        title: s.title,
        model: s.model,
        created_at_ms: s.created_at_ms,
        updated_at_ms: s.updated_at_ms,
        resumable: s.resumable,
    }
}

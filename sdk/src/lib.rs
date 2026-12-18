//! Public Apache-2.0 SDK for authoring portable WASI 0.2 Rippflow Agent Adapter plugins.
//!
//! Implement [`AgentAdapter`] and invoke [`export_agent_adapter!`] to compile your adapter
//! into a portable `wasm32-wasip2` Component Model plugin (`rippflow:agent-adapter@1.0.0`),
//! while testing the exact same logic natively with [`testing::MockHost`].

pub mod helpers;
pub mod testing;
pub mod types;

#[cfg(target_arch = "wasm32")]
pub mod wasm_bindings;

pub use types::*;

/// Host-mediated capability broker provided to adapters by the trusted Rippflow runtime
/// (or by [`testing::MockHost`] during native unit/fixture tests).
pub trait HostApi {
    fn host_info(&self) -> HostEnvironment;
    fn which_declared_executable(&self, alias: &str) -> Result<ExecutableProbe, HostError>;
    fn check_declared_app_bundle(&self, app_id: &str) -> Result<bool, HostError>;
    fn run_declared_probe(
        &self,
        req: &ProbeCommandRequest,
    ) -> Result<ProbeCommandResponse, HostError>;
    fn jsonrpc_session_open(
        &self,
        executable_alias: &str,
        args: &[String],
        timeout_ms: u32,
    ) -> Result<u64, HostError>;
    fn jsonrpc_session_send(&self, session_id: u64, message_json: &str) -> Result<(), HostError>;
    fn jsonrpc_session_recv(
        &self,
        session_id: u64,
        timeout_ms: u32,
    ) -> Result<Option<String>, HostError>;
    fn jsonrpc_session_close(&self, session_id: u64);
    fn read_declared_config(&self, config_id: &str) -> Result<Option<String>, HostError>;
    fn check_declared_file_exists(&self, path_id: &str) -> Result<bool, HostError>;
    fn check_declared_env_present(&self, var_name: &str) -> Result<bool, HostError>;
    fn http_get_declared_endpoint(
        &self,
        req: &HttpProbeRequest,
    ) -> Result<HttpProbeResponse, HostError>;
    fn emit_diagnostic(&self, level: LogLevel, code: &str, message: &str);
}

/// Vendor-neutral adapter trait corresponding 1:1 with `rippflow:agent-adapter/adapter@1.0.0`.
pub trait AgentAdapter {
    fn describe(&self) -> AdapterMetadata;
    fn detect_installation(&self, host: &dyn HostApi) -> InstallationReport;
    fn detect_version(&self, host: &dyn HostApi) -> VersionReport;
    fn probe_compatibility(
        &self,
        host: &dyn HostApi,
        ctx: &CompatibilityProbeContext,
    ) -> CompatibilityReport;
    fn discover_authentication(&self, host: &dyn HostApi) -> AuthReport;
    fn discover_models(
        &self,
        host: &dyn HostApi,
        ctx: &ModelDiscoveryContext,
    ) -> ModelDiscoveryOutput;
    fn discover_capabilities(&self, host: &dyn HostApi) -> CapabilityReport;
    fn prepare_execution(
        &self,
        host: &dyn HostApi,
        req: &ExecutionRequest,
    ) -> Result<ExecutionPlan, AdapterError>;
    fn parse_progress(&self, chunk: &ProgressChunk) -> Vec<ProgressEvent>;
    fn parse_result(&self, raw: &RawExecutionOutput) -> ParsedExecutionResult;

    fn discover_sessions(
        &self,
        _host: &dyn HostApi,
        _ctx: &SessionDiscoveryContext,
    ) -> Result<Vec<SessionDescriptor>, AdapterError> {
        Err(AdapterError::unsupported("discover-sessions"))
    }

    fn prepare_resume(
        &self,
        _host: &dyn HostApi,
        _req: &ResumeRequest,
    ) -> Result<ExecutionPlan, AdapterError> {
        Err(AdapterError::unsupported("prepare-resume"))
    }

    fn prepare_followup(
        &self,
        _host: &dyn HostApi,
        _req: &FollowupRequest,
    ) -> Result<ExecutionPlan, AdapterError> {
        Err(AdapterError::unsupported("prepare-followup"))
    }

    fn cancellation_capabilities(&self) -> CancellationPolicy {
        CancellationPolicy::default()
    }

    fn health_check(&self, host: &dyn HostApi) -> HealthReport {
        let install = self.detect_installation(host);
        let version = self.detect_version(host);
        let compat = self.probe_compatibility(
            host,
            &CompatibilityProbeContext {
                detected_version: version.normalized_version.clone(),
                cli_installed: install.cli_installed,
                gui_installed: install.gui_installed,
            },
        );
        let auth = self.discover_authentication(host);
        let availability = if install.status == InstallationStatus::Installed {
            RuntimeAvailability::Available
        } else {
            RuntimeAvailability::Offline
        };
        let healthy = install.status == InstallationStatus::Installed
            && auth.status.permits_execution_attempt()
            && matches!(
                compat.state,
                CompatibilityState::Verified | CompatibilityState::CompatibleUnverified
            );
        let mut recovery_actions = Vec::new();
        if install.status != InstallationStatus::Installed {
            if let Some(g) = install.install_guidance.clone() {
                recovery_actions.push(g);
            }
        }
        if !auth.status.permits_execution_attempt() {
            if let Some(r) = auth.remediation.clone() {
                recovery_actions.push(r);
            }
        }
        if let Some(g) = compat.recovery_guidance.clone() {
            recovery_actions.push(g);
        }
        HealthReport {
            healthy,
            installation: install.status,
            authentication: auth.status,
            availability,
            compatibility: compat.state,
            upstream_version: version.normalized_version,
            summary: if healthy {
                format!(
                    "{} is installed, authenticated, and compatible.",
                    install.runtime_name
                )
            } else {
                auth.detail
            },
            diagnostics: compat.diagnostics,
            recovery_actions,
        }
    }

    // --- Contract 1.1.0 pure terminal/session/UI integration hooks (default safe stubs) ---

    fn describe_terminal_profile(&self) -> TerminalProfile {
        let meta = self.describe();
        TerminalProfile {
            install: InstallMetadata {
                display_name: meta.display_name,
                ..Default::default()
            },
            branding: UiBranding::default(),
            match_binaries: meta.declared_executables,
            ..Default::default()
        }
    }

    fn match_terminal_command(&self, _argv: &[String]) -> Option<MatchedTerminalCommand> {
        None
    }

    fn extract_session_id(&self, _output_chunk: &str) -> Option<String> {
        None
    }

    fn parse_transcript(&self, _lines: &[String]) -> Option<ParsedTranscript> {
        None
    }

    fn prepare_session_delete(&self, _session_id: &str) -> Result<ExecutionPlan, AdapterError> {
        Err(AdapterError::unsupported("prepare-session-delete"))
    }
}

/// Exports an [`AgentAdapter`] implementation as a WASI 0.2 WASM Component implementing
/// `world agent-adapter` (`rippflow:agent-adapter@1.1.0`).
#[macro_export]
macro_rules! export_agent_adapter {
    ($adapter_ty:ty) => {
        #[cfg(target_arch = "wasm32")]
        mod __rippflow_wasm_adapter_export {
            #[allow(unused_imports)]
            use super::*;
            use $crate::wasm_bindings::{
                wit, wit_terminal, AdapterComponentBridge, WitAdapterGuest,
                WitTerminalIntegrationGuest,
            };

            struct ComponentExport;

            impl WitAdapterGuest for ComponentExport {
                fn describe() -> wit::AdapterMetadata {
                    AdapterComponentBridge::<$adapter_ty>::describe()
                }
                fn detect_installation() -> wit::InstallationReport {
                    AdapterComponentBridge::<$adapter_ty>::detect_installation()
                }
                fn detect_version() -> wit::VersionReport {
                    AdapterComponentBridge::<$adapter_ty>::detect_version()
                }
                fn probe_compatibility(
                    ctx: wit::CompatibilityProbeContext,
                ) -> wit::CompatibilityReport {
                    AdapterComponentBridge::<$adapter_ty>::probe_compatibility(ctx)
                }
                fn discover_authentication() -> wit::AuthReport {
                    AdapterComponentBridge::<$adapter_ty>::discover_authentication()
                }
                fn discover_models(ctx: wit::ModelDiscoveryContext) -> wit::ModelDiscoveryOutput {
                    AdapterComponentBridge::<$adapter_ty>::discover_models(ctx)
                }
                fn discover_capabilities() -> wit::CapabilityReport {
                    AdapterComponentBridge::<$adapter_ty>::discover_capabilities()
                }
                fn prepare_execution(
                    req: wit::ExecutionRequest,
                ) -> Result<wit::ExecutionPlan, wit::AdapterError> {
                    AdapterComponentBridge::<$adapter_ty>::prepare_execution(req)
                }
                fn parse_progress(chunk: wit::ProgressChunk) -> Vec<wit::ProgressEvent> {
                    AdapterComponentBridge::<$adapter_ty>::parse_progress(chunk)
                }
                fn parse_result(raw: wit::RawExecutionOutput) -> wit::ParsedExecutionResult {
                    AdapterComponentBridge::<$adapter_ty>::parse_result(raw)
                }
                fn discover_sessions(
                    ctx: wit::SessionDiscoveryContext,
                ) -> Result<Vec<wit::SessionDescriptor>, wit::AdapterError> {
                    AdapterComponentBridge::<$adapter_ty>::discover_sessions(ctx)
                }
                fn prepare_resume(
                    req: wit::ResumeRequest,
                ) -> Result<wit::ExecutionPlan, wit::AdapterError> {
                    AdapterComponentBridge::<$adapter_ty>::prepare_resume(req)
                }
                fn prepare_followup(
                    req: wit::FollowupRequest,
                ) -> Result<wit::ExecutionPlan, wit::AdapterError> {
                    AdapterComponentBridge::<$adapter_ty>::prepare_followup(req)
                }
                fn cancellation_capabilities() -> wit::CancellationPolicy {
                    AdapterComponentBridge::<$adapter_ty>::cancellation_capabilities()
                }
                fn health_check() -> wit::HealthReport {
                    AdapterComponentBridge::<$adapter_ty>::health_check()
                }
            }

            impl WitTerminalIntegrationGuest for ComponentExport {
                fn describe_terminal_profile() -> wit_terminal::TerminalProfile {
                    AdapterComponentBridge::<$adapter_ty>::describe_terminal_profile()
                }
                fn match_terminal_command(
                    argv: Vec<String>,
                ) -> Option<wit_terminal::MatchedTerminalCommand> {
                    AdapterComponentBridge::<$adapter_ty>::match_terminal_command(argv)
                }
                fn extract_session_id(output_chunk: String) -> Option<String> {
                    AdapterComponentBridge::<$adapter_ty>::extract_session_id(output_chunk)
                }
                fn parse_transcript(lines: Vec<String>) -> Option<wit_terminal::ParsedTranscript> {
                    AdapterComponentBridge::<$adapter_ty>::parse_transcript(lines)
                }
                fn prepare_session_delete(
                    session_id: String,
                ) -> Result<wit::ExecutionPlan, wit::AdapterError> {
                    AdapterComponentBridge::<$adapter_ty>::prepare_session_delete(session_id)
                }
            }

            $crate::wasm_bindings::export_wit_adapter!(ComponentExport with_types_in $crate::wasm_bindings);
        }
    };
}

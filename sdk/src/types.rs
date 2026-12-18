use serde::{Deserialize, Serialize};

pub const ADAPTER_CONTRACT_VERSION: &str = "1.1.0";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostErrorKind {
    CapabilityDenied,
    InvalidRequest,
    NotFound,
    Timeout,
    ResourceExceeded,
    IoError,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HostError {
    pub kind: HostErrorKind,
    pub code: String,
    pub message: String,
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{:?}:{}] {}", self.kind, self.code, self.message)
    }
}

impl std::error::Error for HostError {}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AdapterErrorKind {
    UnsupportedOperation,
    NotInstalled,
    AuthenticationRequired,
    IncompatibleUpstream,
    InvalidRequest,
    PolicyViolation,
    ProbeFailed,
    InternalError,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdapterError {
    pub kind: AdapterErrorKind,
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_guidance: Option<String>,
}

impl AdapterError {
    pub fn new(
        kind: AdapterErrorKind,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            code: code.into(),
            message: message.into(),
            recovery_guidance: None,
        }
    }

    pub fn with_guidance(mut self, guidance: impl Into<String>) -> Self {
        self.recovery_guidance = Some(guidance.into());
        self
    }

    pub fn unsupported(operation: &str) -> Self {
        Self::new(
            AdapterErrorKind::UnsupportedOperation,
            "unsupported_operation",
            format!("Adapter does not implement optional operation '{operation}'"),
        )
    }
}

impl std::fmt::Display for AdapterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{:?}:{}] {}", self.kind, self.code, self.message)
    }
}

impl std::error::Error for AdapterError {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HostEnvironment {
    pub operating_system: String,
    pub architecture: String,
    pub rippflow_host_version: String,
    pub contract_version: String,
    pub timestamp_ms: u64,
}

impl Default for HostEnvironment {
    fn default() -> Self {
        Self {
            operating_system: "linux".to_string(),
            architecture: "x86_64".to_string(),
            rippflow_host_version: "0.1.4".to_string(),
            contract_version: ADAPTER_CONTRACT_VERSION.to_string(),
            timestamp_ms: 1_760_000_000_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExecutableProbe {
    pub alias: String,
    pub found: bool,
    pub platform_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProbeCommandRequest {
    pub executable_alias: String,
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_payload: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProbeCommandResponse {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub truncated: bool,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeyValue {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HttpProbeRequest {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_env_var: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header_prefix: Option<String>,
    #[serde(default)]
    pub extra_headers: Vec<KeyValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct HttpProbeResponse {
    pub status: u16,
    pub body: String,
    pub retry_after_secs: Option<u64>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    Interactive,
    HandoffOnly,
    AutonomousCliDelegation,
    StructuredSubprocessProtocol,
    LocalInference,
    ExternalModelProvider,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum OptionalCapability {
    VersionDetection,
    CompatibilityProbing,
    AuthenticationDiscovery,
    ModelDiscovery,
    AutonomousExecution,
    ProgressStreaming,
    SessionDiscovery,
    SessionResume,
    FollowupMessages,
    Cancellation,
    GuiHandoffFallback,
    HealthCheck,
    TerminalIntegration,
    TranscriptParsing,
    SessionDelete,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum InstallationStatus {
    Installed,
    NotInstalled,
    Registered,
    ExternalService,
    Unreachable,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticationStatus {
    Authenticated,
    AuthenticationRequired,
    AuthenticationExpired,
    AuthenticationFailed,
    NotRequired,
    Unverified,
    #[default]
    Unknown,
}

impl AuthenticationStatus {
    pub fn permits_execution_attempt(self) -> bool {
        !matches!(
            self,
            Self::AuthenticationRequired | Self::AuthenticationExpired | Self::AuthenticationFailed
        )
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethodKind {
    Subscription,
    ApiKey,
    OAuth,
    LocalService,
    VertexAi,
    CloudGateway,
    ProviderManaged,
    None,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeAvailability {
    Available,
    Busy,
    AtCapacity,
    Starting,
    Offline,
    Unreachable,
    Disabled,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilityState {
    Verified,
    CompatibleUnverified,
    Degraded,
    Incompatible,
    #[default]
    Unavailable,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ModelDiscoveryStatus {
    Complete,
    Partial,
    ConfiguredOnly,
    ProviderManaged,
    AuthenticationRequired,
    PermissionDenied,
    Unsupported,
    Unavailable,
    Refreshing,
    Stale,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ModelDiscoveryEvidence {
    ProviderVerified,
    RuntimeReported,
    InstalledLocally,
    SelfRegistered,
    Configured,
    Cached,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ModelSelectionSupport {
    Explicit,
    AliasOnly,
    DefaultOnly,
    ProviderManaged,
    Unsupported,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ModelAvailabilityStatus {
    Installed,
    AuthenticatedUsable,
    AvailableForNewSessions,
    ActiveInSession,
    RequiresAuthorization,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum InferenceLocality {
    LocalDevice,
    HostedCloud,
    SelfHostedNetwork,
    Hybrid,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationKind {
    CliAgent,
    IdeAgent,
    GuiApp,
    LocalModelServer,
    ApiEndpoint,
    SelfRegisteredRuntime,
    Plugin,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdapterMetadata {
    pub adapter_id: String,
    pub agent_id: String,
    pub agent_aliases: Vec<String>,
    pub display_name: String,
    pub description: String,
    pub provider: String,
    pub adapter_version: String,
    pub contract_version: String,
    pub integration_kind: IntegrationKind,
    pub inference_locality: InferenceLocality,
    pub supported_execution_modes: Vec<ExecutionMode>,
    pub optional_capabilities: Vec<OptionalCapability>,
    pub declared_executables: Vec<String>,
    pub declared_app_bundles: Vec<String>,
    pub supported_upstream_range: String,
    pub tested_upstream_versions: Vec<String>,
    pub default_discovery_ttl_ms: u64,
    pub max_concurrency: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct InstallationReport {
    pub status: InstallationStatus,
    pub active_executable_alias: Option<String>,
    pub cli_installed: bool,
    pub gui_installed: bool,
    pub runtime_id: String,
    pub runtime_name: String,
    pub detail: Option<String>,
    pub install_guidance: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct VersionReport {
    pub raw_output: Option<String>,
    pub normalized_version: Option<String>,
    pub protocol_version: Option<String>,
    pub detected: bool,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct CompatibilityProbeContext {
    pub detected_version: Option<String>,
    pub cli_installed: bool,
    pub gui_installed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct CompatibilityReport {
    pub state: CompatibilityState,
    pub autonomous_execution_compatible: bool,
    pub handoff_fallback_available: bool,
    pub upstream_version: Option<String>,
    pub protocol_negotiated: Option<String>,
    pub diagnostics: Vec<String>,
    pub recovery_guidance: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct AuthReport {
    pub status: AuthenticationStatus,
    pub method: AuthMethodKind,
    pub detail: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModelDescriptor {
    pub model_id: String,
    pub display_name: Option<String>,
    pub provider: String,
    pub runtime_id: Option<String>,
    pub model_family: Option<String>,
    pub model_version: Option<String>,
    pub status: ModelAvailabilityStatus,
    pub context_window: Option<u64>,
    pub max_output_tokens: Option<u64>,
    pub input_modalities: Vec<String>,
    pub output_modalities: Vec<String>,
    pub supports_reasoning: Option<bool>,
    pub supported_reasoning_levels: Vec<String>,
    pub default_reasoning_level: Option<String>,
    pub supports_structured_output: Option<bool>,
    pub supports_vision: Option<bool>,
    pub supports_audio: Option<bool>,
    pub supports_streaming: Option<bool>,
    pub supports_tools: Option<bool>,
    pub locality: InferenceLocality,
    pub is_default: bool,
    pub is_alias: bool,
    pub resolved_model_id: Option<String>,
    pub usable: Option<bool>,
    pub selection_support: ModelSelectionSupport,
    pub evidence: ModelDiscoveryEvidence,
    pub discovery_source: Option<String>,
    pub hidden: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModelDiscoveryContext {
    pub auth_status: AuthenticationStatus,
    pub auth_method: AuthMethodKind,
    pub cli_installed: bool,
    pub gui_installed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModelDiscoveryOutput {
    pub status: ModelDiscoveryStatus,
    pub evidence: ModelDiscoveryEvidence,
    pub source: Option<String>,
    pub models: Vec<ModelDescriptor>,
    pub configured_default_model: Option<String>,
    pub default_resolved_model: Option<String>,
    pub default_selection_policy: Option<String>,
    pub explicit_model_selection_supported: bool,
    pub automatic_model_selection_supported: bool,
    pub supported_selection_mechanisms: Vec<String>,
    pub requires_local_model_install: bool,
    pub verified_for_runtime: bool,
    pub failure_code: Option<String>,
    pub failure_reason: Option<String>,
    pub limitation_note: Option<String>,
    pub observed_auth_status: Option<AuthenticationStatus>,
    pub observed_auth_detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityReport {
    pub capabilities: Vec<String>,
    pub verified_capabilities: Vec<String>,
    pub supported_task_types: Vec<String>,
    pub supported_input_types: Vec<String>,
    pub supported_output_types: Vec<String>,
    pub supported_execution_modes: Vec<ExecutionMode>,
    pub interactive: bool,
    pub handoff_only: bool,
    pub session_creation_supported: bool,
    pub existing_session_targeting_supported: bool,
    pub workspace_restrictions: Vec<String>,
    pub compatibility_note: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceAccessMode {
    #[default]
    ReadOnly,
    ReadWrite,
    IsolatedWorktree,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionSandboxMode {
    #[default]
    HostDefault,
    DelegatedToAgentSandbox,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum OutputFormat {
    #[default]
    JsonDocument,
    NdjsonStream,
    PlainText,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum WorkingDirPolicy {
    #[default]
    UseSandboxCwd,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionRequest {
    pub task_id: String,
    pub title: String,
    pub instructions: String,
    pub requested_model: Option<String>,
    pub reasoning_effort: Option<String>,
    pub workspace_mode: WorkspaceAccessMode,
    pub allow_workspace_write: bool,
    pub allow_network_access: bool,
    pub sandbox_cwd: String,
    pub timeout_secs: u64,
    pub session_id: Option<String>,
    pub metadata_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionPlan {
    pub executable_alias: String,
    pub args: Vec<String>,
    pub stdin_payload: Option<String>,
    pub working_dir_policy: WorkingDirPolicy,
    pub sandbox_mode: ExecutionSandboxMode,
    pub env_overrides: Vec<KeyValue>,
    pub expected_output_format: OutputFormat,
    pub requires_structured_completion_evidence: bool,
    pub requested_model: Option<String>,
    pub requested_session_id: Option<String>,
    pub launch_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProgressChunk {
    pub task_id: String,
    pub stream: String,
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProgressEvent {
    pub kind: String,
    pub message: String,
    pub progress_pct: Option<u8>,
    pub model_observed: Option<String>,
    pub session_id_observed: Option<String>,
    pub data_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct RawExecutionOutput {
    pub task_id: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    #[serde(default)]
    pub stdout_truncated: bool,
    #[serde(default)]
    pub stderr_truncated: bool,
    #[serde(default)]
    pub stdout_total_bytes: u64,
    #[serde(default)]
    pub stderr_total_bytes: u64,
    pub timed_out: bool,
    pub cancelled: bool,
    pub duration_ms: u64,
    pub requested_model: Option<String>,
    pub requested_session_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResultDisposition {
    VerifiedSuccess,
    VerifiedFailure,
    IndeterminateUnverified,
    Cancelled,
    TimedOut,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct TokenUsage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub thinking_tokens: Option<u64>,
    pub cache_read_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ParsedExecutionResult {
    pub disposition: ResultDisposition,
    pub compatibility: CompatibilityState,
    pub summary: String,
    pub confirmed_model: Option<String>,
    pub session_id: Option<String>,
    pub output_json: Option<String>,
    pub usage: Option<TokenUsage>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub diagnostics: Vec<String>,
    pub recovery_guidance: Option<String>,
    pub side_effects_possible: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct SessionDiscoveryContext {
    pub workspace_cwd: Option<String>,
    pub limit: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SessionDescriptor {
    pub session_id: String,
    pub title: Option<String>,
    pub model: Option<String>,
    pub created_at_ms: Option<u64>,
    pub updated_at_ms: Option<u64>,
    pub resumable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResumeRequest {
    pub task_id: String,
    pub session_id: String,
    pub prompt: Option<String>,
    pub requested_model: Option<String>,
    pub workspace_mode: WorkspaceAccessMode,
    pub allow_workspace_write: bool,
    pub allow_network_access: bool,
    pub sandbox_cwd: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FollowupRequest {
    pub task_id: String,
    pub session_id: String,
    pub message: String,
    pub requested_model: Option<String>,
    pub workspace_mode: WorkspaceAccessMode,
    pub allow_workspace_write: bool,
    pub allow_network_access: bool,
    pub sandbox_cwd: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CancellationPolicy {
    pub supports_process_termination: bool,
    pub supports_graceful_signal: bool,
    pub supports_protocol_cancel: bool,
    pub grace_period_ms: u32,
    pub note: Option<String>,
}

impl Default for CancellationPolicy {
    fn default() -> Self {
        Self {
            supports_process_termination: true,
            supports_graceful_signal: true,
            supports_protocol_cancel: false,
            grace_period_ms: 2_000,
            note: Some("Host terminates managed subprocess cleanly on cancellation.".to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HealthReport {
    pub healthy: bool,
    pub installation: InstallationStatus,
    pub authentication: AuthenticationStatus,
    pub availability: RuntimeAvailability,
    pub compatibility: CompatibilityState,
    pub upstream_version: Option<String>,
    pub summary: String,
    pub diagnostics: Vec<String>,
    pub recovery_actions: Vec<String>,
}

/// Pure install & onboarding guidance owned by an adapter (contract `1.1.0`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct InstallMetadata {
    pub display_name: String,
    pub official_url: Option<String>,
    pub default_install_command: Option<String>,
    pub install_command_by_os: Vec<KeyValue>,
    pub ready_detail: Option<String>,
    pub missing_detail: Option<String>,
}

/// Optional sanitized UI branding owned by an adapter (contract `1.1.0`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct UiBranding {
    pub icon_svg: Option<String>,
    pub accent_color_hex: Option<String>,
}

/// Declarative terminal, session, Doctor, and chat invocation profile owned by an adapter.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct TerminalProfile {
    pub install: InstallMetadata,
    pub branding: UiBranding,
    pub match_binaries: Vec<String>,
    pub match_subcommands: Vec<String>,
    pub exclude_subcommands: Vec<String>,
    pub launch_args: Vec<String>,
    pub resume_args: Vec<String>,
    pub resume_with_id_args: Vec<String>,
    pub chat_ask_args: Vec<String>,
    pub chat_model_args: Vec<String>,
    pub chat_model_before_prompt: bool,
    pub interactive_tui: bool,
    pub supports_session_delete: bool,
}

/// Result of matching a shell-split interactive terminal argv against an adapter.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct MatchedTerminalCommand {
    pub is_agent_session: bool,
    pub is_interactive: bool,
    pub model: Option<String>,
    pub session_id: Option<String>,
    pub prompt_preview: Option<String>,
}

/// Separated collapsible thinking trace and final answer lines parsed from a transcript.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ParsedTranscript {
    pub thinking: Option<String>,
    pub answer_lines: Vec<String>,
}

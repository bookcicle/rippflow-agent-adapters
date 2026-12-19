use rippflow_adapter_codex::CodexWasmAdapter;
use rippflow_agent_adapter_sdk::testing::MockHost;
use rippflow_agent_adapter_sdk::{
    AgentAdapter, AuthMethodKind, AuthenticationStatus, CompatibilityProbeContext,
    CompatibilityState, InferenceLocality, ModelDiscoveryContext, ModelDiscoveryStatus,
    ProbeCommandResponse, ProgressChunk, RawExecutionOutput, ResultDisposition, ResumeRequest,
    WorkspaceAccessMode,
};

#[test]
fn recorded_fixture_app_server_pagination_and_exec_ndjson() {
    let rpc_lines: Vec<String> = include_str!("../fixtures/app_server_models_v0_172.jsonl")
        .lines()
        .map(ToString::to_string)
        .collect();
    let exec_ok = include_str!("../fixtures/exec_success_v0_172.jsonl");

    let host = MockHost::new()
        .with_executable("codex", true)
        .with_config("~/.codex/config.toml", "model = \"gpt-6.3-astra\"\n")
        .with_jsonrpc_script("codex", &["app-server"], rpc_lines);

    let adapter = CodexWasmAdapter;
    let catalog = adapter.discover_models(
        &host,
        &ModelDiscoveryContext {
            auth_status: AuthenticationStatus::Authenticated,
            auth_method: AuthMethodKind::Subscription,
            cli_installed: true,
            gui_installed: false,
        },
    );
    assert_eq!(catalog.status, ModelDiscoveryStatus::Complete);
    assert_eq!(catalog.models.len(), 3);
    assert_eq!(catalog.models[0].model_id, "gpt-6.3-astra");
    assert_eq!(catalog.models[0].context_window, Some(256_000));
    assert_eq!(catalog.models[2].locality, InferenceLocality::LocalDevice);

    let progress = adapter.parse_progress(&ProgressChunk {
        task_id: "t-fx".into(),
        stream: "stdout".into(),
        data: exec_ok.to_string(),
    });
    assert!(progress.len() >= 3);
    assert_eq!(progress[0].model_observed.as_deref(), Some("gpt-6.3-astra"));
    assert_eq!(
        progress[0].session_id_observed.as_deref(),
        Some("thread_example_001")
    );

    let parsed = adapter.parse_result(&RawExecutionOutput {
        task_id: "t-fx".into(),
        exit_code: Some(0),
        stdout: exec_ok.to_string(),
        stderr: String::new(),
        timed_out: false,
        cancelled: false,
        duration_ms: 5208,
        requested_model: Some("gpt-6.3-astra".into()),
        requested_session_id: None,
        ..Default::default()
    });
    assert_eq!(parsed.disposition, ResultDisposition::VerifiedSuccess);
    assert_eq!(parsed.summary, "WORMHOLE-CODEX-OK");
    assert_eq!(parsed.confirmed_model.as_deref(), Some("gpt-6.3-astra"));
    assert_eq!(parsed.session_id.as_deref(), Some("thread_example_001"));
    assert_eq!(parsed.usage.as_ref().unwrap().input_tokens, Some(4020));
    assert_eq!(parsed.usage.as_ref().unwrap().output_tokens, Some(31));
}

#[test]
fn recorded_fixture_stream_failure_and_schema_drift() {
    let adapter = CodexWasmAdapter;

    let failed = adapter.parse_result(&RawExecutionOutput {
        task_id: "t-err".into(),
        exit_code: Some(0),
        stdout: include_str!("../fixtures/exec_failed_v0_172.jsonl").to_string(),
        stderr: String::new(),
        timed_out: false,
        cancelled: false,
        duration_ms: 120,
        requested_model: None,
        requested_session_id: None,
        ..Default::default()
    });
    assert_eq!(failed.disposition, ResultDisposition::VerifiedFailure);

    let drift = adapter.parse_result(&RawExecutionOutput {
        task_id: "t-drift".into(),
        exit_code: Some(0),
        stdout: include_str!("../fixtures/exec_drift_unknown.jsonl").to_string(),
        stderr: String::new(),
        timed_out: false,
        cancelled: false,
        duration_ms: 120,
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
fn codex_flag_removal_auth_expiry_and_session_safety() {
    let host = MockHost::new()
        .with_executable("codex", true)
        .with_probe(
            "codex",
            &["exec", "--help"],
            ProbeCommandResponse {
                exit_code: Some(0),
                stdout: "Usage: codex exec --sandbox read-only\n".into(), // missing --json and --skip-git-repo-check
                ..Default::default()
            },
        )
        .with_probe(
            "codex",
            &["login", "status"],
            ProbeCommandResponse {
                exit_code: Some(1),
                stdout: "Login session expired.\n".into(),
                ..Default::default()
            },
        );
    let adapter = CodexWasmAdapter;

    let compat = adapter.probe_compatibility(
        &host,
        &CompatibilityProbeContext {
            detected_version: Some("0.172.0".into()),
            cli_installed: true,
            gui_installed: false,
        },
    );
    assert_eq!(compat.state, CompatibilityState::Incompatible);
    assert!(!compat.autonomous_execution_compatible);

    let auth = adapter.discover_authentication(&host);
    assert_eq!(auth.status, AuthenticationStatus::AuthenticationExpired);

    // Unsafe session ID rejected.
    let bad = adapter.prepare_resume(
        &host,
        &ResumeRequest {
            task_id: "t-bad".into(),
            session_id: "-bad-flag".into(),
            prompt: Some("continue".into()),
            requested_model: None,
            workspace_mode: WorkspaceAccessMode::ReadOnly,
            allow_workspace_write: false,
            allow_network_access: false,
            sandbox_cwd: "/tmp/ws".into(),
            timeout_secs: 60,
        },
    );
    assert!(bad.is_err());

    // Valid resume includes exact session_id and --skip-git-repo-check.
    let ok = adapter
        .prepare_resume(
            &host,
            &ResumeRequest {
                task_id: "t-res".into(),
                session_id: "thread_example_001".into(),
                prompt: Some("continue".into()),
                requested_model: Some("gpt-6.3-astra".into()),
                workspace_mode: WorkspaceAccessMode::ReadOnly,
                allow_workspace_write: false,
                allow_network_access: false,
                sandbox_cwd: "/tmp/ws".into(),
                timeout_secs: 60,
            },
        )
        .unwrap();
    assert!(ok.args.contains(&"resume".to_string()));
    assert!(ok.args.contains(&"--skip-git-repo-check".to_string()));
    assert!(ok.args.contains(&"thread_example_001".to_string()));
    assert!(ok.args.contains(&"sandbox_mode=\"read-only\"".to_string()));
    assert!(ok
        .args
        .contains(&"sandbox_workspace_write.network_access=false".to_string()));
}

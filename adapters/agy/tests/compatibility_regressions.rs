use rippflow_adapter_agy::AntigravityWasmAdapter;
use rippflow_agent_adapter_sdk::testing::MockHost;
use rippflow_agent_adapter_sdk::{
    AgentAdapter, AuthMethodKind, AuthenticationStatus, CompatibilityProbeContext,
    CompatibilityState, ExecutionRequest, FollowupRequest, ModelDiscoveryContext,
    ModelDiscoveryStatus, ProbeCommandResponse, RawExecutionOutput, ResultDisposition,
    ResumeRequest, WorkspaceAccessMode,
};

#[test]
fn recorded_fixture_models_and_verified_success() {
    let models_fixture = include_str!("../fixtures/models_v1_6.txt");
    let exec_fixture = include_str!("../fixtures/exec_success_v1_6.json");

    let host = MockHost::new().with_executable("agy", true).with_probe(
        "agy",
        &["models"],
        ProbeCommandResponse {
            exit_code: Some(0),
            stdout: models_fixture.to_string(),
            ..Default::default()
        },
    );
    let adapter = AntigravityWasmAdapter;
    let out = adapter.discover_models(
        &host,
        &ModelDiscoveryContext {
            auth_status: AuthenticationStatus::Authenticated,
            auth_method: AuthMethodKind::OAuth,
            cli_installed: true,
            gui_installed: false,
        },
    );
    assert_eq!(out.status, ModelDiscoveryStatus::Complete);
    assert_eq!(out.models.len(), 4);

    let parsed = adapter.parse_result(&RawExecutionOutput {
        task_id: "fx-1".into(),
        exit_code: Some(0),
        stdout: exec_fixture.to_string(),
        stderr: String::new(),
        timed_out: false,
        cancelled: false,
        duration_ms: 1420,
        requested_model: Some("gemini-4-neon-low".into()),
        requested_session_id: None,
        ..Default::default()
    });
    assert_eq!(parsed.disposition, ResultDisposition::VerifiedSuccess);
    assert_eq!(parsed.summary, "WORMHOLE-AGY-OK");
    assert_eq!(parsed.confirmed_model.as_deref(), Some("gemini-4-neon-low"));
    assert_eq!(parsed.session_id.as_deref(), Some("conv_example_001"));
    let u = parsed.usage.expect("usage expected");
    assert_eq!(u.input_tokens, Some(1207));
    assert_eq!(u.output_tokens, Some(42));
    assert_eq!(u.thinking_tokens, Some(18));
    assert_eq!(u.total_tokens, Some(1267));
}

#[test]
fn recorded_fixture_error_and_truncated_json_drift() {
    let err_fixture = include_str!("../fixtures/exec_error_v1_6.json");
    let trunc_fixture = include_str!("../fixtures/exec_truncated.json");
    let adapter = AntigravityWasmAdapter;

    let failed = adapter.parse_result(&RawExecutionOutput {
        task_id: "fx-2".into(),
        exit_code: Some(0),
        stdout: err_fixture.to_string(),
        stderr: String::new(),
        timed_out: false,
        cancelled: false,
        duration_ms: 200,
        requested_model: None,
        requested_session_id: None,
        ..Default::default()
    });
    assert_eq!(failed.disposition, ResultDisposition::VerifiedFailure);

    let indet = adapter.parse_result(&RawExecutionOutput {
        task_id: "fx-3".into(),
        exit_code: Some(0),
        stdout: trunc_fixture.to_string(),
        stderr: String::new(),
        timed_out: false,
        cancelled: false,
        duration_ms: 200,
        requested_model: None,
        requested_session_id: None,
        ..Default::default()
    });
    assert_eq!(
        indet.disposition,
        ResultDisposition::IndeterminateUnverified
    );
    assert!(indet.side_effects_possible);
}

#[test]
fn auth_expiry_and_session_continuation_guards() {
    let host = MockHost::new().with_executable("agy", true).with_probe(
        "agy",
        &["models"],
        ProbeCommandResponse {
            exit_code: Some(1),
            stderr: "Error: OAuth session expired. Please sign in again.\n".into(),
            ..Default::default()
        },
    );
    let adapter = AntigravityWasmAdapter;
    let auth = adapter.discover_authentication(&host);
    assert_eq!(auth.status, AuthenticationStatus::AuthenticationExpired);

    // Unsafe session ID with leading dash rejected.
    let bad_resume = adapter.prepare_resume(
        &host,
        &ResumeRequest {
            task_id: "t-bad".into(),
            session_id: "--evil-flag".into(),
            prompt: Some("hi".into()),
            requested_model: None,
            workspace_mode: WorkspaceAccessMode::ReadOnly,
            allow_workspace_write: false,
            allow_network_access: false,
            sandbox_cwd: "/tmp/ws".into(),
            timeout_secs: 30,
        },
    );
    assert!(bad_resume.is_err());

    // Valid follow-up attaches --conversation and --print= after all flags.
    let ok_followup = adapter
        .prepare_followup(
            &host,
            &FollowupRequest {
                task_id: "t-ok".into(),
                session_id: "conv_example_001".into(),
                message: "Check test status".into(),
                requested_model: Some("gemini-4-neon-low".into()),
                workspace_mode: WorkspaceAccessMode::ReadOnly,
                allow_workspace_write: false,
                allow_network_access: false,
                sandbox_cwd: "/tmp/ws".into(),
                timeout_secs: 30,
            },
        )
        .unwrap();
    assert!(ok_followup.args.contains(&"--conversation".to_string()));
    assert!(ok_followup.args.contains(&"conv_example_001".to_string()));
    assert_eq!(
        ok_followup.args.last().map(String::as_str),
        Some("--print=Check test status")
    );

    // Out-of-range major version flagged incompatible.
    let compat = adapter.probe_compatibility(
        &host,
        &CompatibilityProbeContext {
            detected_version: Some("3.0.0".into()),
            cli_installed: true,
            gui_installed: false,
        },
    );
    assert_eq!(compat.state, CompatibilityState::Incompatible);
    assert!(!compat.autonomous_execution_compatible);

    // Session mismatch in response refuses silent substitution.
    let mismatch = adapter.parse_result(&RawExecutionOutput {
        task_id: "t-mis".into(),
        exit_code: Some(0),
        stdout: r#"{"conversation_id":"conv_OTHER","status":"SUCCESS","response":"done"}"#.into(),
        stderr: String::new(),
        timed_out: false,
        cancelled: false,
        duration_ms: 100,
        requested_model: None,
        requested_session_id: Some("conv_example_001".into()),
        ..Default::default()
    });
    assert_eq!(
        mismatch.disposition,
        ResultDisposition::IndeterminateUnverified
    );

    // Non-zero exit with CLI argument error (exit 2) gives actionable recovery guidance.
    let arg_err = adapter.parse_result(&RawExecutionOutput {
        task_id: "t-arg".into(),
        exit_code: Some(2),
        stdout: String::new(),
        stderr: "Error: unknown flag --print".into(),
        timed_out: false,
        cancelled: false,
        duration_ms: 50,
        requested_model: None,
        requested_session_id: None,
        ..Default::default()
    });
    assert_eq!(arg_err.disposition, ResultDisposition::VerifiedFailure);
    assert_eq!(arg_err.error_code.as_deref(), Some("cli_argument_error"));
    assert!(arg_err.recovery_guidance.is_some());

    // Normal execution plan never includes literal "auto" model flag.
    let auto_plan = adapter
        .prepare_execution(
            &host,
            &ExecutionRequest {
                task_id: "t-auto".into(),
                title: "Auto".into(),
                instructions: "Run".into(),
                requested_model: Some("auto".into()),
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
    assert!(!auto_plan.args.iter().any(|a| a == "--model"));
}

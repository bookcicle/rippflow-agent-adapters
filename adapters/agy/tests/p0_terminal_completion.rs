//! P0-1 Terminal Completion Integrity Regression Suite — Official Google Antigravity Adapter.

use rippflow_adapter_agy::AntigravityWasmAdapter;
use rippflow_agent_adapter_sdk::{AgentAdapter, RawExecutionOutput, ResultDisposition};

fn raw_exec(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
    timed_out: bool,
    cancelled: bool,
    requested_model: Option<&str>,
    requested_session_id: Option<&str>,
) -> RawExecutionOutput {
    RawExecutionOutput {
        task_id: "p0-1-agy".to_string(),
        exit_code,
        stdout: stdout.to_string(),
        stderr: stderr.to_string(),
        timed_out,
        cancelled,
        duration_ms: 37,
        requested_model: requested_model.map(ToString::to_string),
        requested_session_id: requested_session_id.map(ToString::to_string),
        ..Default::default()
    }
}

#[test]
fn p0_1_agy_arbitrary_json_without_terminal_status_is_indeterminate() {
    let stdout = r#"{"result":"intermediate note without status"}"#;
    let res = AntigravityWasmAdapter.parse_result(&raw_exec(
        Some(0),
        stdout,
        "",
        false,
        false,
        None,
        None,
    ));
    assert_eq!(
        res.disposition,
        ResultDisposition::IndeterminateUnverified,
        "Arbitrary JSON with `result` but no terminal status MUST NOT be VerifiedSuccess: {res:?}"
    );
}

#[test]
fn p0_1_agy_structured_error_object_with_exit_zero_is_failure() {
    let stdout = r#"{"status":"SUCCESS","response":"partial","error":{"code":"POLICY_DENIED","message":"Blocked"}}"#;
    let res = AntigravityWasmAdapter.parse_result(&raw_exec(
        Some(0),
        stdout,
        "",
        false,
        false,
        None,
        None,
    ));
    assert_ne!(
        res.disposition,
        ResultDisposition::VerifiedSuccess,
        "Structured object error MUST NEVER yield VerifiedSuccess: {res:?}"
    );
}

#[test]
fn p0_1_agy_contradictory_multi_document_status_is_indeterminate() {
    let stdout = concat!(
        r#"{"status":"SUCCESS","response":"first"}"#,
        "\n",
        r#"{"status":"FAILED","error":"later abort"}"#,
        "\n"
    );
    let res = AntigravityWasmAdapter.parse_result(&raw_exec(
        Some(0),
        stdout,
        "",
        false,
        false,
        None,
        None,
    ));
    assert_eq!(
        res.disposition,
        ResultDisposition::IndeterminateUnverified,
        "Contradictory terminal documents MUST be IndeterminateUnverified: {res:?}"
    );
}

#[test]
fn p0_1_agy_truncated_tail_after_earlier_json_line_is_indeterminate() {
    let stdout = concat!(
        r#"{"status":"SUCCESS","response":"early"}"#,
        "\n",
        r#"{"status":"FAILED","error":"cut off..."#,
        "\n",
        "[truncated 2048 bytes]"
    );
    let res = AntigravityWasmAdapter.parse_result(&raw_exec(
        Some(0),
        stdout,
        "",
        false,
        false,
        None,
        None,
    ));
    assert_eq!(
        res.disposition,
        ResultDisposition::IndeterminateUnverified,
        "Truncated/partial tail JSON MUST NOT fall back to earlier JSON line: {res:?}"
    );
}

#[test]
fn p0_1_agy_requested_model_mismatch_is_indeterminate() {
    let stdout = r#"{"status":"SUCCESS","model":"gemini-3-flash","conversation_id":"conv-1","response":"ok"}"#;
    let res = AntigravityWasmAdapter.parse_result(&raw_exec(
        Some(0),
        stdout,
        "",
        false,
        false,
        Some("gemini-4-neon-low"),
        None,
    ));
    assert_eq!(
        res.disposition,
        ResultDisposition::IndeterminateUnverified,
        "Model mismatch MUST NOT yield VerifiedSuccess: {res:?}"
    );
    assert_eq!(res.error_code.as_deref(), Some("model_mismatch"));
}

#[test]
fn p0_1_agy_missing_required_session_confirmation_is_indeterminate() {
    let stdout = r#"{"status":"SUCCESS","model":"gemini-4-neon-low","response":"ok"}"#;
    let res = AntigravityWasmAdapter.parse_result(&raw_exec(
        Some(0),
        stdout,
        "",
        false,
        false,
        Some("gemini-4-neon-low"),
        Some("conv-required"),
    ));
    assert_eq!(
        res.disposition,
        ResultDisposition::IndeterminateUnverified,
        "Missing session confirmation when requested MUST NOT yield VerifiedSuccess: {res:?}"
    );
    assert_eq!(
        res.error_code.as_deref(),
        Some("unverified_session_continuity")
    );
}

#[test]
fn p0_1_agy_stdout_truncated_flag_is_indeterminate() {
    let mut raw = raw_exec(
        Some(0),
        r#"{"status":"SUCCESS","conversation_id":"conv-trunc","response":"ok"}"#,
        "",
        false,
        false,
        None,
        None,
    );
    raw.stdout_truncated = true;
    raw.stdout_total_bytes = 512 * 1024;
    let res = AntigravityWasmAdapter.parse_result(&raw);
    assert_eq!(res.disposition, ResultDisposition::IndeterminateUnverified);
    assert_eq!(res.error_code.as_deref(), Some("output_truncated"));
}

#[test]
fn p0_1_agy_valid_terminal_success_with_unknown_fields_and_harmless_banner_succeeds() {
    let stdout = concat!(
        "Notice: starting Antigravity runtime\n",
        r#"{"status":"SUCCESS","model":"gemini-4-neon-low","conversation_id":"conv-42","response":"Done","future_field":{"v":2},"usage":{"input_tokens":10,"output_tokens":5}}"#,
        "\n"
    );
    let res = AntigravityWasmAdapter.parse_result(&raw_exec(
        Some(0),
        stdout,
        "",
        false,
        false,
        Some("gemini-4-neon-low"),
        Some("conv-42"),
    ));
    assert_eq!(res.disposition, ResultDisposition::VerifiedSuccess);
    assert_eq!(res.confirmed_model.as_deref(), Some("gemini-4-neon-low"));
    assert_eq!(res.session_id.as_deref(), Some("conv-42"));
}

#[test]
fn p0_1_agy_denied_actions_with_empty_response_is_verified_failure() {
    let stdout = r#"{"conversation_id":"fd9199f9-1083-4de0-aca7-5e0dd6f73b43","denied_actions":[{"action":"command","display_name":"Bash"}],"duration_seconds":4.37,"num_turns":1,"response":"","status":"SUCCESS","usage":{"input_tokens":14670,"output_tokens":287}}"#;
    let res = AntigravityWasmAdapter.parse_result(&raw_exec(
        Some(0),
        stdout,
        "",
        false,
        false,
        Some("gemini-4-neon-low"),
        None,
    ));
    assert_eq!(
        res.disposition,
        ResultDisposition::VerifiedFailure,
        "agy status=SUCCESS with empty response and denied_actions MUST NOT be VerifiedSuccess: {res:?}"
    );
    assert_eq!(res.error_code.as_deref(), Some("agy_action_denied"));
    assert!(res.summary.contains("Bash (command)"));
    assert!(!res.side_effects_possible);
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.contains("denied_actions=Bash (command)")));
}

#[test]
fn p0_1_agy_denied_actions_with_nonempty_response_succeeds_with_diagnostics() {
    let stdout = r#"{"conversation_id":"conv-ok","denied_actions":[{"action":"command","display_name":"Bash"}],"num_turns":2,"response":"Answered without running Bash.","status":"SUCCESS","usage":{"input_tokens":100,"output_tokens":25}}"#;
    let res = AntigravityWasmAdapter.parse_result(&raw_exec(
        Some(0),
        stdout,
        "",
        false,
        false,
        Some("gemini-4-neon-low"),
        None,
    ));
    assert_eq!(res.disposition, ResultDisposition::VerifiedSuccess);
    assert_eq!(res.summary, "Answered without running Bash.");
    assert!(res
        .diagnostics
        .iter()
        .any(|d| d.contains("denied_actions=Bash (command)")));
}

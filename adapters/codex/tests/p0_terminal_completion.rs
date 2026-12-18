//! P0-1 Terminal Completion Integrity Regression Suite — Official OpenAI Codex Adapter.
//!
//! Covers all adapter-level P0-1 scenarios (1-13) and proves false-positive completion
//! paths (intermediate agent messages, tool calls, arbitrary `result` strings, malformed tails,
//! contradictory terminal events, truncation, model/session mismatches, missing confirmation)
//! can NEVER produce `ResultDisposition::VerifiedSuccess`.

use rippflow_adapter_codex::CodexWasmAdapter;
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
        task_id: "p0-1-codex".to_string(),
        exit_code,
        stdout: stdout.to_string(),
        stderr: stderr.to_string(),
        timed_out,
        cancelled,
        duration_ms: 42,
        requested_model: requested_model.map(ToString::to_string),
        requested_session_id: requested_session_id.map(ToString::to_string),
        ..Default::default()
    }
}

#[test]
fn p0_1_01_intermediate_agent_message_then_eof_and_exit_zero_is_indeterminate() {
    let stdout = concat!(
        r#"{"type":"thread.started","thread_id":"th-01","model":"gpt-5.4"}"#,
        "\n",
        r#"{"type":"turn.started"}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"Let me inspect the repository first..."}}"#,
        "\n"
    );
    let res =
        CodexWasmAdapter.parse_result(&raw_exec(Some(0), stdout, "", false, false, None, None));
    assert_eq!(
        res.disposition,
        ResultDisposition::IndeterminateUnverified,
        "Intermediate agent_message without turn.completed MUST NOT be VerifiedSuccess: {res:?}"
    );
    assert!(res.side_effects_possible);
}

#[test]
fn p0_1_02_successful_tool_call_then_eof_and_exit_zero_is_indeterminate() {
    let stdout = concat!(
        r#"{"type":"thread.started","thread_id":"th-02"}"#,
        "\n",
        r#"{"type":"turn.started"}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i2","type":"command_execution","command":"cargo test","exit_code":0,"status":"completed","aggregated_output":"ok"}}"#,
        "\n"
    );
    let res =
        CodexWasmAdapter.parse_result(&raw_exec(Some(0), stdout, "", false, false, None, None));
    assert_eq!(res.disposition, ResultDisposition::IndeterminateUnverified);
    assert!(res.side_effects_possible);
}

#[test]
fn p0_1_03_arbitrary_json_with_result_string_is_indeterminate() {
    let stdout = r#"{"type":"custom.tool.progress","result":"step 1 done"}"#;
    let res =
        CodexWasmAdapter.parse_result(&raw_exec(Some(0), stdout, "", false, false, None, None));
    assert_eq!(
        res.disposition,
        ResultDisposition::IndeterminateUnverified,
        "Arbitrary JSON with nonempty `result` string MUST NOT be VerifiedSuccess: {res:?}"
    );
}

#[test]
fn p0_1_04_valid_progress_followed_by_malformed_terminal_json_is_indeterminate() {
    let stdout = concat!(
        r#"{"type":"thread.started","thread_id":"th-04"}"#,
        "\n",
        r#"{"type":"turn.started"}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"Working..."}}"#,
        "\n",
        r#"{"type":"turn.completed","usage":{"input_tokens":100,"output_tokens":20"#
    );
    let res =
        CodexWasmAdapter.parse_result(&raw_exec(Some(0), stdout, "", false, false, None, None));
    assert_eq!(
        res.disposition,
        ResultDisposition::IndeterminateUnverified,
        "Truncated/malformed terminal JSON MUST be IndeterminateUnverified: {res:?}"
    );
}

#[test]
fn p0_1_05_valid_completion_followed_by_contradictory_failure_is_not_success() {
    let stdout = concat!(
        r#"{"type":"thread.started","thread_id":"th-05"}"#,
        "\n",
        r#"{"type":"turn.started"}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"Done"}}"#,
        "\n",
        r#"{"type":"turn.completed","usage":{"input_tokens":50,"output_tokens":10}}"#,
        "\n",
        r#"{"type":"turn.failed","error":{"message":"Post-turn invariant failure"}}"#,
        "\n"
    );
    let res =
        CodexWasmAdapter.parse_result(&raw_exec(Some(0), stdout, "", false, false, None, None));
    assert_eq!(
        res.disposition,
        ResultDisposition::IndeterminateUnverified,
        "Contradictory turn.completed + turn.failed MUST be classified IndeterminateUnverified: {res:?}"
    );
}

#[test]
fn p0_1_06_upstream_error_with_exit_zero_is_failure() {
    let stdout = concat!(
        r#"{"type":"thread.started","thread_id":"th-06"}"#,
        "\n",
        r#"{"type":"turn.started"}"#,
        "\n",
        r#"{"type":"turn.failed","error":{"message":"Sandbox policy denied write"}}"#,
        "\n"
    );
    let res =
        CodexWasmAdapter.parse_result(&raw_exec(Some(0), stdout, "", false, false, None, None));
    assert_eq!(res.disposition, ResultDisposition::VerifiedFailure);
}

#[test]
fn p0_1_07_truncated_output_marker_is_indeterminate() {
    let stdout = concat!(
        r#"{"type":"thread.started","thread_id":"th-07"}"#,
        "\n",
        r#"{"type":"turn.started"}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"Initial text"}}"#,
        "\n",
        r#"{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":5}}"#,
        "\n",
        "...\n[truncated 4096 bytes]"
    );
    let res =
        CodexWasmAdapter.parse_result(&raw_exec(Some(0), stdout, "", false, false, None, None));
    assert_eq!(
        res.disposition,
        ResultDisposition::IndeterminateUnverified,
        "Truncated stdout MUST be IndeterminateUnverified even if earlier turn.completed exists: {res:?}"
    );
}

#[test]
fn p0_1_08_valid_completion_with_additive_unknown_fields_and_harmless_noise_succeeds() {
    let stdout = concat!(
        r#"{"type":"thread.started","thread_id":"th-08","model":"gpt-5.4","extra_meta":{"region":"us"}}"#,
        "\n",
        r#"{"type":"turn.started","turn_seq":1}"#,
        "\n",
        r#"{"type":"future.telemetry.ping","latency_ms":12}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"All checks passed","citations":[]}}"#,
        "\n",
        r#"{"type":"turn.completed","usage":{"input_tokens":100,"output_tokens":20,"reasoning_tokens":5},"protocol_ext":"v2"}"#,
        "\n"
    );
    let res = CodexWasmAdapter.parse_result(&raw_exec(
        Some(0),
        stdout,
        "2026-12-18 INFO harmless stderr notice\n",
        false,
        false,
        Some("gpt-5.4"),
        Some("th-08"),
    ));
    assert_eq!(
        res.disposition,
        ResultDisposition::VerifiedSuccess,
        "Valid turn.completed with additive unknown fields & unknown telemetry event MUST succeed: {res:?}"
    );
    assert_eq!(res.confirmed_model.as_deref(), Some("gpt-5.4"));
    assert_eq!(res.session_id.as_deref(), Some("th-08"));
}

#[test]
fn p0_1_09_cancellation_during_execution_is_cancelled() {
    let stdout = concat!(
        r#"{"type":"thread.started","thread_id":"th-09"}"#,
        "\n",
        r#"{"type":"turn.started"}"#,
        "\n"
    );
    let res = CodexWasmAdapter.parse_result(&raw_exec(None, stdout, "", false, true, None, None));
    assert_eq!(res.disposition, ResultDisposition::Cancelled);
    assert!(res.side_effects_possible);
}

#[test]
fn p0_1_10_timeout_after_possible_workspace_mutation_is_timed_out() {
    let stdout = concat!(
        r#"{"type":"thread.started","thread_id":"th-10"}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i1","type":"file_change","status":"completed"}}"#,
        "\n"
    );
    let res = CodexWasmAdapter.parse_result(&raw_exec(None, stdout, "", true, false, None, None));
    assert_eq!(res.disposition, ResultDisposition::TimedOut);
    assert!(res.side_effects_possible);
}

#[test]
fn p0_1_11_session_mismatch_is_indeterminate() {
    let stdout = concat!(
        r#"{"type":"thread.started","thread_id":"th-OTHER"}"#,
        "\n",
        r#"{"type":"turn.started"}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"Done"}}"#,
        "\n",
        r#"{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":5}}"#,
        "\n"
    );
    let res = CodexWasmAdapter.parse_result(&raw_exec(
        Some(0),
        stdout,
        "",
        false,
        false,
        None,
        Some("th-EXPECTED"),
    ));
    assert_eq!(res.disposition, ResultDisposition::IndeterminateUnverified);
    assert_eq!(res.error_code.as_deref(), Some("session_mismatch"));
}

#[test]
fn p0_1_12_requested_model_mismatch_is_indeterminate() {
    let stdout = concat!(
        r#"{"type":"thread.started","thread_id":"th-12","model":"gpt-4o-mini"}"#,
        "\n",
        r#"{"type":"turn.started"}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"Done"}}"#,
        "\n",
        r#"{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":5}}"#,
        "\n"
    );
    let res = CodexWasmAdapter.parse_result(&raw_exec(
        Some(0),
        stdout,
        "",
        false,
        false,
        Some("gpt-5.4"),
        None,
    ));
    assert_eq!(
        res.disposition,
        ResultDisposition::IndeterminateUnverified,
        "Silent model substitution MUST NOT return VerifiedSuccess: {res:?}"
    );
    assert_eq!(res.error_code.as_deref(), Some("model_mismatch"));
}

#[test]
fn p0_1_13_missing_required_session_confirmation_is_indeterminate() {
    let stdout = concat!(
        r#"{"type":"turn.started"}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"Done"}}"#,
        "\n",
        r#"{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":5}}"#,
        "\n"
    );
    let res = CodexWasmAdapter.parse_result(&raw_exec(
        Some(0),
        stdout,
        "",
        false,
        false,
        None,
        Some("th-REQUIRED"),
    ));
    assert_eq!(
        res.disposition,
        ResultDisposition::IndeterminateUnverified,
        "Missing session confirmation when continuity was requested MUST NOT return VerifiedSuccess: {res:?}"
    );
    assert_eq!(
        res.error_code.as_deref(),
        Some("unverified_session_continuity")
    );
}

#[test]
fn p0_1_stdout_truncated_flag_overrides_earlier_turn_completed() {
    let mut raw = raw_exec(
        Some(0),
        concat!(
            r#"{"type":"thread.started","thread_id":"th-trunc"}"#,
            "\n",
            r#"{"type":"turn.started"}"#,
            "\n",
            r#"{"type":"turn.completed","usage":{"input_tokens":5,"output_tokens":2}}"#,
            "\n"
        ),
        "",
        false,
        false,
        None,
        None,
    );
    raw.stdout_truncated = true;
    raw.stdout_total_bytes = 512 * 1024;
    let res = CodexWasmAdapter.parse_result(&raw);
    assert_eq!(res.disposition, ResultDisposition::IndeterminateUnverified);
    assert_eq!(res.error_code.as_deref(), Some("output_truncated"));
}

#[test]
fn p0_1_dangling_second_turn_after_first_turn_completed_is_indeterminate() {
    let stdout = concat!(
        r#"{"type":"thread.started","thread_id":"th-14"}"#,
        "\n",
        r#"{"type":"turn.started"}"#,
        "\n",
        r#"{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":5}}"#,
        "\n",
        r#"{"type":"turn.started"}"#,
        "\n",
        r#"{"type":"item.completed","item":{"id":"i2","type":"agent_message","text":"Starting second step..."}}"#,
        "\n"
    );
    let res =
        CodexWasmAdapter.parse_result(&raw_exec(Some(0), stdout, "", false, false, None, None));
    assert_eq!(res.disposition, ResultDisposition::IndeterminateUnverified);
}

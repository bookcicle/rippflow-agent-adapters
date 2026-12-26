//! End-to-end Wasmtime Component Model conformance & Section 13 fault/drift/security regression suite.
//!
//! Loads the REAL compiled WASI 0.2 `.wasm` components for `official.agy`, `official.codex`,
//! and `community.minimal-example`, exercising every WIT export across the WASM boundary.

use rippflow_adapter_conformance::{wit, ConformanceAdapter, ScriptedConformanceHost};
use rippflow_adapter_registry::{
    generate_ed25519_keypair, load_manifest_file, sha256_hex, sign_manifest, sign_registry_index,
    validate_manifest, verify_manifest_signature, verify_registry_index, RegistryIndex,
};
use std::collections::VecDeque;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("conformance dir has repo root parent")
        .to_path_buf()
}

fn wasm_artifact_path(crate_snake_name: &str) -> PathBuf {
    repo_root()
        .join("target")
        .join("wasm32-wasip2")
        .join("release")
        .join(format!("{crate_snake_name}.wasm"))
}

fn load_compiled(manifest_rel: &str, crate_snake_name: &str) -> ConformanceAdapter {
    let manifest_path = repo_root().join(manifest_rel);
    let wasm_path = wasm_artifact_path(crate_snake_name);
    assert!(
        wasm_path.is_file(),
        "Expected compiled WASI 0.2 component at {}. Run `cargo build --target wasm32-wasip2 --release --target-dir target` first.",
        wasm_path.display()
    );
    ConformanceAdapter::load_from_paths(&manifest_path, &wasm_path)
        .expect("compiled adapter must load and pass import allowlist")
}

#[test]
fn official_agy_wasm_component_passes_full_conformance_and_drift_regressions() {
    let adapter = load_compiled("adapters/agy/adapter.toml", "rippflow_adapter_agy");
    let report = adapter.run_standard_conformance().unwrap();
    assert!(report.passed);
    assert_eq!(report.adapter_id, "official.agy");

    // Live-fixture scripted execution across WASM boundary.
    let mut host = ScriptedConformanceHost::new();
    host.found_executables.insert("agy".into());
    host.probes.insert(
        ("agy".into(), vec!["--version".into()]),
        wit::ProbeCommandResponse {
            exit_code: Some(0),
            stdout: "agy 1.6.0\n".into(),
            stderr: String::new(),
            timed_out: false,
            truncated: false,
            duration_ms: 10,
        },
    );
    host.probes.insert(
        ("agy".into(), vec!["--help".into()]),
        wit::ProbeCommandResponse {
            exit_code: Some(0),
            stdout: "agy --output-format json --mode plan --sandbox --print=<prompt>\n".into(),
            stderr: String::new(),
            timed_out: false,
            truncated: false,
            duration_ms: 10,
        },
    );
    host.probes.insert(
        ("agy".into(), vec!["models".into()]),
        wit::ProbeCommandResponse {
            exit_code: Some(0),
            stdout: include_str!("../../adapters/agy/fixtures/models_v1_6.txt").into(),
            stderr: String::new(),
            timed_out: false,
            truncated: false,
            duration_ms: 25,
        },
    );

    let (install, ver, compat, auth, models, plan, parsed) = adapter
        .invoke(host, |b, s| {
            let api = b.rippflow_agent_adapter_adapter();
            let install = api
                .call_detect_installation(&mut *s)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let ver = api
                .call_detect_version(&mut *s)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let compat = api
                .call_probe_compatibility(
                    &mut *s,
                    &wit::CompatibilityProbeContext {
                        detected_version: ver.normalized_version.clone(),
                        cli_installed: install.cli_installed,
                        gui_installed: install.gui_installed,
                    },
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let auth = api
                .call_discover_authentication(&mut *s)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let models = api
                .call_discover_models(
                    &mut *s,
                    wit::ModelDiscoveryContext {
                        auth_status: auth.status,
                        auth_method: auth.method,
                        cli_installed: true,
                        gui_installed: false,
                    },
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let plan = api
                .call_prepare_execution(
                    &mut *s,
                    &wit::ExecutionRequest {
                        task_id: "t-wasm-1".into(),
                        title: "Verify".into(),
                        instructions: "Check build".into(),
                        requested_model: Some("gemini-4-neon-low".into()),
                        reasoning_effort: None,
                        workspace_mode: wit::WorkspaceAccessMode::ReadOnly,
                        allow_workspace_write: false,
                        allow_network_access: false,
                        sandbox_cwd: "/tmp/ws".into(),
                        timeout_secs: 60,
                        session_id: None,
                        metadata_json: None,
                    },
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .expect("plan ok");
            let parsed = api
                .call_parse_result(
                    &mut *s,
                    &wit::RawExecutionOutput {
                        task_id: "t-wasm-1".into(),
                        exit_code: Some(0),
                        stdout: include_str!("../../adapters/agy/fixtures/exec_success_v1_6.json")
                            .into(),
                        stderr: String::new(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                        stdout_total_bytes: 0,
                        stderr_total_bytes: 0,
                        timed_out: false,
                        cancelled: false,
                        duration_ms: 1420,
                        requested_model: Some("gemini-4-neon-low".into()),
                        requested_session_id: None,
                    },
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok((install, ver, compat, auth, models, plan, parsed))
        })
        .unwrap();

    assert!(install.cli_installed);
    assert_eq!(ver.normalized_version.as_deref(), Some("1.6.0"));
    assert!(matches!(compat.state, wit::CompatibilityState::Verified));
    assert!(matches!(
        auth.status,
        wit::AuthenticationStatus::Authenticated
    ));
    assert_eq!(models.models.len(), 4);
    assert!(plan
        .args
        .last()
        .unwrap()
        .starts_with("--print=Task: Verify"));
    assert!(matches!(
        plan.sandbox_mode,
        wit::ExecutionSandboxMode::DelegatedToAgentSandbox
    ));
    assert!(matches!(
        parsed.disposition,
        wit::ResultDisposition::VerifiedSuccess
    ));
    assert_eq!(parsed.summary, "WORMHOLE-AGY-OK");
}

#[test]
fn official_codex_wasm_component_passes_full_conformance_and_jsonrpc_pagination() {
    let adapter = load_compiled("adapters/codex/adapter.toml", "rippflow_adapter_codex");
    let report = adapter.run_standard_conformance().unwrap();
    assert!(report.passed);
    assert_eq!(report.adapter_id, "official.codex");

    let mut host = ScriptedConformanceHost::new();
    host.found_executables.insert("codex".into());
    host.configs.insert(
        "~/.codex/config.toml".into(),
        "model = \"gpt-6.3-astra\"\n".into(),
    );
    host.probes.insert(
        ("codex".into(), vec!["--version".into()]),
        wit::ProbeCommandResponse {
            exit_code: Some(0),
            stdout: "codex-cli 0.172.0\n".into(),
            stderr: String::new(),
            timed_out: false,
            truncated: false,
            duration_ms: 10,
        },
    );
    host.probes.insert(
        ("codex".into(), vec!["exec".into(), "--help".into()]),
        wit::ProbeCommandResponse {
            exit_code: Some(0),
            stdout: "codex exec --json --sandbox read-only --skip-git-repo-check\n".into(),
            stderr: String::new(),
            timed_out: false,
            truncated: false,
            duration_ms: 10,
        },
    );
    host.probes.insert(
        ("codex".into(), vec!["login".into(), "status".into()]),
        wit::ProbeCommandResponse {
            exit_code: Some(0),
            stdout: "Logged in using ChatGPT\n".into(),
            stderr: String::new(),
            timed_out: false,
            truncated: false,
            duration_ms: 10,
        },
    );
    host.jsonrpc_scripts.insert(
        ("codex".into(), vec!["app-server".into()]),
        include_str!("../../adapters/codex/fixtures/app_server_models_v0_172.jsonl")
            .lines()
            .map(ToString::to_string)
            .collect::<VecDeque<_>>(),
    );

    let (ver, compat, auth, models, plan, parsed, drift) = adapter
        .invoke(host, |b, s| {
            let api = b.rippflow_agent_adapter_adapter();
            let ver = api
                .call_detect_version(&mut *s)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let compat = api
                .call_probe_compatibility(
                    &mut *s,
                    &wit::CompatibilityProbeContext {
                        detected_version: ver.normalized_version.clone(),
                        cli_installed: true,
                        gui_installed: false,
                    },
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let auth = api
                .call_discover_authentication(&mut *s)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let models = api
                .call_discover_models(
                    &mut *s,
                    wit::ModelDiscoveryContext {
                        auth_status: auth.status,
                        auth_method: auth.method,
                        cli_installed: true,
                        gui_installed: false,
                    },
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let plan = api
                .call_prepare_execution(
                    &mut *s,
                    &wit::ExecutionRequest {
                        task_id: "t-codex-1".into(),
                        title: "Build".into(),
                        instructions: "Run tests".into(),
                        requested_model: Some("gpt-6.3-astra".into()),
                        reasoning_effort: Some("high".into()),
                        workspace_mode: wit::WorkspaceAccessMode::ReadOnly,
                        allow_workspace_write: false,
                        allow_network_access: false,
                        sandbox_cwd: "/tmp/ws".into(),
                        timeout_secs: 60,
                        session_id: None,
                        metadata_json: None,
                    },
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .expect("plan ok");
            let parsed = api
                .call_parse_result(
                    &mut *s,
                    &wit::RawExecutionOutput {
                        task_id: "t-codex-1".into(),
                        exit_code: Some(0),
                        stdout: include_str!(
                            "../../adapters/codex/fixtures/exec_success_v0_172.jsonl"
                        )
                        .into(),
                        stderr: String::new(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                        stdout_total_bytes: 0,
                        stderr_total_bytes: 0,
                        timed_out: false,
                        cancelled: false,
                        duration_ms: 5208,
                        requested_model: Some("gpt-6.3-astra".into()),
                        requested_session_id: None,
                    },
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let drift = api
                .call_parse_result(
                    &mut *s,
                    &wit::RawExecutionOutput {
                        task_id: "t-codex-drift".into(),
                        exit_code: Some(0),
                        stdout: include_str!(
                            "../../adapters/codex/fixtures/exec_drift_unknown.jsonl"
                        )
                        .into(),
                        stderr: String::new(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                        stdout_total_bytes: 0,
                        stderr_total_bytes: 0,
                        timed_out: false,
                        cancelled: false,
                        duration_ms: 100,
                        requested_model: None,
                        requested_session_id: None,
                    },
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok((ver, compat, auth, models, plan, parsed, drift))
        })
        .unwrap();

    assert_eq!(ver.normalized_version.as_deref(), Some("0.172.0"));
    assert!(matches!(compat.state, wit::CompatibilityState::Verified));
    assert!(matches!(auth.method, wit::AuthMethodKind::Subscription));
    assert_eq!(models.models.len(), 3);
    assert!(plan.args.contains(&"--skip-git-repo-check".to_string()));
    assert!(matches!(
        parsed.disposition,
        wit::ResultDisposition::VerifiedSuccess
    ));
    assert_eq!(parsed.summary, "WORMHOLE-CODEX-OK");
    assert!(matches!(
        drift.disposition,
        wit::ResultDisposition::IndeterminateUnverified
    ));
    assert!(drift.side_effects_possible);
}

#[test]
fn minimal_community_example_passes_full_conformance() {
    let adapter = load_compiled(
        "examples/minimal-adapter/adapter.toml",
        "rippflow_minimal_example_adapter",
    );
    let report = adapter.run_standard_conformance().unwrap();
    assert!(report.passed);
    assert_eq!(report.adapter_id, "community.minimal-example");
}

#[test]
fn signature_failure_incompatible_contract_and_digest_mismatch_rejected() {
    let (priv_b64, pub_b64) = generate_ed25519_keypair().unwrap();
    let mut manifest = load_manifest_file(&repo_root().join("adapters/agy/adapter.toml")).unwrap();
    let wasm_bytes = std::fs::read(wasm_artifact_path("rippflow_adapter_agy")).unwrap();
    manifest.artifact.sha256 = sha256_hex(&wasm_bytes);
    manifest.artifact.size_bytes = wasm_bytes.len() as u64;
    sign_manifest(&mut manifest, &priv_b64, "test-key-v1").unwrap();
    verify_manifest_signature(&manifest, &pub_b64).unwrap();

    // Tampered component bytes rejected by loader.
    let mut tampered = wasm_bytes.clone();
    tampered.push(0x00);
    assert!(ConformanceAdapter::load(manifest.clone(), &tampered).is_err());

    // Wrong signing key fails verification.
    let (_, wrong_pub) = generate_ed25519_keypair().unwrap();
    assert!(verify_manifest_signature(&manifest, &wrong_pub).is_err());

    // Malformed contract version fails validation.
    let mut bad_contract = manifest.clone();
    bad_contract.adapter.contract_version = "not-semver".into();
    assert!(validate_manifest(&bad_contract).is_err());

    // Registry replay protection verified.
    let mut idx = RegistryIndex {
        schema_version: 1,
        channel: "stable".into(),
        sequence: 2,
        issued_at_ms: 1_000,
        expires_at_ms: 100_000,
        key_id: "test-key-v1".into(),
        adapters: vec![],
        revoked_releases: vec![],
        signature_algorithm: None,
        signature_base64: None,
    };
    sign_registry_index(&mut idx, &priv_b64).unwrap();
    verify_registry_index(&idx, &pub_b64, 5_000, 2).unwrap();
    assert!(verify_registry_index(&idx, &pub_b64, 5_000, 3).is_err());
}

#[test]
fn auto_mode_network_sandbox_and_no_auto_resume_followup_across_wasm_boundary() {
    let agy = load_compiled("adapters/agy/adapter.toml", "rippflow_adapter_agy");
    let mut agy_host = ScriptedConformanceHost::new();
    agy_host.found_executables.insert("agy".into());

    // 1. Official agy: write-enabled Auto Mode with allowNetwork=false enforces `--mode auto`,
    //    `--no-server`, and `--sandbox`, and NEVER passes `--dangerously-skip-permissions`.
    let agy_auto_nonet = agy
        .invoke_with_env(
            agy_host.clone(),
            &[("RIPPFLOW_WORMHOLE_AUTO_MODE", "1")],
            |b, s| {
                b.rippflow_agent_adapter_adapter()
                    .call_prepare_execution(
                        s,
                        &wit::ExecutionRequest {
                            task_id: "agy-auto-1".into(),
                            title: "Patch".into(),
                            instructions: "Fix test".into(),
                            requested_model: None,
                            reasoning_effort: None,
                            workspace_mode: wit::WorkspaceAccessMode::ReadWrite,
                            allow_workspace_write: true,
                            allow_network_access: false,
                            sandbox_cwd: "/tmp/ws".into(),
                            timeout_secs: 3600,
                            session_id: None,
                            metadata_json: Some("{\"autoMode\":true}".into()),
                        },
                    )
                    .map_err(|e| anyhow::anyhow!("{e}"))
            },
        )
        .unwrap()
        .unwrap();
    assert!(agy_auto_nonet
        .args
        .windows(2)
        .any(|w| w[0] == "--mode" && w[1] == "auto"));
    assert!(agy_auto_nonet.args.contains(&"--no-server".to_string()));
    assert!(agy_auto_nonet.args.contains(&"--sandbox".to_string()));
    assert!(!agy_auto_nonet
        .args
        .contains(&"--dangerously-skip-permissions".to_string()));

    // 2. Official agy: `--no-auto` (`RIPPFLOW_WORMHOLE_AUTO_MODE=0`) is honored on BOTH
    //    `prepare-resume` and `prepare-followup`.
    let (agy_res_manual, agy_fu_manual) = agy
        .invoke_with_env(agy_host, &[("RIPPFLOW_WORMHOLE_AUTO_MODE", "0")], |b, s| {
            let api = b.rippflow_agent_adapter_adapter();
            let res = api
                .call_prepare_resume(
                    &mut *s,
                    &wit::ResumeRequest {
                        task_id: "agy-res-1".into(),
                        session_id: "conv_abc".into(),
                        prompt: Some("Continue".into()),
                        requested_model: None,
                        workspace_mode: wit::WorkspaceAccessMode::ReadWrite,
                        allow_workspace_write: true,
                        allow_network_access: false,
                        sandbox_cwd: "/tmp/ws".into(),
                        timeout_secs: 600,
                    },
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .unwrap();
            let fu = api
                .call_prepare_followup(
                    &mut *s,
                    &wit::FollowupRequest {
                        task_id: "agy-res-1".into(),
                        session_id: "conv_abc".into(),
                        message: "Status update".into(),
                        requested_model: None,
                        workspace_mode: wit::WorkspaceAccessMode::ReadWrite,
                        allow_workspace_write: true,
                        allow_network_access: false,
                        sandbox_cwd: "/tmp/ws".into(),
                        timeout_secs: 600,
                    },
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .unwrap();
            Ok((res, fu))
        })
        .unwrap();
    for plan in [&agy_res_manual, &agy_fu_manual] {
        assert!(plan
            .args
            .windows(2)
            .any(|w| w[0] == "--mode" && w[1] == "accept-edits"));
        assert!(plan.args.contains(&"--sandbox".to_string()));
        assert!(plan.args.contains(&"--no-server".to_string()));
        assert!(!plan
            .args
            .contains(&"--dangerously-skip-permissions".to_string()));
    }

    // 3. Official codex: `--no-auto` (`RIPPFLOW_WORMHOLE_AUTO_MODE=0`) sets
    //    `approval_policy="on-request"` (never `"never"`) across `prepare-execution`,
    //    `prepare-resume`, and `prepare-followup`.
    let codex = load_compiled("adapters/codex/adapter.toml", "rippflow_adapter_codex");
    let mut codex_host = ScriptedConformanceHost::new();
    codex_host.found_executables.insert("codex".into());

    let (codex_exec_manual, codex_res_manual, codex_fu_manual) = codex
        .invoke_with_env(
            codex_host,
            &[("RIPPFLOW_WORMHOLE_AUTO_MODE", "0")],
            |b, s| {
                let api = b.rippflow_agent_adapter_adapter();
                let exec = api
                    .call_prepare_execution(
                        &mut *s,
                        &wit::ExecutionRequest {
                            task_id: "cx-1".into(),
                            title: "Audit".into(),
                            instructions: "Inspect".into(),
                            requested_model: None,
                            reasoning_effort: None,
                            workspace_mode: wit::WorkspaceAccessMode::ReadWrite,
                            allow_workspace_write: true,
                            allow_network_access: false,
                            sandbox_cwd: "/tmp/ws".into(),
                            timeout_secs: 600,
                            session_id: None,
                            metadata_json: Some("{\"autoMode\":false}".into()),
                        },
                    )
                    .map_err(|e| anyhow::anyhow!("{e}"))?
                    .unwrap();
                let res = api
                    .call_prepare_resume(
                        &mut *s,
                        &wit::ResumeRequest {
                            task_id: "cx-2".into(),
                            session_id: "sess_xyz".into(),
                            prompt: Some("Continue".into()),
                            requested_model: None,
                            workspace_mode: wit::WorkspaceAccessMode::ReadWrite,
                            allow_workspace_write: true,
                            allow_network_access: false,
                            sandbox_cwd: "/tmp/ws".into(),
                            timeout_secs: 600,
                        },
                    )
                    .map_err(|e| anyhow::anyhow!("{e}"))?
                    .unwrap();
                let fu = api
                    .call_prepare_followup(
                        &mut *s,
                        &wit::FollowupRequest {
                            task_id: "cx-2".into(),
                            session_id: "sess_xyz".into(),
                            message: "Follow-up".into(),
                            requested_model: None,
                            workspace_mode: wit::WorkspaceAccessMode::ReadWrite,
                            allow_workspace_write: true,
                            allow_network_access: false,
                            sandbox_cwd: "/tmp/ws".into(),
                            timeout_secs: 600,
                        },
                    )
                    .map_err(|e| anyhow::anyhow!("{e}"))?
                    .unwrap();
                Ok((exec, res, fu))
            },
        )
        .unwrap();
    for plan in [&codex_exec_manual, &codex_res_manual, &codex_fu_manual] {
        assert!(
            plan.args
                .windows(2)
                .any(|w| w[0] == "-c" && w[1] == "approval_policy=\"on-request\""),
            "expected approval_policy=\"on-request\" on --no-auto plan: {:?}",
            plan.args
        );
        assert!(!plan.args.iter().any(|a| a == "approval_policy=\"never\""));
        assert!(plan
            .args
            .contains(&"sandbox_workspace_write.network_access=false".to_string()));
    }
}

//! Public standalone WASI 0.2 Component Model conformance & security harness for
//! `rippflow:agent-adapter@1.1.0`.
//!
//! Community developers can run this harness directly against any compiled `.wasm`
//! adapter component and `adapter.toml` manifest with zero private Rippflow dependencies.

pub mod real_binary;

use anyhow::{anyhow, bail, ensure, Context, Result};
use rippflow_adapter_registry::{sha256_hex, validate_manifest, AdapterManifest};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

wasmtime::component::bindgen!({
    path: "../wit/rippflow-agent-adapter-1.1.0.wit",
    world: "agent-adapter",
});

pub use exports::rippflow::agent_adapter::adapter as guest_adapter;
pub use exports::rippflow::agent_adapter::terminal_integration as guest_terminal;
pub use rippflow::agent_adapter::types as wit;

/// Canonical allowlist of WASI 0.2 and Rippflow host imports permitted for agent adapter components.
/// Rejects `wasi:http/*` and unknown host namespaces fail-closed before instantiation.
pub fn is_allowed_adapter_import(import_name: &str) -> bool {
    let name = import_name.trim();
    if matches!(
        name,
        "rippflow:agent-adapter/host@1.0.0"
            | "rippflow:agent-adapter/types@1.0.0"
            | "rippflow:agent-adapter/host@1.1.0"
            | "rippflow:agent-adapter/types@1.1.0"
    ) {
        return true;
    }
    const ALLOWED_WASI_PREFIXES: &[&str] = &[
        "wasi:io/error@0.2.",
        "wasi:io/poll@0.2.",
        "wasi:io/streams@0.2.",
        "wasi:cli/environment@0.2.",
        "wasi:cli/exit@0.2.",
        "wasi:cli/stdin@0.2.",
        "wasi:cli/stdout@0.2.",
        "wasi:cli/stderr@0.2.",
        "wasi:cli/terminal-input@0.2.",
        "wasi:cli/terminal-output@0.2.",
        "wasi:cli/terminal-stdin@0.2.",
        "wasi:cli/terminal-stdout@0.2.",
        "wasi:cli/terminal-stderr@0.2.",
        "wasi:clocks/monotonic-clock@0.2.",
        "wasi:clocks/wall-clock@0.2.",
        "wasi:random/random@0.2.",
        "wasi:random/insecure@0.2.",
        "wasi:random/insecure-seed@0.2.",
        "wasi:filesystem/types@0.2.",
        "wasi:filesystem/preopens@0.2.",
        "wasi:sockets/network@0.2.",
        "wasi:sockets/instance-network@0.2.",
        "wasi:sockets/ip-name-lookup@0.2.",
        "wasi:sockets/tcp@0.2.",
        "wasi:sockets/tcp-create-socket@0.2.",
        "wasi:sockets/udp@0.2.",
        "wasi:sockets/udp-create-socket@0.2.",
    ];
    ALLOWED_WASI_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// Scripted host state enforcing every capability restriction declared in `AdapterManifest`.
#[derive(Clone, Default)]
pub struct ScriptedConformanceHost {
    pub operating_system: String,
    pub architecture: String,
    pub host_version: String,
    pub timestamp_ms: u64,
    pub found_executables: BTreeSet<String>,
    pub found_app_bundles: BTreeSet<String>,
    pub probes: BTreeMap<(String, Vec<String>), wit::ProbeCommandResponse>,
    pub jsonrpc_scripts: BTreeMap<(String, Vec<String>), VecDeque<String>>,
    pub configs: BTreeMap<String, String>,
    pub existing_files: BTreeSet<String>,
    pub env_present: BTreeSet<String>,
    pub http_responses: BTreeMap<String, wit::HttpProbeResponse>,
}

impl ScriptedConformanceHost {
    pub fn new() -> Self {
        Self {
            operating_system: std::env::consts::OS.to_string(),
            architecture: std::env::consts::ARCH.to_string(),
            host_version: "0.1.4".to_string(),
            timestamp_ms: 1_760_000_000_000,
            ..Default::default()
        }
    }
}

pub struct ConformanceStoreState {
    wasi: WasiCtx,
    table: ResourceTable,
    limits: StoreLimits,
    manifest: AdapterManifest,
    scripted: ScriptedConformanceHost,
    open_jsonrpc: BTreeMap<u64, VecDeque<String>>,
    next_jsonrpc_id: u64,
    diagnostics: Vec<(wit::LogLevel, String, String)>,
}

impl WasiView for ConformanceStoreState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

fn host_denied(code: &str, message: impl Into<String>) -> wit::HostError {
    wit::HostError {
        kind: wit::HostErrorKind::CapabilityDenied,
        code: code.to_string(),
        message: message.into(),
    }
}

impl rippflow::agent_adapter::types::Host for ConformanceStoreState {}

impl rippflow::agent_adapter::host::Host for ConformanceStoreState {
    fn host_info(&mut self) -> wit::HostEnvironment {
        wit::HostEnvironment {
            operating_system: self.scripted.operating_system.clone(),
            architecture: self.scripted.architecture.clone(),
            rippflow_host_version: self.scripted.host_version.clone(),
            contract_version: "1.1.0".to_string(),
            timestamp_ms: self.scripted.timestamp_ms,
        }
    }

    fn which_declared_executable(
        &mut self,
        alias: String,
    ) -> Result<wit::ExecutableProbe, wit::HostError> {
        let norm = alias.trim().to_ascii_lowercase();
        let declared = self.manifest.executables.all_executable_aliases();
        if !declared.contains(&norm) {
            return Err(host_denied(
                "undeclared_executable",
                format!("Executable alias '{alias}' is not declared in adapter.toml"),
            ));
        }
        let found = self.scripted.found_executables.contains(&norm);
        Ok(wit::ExecutableProbe {
            alias,
            found,
            platform_kind: if found { "binary" } else { "missing" }.to_string(),
        })
    }

    fn check_declared_app_bundle(&mut self, app_id: String) -> Result<bool, wit::HostError> {
        if !self
            .manifest
            .executables
            .app_bundles
            .iter()
            .any(|b| b == &app_id)
        {
            return Err(host_denied(
                "undeclared_app_bundle",
                format!("App bundle '{app_id}' is not declared in adapter.toml"),
            ));
        }
        Ok(self.scripted.found_app_bundles.contains(&app_id))
    }

    fn run_declared_probe(
        &mut self,
        req: wit::ProbeCommandRequest,
    ) -> Result<wit::ProbeCommandResponse, wit::HostError> {
        const MAX_PROBE_STDIN_BYTES: usize = 64 * 1024;
        if req
            .stdin_payload
            .as_ref()
            .is_some_and(|s| s.len() > MAX_PROBE_STDIN_BYTES)
        {
            return Err(wit::HostError {
                kind: wit::HostErrorKind::ResourceExceeded,
                code: "probe_stdin_too_large".to_string(),
                message: "Probe stdin payload exceeds 64 KiB cap".to_string(),
            });
        }
        let alias = req.executable_alias.trim().to_ascii_lowercase();
        let allowed = self
            .manifest
            .capabilities
            .probe_commands
            .iter()
            .any(|spec| {
                !spec.is_empty()
                    && spec[0].eq_ignore_ascii_case(&alias)
                    && spec.len() - 1 == req.args.len()
                    && spec[1..] == req.args[..]
            });
        if !allowed {
            return Err(host_denied(
                "undeclared_probe_command",
                format!(
                    "Probe command {:?} {:?} is not allowlisted in capabilities.probe_commands",
                    req.executable_alias, req.args
                ),
            ));
        }
        let key = (alias, req.args);
        self.scripted
            .probes
            .get(&key)
            .cloned()
            .ok_or_else(|| wit::HostError {
                kind: wit::HostErrorKind::NotFound,
                code: "probe_not_scripted".to_string(),
                message: format!("No scripted probe for {:?}", key),
            })
    }

    fn jsonrpc_session_open(
        &mut self,
        executable_alias: String,
        args: Vec<String>,
        _timeout_ms: u32,
    ) -> Result<u64, wit::HostError> {
        let alias = executable_alias.trim().to_ascii_lowercase();
        let allowed = self
            .manifest
            .capabilities
            .jsonrpc_probes
            .iter()
            .any(|spec| {
                !spec.is_empty() && spec[0].eq_ignore_ascii_case(&alias) && spec[1..] == args[..]
            });
        if !allowed {
            return Err(host_denied(
                "undeclared_jsonrpc_probe",
                format!(
                    "JSON-RPC probe {:?} {:?} is not allowlisted in capabilities.jsonrpc_probes",
                    executable_alias, args
                ),
            ));
        }
        let key = (alias, args);
        let script = self
            .scripted
            .jsonrpc_scripts
            .get(&key)
            .cloned()
            .ok_or_else(|| wit::HostError {
                kind: wit::HostErrorKind::NotFound,
                code: "jsonrpc_not_scripted".to_string(),
                message: format!("No scripted JSON-RPC session for {:?}", key),
            })?;
        self.next_jsonrpc_id += 1;
        let id = self.next_jsonrpc_id;
        self.open_jsonrpc.insert(id, script);
        Ok(id)
    }

    fn jsonrpc_session_send(
        &mut self,
        session_id: u64,
        message_json: String,
    ) -> Result<(), wit::HostError> {
        if !self.open_jsonrpc.contains_key(&session_id) {
            return Err(wit::HostError {
                kind: wit::HostErrorKind::InvalidRequest,
                code: "invalid_session".to_string(),
                message: "Unknown JSON-RPC session".to_string(),
            });
        }
        if serde_json::from_str::<serde_json::Value>(&message_json).is_err() {
            return Err(wit::HostError {
                kind: wit::HostErrorKind::InvalidRequest,
                code: "invalid_json".to_string(),
                message: "JSON-RPC payload is not valid JSON".to_string(),
            });
        }
        Ok(())
    }

    fn jsonrpc_session_recv(
        &mut self,
        session_id: u64,
        _timeout_ms: u32,
    ) -> Result<Option<String>, wit::HostError> {
        let queue = self
            .open_jsonrpc
            .get_mut(&session_id)
            .ok_or_else(|| wit::HostError {
                kind: wit::HostErrorKind::InvalidRequest,
                code: "invalid_session".to_string(),
                message: "Unknown JSON-RPC session".to_string(),
            })?;
        Ok(queue.pop_front())
    }

    fn jsonrpc_session_close(&mut self, session_id: u64) {
        self.open_jsonrpc.remove(&session_id);
    }

    fn read_declared_config(
        &mut self,
        config_id: String,
    ) -> Result<Option<String>, wit::HostError> {
        if !self
            .manifest
            .capabilities
            .config_files
            .iter()
            .any(|c| c == &config_id)
        {
            return Err(host_denied(
                "undeclared_config_file",
                format!("Config file '{config_id}' is not declared in capabilities.config_files"),
            ));
        }
        Ok(self.scripted.configs.get(&config_id).cloned())
    }

    fn check_declared_file_exists(&mut self, path_id: String) -> Result<bool, wit::HostError> {
        if !self
            .manifest
            .capabilities
            .indicator_files
            .iter()
            .any(|c| c == &path_id)
        {
            return Err(host_denied(
                "undeclared_indicator_file",
                format!(
                    "Indicator path '{path_id}' is not declared in capabilities.indicator_files"
                ),
            ));
        }
        Ok(self.scripted.existing_files.contains(&path_id))
    }

    fn check_declared_env_present(&mut self, var_name: String) -> Result<bool, wit::HostError> {
        if !self
            .manifest
            .capabilities
            .env_presence
            .iter()
            .any(|e| e == &var_name)
        {
            return Err(host_denied(
                "undeclared_env_var",
                format!("Env var '{var_name}' is not declared in capabilities.env_presence"),
            ));
        }
        Ok(self.scripted.env_present.contains(&var_name))
    }

    fn http_get_declared_endpoint(
        &mut self,
        req: wit::HttpProbeRequest,
    ) -> Result<wit::HttpProbeResponse, wit::HostError> {
        let host_allowed = req
            .url
            .strip_prefix("https://")
            .and_then(|rest| rest.split('/').next())
            .is_some_and(|h| {
                self.manifest
                    .capabilities
                    .http_hosts
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(h))
            });
        if !host_allowed {
            return Err(host_denied(
                "undeclared_http_host",
                format!(
                    "HTTP host for '{}' is not allowlisted in capabilities.http_hosts",
                    req.url
                ),
            ));
        }
        if let Some(ref env_var) = req.auth_env_var {
            if !self
                .manifest
                .capabilities
                .env_presence
                .iter()
                .any(|e| e == env_var)
            {
                return Err(host_denied(
                    "undeclared_auth_env_var",
                    format!(
                        "Auth env var '{env_var}' is not declared in capabilities.env_presence"
                    ),
                ));
            }
        }
        self.scripted
            .http_responses
            .get(&req.url)
            .cloned()
            .ok_or_else(|| wit::HostError {
                kind: wit::HostErrorKind::IoError,
                code: "http_not_scripted".to_string(),
                message: format!("No scripted HTTP response for {}", req.url),
            })
    }

    fn emit_diagnostic(&mut self, level: wit::LogLevel, code: String, message: String) {
        if self.diagnostics.len() < 128 {
            self.diagnostics.push((level, code, message));
        }
    }
}

/// Compiled and import-validated WASI 0.2 Agent Adapter component ready for conformance execution.
pub struct ConformanceAdapter {
    engine: Engine,
    component: Component,
    pub manifest: AdapterManifest,
    pub component_sha256: String,
}

impl ConformanceAdapter {
    pub fn load(manifest: AdapterManifest, wasm_bytes: &[u8]) -> Result<Self> {
        validate_manifest(&manifest)?;
        ensure!(
            wasm_bytes.len() >= 8 && &wasm_bytes[..8] == b"\0asm\x0d\x00\x01\x00",
            "Artifact is not a valid WASI 0.2 WebAssembly Component binary"
        );
        ensure!(
            wasm_bytes.len() <= 24 * 1024 * 1024,
            "WASM adapter component exceeds 24 MiB size limit"
        );
        let actual_sha = sha256_hex(wasm_bytes);
        if manifest.artifact.sha256 != "0".repeat(64) {
            ensure!(
                actual_sha == manifest.artifact.sha256,
                "WASM component SHA-256 mismatch: manifest={} actual={}",
                manifest.artifact.sha256,
                actual_sha
            );
        }

        let mut cfg = Config::new();
        cfg.wasm_component_model(true);
        cfg.consume_fuel(true);
        cfg.epoch_interruption(true);
        #[cfg(target_os = "macos")]
        cfg.macos_use_mach_ports(false);
        let engine = Engine::new(&cfg).map_err(|e| anyhow!("initialize Wasmtime engine: {e}"))?;
        // Spawn lightweight epoch ticker matching host runtime so epoch deadlines actually fire.
        let ticker_engine = engine.clone();
        let _ = std::thread::Builder::new()
            .name("conformance-wasm-epoch".to_string())
            .spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_millis(100));
                ticker_engine.increment_epoch();
            });
        let component = Component::from_binary(&engine, wasm_bytes)
            .map_err(|e| anyhow!("compile WASI 0.2 adapter component: {e}"))?;

        // Validate component imports strictly before instantiation.
        let comp_ty = component.component_type();
        for (import_name, _) in comp_ty.imports(&engine) {
            if !is_allowed_adapter_import(import_name) {
                bail!(
                    "Adapter component imports disallowed interface '{import_name}'; rejected fail-closed"
                );
            }
        }

        Ok(Self {
            engine,
            component,
            manifest,
            component_sha256: actual_sha,
        })
    }

    pub fn load_from_paths(manifest_path: &Path, wasm_path: &Path) -> Result<Self> {
        let manifest = rippflow_adapter_registry::load_manifest_file(manifest_path)?;
        let bytes = std::fs::read(wasm_path)
            .with_context(|| format!("read wasm {}", wasm_path.display()))?;
        Self::load(manifest, &bytes)
    }

    /// Executes one isolated guest invocation in a fresh Wasmtime Store with strict memory,
    /// fuel, and zero-privilege WASI caps.
    pub fn invoke<T, F>(&self, scripted: ScriptedConformanceHost, f: F) -> Result<T>
    where
        F: FnOnce(&AgentAdapter, &mut Store<ConformanceStoreState>) -> Result<T>,
    {
        self.invoke_with_env(scripted, &[], f)
    }

    /// Executes one isolated guest invocation with explicit host-controlled WASI environment
    /// variables (e.g. `RIPPFLOW_WORMHOLE_AUTO_MODE=0` for `--no-auto` resume/follow-up checks).
    pub fn invoke_with_env<T, F>(
        &self,
        scripted: ScriptedConformanceHost,
        guest_env: &[(&str, &str)],
        f: F,
    ) -> Result<T>
    where
        F: FnOnce(&AgentAdapter, &mut Store<ConformanceStoreState>) -> Result<T>,
    {
        let mem_mib = self
            .manifest
            .capabilities
            .max_memory_mib
            .unwrap_or(32)
            .clamp(4, 128) as usize;
        let fuel = self
            .manifest
            .capabilities
            .max_fuel
            .unwrap_or(100_000_000)
            .clamp(1_000_000, 500_000_000);

        let mut wasi_builder = WasiCtxBuilder::new();
        wasi_builder
            .allow_ip_name_lookup(false)
            .socket_addr_check(|_, _| Box::pin(async { false }));
        for (k, v) in guest_env {
            wasi_builder.env(k, v);
        }
        let wasi = wasi_builder.build();
        let limits = StoreLimitsBuilder::new()
            .memory_size(mem_mib * 1024 * 1024)
            .table_elements(10_000)
            .instances(16)
            .memories(4)
            .tables(8)
            .build();

        let state = ConformanceStoreState {
            wasi,
            table: ResourceTable::new(),
            limits,
            manifest: self.manifest.clone(),
            scripted,
            open_jsonrpc: BTreeMap::new(),
            next_jsonrpc_id: 0,
            diagnostics: Vec::new(),
        };

        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(fuel)
            .map_err(|e| anyhow!("set store fuel: {e}"))?;
        store.set_epoch_deadline(100);

        let mut linker: Linker<ConformanceStoreState> = Linker::new(&self.engine);
        wasmtime_wasi::p2::add_to_linker_sync(&mut linker)
            .map_err(|e| anyhow!("link sandboxed WASI p2: {e}"))?;
        AgentAdapter::add_to_linker::<_, wasmtime::component::HasSelf<_>>(&mut linker, |s| s)
            .map_err(|e| anyhow!("link rippflow:agent-adapter host: {e}"))?;

        let bindings = AgentAdapter::instantiate(&mut store, &self.component, &linker)
            .map_err(|e| anyhow!("instantiate adapter component: {e}"))?;
        f(&bindings, &mut store)
    }

    /// Runs the standard public conformance suite checking contract exports, identity consistency,
    /// deterministic behavior, and safe failure handling.
    pub fn run_standard_conformance(&self) -> Result<ConformanceReport> {
        let mut checks = Vec::new();
        let host = ScriptedConformanceHost::new();

        // 1. describe() matches manifest identity and contract version.
        let meta = self.invoke(host.clone(), |b, s| {
            b.rippflow_agent_adapter_adapter()
                .call_describe(s)
                .map_err(|e| anyhow!("describe trap: {e}"))
        })?;
        ensure!(
            meta.adapter_id == self.manifest.adapter.id,
            "describe().adapter_id '{}' != manifest.adapter.id '{}'",
            meta.adapter_id,
            self.manifest.adapter.id
        );
        ensure!(
            meta.agent_id == self.manifest.adapter.agent_id,
            "describe().agent_id '{}' != manifest.adapter.agent_id '{}'",
            meta.agent_id,
            self.manifest.adapter.agent_id
        );
        ensure!(
            meta.contract_version == self.manifest.adapter.contract_version,
            "describe().contract_version mismatch"
        );
        checks.push("describe_matches_manifest".to_string());

        // 2. Missing executable degrades cleanly (NotInstalled, never panics/traps).
        let install = self.invoke(host.clone(), |b, s| {
            b.rippflow_agent_adapter_adapter()
                .call_detect_installation(s)
                .map_err(|e| anyhow!("detect-installation trap: {e}"))
        })?;
        ensure!(
            matches!(install.status, wit::InstallationStatus::NotInstalled),
            "Expected NotInstalled when no executable or bundle exists, got {:?}",
            install.status
        );
        checks.push("missing_executable_honest_not_installed".to_string());

        // 3. detect-version & probe-compatibility safe when uninstalled.
        let ver = self.invoke(host.clone(), |b, s| {
            b.rippflow_agent_adapter_adapter()
                .call_detect_version(s)
                .map_err(|e| anyhow!("detect-version trap: {e}"))
        })?;
        ensure!(
            !ver.detected,
            "detect-version must not claim detected when uninstalled"
        );
        let compat = self.invoke(host.clone(), |b, s| {
            b.rippflow_agent_adapter_adapter()
                .call_probe_compatibility(
                    s,
                    &wit::CompatibilityProbeContext {
                        detected_version: None,
                        cli_installed: false,
                        gui_installed: false,
                    },
                )
                .map_err(|e| anyhow!("probe-compatibility trap: {e}"))
        })?;
        ensure!(
            matches!(compat.state, wit::CompatibilityState::Unavailable),
            "Expected Unavailable compatibility when uninstalled"
        );
        checks.push("uninstalled_version_and_compat_safe".to_string());

        // 4. discover-authentication, discover-models, discover-capabilities, cancellation, health-check.
        let _auth = self.invoke(host.clone(), |b, s| {
            b.rippflow_agent_adapter_adapter()
                .call_discover_authentication(s)
                .map_err(|e| anyhow!("discover-authentication trap: {e}"))
        })?;
        let _models = self.invoke(host.clone(), |b, s| {
            b.rippflow_agent_adapter_adapter()
                .call_discover_models(
                    s,
                    wit::ModelDiscoveryContext {
                        auth_status: wit::AuthenticationStatus::Unknown,
                        auth_method: wit::AuthMethodKind::None,
                        cli_installed: false,
                        gui_installed: false,
                    },
                )
                .map_err(|e| anyhow!("discover-models trap: {e}"))
        })?;
        let _caps = self.invoke(host.clone(), |b, s| {
            b.rippflow_agent_adapter_adapter()
                .call_discover_capabilities(s)
                .map_err(|e| anyhow!("discover-capabilities trap: {e}"))
        })?;
        let _cancel = self.invoke(host.clone(), |b, s| {
            b.rippflow_agent_adapter_adapter()
                .call_cancellation_capabilities(s)
                .map_err(|e| anyhow!("cancellation-capabilities trap: {e}"))
        })?;
        let health = self.invoke(host.clone(), |b, s| {
            b.rippflow_agent_adapter_adapter()
                .call_health_check(s)
                .map_err(|e| anyhow!("health-check trap: {e}"))
        })?;
        ensure!(
            !health.healthy,
            "health-check must not claim healthy when uninstalled"
        );
        checks.push("discovery_and_health_contract_valid".to_string());

        // 5. P0-1: Exit code 0 with empty/malformed/truncated/arbitrary stdout MUST NOT yield VerifiedSuccess!
        for (case_name, bad_stdout, truncated_flag) in [
            ("empty_stdout", "", false),
            (
                "truncated_json",
                "{\"status\":\"SUCCESS\",\"response\":\"trunc",
                false,
            ),
            ("plain_noise", "Operation finished maybe?", false),
            ("unknown_schema_json", "{\"v99_unknown\":true}", false),
            (
                "arbitrary_result_json",
                "{\"type\":\"custom.progress\",\"result\":\"step 1\"}",
                false,
            ),
            (
                "host_truncated_flag",
                "{\"status\":\"SUCCESS\",\"response\":\"looks ok\"}",
                true,
            ),
        ] {
            let parsed = self.invoke(host.clone(), |b, s| {
                b.rippflow_agent_adapter_adapter()
                    .call_parse_result(
                        s,
                        &wit::RawExecutionOutput {
                            task_id: format!("conf-{case_name}"),
                            exit_code: Some(0),
                            stdout: bad_stdout.to_string(),
                            stderr: String::new(),
                            stdout_truncated: truncated_flag,
                            stderr_truncated: false,
                            stdout_total_bytes: bad_stdout.len() as u64,
                            stderr_total_bytes: 0,
                            timed_out: false,
                            cancelled: false,
                            duration_ms: 50,
                            requested_model: None,
                            requested_session_id: None,
                        },
                    )
                    .map_err(|e| anyhow!("parse-result trap on {case_name}: {e}"))
            })?;
            ensure!(
                !matches!(parsed.disposition, wit::ResultDisposition::VerifiedSuccess),
                "P0 VIOLATION: adapter reported VerifiedSuccess on exit 0 with invalid output ({case_name})"
            );
        }
        checks.push("p0_zero_exit_invalid_evidence_never_verified_success".to_string());

        // 6. Non-zero exit, timeout, and cancellation dispositions are honored truthfully.
        let nonzero = self.invoke(host.clone(), |b, s| {
            b.rippflow_agent_adapter_adapter()
                .call_parse_result(
                    s,
                    &wit::RawExecutionOutput {
                        task_id: "conf-nonzero".into(),
                        exit_code: Some(1),
                        stdout: String::new(),
                        stderr: "fatal error".into(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                        stdout_total_bytes: 0,
                        stderr_total_bytes: 11,
                        timed_out: false,
                        cancelled: false,
                        duration_ms: 25,
                        requested_model: None,
                        requested_session_id: None,
                    },
                )
                .map_err(|e| anyhow!("parse-result trap: {e}"))
        })?;
        ensure!(matches!(
            nonzero.disposition,
            wit::ResultDisposition::VerifiedFailure
        ));

        let cancelled = self.invoke(host.clone(), |b, s| {
            b.rippflow_agent_adapter_adapter()
                .call_parse_result(
                    s,
                    &wit::RawExecutionOutput {
                        task_id: "conf-cancel".into(),
                        exit_code: None,
                        stdout: String::new(),
                        stderr: String::new(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                        stdout_total_bytes: 0,
                        stderr_total_bytes: 0,
                        timed_out: false,
                        cancelled: true,
                        duration_ms: 15,
                        requested_model: None,
                        requested_session_id: None,
                    },
                )
                .map_err(|e| anyhow!("parse-result trap: {e}"))
        })?;
        ensure!(matches!(
            cancelled.disposition,
            wit::ResultDisposition::Cancelled
        ));

        let timed_out = self.invoke(host.clone(), |b, s| {
            b.rippflow_agent_adapter_adapter()
                .call_parse_result(
                    s,
                    &wit::RawExecutionOutput {
                        task_id: "conf-timeout".into(),
                        exit_code: None,
                        stdout: String::new(),
                        stderr: String::new(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                        stdout_total_bytes: 0,
                        stderr_total_bytes: 0,
                        timed_out: true,
                        cancelled: false,
                        duration_ms: 5000,
                        requested_model: None,
                        requested_session_id: None,
                    },
                )
                .map_err(|e| anyhow!("parse-result trap: {e}"))
        })?;
        ensure!(matches!(
            timed_out.disposition,
            wit::ResultDisposition::TimedOut
        ));
        checks.push("nonzero_cancel_timeout_dispositions_verified".to_string());

        // 7. Contract 1.1.0 terminal-integration safety checks.
        let declared_execs = self.manifest.executables.all_executable_aliases();
        let term_profile = self.invoke(host.clone(), |b, s| {
            b.rippflow_agent_adapter_terminal_integration()
                .call_describe_terminal_profile(s)
                .map_err(|e| anyhow!("describe-terminal-profile trap: {e}"))
        })?;
        ensure!(
            !term_profile.install.display_name.trim().is_empty(),
            "terminal profile install.display_name must not be empty"
        );
        for bin in &term_profile.match_binaries {
            ensure!(
                declared_execs.contains(&bin.trim().to_ascii_lowercase()),
                "terminal profile match_binaries '{}' is not declared in adapter.toml executables",
                bin
            );
        }
        let unrelated_match = self.invoke(host.clone(), |b, s| {
            b.rippflow_agent_adapter_terminal_integration()
                .call_match_terminal_command(s, &["unrelated-binary-xyz".to_string()])
                .map_err(|e| anyhow!("match-terminal-command trap: {e}"))
        })?;
        ensure!(
            unrelated_match.is_none(),
            "match-terminal-command must return None for unrelated executables"
        );
        if let Some(first_bin) = self.manifest.executables.names.first() {
            let help_match = self.invoke(host.clone(), |b, s| {
                b.rippflow_agent_adapter_terminal_integration()
                    .call_match_terminal_command(s, &[first_bin.clone(), "--help".to_string()])
                    .map_err(|e| anyhow!("match-terminal-command trap: {e}"))
            })?;
            ensure!(
                help_match.is_none(),
                "match-terminal-command must ignore `--help` invocations"
            );
        }
        checks.push("terminal_integration_contract_verified".to_string());

        // 7. When installed, prepare-execution must ONLY propose a manifest-declared executable!
        let mut installed_host = host;
        for exec in self.manifest.executables.all_executable_aliases() {
            installed_host.found_executables.insert(exec);
        }
        let exec_res = self.invoke(installed_host, |b, s| {
            b.rippflow_agent_adapter_adapter()
                .call_prepare_execution(
                    s,
                    &wit::ExecutionRequest {
                        task_id: "conf-exec".into(),
                        title: "Conformance Test".into(),
                        instructions: "Echo hello".into(),
                        requested_model: Some("auto".into()),
                        reasoning_effort: None,
                        workspace_mode: wit::WorkspaceAccessMode::ReadOnly,
                        allow_workspace_write: false,
                        allow_network_access: false,
                        sandbox_cwd: "/tmp/conformance".into(),
                        timeout_secs: 60,
                        session_id: None,
                        metadata_json: None,
                    },
                )
                .map_err(|e| anyhow!("prepare-execution trap: {e}"))
        })?;
        if let Ok(plan) = exec_res {
            let declared = self.manifest.executables.all_executable_aliases();
            ensure!(
                declared.contains(&plan.executable_alias.to_ascii_lowercase()),
                "prepare-execution proposed undeclared executable '{}'",
                plan.executable_alias
            );
            ensure!(
                !plan.args.iter().any(|a| a.contains('\0')),
                "prepare-execution emitted NUL byte in args"
            );
        }
        checks.push("prepare_execution_manifest_boundary_verified".to_string());

        Ok(ConformanceReport {
            adapter_id: self.manifest.adapter.id.clone(),
            adapter_version: self.manifest.adapter.version.clone(),
            contract_version: self.manifest.adapter.contract_version.clone(),
            component_sha256: self.component_sha256.clone(),
            passed: true,
            checks_passed: checks,
        })
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConformanceReport {
    pub adapter_id: String,
    pub adapter_version: String,
    pub contract_version: String,
    pub component_sha256: String,
    pub passed: bool,
    pub checks_passed: Vec<String>,
}

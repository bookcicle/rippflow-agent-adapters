//! Real upstream binary probe runner for P0-2 continuous upstream compatibility monitoring.
//!
//! Executes a compiled WASI 0.2 `.wasm` adapter component against a REAL installed upstream
//! agent binary inside a strictly isolated disposable environment (`HOME`, `XDG_CONFIG_HOME`,
//! `CODEX_HOME`, `TMPDIR`, disposable workspace) with scrubbed diagnostics and clear separation
//! between upstream compatibility drift (exit code 2) and infrastructure failure (exit code 3).

use crate::{wit, AgentAdapter, ConformanceAdapter};
use anyhow::{anyhow, Result};
use rippflow_adapter_registry::AdapterManifest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wasmtime::component::{Linker, ResourceTable};
use wasmtime::{Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

#[derive(Debug, Clone, Default)]
pub struct RealBinaryProbeOptions {
    /// Optional directory prepended to `PATH` containing the verified downloaded upstream binary.
    pub binary_dir: Option<PathBuf>,
    /// Latest upstream release discovered by the caller (e.g. npm / vendor installer metadata).
    pub latest_upstream_release: Option<String>,
    /// Optional prerelease version discovered upstream.
    pub prerelease_upstream: Option<String>,
    /// When false (default, Tier 3), runs in a completely isolated disposable `HOME` with zero
    /// credentials and never initiates paid inference.
    /// When true (Tier 4, protected workflow only), preserves user auth environment and may run
    /// one tiny read-only authenticated probe.
    pub allow_authenticated_live_probe: bool,
    /// Optional artifact verification summary passed from the CI downloader.
    pub artifact_integrity_note: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProbeOutcome {
    Compatible,
    UpstreamDriftDetected,
    InfrastructureError,
    UnsupportedPlatform,
}

impl ProbeOutcome {
    pub fn exit_code(self) -> i32 {
        match self {
            Self::Compatible | Self::UnsupportedPlatform => 0,
            Self::UpstreamDriftDetected => 2,
            Self::InfrastructureError => 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceTierSummary {
    pub synthetic_tests: String,
    pub recorded_fixture_replay: String,
    pub real_upstream_binary_probe: String,
    pub authenticated_live_probe: String,
    pub cross_machine_end_to_end: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeCheckDetail {
    pub name: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RealBinaryProbeReport {
    pub adapter_id: String,
    pub adapter_version: String,
    pub contract_version: String,
    pub component_sha256: String,
    pub operating_system: String,
    pub architecture: String,
    pub timestamp_ms: u64,
    pub outcome: ProbeOutcome,
    pub auto_promotion_permitted: bool,
    pub latest_upstream_release: Option<String>,
    pub prerelease_upstream: Option<String>,
    pub minimum_supported_upstream: String,
    pub currently_verified_upstream: Vec<String>,
    pub previously_verified_known_good: Option<String>,
    pub installed_upstream_version: Option<String>,
    pub compatibility_state: String,
    pub autonomous_execution_compatible: bool,
    pub auth_status: String,
    pub model_discovery_status: String,
    pub discovered_model_count: usize,
    pub artifact_integrity_note: Option<String>,
    pub evidence_tiers: EvidenceTierSummary,
    pub checks: Vec<ProbeCheckDetail>,
    pub diagnostics: Vec<String>,
}

struct LiveJsonRpcChild {
    child: Child,
    stdin: ChildStdin,
    rx: mpsc::Receiver<String>,
}

struct RealBinaryStoreState {
    wasi: WasiCtx,
    table: ResourceTable,
    limits: StoreLimits,
    manifest: AdapterManifest,
    isolated_home: PathBuf,
    isolated_workspace: PathBuf,
    path_env: String,
    allow_authenticated: bool,
    open_jsonrpc: BTreeMap<u64, LiveJsonRpcChild>,
    next_jsonrpc_id: u64,
    diagnostics: Vec<String>,
}

impl Drop for RealBinaryStoreState {
    fn drop(&mut self) {
        for (_, mut proc) in std::mem::take(&mut self.open_jsonrpc) {
            let _ = proc.child.kill();
            let _ = proc.child.wait();
        }
    }
}

impl WasiView for RealBinaryStoreState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

fn scrub(input: &str) -> String {
    let mut out = input.to_string();
    // Redact full secret token bodies (not merely prefixes) to prevent leaking credentials in CI artifacts.
    for prefix in [
        "sk-ant-",
        "sk-proj-",
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "github_pat_",
        "AIza",
        "AKIA",
        "ASIA",
        "Bearer ",
    ] {
        let mut rebuilt = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(pos) = rest.find(prefix) {
            rebuilt.push_str(&rest[..pos]);
            let after_prefix = &rest[pos + prefix.len()..];
            let token_len = after_prefix
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
                })
                .unwrap_or(after_prefix.len());
            if prefix == "Bearer " {
                rebuilt.push_str("Bearer [REDACTED_SECRET]");
            } else {
                rebuilt.push_str("[REDACTED_SECRET]");
            }
            rest = &after_prefix[token_len..];
        }
        rebuilt.push_str(rest);
        out = rebuilt;
    }
    if out.len() > 2048 {
        let cut = out.floor_char_boundary(2048);
        out.truncate(cut);
        out.push_str("...[scrubbed]");
    }
    out
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn resolve_executable_in_path(alias: &str, path_env: &str) -> Option<PathBuf> {
    let candidates: Vec<String> = if cfg!(windows) {
        vec![
            format!("{alias}.exe"),
            format!("{alias}.cmd"),
            format!("{alias}.bat"),
            alias.to_string(),
        ]
    } else {
        vec![alias.to_string()]
    };
    for dir in std::env::split_paths(path_env) {
        for cand in &candidates {
            let p = dir.join(cand);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn apply_isolated_env(
    cmd: &mut Command,
    isolated_home: &Path,
    path_env: &str,
    allow_authenticated: bool,
) {
    cmd.env_clear();
    cmd.env("PATH", path_env);
    cmd.env("LANG", "C.UTF-8");
    cmd.env("NO_COLOR", "1");
    cmd.env("CI", "1");
    if allow_authenticated {
        for key in [
            "HOME",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
            "CODEX_HOME",
            "OPENAI_API_KEY",
            "TMPDIR",
            "TEMP",
            "TMP",
            "SYSTEMROOT",
            "COMSPEC",
        ] {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
    } else {
        let xdg_cfg = isolated_home.join(".config");
        let xdg_cache = isolated_home.join(".cache");
        let codex_home = isolated_home.join(".codex");
        let tmp_dir = isolated_home.join("tmp");
        let _ = std::fs::create_dir_all(&xdg_cfg);
        let _ = std::fs::create_dir_all(&xdg_cache);
        let _ = std::fs::create_dir_all(&codex_home);
        let _ = std::fs::create_dir_all(&tmp_dir);
        cmd.env("HOME", isolated_home);
        cmd.env("USERPROFILE", isolated_home);
        cmd.env("APPDATA", &xdg_cfg);
        cmd.env("LOCALAPPDATA", &xdg_cache);
        cmd.env("XDG_CONFIG_HOME", &xdg_cfg);
        cmd.env("XDG_CACHE_HOME", &xdg_cache);
        cmd.env("CODEX_HOME", &codex_home);
        cmd.env("TMPDIR", &tmp_dir);
        cmd.env("TEMP", &tmp_dir);
        cmd.env("TMP", &tmp_dir);
        if cfg!(windows) {
            if let Ok(sr) = std::env::var("SYSTEMROOT") {
                cmd.env("SYSTEMROOT", sr);
            }
            if let Ok(cs) = std::env::var("COMSPEC") {
                cmd.env("COMSPEC", cs);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_bounded_command(
    exe: &Path,
    args: &[String],
    cwd: &Path,
    isolated_home: &Path,
    path_env: &str,
    allow_authenticated: bool,
    timeout_ms: u32,
    max_bytes: usize,
) -> std::io::Result<wit::ProbeCommandResponse> {
    let start = Instant::now();
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    apply_isolated_env(&mut cmd, isolated_home, path_env, allow_authenticated);

    let mut child = cmd.spawn()?;
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();

    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = out_pipe {
            let mut limited = r.take((max_bytes as u64).saturating_add(1));
            let _ = limited.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = err_pipe {
            let mut limited = r.take((max_bytes as u64).saturating_add(1));
            let _ = limited.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Duration::from_millis(timeout_ms as u64);
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait()? {
            Some(status) => break status.code(),
            None => {
                if start.elapsed() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
        }
    };

    let mut stdout_bytes = out_handle.join().unwrap_or_default();
    let mut stderr_bytes = err_handle.join().unwrap_or_default();
    let truncated = stdout_bytes.len() > max_bytes || stderr_bytes.len() > max_bytes;
    stdout_bytes.truncate(max_bytes);
    stderr_bytes.truncate(max_bytes);

    Ok(wit::ProbeCommandResponse {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout_bytes).to_string(),
        stderr: String::from_utf8_lossy(&stderr_bytes).to_string(),
        timed_out,
        truncated,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

fn denied(code: &str, msg: impl Into<String>) -> wit::HostError {
    wit::HostError {
        kind: wit::HostErrorKind::CapabilityDenied,
        code: code.to_string(),
        message: msg.into(),
    }
}

impl crate::rippflow::agent_adapter::types::Host for RealBinaryStoreState {}

impl crate::rippflow::agent_adapter::host::Host for RealBinaryStoreState {
    fn host_info(&mut self) -> wit::HostEnvironment {
        wit::HostEnvironment {
            operating_system: std::env::consts::OS.to_string(),
            architecture: std::env::consts::ARCH.to_string(),
            rippflow_host_version: "0.2.0".to_string(),
            contract_version: "1.1.0".to_string(),
            timestamp_ms: now_ms(),
        }
    }

    fn which_declared_executable(
        &mut self,
        alias: String,
    ) -> Result<wit::ExecutableProbe, wit::HostError> {
        let norm = alias.trim().to_ascii_lowercase();
        if !self
            .manifest
            .executables
            .all_executable_aliases()
            .contains(&norm)
        {
            return Err(denied(
                "undeclared_executable",
                format!("Executable alias '{alias}' is not declared in adapter.toml"),
            ));
        }
        let found = resolve_executable_in_path(&norm, &self.path_env).is_some();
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
            return Err(denied(
                "undeclared_app_bundle",
                format!("App bundle '{app_id}' is not declared"),
            ));
        }
        Ok(false)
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
            return Err(denied(
                "undeclared_probe_command",
                format!("Probe command '{alias}' {:?} is not allowlisted", req.args),
            ));
        }
        let Some(exe) = resolve_executable_in_path(&alias, &self.path_env) else {
            return Err(wit::HostError {
                kind: wit::HostErrorKind::NotFound,
                code: "executable_not_found".to_string(),
                message: format!("'{alias}' not found on PATH"),
            });
        };
        let timeout_ms = req.timeout_ms.unwrap_or(10_000).clamp(500, 30_000);
        let max_bytes = req
            .max_output_bytes
            .unwrap_or(256 * 1024)
            .clamp(4096, 1024 * 1024) as usize;
        run_bounded_command(
            &exe,
            &req.args,
            &self.isolated_workspace,
            &self.isolated_home,
            &self.path_env,
            self.allow_authenticated,
            timeout_ms,
            max_bytes,
        )
        .map_err(|e| wit::HostError {
            kind: wit::HostErrorKind::IoError,
            code: "probe_spawn_failed".to_string(),
            message: scrub(&e.to_string()),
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
            return Err(denied(
                "undeclared_jsonrpc_probe",
                format!("JSON-RPC probe '{alias}' {:?} is not allowlisted", args),
            ));
        }
        let Some(exe) = resolve_executable_in_path(&alias, &self.path_env) else {
            return Err(wit::HostError {
                kind: wit::HostErrorKind::NotFound,
                code: "executable_not_found".to_string(),
                message: format!("'{alias}' not found on PATH"),
            });
        };
        let mut cmd = Command::new(&exe);
        cmd.args(&args)
            .current_dir(&self.isolated_workspace)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        apply_isolated_env(
            &mut cmd,
            &self.isolated_home,
            &self.path_env,
            self.allow_authenticated,
        );
        let mut child = cmd.spawn().map_err(|e| wit::HostError {
            kind: wit::HostErrorKind::IoError,
            code: "jsonrpc_spawn_failed".to_string(),
            message: scrub(&e.to_string()),
        })?;
        let stdin = child.stdin.take().ok_or_else(|| wit::HostError {
            kind: wit::HostErrorKind::IoError,
            code: "missing_stdin".to_string(),
            message: "JSON-RPC child stdin unavailable".to_string(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| wit::HostError {
            kind: wit::HostErrorKind::IoError,
            code: "missing_stdout".to_string(),
            message: "JSON-RPC child stdout unavailable".to_string(),
        })?;
        let (tx, rx) = mpsc::channel::<String>();
        let _ = std::thread::Builder::new()
            .name("real-binary-jsonrpc-reader".to_string())
            .spawn(move || {
                let reader = BufReader::new(stdout.take(2 * 1024 * 1024));
                for line in reader.lines().map_while(Result::ok) {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            });
        self.next_jsonrpc_id += 1;
        let id = self.next_jsonrpc_id;
        self.open_jsonrpc
            .insert(id, LiveJsonRpcChild { child, stdin, rx });
        Ok(id)
    }

    fn jsonrpc_session_send(
        &mut self,
        session_id: u64,
        message_json: String,
    ) -> Result<(), wit::HostError> {
        let proc = self
            .open_jsonrpc
            .get_mut(&session_id)
            .ok_or_else(|| wit::HostError {
                kind: wit::HostErrorKind::InvalidRequest,
                code: "invalid_session".to_string(),
                message: "Unknown JSON-RPC session".to_string(),
            })?;
        writeln!(proc.stdin, "{message_json}")
            .and_then(|_| proc.stdin.flush())
            .map_err(|e| wit::HostError {
                kind: wit::HostErrorKind::IoError,
                code: "jsonrpc_write_failed".to_string(),
                message: scrub(&e.to_string()),
            })
    }

    fn jsonrpc_session_recv(
        &mut self,
        session_id: u64,
        timeout_ms: u32,
    ) -> Result<Option<String>, wit::HostError> {
        let proc = self
            .open_jsonrpc
            .get_mut(&session_id)
            .ok_or_else(|| wit::HostError {
                kind: wit::HostErrorKind::InvalidRequest,
                code: "invalid_session".to_string(),
                message: "Unknown JSON-RPC session".to_string(),
            })?;
        let wait = Duration::from_millis(u64::from(timeout_ms.clamp(100, 15_000)));
        match proc.rx.recv_timeout(wait) {
            Ok(line) => Ok(Some(line.trim_end().to_string())),
            Err(mpsc::RecvTimeoutError::Disconnected) => Ok(None),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(wit::HostError {
                kind: wit::HostErrorKind::Timeout,
                code: "jsonrpc_recv_timeout".to_string(),
                message: format!("JSON-RPC probe timed out after {}ms", wait.as_millis()),
            }),
        }
    }

    fn jsonrpc_session_close(&mut self, session_id: u64) {
        if let Some(mut proc) = self.open_jsonrpc.remove(&session_id) {
            let _ = proc.child.kill();
            let _ = proc.child.wait();
        }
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
            return Err(denied(
                "undeclared_config_file",
                format!("Config file '{config_id}' not declared"),
            ));
        }
        let rel = config_id.strip_prefix("~/").unwrap_or(&config_id);
        let base = if self.allow_authenticated {
            std::env::var("HOME")
                .or_else(|_| std::env::var("USERPROFILE"))
                .map(PathBuf::from)
                .unwrap_or_else(|_| self.isolated_home.clone())
        } else {
            self.isolated_home.clone()
        };
        let path = base.join(rel);
        match std::fs::read_to_string(&path) {
            Ok(s) => Ok(Some(s)),
            Err(_) => Ok(None),
        }
    }

    fn check_declared_file_exists(&mut self, path_id: String) -> Result<bool, wit::HostError> {
        if !self
            .manifest
            .capabilities
            .indicator_files
            .iter()
            .any(|c| c == &path_id)
        {
            return Err(denied(
                "undeclared_indicator_file",
                format!("Indicator '{path_id}' not declared"),
            ));
        }
        let rel = path_id.strip_prefix("~/").unwrap_or(&path_id);
        let base = if self.allow_authenticated {
            std::env::var("HOME")
                .or_else(|_| std::env::var("USERPROFILE"))
                .map(PathBuf::from)
                .unwrap_or_else(|_| self.isolated_home.clone())
        } else {
            self.isolated_home.clone()
        };
        Ok(base.join(rel).exists())
    }

    fn check_declared_env_present(&mut self, var_name: String) -> Result<bool, wit::HostError> {
        if !self
            .manifest
            .capabilities
            .env_presence
            .iter()
            .any(|e| e == &var_name)
        {
            return Err(denied(
                "undeclared_env_var",
                format!("Env var '{var_name}' not declared"),
            ));
        }
        if !self.allow_authenticated {
            return Ok(false);
        }
        Ok(std::env::var(&var_name)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false))
    }

    fn http_get_declared_endpoint(
        &mut self,
        _req: wit::HttpProbeRequest,
    ) -> Result<wit::HttpProbeResponse, wit::HostError> {
        // Real binary probe never requires unauthenticated direct HTTP fallback.
        Err(wit::HostError {
            kind: wit::HostErrorKind::IoError,
            code: "http_probe_disabled_in_isolated_probe".to_string(),
            message: "Direct HTTP probe disabled in isolated binary probe mode".to_string(),
        })
    }

    fn emit_diagnostic(&mut self, _level: wit::LogLevel, code: String, message: String) {
        if self.diagnostics.len() < 64 {
            self.diagnostics
                .push(format!("{}: {}", code, scrub(&message)));
        }
    }
}

impl ConformanceAdapter {
    /// Runs genuine P0-2 real-upstream-binary probes through this compiled WASI 0.2 component
    /// inside an isolated disposable environment.
    pub fn probe_real_binary(
        &self,
        opts: &RealBinaryProbeOptions,
    ) -> Result<RealBinaryProbeReport> {
        let tmp = tempfile::tempdir()?;
        let isolated_home = tmp.path().join("home");
        let isolated_ws = tmp.path().join("workspace");
        std::fs::create_dir_all(&isolated_home)?;
        std::fs::create_dir_all(&isolated_ws)?;

        let base_path = std::env::var("PATH").unwrap_or_default();
        let path_env = if let Some(ref extra) = opts.binary_dir {
            let sep = if cfg!(windows) { ";" } else { ":" };
            format!("{}{sep}{base_path}", extra.display())
        } else {
            base_path
        };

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

        let wasi = WasiCtxBuilder::new()
            .allow_ip_name_lookup(false)
            .socket_addr_check(|_, _| Box::pin(async { false }))
            .build();
        let limits = StoreLimitsBuilder::new()
            .memory_size(mem_mib * 1024 * 1024)
            .table_elements(10_000)
            .instances(16)
            .memories(4)
            .tables(8)
            .build();

        let state = RealBinaryStoreState {
            wasi,
            table: ResourceTable::new(),
            limits,
            manifest: self.manifest.clone(),
            isolated_home: isolated_home.clone(),
            isolated_workspace: isolated_ws.clone(),
            path_env: path_env.clone(),
            allow_authenticated: opts.allow_authenticated_live_probe,
            open_jsonrpc: BTreeMap::new(),
            next_jsonrpc_id: 0,
            diagnostics: Vec::new(),
        };

        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store.set_fuel(fuel).map_err(|e| anyhow!("set fuel: {e}"))?;
        store.set_epoch_deadline(100);

        let mut linker: Linker<RealBinaryStoreState> = Linker::new(&self.engine);
        wasmtime_wasi::p2::add_to_linker_sync(&mut linker)
            .map_err(|e| anyhow!("link WASI p2: {e}"))?;
        AgentAdapter::add_to_linker::<_, wasmtime::component::HasSelf<_>>(&mut linker, |s| s)
            .map_err(|e| anyhow!("link adapter host: {e}"))?;

        let bindings = AgentAdapter::instantiate(&mut store, &self.component, &linker)
            .map_err(|e| anyhow!("instantiate adapter: {e}"))?;
        let api = bindings.rippflow_agent_adapter_adapter();
        let term = bindings.rippflow_agent_adapter_terminal_integration();

        let mut checks = Vec::new();
        let mut drift_detected = false;
        let mut infra_error = false;

        // 1. Installation & executable discovery
        let install = api
            .call_detect_installation(&mut store)
            .map_err(|e| anyhow!("detect-installation trap: {e}"))?;
        if !install.cli_installed {
            infra_error = true;
            checks.push(ProbeCheckDetail {
                name: "detect_installation".into(),
                status: "infra_missing_binary".into(),
                detail: install
                    .detail
                    .clone()
                    .unwrap_or_else(|| "Upstream binary not found on PATH".into()),
            });
        } else {
            checks.push(ProbeCheckDetail {
                name: "detect_installation".into(),
                status: "pass".into(),
                detail: format!(
                    "Detected {:?} ({})",
                    install.active_executable_alias, install.runtime_name
                ),
            });
        }

        // 2. Version detection
        let ver = api
            .call_detect_version(&mut store)
            .map_err(|e| anyhow!("detect-version trap: {e}"))?;
        if install.cli_installed && (!ver.detected || ver.normalized_version.is_none()) {
            drift_detected = true;
            checks.push(ProbeCheckDetail {
                name: "detect_version".into(),
                status: "drift".into(),
                detail: format!(
                    "Version detection failed on installed binary: raw={:?} detail={:?}",
                    ver.raw_output, ver.detail
                ),
            });
        } else {
            checks.push(ProbeCheckDetail {
                name: "detect_version".into(),
                status: if ver.detected { "pass" } else { "skipped" }.into(),
                detail: format!(
                    "version={:?} raw={:?}",
                    ver.normalized_version, ver.raw_output
                ),
            });
        }

        // 3. Compatibility & CLI flag probing
        let compat = api
            .call_probe_compatibility(
                &mut store,
                &wit::CompatibilityProbeContext {
                    detected_version: ver.normalized_version.clone(),
                    cli_installed: install.cli_installed,
                    gui_installed: install.gui_installed,
                },
            )
            .map_err(|e| anyhow!("probe-compatibility trap: {e}"))?;
        let compat_str = format!("{:?}", compat.state);
        if install.cli_installed
            && (matches!(compat.state, wit::CompatibilityState::Incompatible)
                || !compat.autonomous_execution_compatible)
        {
            drift_detected = true;
            checks.push(ProbeCheckDetail {
                name: "probe_compatibility".into(),
                status: "drift".into(),
                detail: format!(
                    "state={compat_str} autonomous={} diagnostics={:?}",
                    compat.autonomous_execution_compatible, compat.diagnostics
                ),
            });
        } else {
            checks.push(ProbeCheckDetail {
                name: "probe_compatibility".into(),
                status: if install.cli_installed {
                    "pass"
                } else {
                    "skipped"
                }
                .into(),
                detail: format!(
                    "state={compat_str} protocol={:?}",
                    compat.protocol_negotiated
                ),
            });
        }

        // 4. Auth discovery (never fabricates Authenticated in isolated unauthenticated env!)
        let auth = api
            .call_discover_authentication(&mut store)
            .map_err(|e| anyhow!("discover-authentication trap: {e}"))?;
        let auth_str = format!("{:?}", auth.status);
        if install.cli_installed
            && !opts.allow_authenticated_live_probe
            && matches!(auth.status, wit::AuthenticationStatus::Authenticated)
        {
            drift_detected = true;
            checks.push(ProbeCheckDetail {
                name: "discover_authentication".into(),
                status: "drift".into(),
                detail: "Adapter falsely reported Authenticated inside empty isolated HOME".into(),
            });
        } else {
            checks.push(ProbeCheckDetail {
                name: "discover_authentication".into(),
                status: "pass".into(),
                detail: format!("status={auth_str} method={:?}", auth.method),
            });
        }

        // 5. Model discovery
        let models = api
            .call_discover_models(
                &mut store,
                wit::ModelDiscoveryContext {
                    auth_status: auth.status,
                    auth_method: auth.method,
                    cli_installed: install.cli_installed,
                    gui_installed: install.gui_installed,
                },
            )
            .map_err(|e| anyhow!("discover-models trap: {e}"))?;
        let model_status_str = format!("{:?}", models.status);
        if install.cli_installed
            && opts.allow_authenticated_live_probe
            && matches!(auth.status, wit::AuthenticationStatus::Authenticated)
            && models.models.is_empty()
        {
            drift_detected = true;
            checks.push(ProbeCheckDetail {
                name: "discover_models".into(),
                status: "drift".into(),
                detail: format!(
                    "Authenticated model discovery returned 0 models (status={model_status_str}, reason={:?})",
                    models.failure_reason
                ),
            });
        } else {
            checks.push(ProbeCheckDetail {
                name: "discover_models".into(),
                status: "pass".into(),
                detail: format!(
                    "status={model_status_str} count={} source={:?}",
                    models.models.len(),
                    models.source
                ),
            });
        }

        // 6. Capabilities, cancellation & terminal profile
        let _caps = api
            .call_discover_capabilities(&mut store)
            .map_err(|e| anyhow!("discover-capabilities trap: {e}"))?;
        let _cancel = api
            .call_cancellation_capabilities(&mut store)
            .map_err(|e| anyhow!("cancellation-capabilities trap: {e}"))?;
        let profile = term
            .call_describe_terminal_profile(&mut store)
            .map_err(|e| anyhow!("describe-terminal-profile trap: {e}"))?;
        checks.push(ProbeCheckDetail {
            name: "terminal_profile_and_capabilities".into(),
            status: "pass".into(),
            detail: format!(
                "displayName={} binaries={:?}",
                profile.install.display_name, profile.match_binaries
            ),
        });

        // 7. Execution command construction & unauthenticated error-response verification
        if install.cli_installed {
            let plan = api
                .call_prepare_execution(
                    &mut store,
                    &wit::ExecutionRequest {
                        task_id: "p0-2-probe".into(),
                        title: "Upstream Probe".into(),
                        instructions: "Reply with PONG only.".into(),
                        requested_model: None,
                        reasoning_effort: None,
                        workspace_mode: wit::WorkspaceAccessMode::ReadOnly,
                        allow_workspace_write: false,
                        allow_network_access: false,
                        sandbox_cwd: isolated_ws.to_string_lossy().to_string(),
                        timeout_secs: 20,
                        session_id: None,
                        metadata_json: None,
                    },
                )
                .map_err(|e| anyhow!("prepare-execution trap: {e}"))?;
            match plan {
                Ok(exec_plan) => {
                    checks.push(ProbeCheckDetail {
                        name: "prepare_execution".into(),
                        status: "pass".into(),
                        detail: format!(
                            "alias={} args_len={} sandbox={:?}",
                            exec_plan.executable_alias,
                            exec_plan.args.len(),
                            exec_plan.sandbox_mode
                        ),
                    });

                    // Exercise real binary error/response path!
                    // In unauthenticated isolated mode, invoking the prepared command fails fast
                    // with an auth/sign-in error (zero paid inference) and validates that the CLI
                    // still accepts all constructed flags without exit-2 argument-parsing drift!
                    if let Some(exe) =
                        resolve_executable_in_path(&exec_plan.executable_alias, &path_env)
                    {
                        let exec_timeout_ms = if opts.allow_authenticated_live_probe {
                            45_000
                        } else {
                            5_000
                        };
                        if let Ok(run_out) = run_bounded_command(
                            &exe,
                            &exec_plan.args,
                            &isolated_ws,
                            &isolated_home,
                            &path_env,
                            opts.allow_authenticated_live_probe,
                            exec_timeout_ms,
                            256 * 1024,
                        ) {
                            let parsed = api
                                .call_parse_result(
                                    &mut store,
                                    &wit::RawExecutionOutput {
                                        task_id: "p0-2-probe".into(),
                                        exit_code: run_out.exit_code,
                                        stdout: run_out.stdout.clone(),
                                        stderr: run_out.stderr.clone(),
                                        stdout_truncated: run_out.truncated,
                                        stderr_truncated: false,
                                        stdout_total_bytes: run_out.stdout.len() as u64,
                                        stderr_total_bytes: run_out.stderr.len() as u64,
                                        timed_out: run_out.timed_out,
                                        cancelled: false,
                                        duration_ms: run_out.duration_ms,
                                        requested_model: None,
                                        requested_session_id: None,
                                    },
                                )
                                .map_err(|e| anyhow!("parse-result trap: {e}"))?;

                            if !opts.allow_authenticated_live_probe {
                                // Must NOT be exit-2 CLI argument drift and must NOT be false VerifiedSuccess!
                                let is_arg_drift = parsed.error_code.as_deref()
                                    == Some("cli_argument_error")
                                    || run_out.stderr.to_ascii_lowercase().contains("unknown flag")
                                    || run_out
                                        .stderr
                                        .to_ascii_lowercase()
                                        .contains("unexpected argument");
                                if is_arg_drift
                                    || matches!(
                                        parsed.disposition,
                                        wit::ResultDisposition::VerifiedSuccess
                                    )
                                {
                                    drift_detected = true;
                                    checks.push(ProbeCheckDetail {
                                        name: "real_binary_unauthenticated_exec_error_path".into(),
                                        status: "drift".into(),
                                        detail: format!(
                                            "exit={:?} disposition={:?} error_code={:?} stderr={}",
                                            run_out.exit_code,
                                            parsed.disposition,
                                            parsed.error_code,
                                            scrub(&run_out.stderr)
                                        ),
                                    });
                                } else {
                                    checks.push(ProbeCheckDetail {
                                        name: "real_binary_unauthenticated_exec_error_path".into(),
                                        status: "pass".into(),
                                        detail: format!(
                                            "flags accepted; isolated unauth exit={:?} classified as {:?}",
                                            run_out.exit_code, parsed.disposition
                                        ),
                                    });
                                }
                            } else {
                                // Authenticated Tier 4 live execution MUST achieve VerifiedSuccess!
                                let progress = api
                                    .call_parse_progress(
                                        &mut store,
                                        &wit::ProgressChunk {
                                            task_id: "p0-2-probe".into(),
                                            stream_name: "stdout".into(),
                                            data: run_out.stdout.clone(),
                                        },
                                    )
                                    .unwrap_or_default();
                                if !matches!(
                                    parsed.disposition,
                                    wit::ResultDisposition::VerifiedSuccess
                                ) {
                                    drift_detected = true;
                                    checks.push(ProbeCheckDetail {
                                        name: "authenticated_live_execution".into(),
                                        status: "drift".into(),
                                        detail: format!(
                                            "exit={:?} disposition={:?} err={:?}",
                                            run_out.exit_code,
                                            parsed.disposition,
                                            parsed.error_message
                                        ),
                                    });
                                } else {
                                    checks.push(ProbeCheckDetail {
                                        name: "authenticated_live_execution".into(),
                                        status: "pass".into(),
                                        detail: format!(
                                            "VerifiedSuccess session={:?} progress_events={} summary={}",
                                            parsed.session_id,
                                            progress.len(),
                                            scrub(&parsed.summary)
                                        ),
                                    });
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    drift_detected = true;
                    checks.push(ProbeCheckDetail {
                        name: "prepare_execution".into(),
                        status: "drift".into(),
                        detail: format!("{}: {}", e.code, scrub(&e.message)),
                    });
                }
            }
        }

        let outcome = if infra_error {
            ProbeOutcome::InfrastructureError
        } else if drift_detected {
            ProbeOutcome::UpstreamDriftDetected
        } else {
            ProbeOutcome::Compatible
        };

        let diagnostics: Vec<String> = store.data().diagnostics.iter().map(|d| scrub(d)).collect();

        Ok(RealBinaryProbeReport {
            adapter_id: self.manifest.adapter.id.clone(),
            adapter_version: self.manifest.adapter.version.clone(),
            contract_version: self.manifest.adapter.contract_version.clone(),
            component_sha256: self.component_sha256.clone(),
            operating_system: std::env::consts::OS.to_string(),
            architecture: std::env::consts::ARCH.to_string(),
            timestamp_ms: now_ms(),
            outcome,
            auto_promotion_permitted: false,
            latest_upstream_release: opts.latest_upstream_release.clone(),
            prerelease_upstream: opts.prerelease_upstream.clone(),
            minimum_supported_upstream: self.manifest.adapter.supported_upstream_versions.clone(),
            currently_verified_upstream: self.manifest.adapter.tested_upstream_versions.clone(),
            previously_verified_known_good: self
                .manifest
                .adapter
                .tested_upstream_versions
                .last()
                .cloned(),
            installed_upstream_version: ver.normalized_version.clone(),
            compatibility_state: compat_str,
            autonomous_execution_compatible: compat.autonomous_execution_compatible,
            auth_status: auth_str,
            model_discovery_status: model_status_str,
            discovered_model_count: models.models.len(),
            artifact_integrity_note: opts.artifact_integrity_note.clone(),
            evidence_tiers: EvidenceTierSummary {
                synthetic_tests: "separate_job".into(),
                recorded_fixture_replay: "separate_job".into(),
                real_upstream_binary_probe: format!("{:?}", outcome).to_ascii_lowercase(),
                authenticated_live_probe: if opts.allow_authenticated_live_probe {
                    format!("{:?}", outcome).to_ascii_lowercase()
                } else {
                    "skipped_no_credentials_in_tier3".into()
                },
                cross_machine_end_to_end: "not_applicable_single_host_probe".into(),
            },
            checks,
            diagnostics,
        })
    }
}

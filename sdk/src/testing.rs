use crate::types::{
    ExecutableProbe, HostEnvironment, HostError, HostErrorKind, HttpProbeRequest,
    HttpProbeResponse, LogLevel, ProbeCommandRequest, ProbeCommandResponse,
};
use crate::HostApi;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;

type JsonRpcScriptMap = BTreeMap<(String, Vec<String>), VecDeque<String>>;

/// Scripted in-memory host mock enabling pure-Rust unit and fixture regression tests
/// without touching the host OS, filesystem, environment, or network.
#[derive(Default)]
pub struct MockHost {
    pub env: HostEnvironment,
    pub executables: BTreeMap<String, ExecutableProbe>,
    pub app_bundles: BTreeSet<String>,
    pub probe_responses: Mutex<BTreeMap<(String, Vec<String>), ProbeCommandResponse>>,
    pub jsonrpc_scripts: Mutex<JsonRpcScriptMap>,
    pub jsonrpc_sessions: Mutex<BTreeMap<u64, VecDeque<String>>>,
    pub jsonrpc_sent: Mutex<Vec<(u64, String)>>,
    pub next_session_id: Mutex<u64>,
    pub configs: BTreeMap<String, String>,
    pub existing_files: BTreeSet<String>,
    pub env_present: BTreeSet<String>,
    pub http_responses: BTreeMap<String, HttpProbeResponse>,
    pub diagnostics: Mutex<Vec<(LogLevel, String, String)>>,
}

impl MockHost {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_executable(mut self, alias: impl Into<String>, found: bool) -> Self {
        let alias = alias.into();
        self.executables.insert(
            alias.clone(),
            ExecutableProbe {
                alias,
                found,
                platform_kind: if found {
                    "binary".to_string()
                } else {
                    "missing".to_string()
                },
            },
        );
        self
    }

    pub fn with_app_bundle(mut self, app_id: impl Into<String>) -> Self {
        self.app_bundles.insert(app_id.into());
        self
    }

    pub fn with_probe(
        self,
        alias: impl Into<String>,
        args: &[&str],
        resp: ProbeCommandResponse,
    ) -> Self {
        let key = (
            alias.into(),
            args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
        );
        self.probe_responses.lock().unwrap().insert(key, resp);
        self
    }

    pub fn with_jsonrpc_script(
        self,
        alias: impl Into<String>,
        args: &[&str],
        lines: Vec<String>,
    ) -> Self {
        let key = (
            alias.into(),
            args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
        );
        self.jsonrpc_scripts
            .lock()
            .unwrap()
            .insert(key, VecDeque::from(lines));
        self
    }

    pub fn with_config(
        mut self,
        config_id: impl Into<String>,
        contents: impl Into<String>,
    ) -> Self {
        self.configs.insert(config_id.into(), contents.into());
        self
    }

    pub fn with_existing_file(mut self, path_id: impl Into<String>) -> Self {
        self.existing_files.insert(path_id.into());
        self
    }

    pub fn with_env_present(mut self, var_name: impl Into<String>) -> Self {
        self.env_present.insert(var_name.into());
        self
    }

    pub fn with_http_get(mut self, url: impl Into<String>, resp: HttpProbeResponse) -> Self {
        self.http_responses.insert(url.into(), resp);
        self
    }
}

impl HostApi for MockHost {
    fn host_info(&self) -> HostEnvironment {
        self.env.clone()
    }

    fn which_declared_executable(&self, alias: &str) -> Result<ExecutableProbe, HostError> {
        Ok(self
            .executables
            .get(alias)
            .cloned()
            .unwrap_or_else(|| ExecutableProbe {
                alias: alias.to_string(),
                found: false,
                platform_kind: "missing".to_string(),
            }))
    }

    fn check_declared_app_bundle(&self, app_id: &str) -> Result<bool, HostError> {
        Ok(self.app_bundles.contains(app_id))
    }

    fn run_declared_probe(
        &self,
        req: &ProbeCommandRequest,
    ) -> Result<ProbeCommandResponse, HostError> {
        let key = (req.executable_alias.clone(), req.args.clone());
        self.probe_responses
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .ok_or_else(|| HostError {
                kind: HostErrorKind::NotFound,
                code: "mock_probe_missing".to_string(),
                message: format!("No mock probe response for {:?}", key),
            })
    }

    fn jsonrpc_session_open(
        &self,
        executable_alias: &str,
        args: &[String],
        _timeout_ms: u32,
    ) -> Result<u64, HostError> {
        let key = (executable_alias.to_string(), args.to_vec());
        let script = self
            .jsonrpc_scripts
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .ok_or_else(|| HostError {
                kind: HostErrorKind::NotFound,
                code: "mock_jsonrpc_missing".to_string(),
                message: format!("No mock JSON-RPC script for {:?}", key),
            })?;
        let mut next = self.next_session_id.lock().unwrap();
        *next += 1;
        let id = *next;
        self.jsonrpc_sessions.lock().unwrap().insert(id, script);
        Ok(id)
    }

    fn jsonrpc_session_send(&self, session_id: u64, message_json: &str) -> Result<(), HostError> {
        if !self
            .jsonrpc_sessions
            .lock()
            .unwrap()
            .contains_key(&session_id)
        {
            return Err(HostError {
                kind: HostErrorKind::InvalidRequest,
                code: "unknown_session".to_string(),
                message: format!("Unknown JSON-RPC session {session_id}"),
            });
        }
        self.jsonrpc_sent
            .lock()
            .unwrap()
            .push((session_id, message_json.to_string()));
        Ok(())
    }

    fn jsonrpc_session_recv(
        &self,
        session_id: u64,
        _timeout_ms: u32,
    ) -> Result<Option<String>, HostError> {
        let mut sessions = self.jsonrpc_sessions.lock().unwrap();
        let queue = sessions.get_mut(&session_id).ok_or_else(|| HostError {
            kind: HostErrorKind::InvalidRequest,
            code: "unknown_session".to_string(),
            message: format!("Unknown JSON-RPC session {session_id}"),
        })?;
        Ok(queue.pop_front())
    }

    fn jsonrpc_session_close(&self, session_id: u64) {
        self.jsonrpc_sessions.lock().unwrap().remove(&session_id);
    }

    fn read_declared_config(&self, config_id: &str) -> Result<Option<String>, HostError> {
        Ok(self.configs.get(config_id).cloned())
    }

    fn check_declared_file_exists(&self, path_id: &str) -> Result<bool, HostError> {
        Ok(self.existing_files.contains(path_id))
    }

    fn check_declared_env_present(&self, var_name: &str) -> Result<bool, HostError> {
        Ok(self.env_present.contains(var_name))
    }

    fn http_get_declared_endpoint(
        &self,
        req: &HttpProbeRequest,
    ) -> Result<HttpProbeResponse, HostError> {
        self.http_responses
            .get(&req.url)
            .cloned()
            .ok_or_else(|| HostError {
                kind: HostErrorKind::IoError,
                code: "mock_http_missing".to_string(),
                message: format!("No mock HTTP response for {}", req.url),
            })
    }

    fn emit_diagnostic(&self, level: LogLevel, code: &str, message: &str) {
        self.diagnostics
            .lock()
            .unwrap()
            .push((level, code.to_string(), message.to_string()));
    }
}

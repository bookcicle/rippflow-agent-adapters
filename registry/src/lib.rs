//! Manifest schema, trust/namespace validation, Ed25519 signing & verification,
//! and signed registry index metadata for portable Rippflow Agent Adapters.

use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const REGISTRY_SCHEMA_VERSION: u32 = 1;
pub const TRUST_ROOT_SCHEMA_VERSION: u32 = 1;
pub const SUPPORTED_CONTRACT_VERSION: &str = "1.1.0";
pub const SUPPORTED_CONTRACT_VERSIONS: &[&str] = &["1.0.0", "1.1.0"];

const MANIFEST_DOMAIN_PREFIX: &[u8] = b"rippflow-agent-adapter-manifest-v1\0";
const REGISTRY_DOMAIN_PREFIX: &[u8] = b"rippflow-agent-adapter-registry-v1\0";
const TRUST_ROOT_DOMAIN_PREFIX: &[u8] = b"rippflow-agent-adapter-trust-root-v1\0";

/// Official namespace prefixes reserved exclusively for verified Rippflow-published adapters.
pub const OFFICIAL_NAMESPACE_PREFIXES: &[&str] = &["official.", "rippflow."];

/// Protected agent IDs reserved exclusively for the officially maintained adapter set (`agy`, `codex`).
pub const PROTECTED_OFFICIAL_AGENT_IDS: &[&str] = &["agy", "antigravity", "codex", "codex-cli"];

/// Protected executable names that third-party/community/local adapters cannot claim.
pub const PROTECTED_OFFICIAL_EXECUTABLES: &[&str] = &["agy", "antigravity", "codex"];

/// System shells and privileged binaries that NO adapter (official or community) may declare as an agent executable.
pub const FORBIDDEN_SHELL_AND_SYSTEM_BINARIES: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "sudo",
    "su",
    "doas",
    "env",
    "ssh",
    "scp",
    "sftp",
    "curl",
    "wget",
    "nc",
    "ncat",
    "rippflow",
    "rippflow-app",
    "rippflow_app",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum PublisherTier {
    Official,
    Community,
    Local,
}

impl PublisherTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Official => "official",
            Self::Community => "community",
            Self::Local => "local",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdapterManifest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub adapter: AdapterIdentitySection,
    pub publisher: PublisherSection,
    #[serde(default)]
    pub executables: ExecutablesSection,
    #[serde(default)]
    pub capabilities: CapabilitiesSection,
    pub artifact: ArtifactSection,
    #[serde(default)]
    pub provenance: ProvenanceSection,
}

fn default_schema_version() -> u32 {
    MANIFEST_SCHEMA_VERSION
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdapterIdentitySection {
    /// Stable namespaced adapter identifier, e.g. `official.agy`, `official.codex`, `community.acme-agent`.
    pub id: String,
    /// Primary logical agent ID exposed to users/schedulers, e.g. `antigravity`, `codex`.
    pub agent_id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub display_name: String,
    pub description: String,
    pub version: String,
    pub contract_version: String,
    pub compatible_host_versions: String,
    pub supported_upstream_versions: String,
    #[serde(default)]
    pub tested_upstream_versions: Vec<String>,
    #[serde(default)]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub execution_modes: Vec<String>,
    #[serde(default = "default_update_channel")]
    pub update_channel: String,
}

fn default_update_channel() -> String {
    "stable".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublisherSection {
    pub id: String,
    pub name: String,
    pub tier: PublisherTier,
    #[serde(default)]
    pub homepage: Option<String>,
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutablesSection {
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub app_bundles: Vec<String>,
}

impl ExecutablesSection {
    pub fn all_executable_aliases(&self) -> BTreeSet<String> {
        self.names
            .iter()
            .chain(self.aliases.iter())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilitiesSection {
    /// Explicit allowlisted read-only subprocess probes: `[executable_alias, arg1, ...]`.
    #[serde(default)]
    pub probe_commands: Vec<Vec<String>>,
    /// Explicit allowlisted read-only stdio JSON-RPC probes: `[executable_alias, arg1, ...]`.
    #[serde(default)]
    pub jsonrpc_probes: Vec<Vec<String>>,
    /// Non-secret config files permitted for `read-declared-config` (e.g. `~/.codex/config.toml`).
    #[serde(default)]
    pub config_files: Vec<String>,
    /// Indicator paths permitted for existence-only `check-declared-file-exists` (never read).
    #[serde(default)]
    pub indicator_files: Vec<String>,
    /// Env var names permitted for boolean presence check & host-injected HTTP auth headers.
    #[serde(default)]
    pub env_presence: Vec<String>,
    /// HTTPS hostnames permitted for read-only `http-get-declared-endpoint`.
    #[serde(default)]
    pub http_hosts: Vec<String>,
    /// Optional memory cap in MiB (host clamps 4..128 MiB).
    #[serde(default)]
    pub max_memory_mib: Option<u32>,
    /// Optional Wasmtime fuel cap per call.
    #[serde(default)]
    pub max_fuel: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactSection {
    pub component: String,
    pub sha256: String,
    #[serde(default)]
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProvenanceSection {
    #[serde(default)]
    pub signature_algorithm: Option<String>,
    #[serde(default)]
    pub signature_base64: Option<String>,
    #[serde(default)]
    pub pqc_signature_base64: Option<String>,
    #[serde(default)]
    pub source_commit: Option<String>,
    #[serde(default)]
    pub build_workflow: Option<String>,
    #[serde(default)]
    pub attestation_url: Option<String>,
}

/// Canonical unsigned signing view of an `AdapterManifest` (excludes signature fields).
#[derive(Serialize)]
struct CanonicalManifestSignable<'a> {
    schema_version: u32,
    adapter: &'a AdapterIdentitySection,
    publisher: &'a PublisherSection,
    executables: &'a ExecutablesSection,
    capabilities: &'a CapabilitiesSection,
    artifact: &'a ArtifactSection,
    source_commit: Option<&'a str>,
    build_workflow: Option<&'a str>,
    attestation_url: Option<&'a str>,
}

/// Computes lowercase hex SHA-256 digest of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Computes canonical domain-separated bytes for signing/verifying an `AdapterManifest`.
pub fn canonical_manifest_preimage(manifest: &AdapterManifest) -> Result<Vec<u8>> {
    let signable = CanonicalManifestSignable {
        schema_version: manifest.schema_version,
        adapter: &manifest.adapter,
        publisher: &manifest.publisher,
        executables: &manifest.executables,
        capabilities: &manifest.capabilities,
        artifact: &manifest.artifact,
        source_commit: manifest.provenance.source_commit.as_deref(),
        build_workflow: manifest.provenance.build_workflow.as_deref(),
        attestation_url: manifest.provenance.attestation_url.as_deref(),
    };
    let json = serde_json::to_vec(&signable).context("serialize canonical manifest")?;
    let mut out = Vec::with_capacity(MANIFEST_DOMAIN_PREFIX.len() + json.len());
    out.extend_from_slice(MANIFEST_DOMAIN_PREFIX);
    out.extend_from_slice(&json);
    Ok(out)
}

/// Generates a fresh Ed25519 PKCS#8 keypair and returns `(pkcs8_b64, pubkey_b64)`.
pub fn generate_ed25519_keypair() -> Result<(String, String)> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!("Ed25519 key generation failed"))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow!("Generated PKCS#8 invalid"))?;
    let priv_b64 = base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref());
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(kp.public_key().as_ref());
    Ok((priv_b64, pub_b64))
}

/// Signs an `AdapterManifest` with an Ed25519 PKCS#8 keypair (base64) and populates provenance fields.
pub fn sign_manifest(manifest: &mut AdapterManifest, pkcs8_b64: &str, key_id: &str) -> Result<()> {
    let pkcs8 = base64::engine::general_purpose::STANDARD
        .decode(pkcs8_b64.trim())
        .context("decode Ed25519 PKCS#8 base64")?;
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
        .map_err(|_| anyhow!("Invalid Ed25519 PKCS#8 private key"))?;
    manifest.publisher.key_id = Some(key_id.to_string());
    let preimage = canonical_manifest_preimage(manifest)?;
    let sig = kp.sign(&preimage);
    manifest.provenance.signature_algorithm = Some("ed25519".to_string());
    manifest.provenance.signature_base64 =
        Some(base64::engine::general_purpose::STANDARD.encode(sig.as_ref()));
    Ok(())
}

/// Verifies an `AdapterManifest`'s Ed25519 signature against a base64 raw 32-byte Ed25519 public key.
pub fn verify_manifest_signature(manifest: &AdapterManifest, public_key_b64: &str) -> Result<()> {
    let alg = manifest
        .provenance
        .signature_algorithm
        .as_deref()
        .unwrap_or("");
    ensure!(
        alg.eq_ignore_ascii_case("ed25519"),
        "Unsupported or missing manifest signature_algorithm '{alg}'; expected 'ed25519'"
    );
    let sig_b64 = manifest
        .provenance
        .signature_base64
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("Manifest is missing provenance.signature_base64"))?;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .context("decode manifest signature_base64")?;
    let pk_bytes = base64::engine::general_purpose::STANDARD
        .decode(public_key_b64.trim())
        .context("decode verifying public key base64")?;
    ensure!(
        pk_bytes.len() == 32 && pk_bytes.iter().any(|&b| b != 0),
        "Invalid Ed25519 public key"
    );
    let preimage = canonical_manifest_preimage(manifest)?;
    let verifier = UnparsedPublicKey::new(&ED25519, &pk_bytes);
    verifier
        .verify(&preimage, &sig_bytes)
        .map_err(|_| anyhow!("Manifest Ed25519 signature verification failed"))
}

/// Validates manifest syntax, namespace protection, executable restrictions, capability safety,
/// and semantic version declarations.
pub fn validate_manifest(manifest: &AdapterManifest) -> Result<()> {
    ensure!(
        manifest.schema_version == MANIFEST_SCHEMA_VERSION,
        "Unsupported manifest schema_version {} (expected {MANIFEST_SCHEMA_VERSION})",
        manifest.schema_version
    );

    let id = manifest.adapter.id.trim();
    ensure!(
        !id.is_empty()
            && id.contains('.')
            && id.len() <= 96
            && id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_')),
        "Adapter id '{id}' must be lowercase namespaced '<namespace>.<name>' (alphanumeric, '.', '-', '_')"
    );

    let agent_id = manifest.adapter.agent_id.trim().to_ascii_lowercase();
    ensure!(
        !agent_id.is_empty()
            && agent_id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_')),
        "Invalid adapter.agent_id '{agent_id}'"
    );

    Version::parse(manifest.adapter.version.trim())
        .with_context(|| format!("Invalid adapter.version '{}'", manifest.adapter.version))?;
    Version::parse(manifest.adapter.contract_version.trim()).with_context(|| {
        format!(
            "Invalid adapter.contract_version '{}'",
            manifest.adapter.contract_version
        )
    })?;
    VersionReq::parse(manifest.adapter.compatible_host_versions.trim()).with_context(|| {
        format!(
            "Invalid adapter.compatible_host_versions '{}'",
            manifest.adapter.compatible_host_versions
        )
    })?;
    VersionReq::parse(manifest.adapter.supported_upstream_versions.trim()).with_context(|| {
        format!(
            "Invalid adapter.supported_upstream_versions '{}'",
            manifest.adapter.supported_upstream_versions
        )
    })?;

    ensure!(
        !manifest.adapter.display_name.trim().is_empty(),
        "adapter.display_name must not be empty"
    );
    ensure!(
        !manifest.publisher.id.trim().is_empty() && !manifest.publisher.name.trim().is_empty(),
        "publisher.id and publisher.name must not be empty"
    );

    // Namespace and impersonation protection (Section 5).
    let claims_official_ns = OFFICIAL_NAMESPACE_PREFIXES
        .iter()
        .any(|p| id.starts_with(p));
    if claims_official_ns {
        ensure!(
            manifest.publisher.tier == PublisherTier::Official,
            "Adapter '{id}' uses protected official namespace but publisher.tier is '{:?}'",
            manifest.publisher.tier
        );
    } else if manifest.publisher.tier == PublisherTier::Official {
        bail!(
            "Official adapter '{id}' must use an official namespace prefix ({:?})",
            OFFICIAL_NAMESPACE_PREFIXES
        );
    }

    if manifest.publisher.tier != PublisherTier::Official {
        ensure!(
            !PROTECTED_OFFICIAL_AGENT_IDS.contains(&agent_id.as_str()),
            "Non-official adapter '{id}' cannot impersonate protected official agent_id '{agent_id}'"
        );
        for alias in &manifest.adapter.aliases {
            let norm = alias.trim().to_ascii_lowercase();
            ensure!(
                !PROTECTED_OFFICIAL_AGENT_IDS.contains(&norm.as_str()),
                "Non-official adapter '{id}' cannot claim protected official agent alias '{norm}'"
            );
        }
    }

    // Validate executable names, aliases, and app_bundles (prevent path traversal in app bundle probing).
    for bundle_id in &manifest.executables.app_bundles {
        let trimmed = bundle_id.trim();
        ensure!(
            !trimmed.is_empty()
                && !trimmed.starts_with('.')
                && !trimmed.contains('/')
                && !trimmed.contains('\\')
                && !trimmed.contains("..")
                && !trimmed.contains('\0')
                && trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' ')),
            "executables.app_bundles entry '{bundle_id}' contains disallowed path or control characters"
        );
    }

    // Validate executable names & aliases.
    let declared_execs = manifest.executables.all_executable_aliases();
    for exec in &declared_execs {
        ensure!(
            !exec.contains('/') && !exec.contains('\\') && !exec.contains(".."),
            "Executable alias '{exec}' must be a bare executable name without path separators"
        );
        ensure!(
            !FORBIDDEN_SHELL_AND_SYSTEM_BINARIES.contains(&exec.as_str()),
            "Executable alias '{exec}' is forbidden (shell/system binary)"
        );
        if manifest.publisher.tier != PublisherTier::Official {
            ensure!(
                !PROTECTED_OFFICIAL_EXECUTABLES.contains(&exec.as_str()),
                "Non-official adapter '{id}' cannot claim protected official executable '{exec}'"
            );
        }
    }

    // Validate probe command allowlists.
    for cmd in &manifest.capabilities.probe_commands {
        validate_probe_command_spec(cmd, &declared_execs, "probe_commands")?;
    }
    for cmd in &manifest.capabilities.jsonrpc_probes {
        validate_probe_command_spec(cmd, &declared_execs, "jsonrpc_probes")?;
    }

    // Validate config_files (non-secret files only!) and indicator_files (existence-only).
    for cfg in &manifest.capabilities.config_files {
        validate_declared_config_path(cfg)?;
    }
    for ind in &manifest.capabilities.indicator_files {
        validate_declared_indicator_path(ind)?;
    }

    // Validate env_presence names.
    for env_name in &manifest.capabilities.env_presence {
        let trimmed = env_name.trim();
        ensure!(
            !trimmed.is_empty()
                && trimmed
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                && !trimmed.starts_with("RIPPFLOW_")
                && !trimmed.starts_with("LD_")
                && !trimmed.starts_with("DYLD_")
                && !trimmed.starts_with("AWS_SECRET"),
            "Forbidden or malformed capabilities.env_presence entry '{trimmed}'"
        );
    }

    // Validate http_hosts (forbid loopback, private RFC1918, CGNAT, link-local, IPv6 ULA,
    // IPv4-mapped IPv6, and metadata hosts without false-blocking public domains like fc.example.com).
    for host in &manifest.capabilities.http_hosts {
        validate_declared_http_host(host)?;
    }

    // Validate artifact metadata.
    let comp = manifest.artifact.component.trim();
    ensure!(
        !comp.is_empty()
            && !comp.starts_with('/')
            && !comp.contains("..")
            && comp.ends_with(".wasm"),
        "artifact.component '{comp}' must be a relative .wasm path without '..'"
    );
    let digest = manifest.artifact.sha256.trim();
    ensure!(
        digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit()),
        "artifact.sha256 must be a 64-character lowercase hex SHA-256 digest"
    );

    Ok(())
}

/// Returns true when an IP address belongs to a non-public, loopback, private RFC1918,
/// CGNAT (100.64.0.0/10), link-local/metadata, IPv6 ULA (`fc00::/7`), or IPv4-mapped
/// non-public IPv6 range that must never be reachable via adapter `http_hosts`.
pub fn is_forbidden_ssrf_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || oct[0] == 0
                || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64)
        }
        std::net::IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00
                || (segs[0] & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_forbidden_ssrf_ip(std::net::IpAddr::V4(v4)))
        }
    }
}

/// Validates a single declared `capabilities.http_hosts` entry without truncating IPv6
/// literals or false-blocking legitimate public domains starting with `fc`/`fd`.
pub fn validate_declared_http_host(host: &str) -> Result<()> {
    let h = host.trim().to_ascii_lowercase();
    ensure!(
        !h.is_empty()
            && !h.contains('/')
            && !h.contains('\\')
            && !h.contains('@')
            && !h.chars().any(|c| c.is_whitespace() || c.is_control()),
        "Invalid or forbidden capabilities.http_hosts entry '{host}'"
    );

    if let Some(after_open) = h.strip_prefix('[') {
        let Some((inner, rest)) = after_open.split_once(']') else {
            bail!("Malformed bracketed IPv6 capabilities.http_hosts entry '{host}'");
        };
        if !rest.is_empty() {
            let port_str = rest.strip_prefix(':').ok_or_else(|| {
                anyhow!("Malformed port in capabilities.http_hosts entry '{host}'")
            })?;
            port_str
                .parse::<u16>()
                .map_err(|_| anyhow!("Invalid port in capabilities.http_hosts entry '{host}'"))?;
        }
        let v6: std::net::Ipv6Addr = inner.parse().map_err(|_| {
            anyhow!("Invalid IPv6 literal in capabilities.http_hosts entry '{host}'")
        })?;
        ensure!(
            !is_forbidden_ssrf_ip(std::net::IpAddr::V6(v6)),
            "Forbidden non-public IPv6 capabilities.http_hosts entry '{host}'"
        );
        return Ok(());
    }

    if h.matches(':').count() > 1 {
        let v6: std::net::Ipv6Addr = h.parse().map_err(|_| {
            anyhow!("Invalid IPv6 literal in capabilities.http_hosts entry '{host}'")
        })?;
        ensure!(
            !is_forbidden_ssrf_ip(std::net::IpAddr::V6(v6)),
            "Forbidden non-public IPv6 capabilities.http_hosts entry '{host}'"
        );
        return Ok(());
    }

    let host_only = if let Some((name, port_str)) = h.split_once(':') {
        port_str
            .parse::<u16>()
            .map_err(|_| anyhow!("Invalid port in capabilities.http_hosts entry '{host}'"))?;
        name
    } else {
        h.as_str()
    };
    ensure!(
        !host_only.is_empty() && !host_only.contains('[') && !host_only.contains(']'),
        "Invalid capabilities.http_hosts entry '{host}'"
    );

    if let Ok(ip) = host_only.parse::<std::net::IpAddr>() {
        ensure!(
            !is_forbidden_ssrf_ip(ip),
            "Forbidden non-public IP capabilities.http_hosts entry '{host}'"
        );
        return Ok(());
    }

    let forbidden_domain = host_only == "localhost"
        || host_only.ends_with(".localhost")
        || host_only.ends_with(".local")
        || host_only.ends_with(".internal")
        || host_only.ends_with(".lan")
        || host_only.ends_with(".home.arpa");
    ensure!(
        !forbidden_domain,
        "Forbidden local/internal capabilities.http_hosts entry '{host}'"
    );
    Ok(())
}

fn validate_probe_command_spec(
    cmd: &[String],
    declared_execs: &BTreeSet<String>,
    field: &str,
) -> Result<()> {
    ensure!(
        !cmd.is_empty(),
        "capabilities.{field} entry cannot be empty"
    );
    let alias = cmd[0].trim().to_ascii_lowercase();
    ensure!(
        declared_execs.contains(&alias),
        "capabilities.{field} references undeclared executable alias '{alias}'"
    );
    for arg in &cmd[1..] {
        ensure!(
            !arg.contains('\0')
                && !arg.contains('\n')
                && !arg.contains('\r')
                && !arg.contains("&&")
                && !arg.contains("||")
                && !arg.contains(';')
                && !arg.contains('|')
                && !arg.contains('`')
                && !arg.contains("$("),
            "capabilities.{field} argument '{arg}' contains forbidden shell metacharacters"
        );
    }
    Ok(())
}

/// Validates a non-secret config file path declared in `capabilities.config_files`.
pub fn validate_declared_config_path(raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    ensure!(
        trimmed.starts_with("~/")
            && !trimmed.contains('\\')
            && !trimmed.contains("..")
            && !trimmed.contains('\0'),
        "capabilities.config_files entry '{trimmed}' must start with '~/' and contain no '\\' or '..'"
    );
    let lower = trimmed.to_ascii_lowercase();
    let filename = lower.rsplit('/').next().unwrap_or("");
    let forbidden_parts = [
        "auth.json",
        "credentials",
        "secret",
        "token",
        "apikey",
        "api_key",
        "private",
        "id_rsa",
        "id_ed25519",
        ".ssh/",
        ".aws/",
        ".gnupg/",
        ".kube/",
        ".docker/config.json",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".pgpass",
        "_history",
        ".env",
    ];
    for bad in forbidden_parts {
        ensure!(
            !lower.contains(bad) && !filename.contains(bad),
            "capabilities.config_files entry '{trimmed}' is denied: credential/secret files cannot be read by adapters"
        );
    }
    Ok(())
}

/// Validates an existence-only indicator path declared in `capabilities.indicator_files`.
pub fn validate_declared_indicator_path(raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    ensure!(
        trimmed.starts_with("~/")
            && !trimmed.contains('\\')
            && !trimmed.contains("..")
            && !trimmed.contains('\0'),
        "capabilities.indicator_files entry '{trimmed}' must start with '~/' and contain no '\\' or '..'"
    );
    let lower = trimmed.to_ascii_lowercase();
    for bad in [".ssh/", ".aws/", ".gnupg/", ".netrc", ".pgpass", "keychain"] {
        ensure!(
            !lower.contains(bad),
            "capabilities.indicator_files entry '{trimmed}' targets forbidden sensitive directory"
        );
    }
    Ok(())
}

/// Signed registry index containing immutable versioned adapter releases and revocations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RegistryIndex {
    pub schema_version: u32,
    #[serde(default = "default_update_channel")]
    pub channel: String,
    pub sequence: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub key_id: String,
    pub adapters: Vec<RegistryAdapterRelease>,
    #[serde(default)]
    pub revoked_releases: Vec<RevokedAdapterRelease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_base64: Option<String>,
}

/// Revoked adapter release entry distributed in signed registry metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RevokedAdapterRelease {
    pub adapter_id: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    pub reason: String,
    pub revoked_at_ms: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KeyLifecycleStatus {
    Active,
    Retired,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrustedKeyRecord {
    pub key_id: String,
    pub algorithm: String,
    pub publisher_tier: PublisherTier,
    pub public_key_base64: String,
    pub status: KeyLifecycleStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RootSignatureEntry {
    pub key_id: String,
    pub algorithm: String,
    pub signature_base64: String,
}

/// Signed trust-root bundle supporting multi-key rotation, retirement, and revocation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrustRootBundle {
    pub schema_version: u32,
    #[serde(default = "default_root_version")]
    pub root_version: u64,
    #[serde(default)]
    pub issued_at_ms: u64,
    #[serde(default)]
    pub expires_at_ms: u64,
    pub keys: Vec<TrustedKeyRecord>,
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
    #[serde(default)]
    pub root_signatures: Vec<RootSignatureEntry>,
}

fn default_root_version() -> u64 {
    1
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalTrustRootSignable<'a> {
    schema_version: u32,
    root_version: u64,
    issued_at_ms: u64,
    expires_at_ms: u64,
    keys: &'a [TrustedKeyRecord],
    revoked_key_ids: &'a [String],
}

pub fn canonical_trust_root_preimage(bundle: &TrustRootBundle) -> Result<Vec<u8>> {
    let signable = CanonicalTrustRootSignable {
        schema_version: bundle.schema_version,
        root_version: bundle.root_version,
        issued_at_ms: bundle.issued_at_ms,
        expires_at_ms: bundle.expires_at_ms,
        keys: &bundle.keys,
        revoked_key_ids: &bundle.revoked_key_ids,
    };
    let json = serde_json::to_vec(&signable).context("serialize canonical trust root")?;
    let mut out = Vec::with_capacity(TRUST_ROOT_DOMAIN_PREFIX.len() + json.len());
    out.extend_from_slice(TRUST_ROOT_DOMAIN_PREFIX);
    out.extend_from_slice(&json);
    Ok(out)
}

pub fn sign_trust_root(bundle: &mut TrustRootBundle, pkcs8_b64: &str, key_id: &str) -> Result<()> {
    let pkcs8 = base64::engine::general_purpose::STANDARD
        .decode(pkcs8_b64.trim())
        .context("decode Ed25519 PKCS#8 base64")?;
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
        .map_err(|_| anyhow!("Invalid Ed25519 PKCS#8 private key"))?;
    let preimage = canonical_trust_root_preimage(bundle)?;
    let sig = kp.sign(&preimage);
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.as_ref());
    bundle.root_signatures.retain(|s| s.key_id != key_id);
    bundle.root_signatures.push(RootSignatureEntry {
        key_id: key_id.to_string(),
        algorithm: "ed25519".to_string(),
        signature_base64: sig_b64,
    });
    Ok(())
}

impl TrustRootBundle {
    pub fn is_key_revoked(&self, key_id: &str) -> bool {
        if self
            .revoked_key_ids
            .iter()
            .any(|k| k.eq_ignore_ascii_case(key_id))
        {
            return true;
        }
        self.keys.iter().any(|k| {
            k.key_id.eq_ignore_ascii_case(key_id) && k.status == KeyLifecycleStatus::Revoked
        })
    }

    /// Resolves a verifying key by `key_id`, enforcing active/retired/revoked lifecycle rules.
    pub fn resolve_verifying_key(
        &self,
        key_id: &str,
        allow_retired: bool,
        now_ms: Option<u64>,
    ) -> Result<&TrustedKeyRecord> {
        ensure!(
            !self.is_key_revoked(key_id),
            "Signing key '{key_id}' has been REVOKED"
        );
        let rec = self
            .keys
            .iter()
            .find(|k| k.key_id == key_id)
            .ok_or_else(|| anyhow!("Unknown signing key_id '{key_id}'"))?;
        ensure!(
            rec.algorithm.eq_ignore_ascii_case("ed25519"),
            "Unsupported key algorithm '{}' for '{key_id}'",
            rec.algorithm
        );
        match rec.status {
            KeyLifecycleStatus::Active => {}
            KeyLifecycleStatus::Retired => {
                ensure!(
                    allow_retired,
                    "Signing key '{key_id}' is retired and cannot sign fresh metadata"
                );
            }
            KeyLifecycleStatus::Revoked => {
                bail!("Signing key '{key_id}' has been REVOKED");
            }
        }
        if let Some(now) = now_ms {
            if let Some(nb) = rec.not_before_ms {
                ensure!(now >= nb, "Signing key '{key_id}' is not yet valid");
            }
            if let Some(na) = rec.not_after_ms {
                ensure!(now <= na, "Signing key '{key_id}' has expired");
            }
        }
        Ok(rec)
    }

    /// Verifies a signed trust-root update chained from `current_root` (anti-rollback + signature).
    pub fn verify_update_from(&self, current_root: &TrustRootBundle, now_ms: u64) -> Result<()> {
        ensure!(
            self.schema_version == TRUST_ROOT_SCHEMA_VERSION,
            "Unsupported trust root schema_version {}",
            self.schema_version
        );
        ensure!(
            self.root_version >= current_root.root_version,
            "Trust root rollback detected: root_version {} < current {}",
            self.root_version,
            current_root.root_version
        );
        if self.root_version == current_root.root_version {
            let cur_pre = canonical_trust_root_preimage(current_root)?;
            let new_pre = canonical_trust_root_preimage(self)?;
            ensure!(
                cur_pre == new_pre,
                "Trust root with unchanged root_version {} cannot modify keys or policy; increment root_version",
                self.root_version
            );
        }
        if self.expires_at_ms > 0 {
            ensure!(
                self.expires_at_ms > self.issued_at_ms,
                "Trust root has invalid validity window"
            );
            ensure!(
                now_ms <= self.expires_at_ms,
                "Trust root bundle expired at {} (now={})",
                self.expires_at_ms,
                now_ms
            );
        }
        ensure!(
            !self.root_signatures.is_empty(),
            "Trust root update has no root_signatures"
        );
        let preimage = canonical_trust_root_preimage(self)?;
        let mut verified = false;
        for sig in &self.root_signatures {
            if !sig.algorithm.eq_ignore_ascii_case("ed25519") {
                continue;
            }
            let Ok(key_rec) = current_root.resolve_verifying_key(&sig.key_id, false, Some(now_ms))
            else {
                continue;
            };
            if key_rec.publisher_tier != PublisherTier::Official {
                continue;
            }
            let Ok(pk_bytes) =
                base64::engine::general_purpose::STANDARD.decode(key_rec.public_key_base64.trim())
            else {
                continue;
            };
            let Ok(sig_bytes) =
                base64::engine::general_purpose::STANDARD.decode(sig.signature_base64.trim())
            else {
                continue;
            };
            if pk_bytes.len() == 32
                && UnparsedPublicKey::new(&ED25519, &pk_bytes)
                    .verify(&preimage, &sig_bytes)
                    .is_ok()
            {
                verified = true;
                break;
            }
        }
        ensure!(
            verified,
            "Trust root bundle failed Ed25519 verification against all active trusted keys"
        );
        Ok(())
    }
}

/// Verifies an `AdapterManifest` against a `TrustRootBundle`, returning the verified `key_id`.
pub fn verify_manifest_with_trust_root(
    manifest: &AdapterManifest,
    trust_root: &TrustRootBundle,
    allow_retired_key: bool,
    now_ms: Option<u64>,
) -> Result<String> {
    let key_id = manifest
        .publisher
        .key_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("Manifest is missing publisher.key_id"))?;
    let key_rec = trust_root.resolve_verifying_key(key_id, allow_retired_key, now_ms)?;
    if manifest.publisher.tier == PublisherTier::Official {
        ensure!(
            key_rec.publisher_tier == PublisherTier::Official,
            "Official adapter '{}' cannot be signed by non-official key '{}'",
            manifest.adapter.id,
            key_id
        );
    }
    verify_manifest_signature(manifest, &key_rec.public_key_base64)?;
    Ok(key_id.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RegistryAdapterRelease {
    pub adapter_id: String,
    pub agent_id: String,
    pub display_name: String,
    pub description: String,
    pub publisher_id: String,
    pub publisher_tier: PublisherTier,
    pub version: String,
    pub contract_version: String,
    pub compatible_host_versions: String,
    pub supported_upstream_versions: String,
    pub tested_upstream_versions: Vec<String>,
    pub update_channel: String,
    pub artifact_sha256: String,
    pub artifact_size_bytes: u64,
    /// Relative path inside registry bundle or HTTPS URL for `.wasm` artifact.
    pub artifact_uri: String,
    /// Relative path inside registry bundle or HTTPS URL for signed `adapter.toml`.
    pub manifest_uri: String,
    pub manifest_sha256: String,
    #[serde(default)]
    pub yanked: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalRegistrySignable<'a> {
    schema_version: u32,
    channel: &'a str,
    sequence: u64,
    issued_at_ms: u64,
    expires_at_ms: u64,
    key_id: &'a str,
    adapters: &'a [RegistryAdapterRelease],
    revoked_releases: &'a [RevokedAdapterRelease],
}

pub fn canonical_registry_preimage(index: &RegistryIndex) -> Result<Vec<u8>> {
    let signable = CanonicalRegistrySignable {
        schema_version: index.schema_version,
        channel: &index.channel,
        sequence: index.sequence,
        issued_at_ms: index.issued_at_ms,
        expires_at_ms: index.expires_at_ms,
        key_id: &index.key_id,
        adapters: &index.adapters,
        revoked_releases: &index.revoked_releases,
    };
    let json = serde_json::to_vec(&signable).context("serialize canonical registry index")?;
    let mut out = Vec::with_capacity(REGISTRY_DOMAIN_PREFIX.len() + json.len());
    out.extend_from_slice(REGISTRY_DOMAIN_PREFIX);
    out.extend_from_slice(&json);
    Ok(out)
}

pub fn sign_registry_index(index: &mut RegistryIndex, pkcs8_b64: &str) -> Result<()> {
    let pkcs8 = base64::engine::general_purpose::STANDARD
        .decode(pkcs8_b64.trim())
        .context("decode Ed25519 PKCS#8 base64")?;
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
        .map_err(|_| anyhow!("Invalid Ed25519 PKCS#8 private key"))?;
    let preimage = canonical_registry_preimage(index)?;
    let sig = kp.sign(&preimage);
    index.signature_algorithm = Some("ed25519".to_string());
    index.signature_base64 = Some(base64::engine::general_purpose::STANDARD.encode(sig.as_ref()));
    Ok(())
}

/// Verifies registry index signature, channel binding, trust-root key lifecycle, freshness
/// window, and monotonic anti-replay sequence.
pub fn verify_registry_index_with_trust_root(
    index: &RegistryIndex,
    trust_root: &TrustRootBundle,
    expected_channel: Option<&str>,
    now_ms: u64,
    min_sequence: u64,
) -> Result<()> {
    if let Some(ch) = expected_channel {
        ensure!(
            index.channel.eq_ignore_ascii_case(ch),
            "Registry channel mismatch: expected '{ch}', got '{}'",
            index.channel
        );
    }
    let key_rec = trust_root.resolve_verifying_key(&index.key_id, false, Some(now_ms))?;
    ensure!(
        key_rec.publisher_tier == PublisherTier::Official,
        "Registry index key '{}' is not an official trust-root key",
        index.key_id
    );
    verify_registry_index(index, &key_rec.public_key_base64, now_ms, min_sequence)
}

/// Verifies registry index signature, freshness window, and monotonic anti-replay sequence.
pub fn verify_registry_index(
    index: &RegistryIndex,
    public_key_b64: &str,
    now_ms: u64,
    min_sequence: u64,
) -> Result<()> {
    ensure!(
        index.schema_version == REGISTRY_SCHEMA_VERSION,
        "Unsupported registry schema_version {}",
        index.schema_version
    );
    ensure!(
        !index.channel.trim().is_empty(),
        "Registry index channel must not be empty"
    );
    ensure!(
        index.sequence >= min_sequence,
        "Registry metadata replay/rollback detected: sequence {} < last accepted sequence {}",
        index.sequence,
        min_sequence
    );
    ensure!(
        index.expires_at_ms > index.issued_at_ms,
        "Registry metadata has invalid validity window"
    );
    ensure!(
        now_ms <= index.expires_at_ms,
        "Registry metadata expired at {} (now={})",
        index.expires_at_ms,
        now_ms
    );
    let alg = index.signature_algorithm.as_deref().unwrap_or("");
    ensure!(
        alg.eq_ignore_ascii_case("ed25519"),
        "Unsupported registry signature_algorithm '{alg}'"
    );
    let sig_b64 = index
        .signature_base64
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("Registry index missing signature_base64"))?;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .context("decode registry signature")?;
    let pk_bytes = base64::engine::general_purpose::STANDARD
        .decode(public_key_b64.trim())
        .context("decode public key")?;
    ensure!(
        pk_bytes.len() == 32 && pk_bytes.iter().any(|&b| b != 0),
        "Invalid Ed25519 public key"
    );
    let preimage = canonical_registry_preimage(index)?;
    UnparsedPublicKey::new(&ED25519, &pk_bytes)
        .verify(&preimage, &sig_bytes)
        .map_err(|_| anyhow!("Registry index Ed25519 signature verification failed"))
}

pub fn load_manifest_file(path: &Path) -> Result<AdapterManifest> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read manifest {}", path.display()))?;
    toml::from_str(&raw).with_context(|| format!("parse manifest {}", path.display()))
}

pub fn save_manifest_file(path: &Path, manifest: &AdapterManifest) -> Result<()> {
    let raw = toml::to_string_pretty(manifest).context("serialize adapter.toml")?;
    std::fs::write(path, raw).with_context(|| format!("write manifest {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_official_manifest() -> AdapterManifest {
        AdapterManifest {
            schema_version: 1,
            adapter: AdapterIdentitySection {
                id: "official.agy".to_string(),
                agent_id: "antigravity".to_string(),
                aliases: vec!["agy".to_string()],
                display_name: "Google Antigravity CLI".to_string(),
                description: "Official Rippflow adapter for Google Antigravity CLI".to_string(),
                version: "0.1.0".to_string(),
                contract_version: "1.0.0".to_string(),
                compatible_host_versions: ">=0.1.4, <2.0.0".to_string(),
                supported_upstream_versions: ">=1.0.0, <2.0.0".to_string(),
                tested_upstream_versions: vec!["1.6.0".to_string()],
                platforms: vec![
                    "macos-arm64".to_string(),
                    "macos-x86_64".to_string(),
                    "linux-x86_64".to_string(),
                    "linux-arm64".to_string(),
                    "windows-x86_64".to_string(),
                ],
                execution_modes: vec![
                    "autonomous_cli_delegation".to_string(),
                    "handoff_only".to_string(),
                ],
                update_channel: "stable".to_string(),
            },
            publisher: PublisherSection {
                id: "rippflow-official".to_string(),
                name: "Rippflow".to_string(),
                tier: PublisherTier::Official,
                homepage: Some("https://rippflow.com".to_string()),
                repository: Some(
                    "https://github.com/bookcicle/rippflow-agent-adapters".to_string(),
                ),
                key_id: Some("official-ed25519-v1".to_string()),
            },
            executables: ExecutablesSection {
                names: vec!["agy".to_string()],
                aliases: vec!["antigravity".to_string()],
                app_bundles: vec!["Antigravity.app".to_string()],
            },
            capabilities: CapabilitiesSection {
                probe_commands: vec![
                    vec!["agy".to_string(), "--version".to_string()],
                    vec!["agy".to_string(), "models".to_string()],
                ],
                jsonrpc_probes: vec![],
                config_files: vec![],
                indicator_files: vec![],
                env_presence: vec![],
                http_hosts: vec![],
                max_memory_mib: Some(32),
                max_fuel: Some(50_000_000),
            },
            artifact: ArtifactSection {
                component: "adapter.wasm".to_string(),
                sha256: "a".repeat(64),
                size_bytes: 1024,
            },
            provenance: ProvenanceSection::default(),
        }
    }

    #[test]
    fn sign_and_verify_manifest_and_detect_tampering() {
        let (priv_b64, pub_b64) = generate_ed25519_keypair().unwrap();
        let mut m = sample_official_manifest();
        validate_manifest(&m).unwrap();
        sign_manifest(&mut m, &priv_b64, "official-ed25519-v1").unwrap();
        verify_manifest_signature(&m, &pub_b64).unwrap();

        // Tamper with artifact digest -> MUST fail verification.
        m.artifact.sha256 = "b".repeat(64);
        assert!(verify_manifest_signature(&m, &pub_b64).is_err());
    }

    #[test]
    fn community_adapter_cannot_impersonate_official_namespace_or_executables() {
        let mut m = sample_official_manifest();
        m.publisher.tier = PublisherTier::Community;
        assert!(validate_manifest(&m).is_err());

        m.adapter.id = "community.fake-agy".to_string();
        assert!(validate_manifest(&m).is_err()); // agent_id = antigravity

        m.adapter.agent_id = "my-agent".to_string();
        m.adapter.aliases = vec![];
        assert!(validate_manifest(&m).is_err()); // executable "agy"

        m.executables.names = vec!["bash".to_string()];
        m.executables.aliases = vec![];
        m.capabilities.probe_commands = vec![];
        assert!(validate_manifest(&m).is_err()); // shell binary
    }

    #[test]
    fn secret_config_files_are_denied() {
        let mut m = sample_official_manifest();
        m.capabilities.config_files = vec!["~/.codex/auth.json".to_string()];
        assert!(validate_manifest(&m).is_err());

        m.capabilities.config_files = vec!["~/.ssh/id_ed25519".to_string()];
        assert!(validate_manifest(&m).is_err());

        m.capabilities.config_files = vec!["~/.codex/config.toml".to_string()];
        validate_manifest(&m).unwrap();
    }

    #[test]
    fn registry_anti_replay_and_expiry_enforced() {
        let (priv_b64, pub_b64) = generate_ed25519_keypair().unwrap();
        let mut idx = RegistryIndex {
            schema_version: 1,
            channel: "stable".to_string(),
            sequence: 5,
            issued_at_ms: 1_000,
            expires_at_ms: 10_000,
            key_id: "official-ed25519-v1".to_string(),
            adapters: vec![],
            revoked_releases: vec![],
            signature_algorithm: None,
            signature_base64: None,
        };
        sign_registry_index(&mut idx, &priv_b64).unwrap();
        verify_registry_index(&idx, &pub_b64, 5_000, 5).unwrap();
        // Replay of older sequence fails:
        assert!(verify_registry_index(&idx, &pub_b64, 5_000, 6).is_err());
        // Expired metadata fails:
        assert!(verify_registry_index(&idx, &pub_b64, 10_001, 1).is_err());
    }

    #[test]
    fn trust_root_key_rotation_and_revocation_enforced() {
        let (priv1, pub1) = generate_ed25519_keypair().unwrap();
        let (priv2, pub2) = generate_ed25519_keypair().unwrap();
        let mut root_v1 = TrustRootBundle {
            schema_version: TRUST_ROOT_SCHEMA_VERSION,
            root_version: 1,
            issued_at_ms: 1_000,
            expires_at_ms: 1_000_000,
            keys: vec![TrustedKeyRecord {
                key_id: "key-v1".into(),
                algorithm: "ed25519".into(),
                publisher_tier: PublisherTier::Official,
                public_key_base64: pub1.clone(),
                status: KeyLifecycleStatus::Active,
                not_before_ms: None,
                not_after_ms: None,
                note: None,
            }],
            revoked_key_ids: vec![],
            root_signatures: vec![],
        };
        sign_trust_root(&mut root_v1, &priv1, "key-v1").unwrap();
        root_v1.verify_update_from(&root_v1, 5_000).unwrap();

        // Rotate to key-v2 and revoke key-v1, signed by active key-v1.
        let mut root_v2 = TrustRootBundle {
            schema_version: TRUST_ROOT_SCHEMA_VERSION,
            root_version: 2,
            issued_at_ms: 5_000,
            expires_at_ms: 2_000_000,
            keys: vec![
                TrustedKeyRecord {
                    key_id: "key-v1".into(),
                    algorithm: "ed25519".into(),
                    publisher_tier: PublisherTier::Official,
                    public_key_base64: pub1,
                    status: KeyLifecycleStatus::Revoked,
                    not_before_ms: None,
                    not_after_ms: None,
                    note: Some("Rotated out".into()),
                },
                TrustedKeyRecord {
                    key_id: "key-v2".into(),
                    algorithm: "ed25519".into(),
                    publisher_tier: PublisherTier::Official,
                    public_key_base64: pub2,
                    status: KeyLifecycleStatus::Active,
                    not_before_ms: None,
                    not_after_ms: None,
                    note: None,
                },
            ],
            revoked_key_ids: vec!["key-v1".into()],
            root_signatures: vec![],
        };
        sign_trust_root(&mut root_v2, &priv1, "key-v1").unwrap();
        root_v2.verify_update_from(&root_v1, 10_000).unwrap();

        // Manifest signed by revoked key-v1 MUST be rejected under root_v2!
        let mut m = sample_official_manifest();
        sign_manifest(&mut m, &priv1, "key-v1").unwrap();
        assert!(verify_manifest_with_trust_root(&m, &root_v2, true, Some(10_000)).is_err());

        // Manifest signed by active key-v2 succeeds under root_v2!
        sign_manifest(&mut m, &priv2, "key-v2").unwrap();
        assert_eq!(
            verify_manifest_with_trust_root(&m, &root_v2, false, Some(10_000)).unwrap(),
            "key-v2"
        );

        // Channel mismatch in registry index fails verification.
        let mut idx = RegistryIndex {
            schema_version: 1,
            channel: "beta".into(),
            sequence: 1,
            issued_at_ms: 5_000,
            expires_at_ms: 50_000,
            key_id: "key-v2".into(),
            adapters: vec![],
            revoked_releases: vec![],
            signature_algorithm: None,
            signature_base64: None,
        };
        sign_registry_index(&mut idx, &priv2).unwrap();
        assert!(
            verify_registry_index_with_trust_root(&idx, &root_v2, Some("stable"), 10_000, 1)
                .is_err()
        );
        verify_registry_index_with_trust_root(&idx, &root_v2, Some("beta"), 10_000, 1).unwrap();
    }

    #[test]
    fn ipv6_and_ssrf_http_hosts_validation_blocks_private_and_allows_public_fc_domains() {
        let mut m = sample_official_manifest();
        for forbidden in [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "localhost",
            "metadata.internal",
            "[::1]",
            "[::1]:8443",
            "[::]",
            "[fe80::1]",
            "[fc00::1]",
            "[fd12:3456::1]",
            "[::ffff:127.0.0.1]",
            "[::ffff:169.254.169.254]",
            "::1",
            "::ffff:10.0.0.1",
        ] {
            m.capabilities.http_hosts = vec![forbidden.to_string()];
            assert!(
                validate_manifest(&m).is_err(),
                "expected forbidden http_host '{forbidden}' to be rejected"
            );
        }
        m.capabilities.http_hosts = vec![
            "api.openai.com".to_string(),
            "fc.example.com".to_string(),
            "fdn.example.org".to_string(),
        ];
        validate_manifest(&m).unwrap();
    }
}

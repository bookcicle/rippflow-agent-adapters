use anyhow::{bail, Context, Result};
use rippflow_adapter_registry::{
    generate_ed25519_keypair, load_manifest_file, save_manifest_file, sha256_hex, sign_manifest,
    sign_registry_index, validate_manifest, verify_manifest_signature, verify_registry_index,
    RegistryAdapterRelease, RegistryIndex, REGISTRY_SCHEMA_VERSION,
};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let (priv_b64, pub_b64) = generate_ed25519_keypair()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "algorithm": "ed25519",
                    "pkcs8PrivateKeyBase64": priv_b64,
                    "publicKeyBase64": pub_b64,
                }))?
            );
            Ok(())
        }
        Some("sign-manifest") => {
            if args.len() < 5 {
                bail!("usage: rippflow-adapter-registry sign-manifest <adapter.toml> <adapter.wasm> <pkcs8_key_file> <key_id>");
            }
            let manifest_path = PathBuf::from(&args[1]);
            let wasm_path = PathBuf::from(&args[2]);
            let key_path = PathBuf::from(&args[3]);
            let key_id = &args[4];
            let wasm_bytes = std::fs::read(&wasm_path)
                .with_context(|| format!("read {}", wasm_path.display()))?;
            let mut manifest = load_manifest_file(&manifest_path)?;
            manifest.artifact.sha256 = sha256_hex(&wasm_bytes);
            manifest.artifact.size_bytes = wasm_bytes.len() as u64;
            validate_manifest(&manifest)?;
            let priv_b64 = std::fs::read_to_string(&key_path)
                .with_context(|| format!("read {}", key_path.display()))?;
            sign_manifest(&mut manifest, &priv_b64, key_id)?;
            save_manifest_file(&manifest_path, &manifest)?;
            println!(
                "Signed {} (sha256={}, size={})",
                manifest.adapter.id, manifest.artifact.sha256, manifest.artifact.size_bytes
            );
            Ok(())
        }
        Some("verify-manifest") => {
            if args.len() < 4 {
                bail!("usage: rippflow-adapter-registry verify-manifest <adapter.toml> <adapter.wasm> <pubkey_b64_or_file>");
            }
            let manifest_path = PathBuf::from(&args[1]);
            let wasm_path = PathBuf::from(&args[2]);
            let pub_arg = &args[3];
            let pub_b64 = if PathBuf::from(pub_arg).is_file() {
                std::fs::read_to_string(pub_arg)?
            } else {
                pub_arg.clone()
            };
            let manifest = load_manifest_file(&manifest_path)?;
            validate_manifest(&manifest)?;
            let wasm_bytes = std::fs::read(&wasm_path)?;
            let actual = sha256_hex(&wasm_bytes);
            if actual != manifest.artifact.sha256 {
                bail!(
                    "Artifact SHA-256 mismatch: manifest={} actual={}",
                    manifest.artifact.sha256,
                    actual
                );
            }
            verify_manifest_signature(&manifest, &pub_b64)?;
            println!(
                "Verified {} v{}",
                manifest.adapter.id, manifest.adapter.version
            );
            Ok(())
        }
        Some("build-index") => {
            if args.len() < 6 {
                bail!("usage: rippflow-adapter-registry build-index <output.json> <sequence> <pkcs8_key_file> <key_id> <manifest_path:artifact_uri:manifest_uri>...");
            }
            let out_path = PathBuf::from(&args[1]);
            let sequence: u64 = args[2].parse().context("parse sequence")?;
            let priv_b64 = std::fs::read_to_string(&args[3])?;
            let key_id = args[4].clone();
            let mut adapters = Vec::new();
            for spec in &args[5..] {
                let parts: Vec<&str> = spec.splitn(3, ':').collect();
                if parts.len() != 3 {
                    bail!("expected <manifest_path:artifact_uri:manifest_uri>, got '{spec}'");
                }
                let m_path = PathBuf::from(parts[0]);
                let m_bytes = std::fs::read(&m_path)?;
                let m = load_manifest_file(&m_path)?;
                validate_manifest(&m)?;
                adapters.push(RegistryAdapterRelease {
                    adapter_id: m.adapter.id,
                    agent_id: m.adapter.agent_id,
                    display_name: m.adapter.display_name,
                    description: m.adapter.description,
                    publisher_id: m.publisher.id,
                    publisher_tier: m.publisher.tier,
                    version: m.adapter.version,
                    contract_version: m.adapter.contract_version,
                    compatible_host_versions: m.adapter.compatible_host_versions,
                    supported_upstream_versions: m.adapter.supported_upstream_versions,
                    tested_upstream_versions: m.adapter.tested_upstream_versions,
                    update_channel: m.adapter.update_channel,
                    artifact_sha256: m.artifact.sha256,
                    artifact_size_bytes: m.artifact.size_bytes,
                    artifact_uri: parts[1].to_string(),
                    manifest_uri: parts[2].to_string(),
                    manifest_sha256: sha256_hex(&m_bytes),
                    yanked: false,
                });
            }
            let issued = now_ms();
            let mut index = RegistryIndex {
                schema_version: REGISTRY_SCHEMA_VERSION,
                sequence,
                issued_at_ms: issued,
                expires_at_ms: issued + 365 * 24 * 60 * 60 * 1000,
                key_id,
                adapters,
                signature_algorithm: None,
                signature_base64: None,
            };
            sign_registry_index(&mut index, &priv_b64)?;
            std::fs::write(&out_path, serde_json::to_string_pretty(&index)?)?;
            println!("Built signed registry index at {}", out_path.display());
            Ok(())
        }
        Some("verify-index") => {
            if args.len() < 3 {
                bail!("usage: rippflow-adapter-registry verify-index <index.json> <pubkey_b64_or_file>");
            }
            let raw = std::fs::read_to_string(&args[1])?;
            let index: RegistryIndex = serde_json::from_str(&raw)?;
            let pub_b64 = if PathBuf::from(&args[2]).is_file() {
                std::fs::read_to_string(&args[2])?
            } else {
                args[2].clone()
            };
            verify_registry_index(&index, &pub_b64, now_ms(), 0)?;
            println!(
                "Verified registry index sequence={} ({} releases)",
                index.sequence,
                index.adapters.len()
            );
            Ok(())
        }
        _ => {
            bail!(
                "usage:\n  rippflow-adapter-registry keygen\n  rippflow-adapter-registry sign-manifest <adapter.toml> <adapter.wasm> <pkcs8_key_file> <key_id>\n  rippflow-adapter-registry verify-manifest <adapter.toml> <adapter.wasm> <pubkey>\n  rippflow-adapter-registry build-index <output.json> <sequence> <pkcs8_key_file> <key_id> <manifest:artifact_uri:manifest_uri>...\n  rippflow-adapter-registry verify-index <index.json> <pubkey>"
            );
        }
    }
}

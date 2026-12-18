use anyhow::{bail, ensure, Context, Result};
use rippflow_adapter_registry::{
    generate_ed25519_keypair, load_manifest_file, save_manifest_file, sha256_hex, sign_manifest,
    sign_registry_index, sign_trust_root, validate_manifest, verify_manifest_signature,
    verify_registry_index, verify_registry_index_with_trust_root, RegistryAdapterRelease,
    RegistryIndex, RevokedAdapterRelease, TrustRootBundle, REGISTRY_SCHEMA_VERSION,
};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn parse_entry_spec(spec: &str) -> Result<(PathBuf, String, String)> {
    // CRITICAL: Never split on `:` because URIs (`https://...`, `bundled://...`, Windows `C:\...`)
    // contain colons! Use `|` as the unambiguous field separator.
    let parts: Vec<&str> = spec.splitn(3, '|').collect();
    ensure!(
        parts.len() == 3
            && !parts[0].trim().is_empty()
            && !parts[1].trim().is_empty()
            && !parts[2].trim().is_empty(),
        "Expected '<manifest_path>|<artifact_uri>|<manifest_uri>', got '{spec}'"
    );
    Ok((
        PathBuf::from(parts[0].trim()),
        parts[1].trim().to_string(),
        parts[2].trim().to_string(),
    ))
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
                bail!("usage: rippflow-adapter-registry sign-manifest <adapter.toml> <adapter.wasm> <pkcs8_key_file> <key_id> [--source-commit <sha>] [--build-workflow <name>] [--attestation-url <url>]");
            }
            let manifest_path = PathBuf::from(&args[1]);
            let wasm_path = PathBuf::from(&args[2]);
            let key_path = PathBuf::from(&args[3]);
            let key_id = &args[4];
            let mut source_commit: Option<String> = None;
            let mut build_workflow: Option<String> = None;
            let mut attestation_url: Option<String> = None;
            let mut idx = 5usize;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--source-commit" if idx + 1 < args.len() => {
                        source_commit = Some(args[idx + 1].clone());
                        idx += 2;
                    }
                    "--build-workflow" if idx + 1 < args.len() => {
                        build_workflow = Some(args[idx + 1].clone());
                        idx += 2;
                    }
                    "--attestation-url" if idx + 1 < args.len() => {
                        attestation_url = Some(args[idx + 1].clone());
                        idx += 2;
                    }
                    other => bail!("unknown sign-manifest option '{other}'"),
                }
            }
            let wasm_bytes = std::fs::read(&wasm_path)
                .with_context(|| format!("read {}", wasm_path.display()))?;
            let mut manifest = load_manifest_file(&manifest_path)?;
            manifest.artifact.sha256 = sha256_hex(&wasm_bytes);
            manifest.artifact.size_bytes = wasm_bytes.len() as u64;
            if let Some(sha) = source_commit {
                manifest.provenance.source_commit = Some(sha);
            }
            if let Some(wf) = build_workflow {
                manifest.provenance.build_workflow = Some(wf);
            }
            if let Some(url) = attestation_url {
                manifest.provenance.attestation_url = Some(url);
            }
            validate_manifest(&manifest)?;
            let priv_b64 = std::fs::read_to_string(&key_path)
                .with_context(|| format!("read {}", key_path.display()))?;
            sign_manifest(&mut manifest, &priv_b64, key_id)?;
            save_manifest_file(&manifest_path, &manifest)?;
            println!(
                "Signed {} v{} (sha256={}, size={})",
                manifest.adapter.id,
                manifest.adapter.version,
                manifest.artifact.sha256,
                manifest.artifact.size_bytes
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
            ensure!(
                manifest.artifact.size_bytes == 0
                    || manifest.artifact.size_bytes == wasm_bytes.len() as u64,
                "Artifact size mismatch: manifest={} actual={}",
                manifest.artifact.size_bytes,
                wasm_bytes.len()
            );
            verify_manifest_signature(&manifest, &pub_b64)?;
            println!(
                "Verified {} v{}",
                manifest.adapter.id, manifest.adapter.version
            );
            Ok(())
        }
        Some("sign-trust-root") => {
            if args.len() < 4 {
                bail!("usage: rippflow-adapter-registry sign-trust-root <trusted-keys.json> <pkcs8_key_file> <key_id> [--ttl-days <days>]");
            }
            let path = PathBuf::from(&args[1]);
            let priv_b64 = std::fs::read_to_string(&args[2])?;
            let key_id = &args[3];
            let mut ttl_days: u64 = 365;
            if args.len() >= 6 && args[4] == "--ttl-days" {
                ttl_days = args[5].parse().context("parse --ttl-days")?;
            }
            let raw = std::fs::read_to_string(&path)?;
            let mut bundle: TrustRootBundle = serde_json::from_str(&raw)?;
            // Preserve timestamps when co-signing an already-signed trust root bundle so
            // multi-signer threshold signatures sign an identical canonical preimage.
            if bundle.root_signatures.is_empty() || bundle.issued_at_ms == 0 {
                let issued = now_ms();
                bundle.issued_at_ms = issued;
                bundle.expires_at_ms = issued.saturating_add(ttl_days * 24 * 60 * 60 * 1000);
            }
            sign_trust_root(&mut bundle, &priv_b64, key_id)?;
            std::fs::write(&path, serde_json::to_string_pretty(&bundle)?)?;
            println!(
                "Signed trust root v{} with key '{}' at {}",
                bundle.root_version,
                key_id,
                path.display()
            );
            Ok(())
        }
        Some("verify-trust-root") => {
            if args.len() < 3 {
                bail!("usage: rippflow-adapter-registry verify-trust-root <candidate.json> <current-trusted-keys.json>");
            }
            let cand: TrustRootBundle = serde_json::from_str(&std::fs::read_to_string(&args[1])?)?;
            let curr: TrustRootBundle = serde_json::from_str(&std::fs::read_to_string(&args[2])?)?;
            cand.verify_update_from(&curr, now_ms())?;
            println!(
                "Verified trust root v{} ({} keys, {} revoked)",
                cand.root_version,
                cand.keys.len(),
                cand.revoked_key_ids.len()
            );
            Ok(())
        }
        Some("build-index") => {
            if args.len() < 6 {
                bail!(
                    "usage: rippflow-adapter-registry build-index <output.json> <sequence> <pkcs8_key_file> <key_id> [--channel <stable|beta|canary>] [--ttl-days <days>] [--base-index <existing.json>] [--revoke-release <adapter_id>|<version>|<reason>] [--yank <adapter_id>|<version>] <manifest_path>|<artifact_uri>|<manifest_uri>..."
                );
            }
            let out_path = PathBuf::from(&args[1]);
            let sequence: u64 = args[2].parse().context("parse sequence")?;
            let priv_b64 = std::fs::read_to_string(&args[3])?;
            let key_id = args[4].clone();
            let mut channel = "stable".to_string();
            let mut ttl_days: u64 = 365;
            let mut base_index: Option<PathBuf> = None;
            let mut entry_specs: Vec<String> = Vec::new();
            let mut revocations: Vec<RevokedAdapterRelease> = Vec::new();
            let mut yanks: Vec<(String, String)> = Vec::new();
            let mut idx = 5usize;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--channel" if idx + 1 < args.len() => {
                        channel = args[idx + 1].clone();
                        idx += 2;
                    }
                    "--ttl-days" if idx + 1 < args.len() => {
                        ttl_days = args[idx + 1].parse().context("parse --ttl-days")?;
                        idx += 2;
                    }
                    "--base-index" if idx + 1 < args.len() => {
                        base_index = Some(PathBuf::from(&args[idx + 1]));
                        idx += 2;
                    }
                    "--entry" if idx + 1 < args.len() => {
                        entry_specs.push(args[idx + 1].clone());
                        idx += 2;
                    }
                    "--revoke-release" if idx + 1 < args.len() => {
                        let parts: Vec<&str> = args[idx + 1].splitn(3, '|').collect();
                        ensure!(
                            parts.len() == 3,
                            "--revoke-release expects '<adapter_id>|<version>|<reason>'"
                        );
                        revocations.push(RevokedAdapterRelease {
                            adapter_id: parts[0].trim().to_string(),
                            version: parts[1].trim().to_string(),
                            artifact_sha256: None,
                            reason: parts[2].trim().to_string(),
                            revoked_at_ms: now_ms(),
                        });
                        idx += 2;
                    }
                    "--yank" if idx + 1 < args.len() => {
                        let parts: Vec<&str> = args[idx + 1].splitn(2, '|').collect();
                        ensure!(parts.len() == 2, "--yank expects '<adapter_id>|<version>'");
                        yanks.push((parts[0].trim().to_string(), parts[1].trim().to_string()));
                        idx += 2;
                    }
                    other if !other.starts_with("--") => {
                        entry_specs.push(other.to_string());
                        idx += 1;
                    }
                    other => bail!("unknown build-index option '{other}'"),
                }
            }

            let mut adapters: Vec<RegistryAdapterRelease> = Vec::new();
            let mut all_revocations: Vec<RevokedAdapterRelease> = Vec::new();
            if let Some(base_path) = base_index {
                let prev: RegistryIndex =
                    serde_json::from_str(&std::fs::read_to_string(&base_path)?)?;
                adapters = prev.adapters;
                all_revocations = prev.revoked_releases;
            }

            for spec in &entry_specs {
                let (m_path, artifact_uri, manifest_uri) = parse_entry_spec(spec)?;
                let m_bytes = std::fs::read(&m_path)
                    .with_context(|| format!("read manifest {}", m_path.display()))?;
                let m = load_manifest_file(&m_path)?;
                validate_manifest(&m)?;
                let rel = RegistryAdapterRelease {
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
                    artifact_uri,
                    manifest_uri,
                    manifest_sha256: sha256_hex(&m_bytes),
                    yanked: false,
                };
                adapters.retain(|existing| {
                    !(existing.adapter_id == rel.adapter_id && existing.version == rel.version)
                });
                adapters.push(rel);
            }

            for (aid, ver) in &yanks {
                for a in &mut adapters {
                    if a.adapter_id == *aid && a.version == *ver {
                        a.yanked = true;
                    }
                }
            }
            for rev in revocations {
                for a in &mut adapters {
                    if a.adapter_id == rev.adapter_id && a.version == rev.version {
                        a.yanked = true;
                    }
                }
                all_revocations
                    .retain(|r| !(r.adapter_id == rev.adapter_id && r.version == rev.version));
                all_revocations.push(rev);
            }

            let issued = now_ms();
            let mut index = RegistryIndex {
                schema_version: REGISTRY_SCHEMA_VERSION,
                channel,
                sequence,
                issued_at_ms: issued,
                expires_at_ms: issued.saturating_add(ttl_days * 24 * 60 * 60 * 1000),
                key_id,
                adapters,
                revoked_releases: all_revocations,
                signature_algorithm: None,
                signature_base64: None,
            };
            sign_registry_index(&mut index, &priv_b64)?;
            std::fs::write(&out_path, serde_json::to_string_pretty(&index)?)?;
            println!(
                "Built signed registry index (channel={}, seq={}, {} releases, {} revocations) at {}",
                index.channel,
                index.sequence,
                index.adapters.len(),
                index.revoked_releases.len(),
                out_path.display()
            );
            Ok(())
        }
        Some("verify-index") => {
            if args.len() < 3 {
                bail!("usage: rippflow-adapter-registry verify-index <index.json> <pubkey_or_trust_root.json> [--channel <channel>]");
            }
            let raw = std::fs::read_to_string(&args[1])?;
            let index: RegistryIndex = serde_json::from_str(&raw)?;
            let mut expected_channel: Option<String> = None;
            if args.len() >= 5 && args[3] == "--channel" {
                expected_channel = Some(args[4].clone());
            }
            let key_arg = &args[2];
            if PathBuf::from(key_arg).is_file() {
                let content = std::fs::read_to_string(key_arg)?;
                if let Ok(bundle) = serde_json::from_str::<TrustRootBundle>(&content) {
                    verify_registry_index_with_trust_root(
                        &index,
                        &bundle,
                        expected_channel.as_deref(),
                        now_ms(),
                        0,
                    )?;
                } else {
                    verify_registry_index(&index, &content, now_ms(), 0)?;
                }
            } else {
                verify_registry_index(&index, key_arg, now_ms(), 0)?;
            }
            println!(
                "Verified registry index channel={} sequence={} ({} releases, {} revocations)",
                index.channel,
                index.sequence,
                index.adapters.len(),
                index.revoked_releases.len()
            );
            Ok(())
        }
        _ => {
            bail!(
                "usage:\n  rippflow-adapter-registry keygen\n  rippflow-adapter-registry sign-manifest <adapter.toml> <adapter.wasm> <pkcs8_key_file> <key_id> [--source-commit <sha>]\n  rippflow-adapter-registry verify-manifest <adapter.toml> <adapter.wasm> <pubkey>\n  rippflow-adapter-registry sign-trust-root <trusted-keys.json> <pkcs8_key_file> <key_id>\n  rippflow-adapter-registry verify-trust-root <candidate.json> <current.json>\n  rippflow-adapter-registry build-index <output.json> <sequence> <pkcs8_key_file> <key_id> [--channel <ch>] [--base-index <file>] [--revoke-release <id>|<ver>|<reason>] <manifest>|<artifact_uri>|<manifest_uri>...\n  rippflow-adapter-registry verify-index <index.json> <pubkey_or_trust_root.json> [--channel <ch>]"
            );
        }
    }
}

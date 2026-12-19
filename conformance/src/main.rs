use anyhow::{bail, Result};
use rippflow_adapter_conformance::real_binary::RealBinaryProbeOptions;
use rippflow_adapter_conformance::ConformanceAdapter;
use std::path::PathBuf;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        bail!(
            "usage:\n  rippflow-adapter-conformance <adapter.toml> <adapter.wasm>\n  rippflow-adapter-conformance probe-real-binary <adapter.toml> <adapter.wasm> [--binary-dir <dir>] [--latest-upstream <ver>] [--prerelease-upstream <ver>] [--artifact-integrity <note>] [--allow-authenticated] [--report-out <file.json>]"
        );
    }

    if args[0] == "probe-real-binary" {
        if args.len() < 3 {
            bail!(
                "usage: rippflow-adapter-conformance probe-real-binary <adapter.toml> <adapter.wasm> [--binary-dir <dir>] [--latest-upstream <ver>] [--prerelease-upstream <ver>] [--artifact-integrity <note>] [--allow-authenticated] [--report-out <file.json>]"
            );
        }
        let manifest_path = PathBuf::from(&args[1]);
        let wasm_path = PathBuf::from(&args[2]);
        let mut opts = RealBinaryProbeOptions::default();
        let mut report_out: Option<PathBuf> = None;
        let mut idx = 3usize;
        while idx < args.len() {
            match args[idx].as_str() {
                "--binary-dir" if idx + 1 < args.len() => {
                    opts.binary_dir = Some(PathBuf::from(&args[idx + 1]));
                    idx += 2;
                }
                "--latest-upstream" if idx + 1 < args.len() => {
                    opts.latest_upstream_release = Some(args[idx + 1].clone());
                    idx += 2;
                }
                "--prerelease-upstream" if idx + 1 < args.len() => {
                    opts.prerelease_upstream = Some(args[idx + 1].clone());
                    idx += 2;
                }
                "--artifact-integrity" if idx + 1 < args.len() => {
                    opts.artifact_integrity_note = Some(args[idx + 1].clone());
                    idx += 2;
                }
                "--allow-authenticated" => {
                    opts.allow_authenticated_live_probe = true;
                    idx += 1;
                }
                "--report-out" if idx + 1 < args.len() => {
                    report_out = Some(PathBuf::from(&args[idx + 1]));
                    idx += 2;
                }
                other => bail!("unknown option '{other}'"),
            }
        }
        let adapter = ConformanceAdapter::load_from_paths(&manifest_path, &wasm_path)?;
        let report = adapter.probe_real_binary(&opts)?;
        let json = serde_json::to_string_pretty(&report)?;
        if let Some(out_path) = report_out {
            if let Some(parent) = out_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(&out_path, &json)?;
        }
        println!("{json}");
        let code = report.outcome.exit_code();
        if code != 0 {
            std::process::exit(code);
        }
        return Ok(());
    }

    if args.len() < 2 {
        bail!("usage: rippflow-adapter-conformance <adapter.toml> <adapter.wasm>");
    }
    let manifest_path = PathBuf::from(&args[0]);
    let wasm_path = PathBuf::from(&args[1]);
    let adapter = ConformanceAdapter::load_from_paths(&manifest_path, &wasm_path)?;
    let report = adapter.run_standard_conformance()?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

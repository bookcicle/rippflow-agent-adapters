use anyhow::{bail, Result};
use rippflow_adapter_conformance::ConformanceAdapter;
use std::path::PathBuf;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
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

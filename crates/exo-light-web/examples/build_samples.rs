//! Rebuild the sample capsules' `.cvm1` blobs from their CASM source.
//!
//! ```sh
//! scripts/build-samples.sh           # rewrite samples/*/capsule.cvm1
//! scripts/build-samples.sh --check   # fail if any committed blob is stale
//! ```
//!
//! Each `samples/<name>/` holds `source.casm`, `spec.json` (`{ id,
//! capabilities }`, what the capsule requests), `files.json` (the in-memory
//! filesystem it is demoed against) and the compiled `capsule.cvm1`.
//!
//! Assembled with crush-vm's own CASM assembler (`crush_vm::assemble`, the
//! same one `exo-light`'s golden capsule uses) at the exact crush-vm version
//! the runtime links, so a blob can never be ahead of the VM that runs it.
//! The blob's manifest declares the spec's requested capabilities plus the
//! crush-vm built-ins the source calls (`io.print`, `str.len`, …: those need
//! declaring, not granting). A `CAP_CALL` to anything else that the spec does
//! not request is a build error: the spec must not under-report.

use std::path::{Path, PathBuf};

#[derive(serde::Deserialize)]
struct Spec {
    id: String,
    capabilities: Vec<String>,
}

fn cap_calls(src: &str) -> Vec<String> {
    src.lines()
        .filter_map(|l| l.trim().strip_prefix("CAP_CALL \""))
        .filter_map(|rest| rest.split_once('"').map(|(name, _)| name.to_string()))
        .collect()
}

fn build(dir: &Path) -> Result<Vec<u8>, String> {
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).map_err(|e| format!("{}: {e}", dir.join(f).display()));
    let spec: Spec = serde_json::from_str(&read("spec.json")?).map_err(|e| format!("{}/spec.json: {e}", dir.display()))?;
    let src = read("source.casm")?;
    let mut declared = spec.capabilities.clone();
    for name in cap_calls(&src) {
        if declared.contains(&name) {
            continue;
        }
        if crush_vm::capabilities().get(name.as_str()).is_some() {
            declared.push(name);
        } else {
            return Err(format!(
                "{}: source calls `{name}`, which is neither a crush-vm built-in nor requested in spec.json",
                dir.display()
            ));
        }
    }
    let perms: Vec<&str> = declared.iter().map(String::as_str).collect();
    let program = crush_vm::assemble(&src, Some(&perms), Some(&spec.id)).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(program.to_blob())
}

fn main() {
    let check = std::env::args().any(|a| a == "--check");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("samples");
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(&root)
        .expect("read samples/")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.join("source.casm").is_file())
        .collect();
    dirs.sort();
    let mut stale = 0;
    for dir in &dirs {
        let blob = build(dir).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(1);
        });
        let out = dir.join("capsule.cvm1");
        let name = dir.file_name().unwrap().to_string_lossy();
        if check {
            if std::fs::read(&out).ok().as_deref() == Some(&blob[..]) {
                println!("ok      {name} ({} bytes)", blob.len());
            } else {
                println!("STALE   {name}: {} does not match source.casm", out.display());
                stale += 1;
            }
        } else {
            std::fs::write(&out, &blob).expect("write capsule.cvm1");
            println!("wrote   {name}/capsule.cvm1 ({} bytes)", blob.len());
        }
    }
    if stale > 0 {
        eprintln!("{stale} stale blob(s); run scripts/build-samples.sh");
        std::process::exit(1);
    }
}

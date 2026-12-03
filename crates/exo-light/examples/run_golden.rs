//! LiteVM v0.1 acceptance — Level 1 (standalone): run the golden capsule via
//! exo-light alone on vanilla Linux, plus the control-that-fails (same bytes,
//! grant withheld → refused).
//!
//! ```sh
//! cargo run -p exo-light --example run_golden
//! ```

use exo_light::capsule::{CapsuleRuntime, CapsuleSpec};
use std::collections::HashMap;
use std::path::PathBuf;

fn spec(binary: PathBuf, id: &str, capabilities: Vec<String>) -> CapsuleSpec {
    CapsuleSpec {
        id: id.into(),
        binary,
        args: vec![],
        env: HashMap::new(),
        mission_id: None,
        capsule_did: None,
        capabilities,
    }
}

fn main() {
    let capsule = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/golden.cvm1");
    let marker = PathBuf::from("/tmp/litevm-golden.txt");
    let _ = std::fs::remove_file(&marker);

    let runtime = exo_light::ExoLightRuntime::new();

    // ── granted: host grants exactly what the capsule declares ──────────────
    let info = runtime
        .spawn(spec(capsule.clone(), "golden-granted", vec!["io.file.write:/tmp".into()]))
        .expect("spawn golden (granted)");
    println!("granted: status={:?}", info.status);
    let wrote = std::fs::read_to_string(&marker).expect("marker file must exist");
    println!("granted: marker={wrote:?}");
    assert_eq!(
        info.status,
        exo_light::capsule::CapsuleStatus::Stopped { exit_code: Some(0) }
    );
    assert!(wrote.contains("LITEVM-GOLDEN v0.1"));

    // ── control-that-fails: SAME bytes, grant withheld → refused ────────────
    let _ = std::fs::remove_file(&marker);
    let info = runtime
        .spawn(spec(capsule, "golden-denied", vec![]))
        .expect("spawn returns Ok with non-zero exit on refusal");
    println!("denied:  status={:?}", info.status);
    assert_eq!(
        info.status,
        exo_light::capsule::CapsuleStatus::Stopped { exit_code: Some(1) }
    );
    assert!(!marker.exists(), "denied run must not write the marker");

    println!("LEVEL-1 STANDALONE: PASS (granted ran + wrote marker; denied refused)");
}

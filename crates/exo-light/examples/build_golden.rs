//! Build the LiteVM v0.1 golden-path reference capsule.
//!
//! The `crush-vm asm` CLI can't embed manifest permissions, so this example
//! assembles `golden.casm` with the capsule's declared capability set and
//! writes `golden.cvm1` next to it. Run:
//!
//! ```sh
//! cargo run -p exo-light --example build_golden
//! ```

use std::path::PathBuf;

fn main() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples");
    let src = std::fs::read_to_string(dir.join("golden.casm")).expect("read golden.casm");
    // The capsule DECLARES exactly the caps it uses (crush-vm's native gate
    // refuses undeclared CAP_CALLs); the host must additionally GRANT them.
    let permissions = ["io.file.write:/tmp"];
    let program = crush_vm::assemble(&src, Some(&permissions), Some("litevm-golden"))
        .expect("assemble golden.casm");
    let blob = program.to_blob();
    let out = dir.join("golden.cvm1");
    std::fs::write(&out, &blob).expect("write golden.cvm1");

    use sha2::Digest;
    let hash = sha2::Sha256::digest(&blob);
    println!("wrote {} ({} bytes)", out.display(), blob.len());
    println!("sha256 {}", hex(&hash));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

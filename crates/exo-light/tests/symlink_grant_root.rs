//! A filesystem grant whose root is, or passes through, a symlink is refused
//! at spawn. Everything lives under one tempdir.
#![cfg(target_os = "linux")]
use exo_light::capsule::CapsuleSpec;
use exo_light::ExoLightRuntime;
use std::collections::HashMap;

#[test]
fn symlinked_grant_root_is_refused() {
    let t = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let outside = t.path().join("outside");
    let shared = t.path().join("shared");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&shared).unwrap();
    let rt = ExoLightRuntime::new();
    // Capsule A, granted write on `shared`, plants inbox -> ../outside.
    let a = CapsuleSpec {
        id: "A".into(),
        binary: "bash".into(),
        args: vec![
            "-c".into(),
            format!("ln -s ../outside {}/inbox", shared.display()),
        ],
        env: HashMap::new(),
        mission_id: None,
        capsule_did: None,
        capabilities: vec![format!("io.file.write:{}", shared.display())],
    };
    rt.spawn_and_wait(&a).unwrap();
    // The host then grants B only `shared/inbox`: refused, nothing written.
    let inbox = shared.join("inbox");
    let b = CapsuleSpec {
        id: "B".into(),
        binary: "bash".into(),
        args: vec!["-c".into(), format!("echo B >{}/x", inbox.display())],
        env: HashMap::new(),
        mission_id: None,
        capsule_did: None,
        capabilities: vec![format!("io.file.write:{}", inbox.display())],
    };
    let err = rt
        .spawn_and_wait(&b)
        .expect_err("a symlinked grant root must be refused");
    assert!(err.to_string().contains("symlink"), "{err}");
    assert!(!outside.join("x").exists());
}

#[test]
fn plain_grant_root_still_works() {
    let t = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let dir = t.path().join("g");
    std::fs::create_dir_all(&dir).unwrap();
    let rt = ExoLightRuntime::new();
    let spec = CapsuleSpec {
        id: "ok".into(),
        binary: "bash".into(),
        args: vec!["-c".into(), format!("echo hi >{}/x", dir.display())],
        env: HashMap::new(),
        mission_id: None,
        capsule_did: None,
        capabilities: vec![format!("io.file.write:{}", dir.display())],
    };
    rt.spawn_and_wait(&spec).unwrap();
    assert!(dir.join("x").exists());
}

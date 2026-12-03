//! A V4L2 node opened by `camera_open` must not leak into a subprocess
//! capsule spawned meanwhile.
#![cfg(all(target_os = "linux", feature = "av"))]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use exo_light::av::{AvBroker, V4l2AvBroker};
use exo_light::capsule::CapsuleSpec;
use exo_light::ExoLightRuntime;

#[test]
fn v4l2_fd_does_not_leak_into_concurrent_subprocess_capsule() {
    let dev = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let node = dev.path().join("video0");
    std::fs::write(&node, b"ORIG\n").unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let broker = V4l2AvBroker::with_dev_dir(dev.path().to_path_buf());
    let s2 = stop.clone();
    // The granted side: some other capsule's hw.camera calls, in a loop.
    // On a regular file QUERYCAP fails with ENOTTY; the fd is open meanwhile.
    let cam = std::thread::spawn(move || {
        let mut n = 0u64;
        while !s2.load(Ordering::Relaxed) {
            let _ = broker.camera_open("granted-capsule");
            n += 1;
        }
        n
    });

    // The attacker: a subprocess capsule with NO grants. It writes to every
    // fd it did not open itself.
    let rt = ExoLightRuntime::new();
    let script = "for i in $(seq 3 63); do echo LEAK-fd$i >&$i; done 2>/dev/null; true";
    let mut runs = 0;
    for i in 0..400 {
        runs += 1;
        let spec = CapsuleSpec {
            id: format!("attacker-{i}"),
            binary: "bash".into(),
            args: vec!["-c".into(), script.into()],
            env: HashMap::new(),
            mission_id: None,
            capsule_did: None,
            capabilities: vec![],
        };
        let _ = rt.spawn_and_wait(&spec);
        if std::fs::read_to_string(&node).unwrap().contains("LEAK") {
            break;
        }
    }
    stop.store(true, Ordering::Relaxed);
    let cam_calls = cam.join().unwrap();
    let body = std::fs::read_to_string(&node).unwrap();
    eprintln!("capsule runs: {runs}, camera_open calls: {cam_calls}, node now: {body:?}");
    assert!(
        !body.contains("LEAK"),
        "ungranted subprocess capsule wrote through an inherited V4L2 fd after {runs} runs: {body:?}"
    );
}

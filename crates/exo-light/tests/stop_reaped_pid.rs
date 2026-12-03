//! `stop()` must not signal the pid of a capsule that was already reaped.
//!
//! Needs deterministic pid reuse, so it runs only inside a fresh user+pid
//! namespace:
//!
//!   unshare -Urpf --mount-proc <test-binary> --ignored --test-threads=1
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::time::Duration;

use exo_light::capsule::{CapsuleRuntime, CapsuleSpec, CapsuleStatus};
use exo_light::ExoLightRuntime;

#[test]
#[ignore = "run under `unshare -Urpf --mount-proc` (see module doc)"]
fn stop_does_not_signal_reused_pid() {
    let rt = ExoLightRuntime::new();
    let spec = CapsuleSpec {
        id: "short-lived".into(),
        binary: "/bin/true".into(),
        args: vec![],
        env: HashMap::new(),
        mission_id: None,
        capsule_did: None,
        capabilities: vec![],
    };
    let info = rt.spawn(spec).unwrap();
    let CapsuleStatus::Running { pid } = info.status else {
        panic!("not running")
    };

    // Host polls status, as any supervisor does: this reaps the child.
    loop {
        match rt.status("short-lived").unwrap().unwrap().status {
            CapsuleStatus::Stopped { .. } => break,
            _ => std::thread::sleep(Duration::from_millis(10)),
        }
    }

    // Force the next pid to be the freed one (needs the pid namespace).
    std::fs::write("/proc/sys/kernel/ns_last_pid", format!("{}", pid - 1))
        .expect("ns_last_pid not writable: run inside `unshare -Urpf --mount-proc`");
    let mut victim = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    assert_eq!(
        victim.id(),
        pid,
        "pid was not reused; rerun with --test-threads=1"
    );

    rt.stop("short-lived").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let st = victim.try_wait().unwrap();
    let _ = victim.kill();
    assert!(
        st.is_none(),
        "stop() of an already-reaped capsule killed unrelated pid {pid}: {st:?}"
    );
}

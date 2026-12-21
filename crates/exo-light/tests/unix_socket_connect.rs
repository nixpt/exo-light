//! VAUDIT-3 M1: a zero-grant subprocess capsule must not reach a host
//! pathname unix socket (the session bus, pipewire, an ssh-agent).
//!
//! A network namespace isolates IP and abstract unix sockets, but a pathname
//! socket is a filesystem object, and landlock's FS rights do not gate
//! `connect()` on it. The sandbox closes it with seccomp (`Default` has no
//! socket syscalls). This test proves that end to end: the host listens on a
//! pathname socket, and a capsule with no grants tries to connect to it.
//!
//! The capsule is this test binary re-exec'd (`client_probe` below), so the
//! probe needs no python/socat on the host and makes the real syscalls.
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

use exo_light::capsule::CapsuleSpec;
use exo_light::{ExoLightRuntime, SandboxPolicy};

const CLIENT_ENV: &str = "EXO_M1_CONNECT";

/// The capsule side. A no-op unless re-exec'd with `CLIENT_ENV` set; then it
/// connects to that path and reports the outcome on stdout.
#[test]
fn client_probe() {
    let Ok(path) = std::env::var(CLIENT_ENV) else {
        return;
    };
    match UnixStream::connect(&path) {
        Ok(_) => println!("M1-CONNECTED"),
        Err(e) => println!("M1-REFUSED errno={:?} {e}", e.raw_os_error()),
    }
}

fn capsule(path: &str) -> CapsuleSpec {
    let mut env = HashMap::new();
    env.insert(CLIENT_ENV.to_string(), path.to_string());
    CapsuleSpec {
        id: "m1".into(),
        binary: std::env::current_exe().unwrap(),
        args: vec![
            "--exact".into(),
            "client_probe".into(),
            "--nocapture".into(),
            "--test-threads=1".into(),
        ],
        env,
        mission_id: None,
        capsule_did: None,
        capabilities: vec![],
    }
}

fn listener() -> (tempfile::TempDir, String, UnixListener) {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let path = dir.path().join("host.sock");
    let l = UnixListener::bind(&path).unwrap();
    l.set_nonblocking(true).unwrap();
    (dir, path.display().to_string(), l)
}

fn accepted(l: &UnixListener) -> bool {
    std::thread::sleep(Duration::from_millis(50));
    l.accept().is_ok()
}

/// Control: unsandboxed, the same probe connects. Without it a refusal could
/// be a probe that never ran.
#[test]
fn control_unsandboxed_probe_connects() {
    let (_d, path, l) = listener();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "client_probe", "--nocapture"])
        .env(CLIENT_ENV, &path)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("M1-CONNECTED"),
        "control did not connect:\n{text}"
    );
    assert!(accepted(&l), "control: listener saw no connection");
}

fn seccomp_skipped(r: &exo_light::SandboxReport) -> bool {
    r.skipped.iter().any(|s| s.primitive.starts_with("seccomp"))
}

#[test]
fn zero_grant_capsule_cannot_connect_to_host_unix_socket() {
    let (_d, path, l) = listener();
    let (code, out, err, report) = ExoLightRuntime::new()
        .spawn_and_wait_reported(&capsule(&path))
        .unwrap();
    if seccomp_skipped(&report) {
        // Non-strict and the host refused seccomp: the hole is open and the
        // report must say so. Strict is pinned by the test below.
        eprintln!(
            "SKIP: seccomp not applied on this host: {:?}",
            report.skipped
        );
        return;
    }
    assert!(
        out.contains("M1-REFUSED") || out.contains("M1-CONNECTED"),
        "probe did not run under the sandbox (exit {code:?}):\n{out}{err}\n{report:?}"
    );
    assert!(
        !out.contains("M1-CONNECTED") && !accepted(&l),
        "M1 OPEN: zero-grant capsule connected to a host unix socket:\n{out}\n{report:?}"
    );
}

/// Strict mode never runs a capsule without seccomp: it is complete or it is
/// a spawn error, and a complete run cannot connect.
#[test]
fn strict_capsule_cannot_connect_to_host_unix_socket() {
    let (_d, path, l) = listener();
    let rt = ExoLightRuntime::new().with_sandbox_policy(SandboxPolicy::strict());
    match rt.spawn_and_wait_reported(&capsule(&path)) {
        Err(e) => eprintln!("strict refused the spawn (a primitive is unavailable): {e}"),
        Ok((_code, out, err, report)) => {
            assert!(report.complete(), "strict ran incomplete: {report:?}");
            assert!(
                out.contains("M1-REFUSED"),
                "probe did not report a refusal:\n{out}{err}"
            );
            assert!(!accepted(&l), "M1 OPEN under strict");
        }
    }
}

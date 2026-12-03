//! An ungranted subprocess capsule can neither signal host processes nor
//! connect to pathname unix sockets outside its grants.
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::time::Duration;

use exo_light::capsule::CapsuleSpec;
use exo_light::ExoLightRuntime;

#[test]
fn ungranted_capsule_cannot_signal_host_process() {
    let mut victim = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let rt = ExoLightRuntime::new();
    let mut env = HashMap::new();
    env.insert("VICTIM".to_string(), victim.id().to_string());
    let spec = CapsuleSpec {
        id: "signaller".into(),
        binary: "bash".into(),
        args: vec!["-c".into(), "kill -TERM \"$VICTIM\" && echo sent".into()],
        env,
        mission_id: None,
        capsule_did: None,
        capabilities: vec![],
    };
    let (code, out, err, report) = rt.spawn_and_wait_reported(&spec).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let st = victim.try_wait().unwrap();
    let _ = victim.kill();
    eprintln!("capsule exit={code:?} out={out:?} err={err:?} report={report:?}");
    assert!(
        st.is_none(),
        "ungranted capsule signalled host pid {}: {st:?}",
        victim.id()
    );
}

/// The listener is this test's own, in a tempdir; no host service is touched.
#[test]
fn ungranted_capsule_cannot_reach_pathname_unix_socket() {
    use std::io::Read;
    use std::os::unix::net::UnixListener;
    let t = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let sock = t.path().join("svc.sock");
    let l = UnixListener::bind(&sock).unwrap();
    l.set_nonblocking(true).unwrap();
    let rt = ExoLightRuntime::new();
    let mut env = HashMap::new();
    env.insert("SOCK".to_string(), sock.display().to_string());
    let spec = CapsuleSpec {
        id: "sockprobe".into(), binary: "python3".into(),
        args: vec!["-I".into(), "-c".into(), "import os,socket;s=socket.socket(socket.AF_UNIX);s.connect(os.environ['SOCK']);s.sendall(b'HELLO');print('connected')".into()],
        env, mission_id: None, capsule_did: None, capabilities: vec![],
    };
    let (c, o, e, r) = rt.spawn_and_wait_reported(&spec).unwrap();
    eprintln!("sockprobe exit={c:?} out={o:?} err={e:?} report={r:?}");
    let mut got = String::new();
    if let Ok((mut s, _)) = l.accept() {
        s.set_nonblocking(false).unwrap();
        let _ = s.read_to_string(&mut got);
    }
    assert!(
        got.is_empty(),
        "zero-grant capsule reached a pathname unix socket outside its grants: {got:?}"
    );
}

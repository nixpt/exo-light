//! Allow/deny matrix for the subprocess sandbox (RUNTIME-1, exo-light#14).
//!
//! One `CapabilitySet` in, the same allow/deny out as the wasm and cvm1
//! backends give (`capsule-contract`'s "11 matrix cells"). The original
//! cap-equiv-proto cell list is not in this tree, so the cells below are
//! restated from the contract's two invariants (name-scoped FS caps; write
//! implies read) plus the escapes the other backends' tests cover.
//!
//! Every deny cell is only meaningful if landlock actually applied. A host
//! without it (old kernel, some containers) makes a non-strict run skip it,
//! and a "deny" assertion would then fail for the wrong reason. So each test
//! reads `SandboxReport::skipped` first and, if landlock was skipped, SAYS SO
//! on stderr and returns rather than passing silently. `strict_*` tests pin
//! the other half: strict mode must turn that skip into a spawn error.
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use exo_light::capsule::CapsuleSpec;
use exo_light::{ExoLightRuntime, SandboxPolicy, SandboxReport};

struct Fixture {
    _root: tempfile::TempDir,
    a: PathBuf, // granted read
    b: PathBuf, // granted write
    c: PathBuf, // never granted
}

fn fixture() -> Fixture {
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let mk = |n: &str, f: &str, body: &str| {
        let d = root.path().join(n);
        fs::create_dir(&d).unwrap();
        fs::write(d.join(f), body).unwrap();
        d
    };
    let a = mk("a", "in.txt", "A-DATA");
    let b = mk("b", "out.txt", "B-DATA");
    let c = mk("c", "secret.txt", "C-SECRET");
    Fixture {
        _root: root,
        a,
        b,
        c,
    }
}

fn grants(f: &Fixture) -> Vec<String> {
    vec![
        format!("io.file.read:{}", f.a.display()),
        format!("io.file.write:{}", f.b.display()),
    ]
}

fn sh(id: &str, script: &str, caps: Vec<String>) -> CapsuleSpec {
    CapsuleSpec {
        id: id.into(),
        binary: "sh".into(),
        args: vec!["-c".into(), script.into()],
        env: HashMap::new(),
        mission_id: None,
        capsule_did: None,
        capabilities: caps,
    }
}

fn run(spec: &CapsuleSpec) -> (Option<i32>, String, String, SandboxReport) {
    ExoLightRuntime::new()
        .spawn_and_wait_reported(spec)
        .unwrap()
}

fn landlock_skipped(r: &SandboxReport) -> bool {
    r.skipped
        .iter()
        .any(|s| s.primitive.starts_with("landlock"))
}

/// Run a probe; `None` (with a loud note) when landlock was not in force.
fn probe(id: &str, script: &str, caps: Vec<String>) -> Option<(i32, String)> {
    let (code, out, err, report) = run(&sh(id, script, caps));
    if landlock_skipped(&report) {
        eprintln!(
            "SKIP {id}: landlock not applied on this host: {:?}",
            report.skipped
        );
        return None;
    }
    assert!(
        report.landlock_abi.is_some(),
        "{id}: landlock in force but no ABI: {report:?}"
    );
    Some((code.unwrap_or(-1), format!("{out}{err}")))
}

fn allowed(id: &str, script: &str, caps: Vec<String>) {
    if let Some((code, out)) = probe(id, script, caps) {
        assert_eq!(code, 0, "{id}: expected ALLOW, got exit {code}: {out}");
    }
}

fn denied(id: &str, script: &str, caps: Vec<String>) {
    if let Some((code, out)) = probe(id, script, caps) {
        assert_ne!(code, 0, "{id}: expected DENY but it succeeded: {out}");
        // The denial must be the sandbox's, not a probe that failed for some
        // other reason (missing binary, bad path).
        assert!(
            out.contains("Permission denied") || out.contains("Operation not permitted"),
            "{id}: denied, but not by a permission error: {out}"
        );
    }
}

fn p(d: &Path, f: &str) -> String {
    d.join(f).display().to_string()
}

// ── the cells ────────────────────────────────────────────────────────────────

#[test]
fn cell01_read_in_read_grant_allowed() {
    let f = fixture();
    allowed(
        "c01",
        &format!("cat {} >/dev/null", p(&f.a, "in.txt")),
        grants(&f),
    );
}

#[test]
fn cell02_read_ungranted_dir_denied() {
    let f = fixture();
    denied("c02", &format!("cat {}", p(&f.c, "secret.txt")), grants(&f));
}

#[test]
fn cell03_write_in_read_only_grant_denied() {
    let f = fixture();
    denied(
        "c03",
        &format!("echo x > {}", p(&f.a, "new.txt")),
        grants(&f),
    );
    assert!(!f.a.join("new.txt").exists());
}

#[test]
fn cell04_write_in_write_grant_allowed() {
    let f = fixture();
    allowed(
        "c04",
        &format!("echo ok > {}", p(&f.b, "new.txt")),
        grants(&f),
    );
    // Only when landlock ran does the file have to exist; allowed() returned.
}

#[test]
fn cell05_write_grant_implies_read() {
    let f = fixture();
    allowed(
        "c05",
        &format!("cat {} >/dev/null", p(&f.b, "out.txt")),
        grants(&f),
    );
}

#[test]
fn cell06_write_ungranted_dir_denied() {
    let f = fixture();
    denied(
        "c06",
        &format!("echo x > {}", p(&f.c, "new.txt")),
        grants(&f),
    );
    assert!(!f.c.join("new.txt").exists());
}

#[test]
fn cell07_dotdot_escape_from_grant_denied() {
    let f = fixture();
    // Path starts in a granted dir and climbs into the ungranted sibling.
    let escape = format!("{}/../c/secret.txt", f.a.display());
    denied("c07", &format!("cat {escape}"), grants(&f));
}

#[test]
fn cell08_symlink_planted_in_grant_not_followed_out() {
    let f = fixture();
    std::os::unix::fs::symlink(f.c.join("secret.txt"), f.b.join("link")).unwrap();
    denied("c08", &format!("cat {}", p(&f.b, "link")), grants(&f));
}

#[test]
fn cell09_truncate_through_read_grant_denied() {
    let f = fixture();
    denied("c09", &format!(": > {}", p(&f.a, "in.txt")), grants(&f));
    assert_eq!(fs::read_to_string(f.a.join("in.txt")).unwrap(), "A-DATA");
}

#[test]
fn cell10_named_capability_refused_at_spawn() {
    let f = fixture();
    let mut caps = grants(&f);
    caps.push("test.echo".into());
    let err = ExoLightRuntime::new()
        .spawn_and_wait_reported(&sh("c10", "true", caps))
        .unwrap_err()
        .to_string();
    assert!(err.contains("cannot enforce named capability"), "{err}");
}

#[test]
fn cell11_no_grants_means_no_user_data() {
    let f = fixture();
    denied("c11", &format!("cat {}", p(&f.a, "in.txt")), vec![]);
}

/// Positive control for the deny cells: the very read cell02 denies is
/// allowed once its directory is granted, so the denials are the grant set's
/// doing and not a broken probe.
#[test]
fn control_same_read_allowed_when_granted() {
    let f = fixture();
    let mut caps = grants(&f);
    caps.push(format!("io.file.read:{}", f.c.display()));
    allowed(
        "ctl",
        &format!("cat {} >/dev/null", p(&f.c, "secret.txt")),
        caps,
    );
}

// ── beyond the matrix: what the OS sandbox adds ─────────────────────────────

#[test]
fn environment_is_cleared_under_the_sandbox() {
    std::env::set_var("EXO_SANDBOX_TEST_SECRET", "leak");
    let (code, out, _e, _r) = run(&sh("env", "echo \"[${EXO_SANDBOX_TEST_SECRET}]\"", vec![]));
    assert_eq!(code, Some(0));
    assert_eq!(out.trim(), "[]");
}

#[test]
fn report_is_surfaced_and_spawn_still_runs_when_nonstrict() {
    let (code, _o, _e, report) = run(&sh("rep", "true", vec![]));
    assert_eq!(
        code,
        Some(0),
        "non-strict must run even if primitives were skipped: {report:?}"
    );
    assert!(!report.strict);
    eprintln!("sandbox report on this host: {report:?}");
}

#[test]
fn spawn_path_keeps_report_per_capsule() {
    use exo_light::capsule::CapsuleRuntime;
    let rt = ExoLightRuntime::new();
    rt.spawn(sh("kept", "sleep 0", vec![])).unwrap();
    let r = rt
        .sandbox_report("kept")
        .expect("report kept for a spawned capsule");
    assert!(r.sandboxed);
    assert!(rt.sandbox_report("nope").is_none());
}

#[test]
fn strict_turns_a_skipped_primitive_into_a_spawn_error_or_runs_complete() {
    let rt = ExoLightRuntime::new().with_sandbox_policy(SandboxPolicy::strict());
    match rt.spawn_and_wait_reported(&sh("strict", "true", vec![])) {
        Ok((code, _, _, report)) => {
            assert_eq!(code, Some(0));
            assert!(
                report.complete(),
                "strict success must be a complete sandbox: {report:?}"
            );
        }
        Err(e) => {
            eprintln!("strict refused on this host (expected where userns/landlock are off): {e}")
        }
    }
}

/// No network by default: a loopback listener on the host is unreachable from
/// the capsule's own network namespace. Only meaningful where the namespace
/// was created; where it was skipped the report says "net_ns" and this test
/// instead asserts the honest converse (the connect works, and was reported).
#[test]
fn network_is_denied_by_default_or_reported_as_skipped() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let script = format!("exec 3<>/dev/tcp/127.0.0.1/{port}");
    let mk = |id: &str| CapsuleSpec {
        binary: "bash".into(),
        ..sh(id, &script, vec![])
    };

    // Control: the same probe, unsandboxed, connects. Without this a deny
    // could just be a missing bash.
    let bare = std::process::Command::new("bash")
        .args(["-c", &script])
        .status()
        .unwrap();
    assert!(
        bare.success(),
        "control: bare bash could not reach the listener"
    );

    let (code, _o, err, report) = ExoLightRuntime::new()
        .spawn_and_wait_reported(&mk("net"))
        .unwrap();
    // zandbox 0.1.1 drops the whole namespace set under the one name `user_ns`.
    let net_skipped = report
        .skipped
        .iter()
        .any(|s| matches!(s.primitive.as_str(), "net_ns" | "user_ns"));
    if net_skipped {
        eprintln!("net_ns skipped on this host (reported): connect {code:?}");
        assert_eq!(
            code,
            Some(0),
            "net_ns skipped, so the network is open: {err}"
        );
    } else {
        assert_ne!(
            code,
            Some(0),
            "network namespace applied but the connect succeeded"
        );
    }
}

/// bigbro's finding on #15: every `bash -c` capsule printed
/// `bash: /etc/bash.bashrc: Permission denied` because /etc was not readable.
#[test]
fn bash_dash_c_with_no_grants_is_quiet() {
    if std::process::Command::new("bash")
        .arg("-c")
        .arg("true")
        .status()
        .is_err()
    {
        eprintln!("SKIP: no bash on this host");
        return;
    }
    let mk = |id: &str| CapsuleSpec {
        binary: "bash".into(),
        ..sh(id, "echo hi", vec![])
    };
    let (code, out, err, report) = ExoLightRuntime::new()
        .spawn_and_wait_reported(&mk("bash"))
        .unwrap();
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(out.trim(), "hi");
    assert!(
        !err.contains("Permission denied"),
        "bash printed a permission error under an empty grant: {err:?} (report {report:?})"
    );
}

/// Name and user lookups, TLS roots and git config live in /etc.
#[test]
fn etc_is_readable_but_not_writable_with_no_grants() {
    allowed("etc-read", "cat /etc/passwd >/dev/null", vec![]);
    denied("etc-write", "echo x > /etc/exo-light-probe", vec![]);
}

/// Regression for a flake found while writing the test above: with a SOCKET
/// on the host's stdin (ssh, some harnesses) a non-interactive `bash -c`
/// sources ~/.bashrc and the sandbox denies it. A capsule's stdin is
/// /dev/null, so the host's must not matter. Re-runs that test with a socket
/// as the child's stdin.
#[test]
fn bash_c_is_quiet_even_when_the_host_stdin_is_a_socket() {
    use std::os::unix::net::UnixStream;
    let (a, _keep) = UnixStream::pair().unwrap();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "bash_dash_c_with_no_grants_is_quiet",
            "--nocapture",
        ])
        .stdin(std::process::Stdio::from(std::os::fd::OwnedFd::from(a)))
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(text.contains("1 passed"), "inner test did not run:\n{text}");
}

//! The grant / deny / scope behaviour of the browser runner, natively, on the
//! committed sample capsules.

use std::collections::BTreeMap;
use std::path::PathBuf;

use exo_light_web::{run, CapsuleRequest, Denial, RunRequest};

fn sample(name: &str) -> (CapsuleRequest, Vec<u8>, BTreeMap<String, String>) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("samples").join(name);
    let spec = serde_json::from_str(&std::fs::read_to_string(dir.join("spec.json")).unwrap()).unwrap();
    let files = serde_json::from_str(&std::fs::read_to_string(dir.join("files.json")).unwrap()).unwrap();
    (spec, std::fs::read(dir.join("capsule.cvm1")).unwrap(), files)
}

fn run_sample(name: &str, grants: &[&str]) -> exo_light_web::RunResult {
    let (spec, blob, files) = sample(name);
    run(&RunRequest { spec, blob, grants: grants.iter().map(|g| g.to_string()).collect(), files, max_steps: None })
}

fn notes() -> String {
    sample("wordcount").2["/data/in/notes.txt"].clone()
}

#[test]
fn wordcount_granted_counts_words() {
    let r = run_sample("wordcount", &["io.file.read:/data/in"]);
    assert!(r.ok, "{:?}", r.error);
    let words = notes().split_whitespace().count();
    assert_eq!(r.output, format!("reading /data/in/notes.txt\nwords: {words}\n"));
    assert!(r.denied.is_empty());
    assert!(r.steps > 0);
}

#[test]
fn wordcount_ungranted_is_refused_and_keeps_prior_output() {
    let r = run_sample("wordcount", &[]);
    assert!(!r.ok);
    assert_eq!(r.output, "reading /data/in/notes.txt\n");
    assert_eq!(
        r.denied,
        vec![Denial { cap: "io.file.read:/data/in".into(), detail: "not granted (no host handler)".into() }]
    );
}

#[test]
fn report_with_both_grants_writes_the_report() {
    let r = run_sample("report", &["io.file.read:/data/in", "io.file.write:/data/out"]);
    assert!(r.ok, "{:?}", r.error);
    let n = notes();
    assert_eq!(r.output, format!("read {} bytes\nwrote /data/out/report.txt\n", n.len()));
    assert_eq!(r.files["/data/out/report.txt"], format!("bytes: {}\nlines: {}\n", n.len(), n.lines().count()));
    assert_eq!(r.files["/data/in/notes.txt"], n, "inputs come back unchanged");
}

#[test]
fn report_with_read_only_cannot_write() {
    let r = run_sample("report", &["io.file.read:/data/in"]);
    assert!(!r.ok);
    assert_eq!(r.output, format!("read {} bytes\n", notes().len()));
    assert_eq!(r.denied.len(), 1);
    assert_eq!(r.denied[0].cap, "io.file.write:/data/out");
    assert!(!r.files.contains_key("/data/out/report.txt"));
}

#[test]
fn passwd_through_data_in_grant_is_scope_refused() {
    let r = run_sample("passwd", &["io.file.read:/data/in"]);
    assert!(!r.ok);
    assert!(r.output.starts_with("notes ok ("), "{}", r.output);
    assert!(r.output.ends_with("now trying /etc/passwd through the /data/in grant\n"), "{}", r.output);
    assert!(!r.output.contains("root:"), "passwd contents must not leak");
    assert_eq!(r.denied.len(), 1);
    assert_eq!(r.denied[0].cap, "io.file.read:/data/in");
    assert!(r.denied[0].detail.contains("escapes capability scope"), "{}", r.denied[0].detail);
}

#[test]
fn granting_what_was_not_requested_is_an_error_not_a_widen() {
    let r = run_sample("passwd", &["io.file.read:/data/in", "io.file.read:/etc"]);
    assert!(!r.ok);
    assert_eq!(r.steps, 0, "must not run");
    assert!(r.error.as_deref().unwrap().contains("was not requested"), "{:?}", r.error);
    // Write where only read was requested is a widen too.
    let r = run_sample("wordcount", &["io.file.write:/data/in"]);
    assert!(r.error.as_deref().unwrap().contains("was not requested"), "{:?}", r.error);
}

#[test]
fn narrowing_a_request_is_allowed() {
    // read under a requested write, and a subdirectory of a requested scope
    let r = run_sample("report", &["io.file.read:/data/in", "io.file.read:/data/out", "io.file.read:/data/in/sub"]);
    assert_eq!(r.denied.len(), 1, "the write is still not granted");
    assert_eq!(r.denied[0].cap, "io.file.write:/data/out");
}

#[test]
fn non_normal_scopes_are_refused() {
    let r = run_sample("wordcount", &["io.file.read:/data/in/../.."]);
    assert!(r.error.as_deref().unwrap().contains("normalized"), "{:?}", r.error);
    let (mut spec, blob, files) = sample("wordcount");
    spec.capabilities = vec!["io.file.read:/data/in/../in".into()];
    let r = run(&RunRequest { spec, blob, grants: vec![], files, max_steps: None });
    assert!(r.error.as_deref().unwrap().contains("normalized"), "{:?}", r.error);
}

#[test]
fn bad_input_is_reported_not_panicked() {
    let (spec, _, files) = sample("wordcount");
    let r = run(&RunRequest { spec: spec.clone(), blob: b"nope".to_vec(), grants: vec![], files: files.clone(), max_steps: None });
    assert!(r.error.as_deref().unwrap().contains("CVM1"), "{:?}", r.error);
    let mut bad = files.clone();
    bad.insert("relative/path".into(), "x".into());
    let (_, blob, _) = sample("wordcount");
    let r = run(&RunRequest { spec, blob, grants: vec![], files: bad, max_steps: None });
    assert!(r.error.as_deref().unwrap().contains("not absolute"), "{:?}", r.error);
}

#[test]
fn step_budget_applies() {
    let (spec, blob, files) = sample("wordcount");
    let r = run(&RunRequest { spec, blob, grants: vec!["io.file.read:/data/in".into()], files, max_steps: Some(20) });
    assert!(!r.ok);
    assert!(r.error.as_deref().unwrap().contains("instruction quota"), "{:?}", r.error);
}

#[test]
fn inspect_reports_declared_permissions() {
    let (_, blob, _) = sample("report");
    let info = exo_light_web::inspect(&blob).unwrap();
    assert_eq!(info.name.as_deref(), Some("report"));
    for p in ["io.file.read:/data/in", "io.file.write:/data/out", "io.print", "str.len", "str.concat"] {
        assert!(info.permissions.iter().any(|x| x == p), "{p} missing from {:?}", info.permissions);
    }
}

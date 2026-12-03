//! Run exo-light CVM1 capsules in the browser, with real capability grants.
//!
//! A capsule *requests* capabilities (its spec); the host *grants* a subset
//! (what the user ticked); the granted set alone drives enforcement. This
//! crate is the wasm-bindgen surface over exo-light's own crush-vm path —
//! [`ExoLightRuntime::run_cvm1_blob`] — and adds no permission logic of its
//! own:
//!
//! - grants are parsed into a `capsule_contract::CapabilitySet` and handed to
//!   exo-light exactly as a native `CapsuleSpec.capabilities`;
//! - exo-light's `CrushCapEnforcer` turns each `io.file.*` grant into a
//!   `FileCap` handler, backed here by an in-memory [`MemFs`] instead of
//!   `std::fs` (the only browser-specific piece, and it lives in exo-light:
//!   `exo_light::fs_store`), with the same canonicalize-and-contain scope check;
//! - an ungranted capability has no handler, so crush-vm answers "unknown
//!   capability"; an undeclared one is refused by crush-vm's native manifest
//!   gate. Neither is checked here.
//!
//! What this crate does check is the *request*, before anything runs: every
//! grant must be covered by the spec's requested set (a grant may narrow a
//! request, never widen it), and every filesystem scope must already be in
//! normal form (no `..`), so a scope string means what it looks like.
//!
//! JS API (see `README.md`):
//!
//! ```js
//! run_capsule({ spec: { id, capabilities }, blob: Uint8Array, grants: [...],
//!               files: { "/data/in/notes.txt": "..." }, max_steps?: number })
//!   // -> { ok, output, error?, denied: [{ cap, detail }], files: {...}, steps }
//! inspect_capsule(blob) // -> { name, entry, permissions }
//! ```

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use capsule_contract::{CapView, CapabilitySet, FsMode};
use exo_light::capsule::CapsuleSpec;
use exo_light::{ExoLightRuntime, FsStore, MemFs};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

/// Step budget when the caller gives none. Lower than exo-light's native
/// default (30M), because the browser runs it on the page's main thread.
pub const DEFAULT_MAX_STEPS: usize = 10_000_000;

/// The capsule's own description: who it is and what it asks for.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CapsuleRequest {
    pub id: String,
    /// Requested capabilities, in contract wire form
    /// (`io.file.read:/data/in`, `io.file.write:/data/out`, named caps).
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct RunRequest {
    pub spec: CapsuleRequest,
    /// The compiled `.cvm1` blob (`crush_vm::Program::to_blob`).
    #[serde(with = "serde_bytes")]
    pub blob: Vec<u8>,
    /// What the host grants. Must be covered by `spec.capabilities`.
    #[serde(default)]
    pub grants: Vec<String>,
    /// The in-memory filesystem the capsule's FS grants see, by absolute path.
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    #[serde(default)]
    pub max_steps: Option<usize>,
}

/// One refused capability call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Denial {
    pub cap: String,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct RunResult {
    /// The capsule ran and halted normally.
    pub ok: bool,
    /// Everything the capsule printed, including before a refusal.
    pub output: String,
    /// Why the run failed or never started.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Refused capability calls (a run stops at the first, so 0 or 1).
    pub denied: Vec<Denial>,
    /// The filesystem after the run: the inputs plus anything written.
    pub files: BTreeMap<String, String>,
    pub steps: usize,
}

#[derive(Debug, Serialize)]
pub struct CapsuleInfo {
    pub name: Option<String>,
    pub entry: Option<String>,
    /// What the blob's own manifest declares (crush-vm's native gate list).
    pub permissions: Vec<String>,
}

impl RunResult {
    fn refused_to_start(error: String, files: &BTreeMap<String, String>) -> Self {
        Self { ok: false, output: String::new(), error: Some(error), denied: Vec::new(), files: files.clone(), steps: 0 }
    }
}

/// Is every grant covered by the request? A grant may narrow a request
/// (`io.file.read:/data/in/sub` under a requested `io.file.read:/data/in`,
/// or read under a requested write) but never widen it. Uses the contract's
/// own containment rules (`allows_fs` / `allows_name`).
fn check_grants(requested: &CapabilitySet, granted: &CapabilitySet, id: &str) -> Result<(), String> {
    for g in granted {
        let covered = match g.view() {
            CapView::FsRead(d) => requested.allows_fs(FsMode::Read, d),
            CapView::FsWrite(d) => requested.allows_fs(FsMode::Write, d),
            CapView::Named(n) => requested.allows_name(n),
        };
        if !covered {
            return Err(format!(
                "grant `{}` was not requested by capsule `{id}` (a grant can narrow the request, never widen it)",
                g.name()
            ));
        }
    }
    Ok(())
}

/// The contract accepts any absolute scope; `allows_fs` compares components
/// literally while `FileCap` canonicalizes, so `/data/in/../..` would look
/// covered by a `/data/in` request and then mean `/`. Refuse anything not
/// already in normal form.
fn check_scopes(set: &CapabilitySet, what: &str) -> Result<(), String> {
    for c in set {
        if let Some(d) = c.fs_scope() {
            let normal = MemFs::normalize(d).map_err(|e| format!("{what} capability `{}`: {e}", c.name()))?;
            if normal != d {
                return Err(format!(
                    "{what} capability `{}`: scope must be a normalized absolute path (no `..`); did you mean `{}`?",
                    c.name(),
                    normal.display()
                ));
            }
        }
    }
    Ok(())
}

/// Turn the VM error that stopped a run into a denial, if it was one.
/// Reporting only — the refusal itself already happened in crush-vm or in
/// exo-light's handler.
fn classify(err: &crush_vm::VmError) -> Option<Denial> {
    use crush_vm::VmError;
    match err {
        VmError::CapNotDeclared(cap) => Some(Denial {
            cap: cap.clone(),
            detail: "not declared in the capsule's own manifest (crush-vm native gate)".into(),
        }),
        VmError::CapDenied(cap) => Some(Denial { cap: cap.clone(), detail: "denied by crush-vm".into() }),
        // Handler errors arrive as "<cap>: <message>"; a bare name means no
        // handler was registered, i.e. the capability was not granted.
        VmError::UnknownCap(msg) => match msg.split_once(": ") {
            None => Some(Denial { cap: msg.clone(), detail: "not granted (no host handler)".into() }),
            Some((cap, detail)) if detail.contains("escapes capability scope") => {
                Some(Denial { cap: cap.to_string(), detail: detail.to_string() })
            }
            Some(_) => None,
        },
        _ => None,
    }
}

/// Run one capsule. Never panics on bad input; everything comes back in the
/// result.
pub fn run(req: &RunRequest) -> RunResult {
    let id = &req.spec.id;
    let requested = match CapabilitySet::from_crush_permissions(&req.spec.capabilities) {
        Ok(s) => s,
        Err(e) => return RunResult::refused_to_start(format!("invalid requested capability on `{id}`: {e}"), &req.files),
    };
    let granted = match CapabilitySet::from_crush_permissions(&req.grants) {
        Ok(s) => s,
        Err(e) => return RunResult::refused_to_start(format!("invalid grant on `{id}`: {e}"), &req.files),
    };
    if let Err(e) = check_scopes(&requested, "requested")
        .and_then(|_| check_scopes(&granted, "granted"))
        .and_then(|_| check_grants(&requested, &granted, id))
    {
        return RunResult::refused_to_start(e, &req.files);
    }

    let fs = Arc::new(MemFs::new());
    for (path, contents) in &req.files {
        if let Err(e) = fs.insert_file(path, contents.as_bytes()) {
            return RunResult::refused_to_start(format!("file `{path}`: {e}"), &req.files);
        }
    }
    // A granted directory exists, empty if no file was given under it — the
    // mount point a preopen would provide. Ungranted directories get nothing.
    for c in &granted {
        if let Some(d) = c.fs_scope() {
            if let Err(e) = fs.create_dir_all(d) {
                return RunResult::refused_to_start(format!("granted scope `{}`: {e}", d.display()), &req.files);
            }
        }
    }

    let spec = CapsuleSpec {
        id: id.clone(),
        binary: format!("{id}.cvm1").into(),
        args: Vec::new(),
        env: Default::default(),
        mission_id: None,
        capsule_did: None,
        capabilities: req.grants.clone(),
    };
    let store: Arc<dyn FsStore> = fs.clone();
    let max_steps = req.max_steps.unwrap_or(DEFAULT_MAX_STEPS);
    let run = match ExoLightRuntime::new().run_cvm1_blob(&spec, &req.blob, store, Some(max_steps)) {
        Ok(run) => run,
        Err(e) => return RunResult::refused_to_start(format!("{e:#}"), &req.files),
    };

    let files = fs
        .files()
        .into_iter()
        .map(|(p, bytes)| (path_string(&p), String::from_utf8_lossy(&bytes).into_owned()))
        .collect();
    RunResult {
        ok: run.error.is_none(),
        output: run.output,
        denied: run.error.as_ref().and_then(classify).into_iter().collect(),
        error: run.error.map(|e| e.to_string()),
        files,
        steps: run.steps,
    }
}

/// What a compiled capsule declares, without running it.
pub fn inspect(blob: &[u8]) -> Result<CapsuleInfo, String> {
    let program = crush_vm::Program::from_blob(blob).map_err(|e| format!("decoding CVM1 blob: {e}"))?;
    Ok(CapsuleInfo { name: program.manifest.name, entry: program.manifest.entry, permissions: program.manifest.permissions })
}

fn path_string(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

// ── JS surface ───────────────────────────────────────────────────────────────

fn to_js<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    // json_compatible: maps become plain objects, not JS `Map`s.
    value
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Run a capsule: `{ spec, blob, grants, files, max_steps? }` →
/// `{ ok, output, error?, denied, files, steps }`. Throws only when the
/// request object itself is malformed; a refused grant or a refused call is
/// a normal result with `ok: false`.
#[wasm_bindgen]
pub fn run_capsule(request: JsValue) -> Result<JsValue, JsValue> {
    let req: RunRequest =
        serde_wasm_bindgen::from_value(request).map_err(|e| JsValue::from_str(&format!("bad run_capsule request: {e}")))?;
    to_js(&run(&req))
}

/// `{ name, entry, permissions }` from a compiled blob's manifest.
#[wasm_bindgen]
pub fn inspect_capsule(blob: &[u8]) -> Result<JsValue, JsValue> {
    let info = inspect(blob).map_err(|e| JsValue::from_str(&e))?;
    to_js(&info)
}

/// The exo-light-web crate version.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

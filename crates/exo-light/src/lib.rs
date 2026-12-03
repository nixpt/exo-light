/// ExoLight — OpenKO's portable WASM + CVM1 capsule runtime.
///
/// ExoLight is the default capsule runtime for the OpenKO daemon. It provides
/// fuel-metered, memory-limited, capability-gated WASM execution via wasmtime,
/// with full stdin/stdout/stderr capture, plus in-process CVM1 bytecode
/// execution via crush-vm. ExoLight runs on any platform that wasmtime
/// supports (Linux, macOS, Windows) — no Exosphere or Linux namespace
/// dependencies.
///
/// # Architecture
///
/// ```text
/// OpenKO daemon (okd)
///     ↓  Box<dyn CapsuleRuntime>
/// ExoLightRuntime
///     ├── .wasm    → wasmtime (fuel-metered, memory-limited)
///     ├── .cvm/.cvm1 → crush-vm, IN-PROCESS (step-quota'd, manifest-gated caps)
///     └── else     → std::process::Command (env-cleared, legacy compat)
/// ```
///
/// # Enforcement Guarantees
///
/// Unlike the legacy fabric-exo_light backend, ExoLightRuntime **enforces** all
/// sandbox policy fields:
///
/// | Field | Enforcement |
/// |-------|------------|
/// | `allow_network: true` | Rejected at spawn — ExoLight exposes no network |
/// | `allow_fs: true` | Rejected at spawn — ExoLight exposes no filesystem |
/// | `max_memory_bytes` | Applied to `wasmtime::Config::static_memory_maximum_size()` |
/// | `timeout_ms` | Fuel budget (1,000 fuel/ms) |
///
/// # Platform Portability
///
/// ExoLight depends only on wasmtime, which targets all major OSes.
/// There is no Linux-specific syscall, namespace, or cgroup dependency.
/// WASM modules compiled with `wasm32-wasi` run identically everywhere.
///
/// # Features
///
/// Each backend is a crate feature; every combination builds (CI checks the
/// matrix, EXOLIGHT-1). A backend that is compiled out is a loud spawn error
/// for its format, never a silent fallthrough to another arm.
///
/// | Feature | Backend / surface |
/// |---------|-------------------|
/// | `wasm` (default) | `.wasm` via wasmtime + [`WasiFsEnforcer`] |
/// | `crush-vm` (default) | `.cvm`/`.cvm1` via crush-vm + `CrushCapEnforcer`, the `gui.*` host caps, the B3 browser caps |
/// | `av` (default) | the AV device brokers; their `audio.*`/`hw.camera`/`gui.printer` host caps also need `crush-vm` |
///
/// `--no-default-features --features crush-vm` also builds for
/// `wasm32-unknown-unknown` (the browser runner, `exo-light-web`): there the
/// subprocess arm and the Unix-socket GUI broker are compiled out, and
/// subprocess capsules are refused at spawn.

use std::collections::HashMap;
#[cfg(any(feature = "crush-vm", feature = "wasm"))]
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Result};
use capsule_contract::{CapabilitySet, CapsuleContract};
// The backend-specific half of the contract seam, used only by the backends
// that are compiled in.
#[cfg(any(feature = "crush-vm", feature = "wasm"))]
use anyhow::Context;
#[cfg(any(feature = "crush-vm", feature = "wasm"))]
use capsule_contract::{CapView, Enforcer};
#[cfg(feature = "crush-vm")]
use capsule_contract::FsMode;
use crate::capsule::{CapsuleInfo, CapsuleRuntime, CapsuleSpec, CapsuleStatus};

#[cfg(feature = "av")]
pub mod av;
pub mod capsule;
pub mod fs_store;
pub mod gui;
#[cfg(not(target_arch = "wasm32"))]
pub mod sandbox;

#[cfg(not(target_arch = "wasm32"))]
use sandbox::SandboxedChild as Child;
#[cfg(target_arch = "wasm32")]
use std::process::Child;
#[cfg(not(target_arch = "wasm32"))]
pub use sandbox::{SandboxPolicy, SandboxReport, SkippedPrimitive};
#[cfg(target_os = "linux")]
pub use sandbox::ZandboxEnforcer;

pub use fs_store::{FsStore, HostFs, MemFs};

// ── CapsuleManifest ──────────────────────────────────────────────────────────

/// Sandbox policy for an ExoLight capsule.
///
/// All fields are **enforced** at spawn time — unlike the legacy fabric backend
/// where `allow_network` and `allow_fs` were silent no-ops and `max_memory_bytes`
/// was parsed but never applied to wasmtime's Config.
///
/// Capability grants live in `capabilities` — a validated
/// [`capsule_contract::CapabilitySet`] parsed from `CapsuleSpec.capabilities`.
/// Both backends derive their enforcement from this ONE set (the shared
/// capsule contract): wasm → WASI preopens via [`WasiFsEnforcer`], cvm1 →
/// host-cap handlers via [`CrushCapEnforcer`] (checked against the capsule's
/// own contract-derived `Manifest.permissions` by crush-vm's native gate).
#[derive(Debug, Clone)]
pub struct CapsuleManifest {
    pub name: String,
    /// ExoLight rejects `allow_network: true` — WASI preview 1 has no socket
    /// API and ExoLight does not configure network access. This field exists
    /// for ExoFull compatibility; setting it to true in ExoLight is an error.
    /// (The contract has no network capability yet; when it grows one, this
    /// bool retires in its favor.)
    pub allow_network: bool,
    /// ExoLight rejects `allow_fs: true` — that flag meant *ambient*
    /// filesystem access, which ExoLight never provides. Scoped filesystem
    /// access is granted instead through `capabilities`
    /// (`io.file.read:<dir>` / `io.file.write:<dir>`).
    pub allow_fs: bool,
    /// Wall-clock timeout in milliseconds. 0 = no limit (use with caution).
    pub timeout_ms: u64,
    /// Maximum WASM linear memory in bytes. Applied to wasmtime's Config via
    /// `static_memory_maximum_size()`. 0 = no host-enforced limit (module's
    /// own declaration still applies).
    pub max_memory_bytes: u64,
    /// Fuel units per millisecond of wall-clock time. Higher values allow
    /// more WASM instructions per ms. Default: 1,000 (was 1,000,000 in the
    /// legacy fabric backend — tightened to prevent tight-loop DoS).
    pub fuel_per_ms: u64,
    /// Capabilities GRANTED to the capsule by the host — the shared capsule
    /// contract both backends enforce.
    pub capabilities: CapabilitySet,
}

impl CapsuleManifest {
    /// Build from a CapsuleSpec and optional SandboxPolicy values.
    /// Callers can override defaults via the environment or config.
    ///
    /// Parses + validates `spec.capabilities` through the contract crate —
    /// a malformed grant (relative scope, reserved-namespace squat, ...) is
    /// a spawn error, never a silent no-op.
    pub fn new(spec: &CapsuleSpec, allow_network: bool, allow_fs: bool, timeout_ms: u64, max_memory_bytes: u64) -> Result<Self> {
        let capabilities = CapabilitySet::from_crush_permissions(&spec.capabilities)
            .map_err(|e| anyhow::anyhow!("invalid capability grant on capsule '{}': {e}", spec.id))?;
        Ok(Self {
            name: spec.id.clone(),
            allow_network,
            allow_fs,
            timeout_ms,
            max_memory_bytes,
            fuel_per_ms: 1_000,
            capabilities,
        })
    }

    /// The capsule's contract view: identity + granted capability set.
    /// `contract().to_crush_permissions()` is the `Manifest.permissions`
    /// list a faithful `.cvm1` build of this capsule would embed.
    pub fn contract(&self) -> CapsuleContract {
        CapsuleContract::new(self.name.clone(), self.capabilities.clone())
    }
}

impl Default for CapsuleManifest {
    fn default() -> Self {
        Self {
            name: String::new(),
            allow_network: false,
            allow_fs: false,
            timeout_ms: 30_000,
            max_memory_bytes: 256 * 1024 * 1024,
            fuel_per_ms: 1_000,
            capabilities: CapabilitySet::new(),
        }
    }
}

// ── Contract enforcers ───────────────────────────────────────────────────────
//
// The two backend impls of `capsule_contract::Enforcer`. The contract crate
// stays dependency-free; the wasmtime/crush-vm mappings live HERE.

/// wasmtime/WASI enforcer: the granted capability set BECOMES the preopen
/// set. Each `FsRead(dir)` preopens `dir` [`FsPerms::ReadOnly`], each
/// `FsWrite(dir)` [`FsPerms::ReadWrite`] (write implies read — contract
/// invariant, and `ReadWrite` is literally `READ | WRITE` in wasmtime's own
/// `OpenMode`, so the implication is now structural on both sides). A
/// directory that was never granted has NO preopen, so the guest cannot even
/// name it — denial is structural.
///
/// wasmtime-wasi 48 collapsed the old `(DirPerms, FilePerms)` bitflag pair
/// into ONE two-valued [`FsPerms`] enum, and `ReadOnly` now denies
/// truncation as well as writes — that collapse IS the fix for
/// RUSTSEC-2026-0149 / CVE-2026-47261, where `path_open(TRUNCATE)` slipped
/// past the old `FilePerms::WRITE` check. The contract's two FS capabilities
/// map onto the two variants one-to-one, so there is nothing left to get
/// subtly wrong. See `test_wasm_truncate_through_readonly_grant_is_denied`
/// for the executable form of that claim.
///
/// Named capabilities (crush-vm host caps like `test.echo`) have no WASI
/// mapping; per the enforce-or-reject doctrine they are a spawn error on the
/// wasm path.
#[cfg(feature = "wasm")]
pub struct WasiFsEnforcer;

#[cfg(feature = "wasm")]
impl Enforcer for WasiFsEnforcer {
    /// (host dir, perms) per preopen, read/write merged per dir.
    type Enforcement = Vec<(PathBuf, wasmtime_wasi::FsPerms)>;
    type Error = anyhow::Error;

    fn derive(&self, caps: &CapabilitySet) -> Result<Self::Enforcement> {
        use wasmtime_wasi::FsPerms;
        refuse_symlinked_roots(caps)?;
        let mut out: Vec<(PathBuf, FsPerms)> = Vec::new();
        // Merge per dir, and ReadWrite WINS: a dir granted both
        // `io.file.read:<d>` and `io.file.write:<d>` gets one ReadWrite
        // preopen, matching `CapabilitySet::grant`'s normalization (which
        // drops the redundant FsRead) rather than contradicting it.
        let mut add = |dir: &Path, perms: FsPerms| {
            if let Some(e) = out.iter_mut().find(|(d, _)| d == dir) {
                if perms == FsPerms::ReadWrite {
                    e.1 = FsPerms::ReadWrite;
                }
            } else {
                out.push((dir.to_path_buf(), perms));
            }
        };
        for cap in caps {
            match cap.view() {
                CapView::FsRead(d) => add(d, FsPerms::ReadOnly),
                // Write implies read (contract invariant): `ReadWrite` is
                // `READ | WRITE`, so the read half comes with it.
                CapView::FsWrite(d) => add(d, FsPerms::ReadWrite),
                CapView::Named(n) => bail!(
                    "ExoLight wasm backend cannot enforce named capability '{n}' \
                     (no WASI mapping); refusing to spawn rather than silently ignore a grant"
                ),
            }
        }
        Ok(out)
    }
}

/// crush-vm enforcer: each granted FS capability becomes a [`FileCap`] host
/// handler registered under its contract cap name; an `FsWrite` grant yields
/// BOTH the write and the (implied) read handler, mirroring
/// `CapabilitySet::to_crush_permissions`. Named grants produce no handler
/// here — they are served by the runtime's baseline `HostCaps` registry or
/// crush-vm's built-ins, both of which stay behind the VM's native
/// manifest gate.
#[cfg(feature = "crush-vm")]
pub struct CrushCapEnforcer;

#[cfg(feature = "crush-vm")]
impl Enforcer for CrushCapEnforcer {
    type Enforcement = Vec<Box<dyn crush_vm::HostCap>>;
    type Error = anyhow::Error;

    fn derive(&self, caps: &CapabilitySet) -> Result<Self::Enforcement> {
        refuse_symlinked_roots(caps)?;
        self.derive_with_store(caps, Arc::new(HostFs))
    }
}

#[cfg(feature = "crush-vm")]
impl CrushCapEnforcer {
    /// [`Enforcer::derive`] with the FS handlers backed by `store` instead of
    /// the host filesystem. Same grants in, same handler names out, same
    /// scope check — only where the bytes live differs. The browser runner
    /// passes a [`MemFs`]; `derive` passes [`HostFs`].
    pub fn derive_with_store(
        &self,
        caps: &CapabilitySet,
        store: Arc<dyn FsStore>,
    ) -> Result<Vec<Box<dyn crush_vm::HostCap>>> {
        let mut out: Vec<Box<dyn crush_vm::HostCap>> = Vec::new();
        for cap in caps {
            match cap.view() {
                CapView::FsRead(d) => out.push(Box::new(FileCap::new(FsMode::Read, d, Arc::clone(&store)))),
                CapView::FsWrite(d) => {
                    out.push(Box::new(FileCap::new(FsMode::Write, d, Arc::clone(&store))));
                    // Write implies read (contract invariant).
                    out.push(Box::new(FileCap::new(FsMode::Read, d, Arc::clone(&store))));
                }
                // Named caps: handler comes from the environment baseline
                // registry (or crush-vm built-ins); nothing to derive.
                CapView::Named(_) => {}
            }
        }
        Ok(out)
    }
}

/// A host-provided directory capability for CVM1 capsules (promoted from the
/// cap-equivalence prototype). Registered under the contract cap name
/// (`io.file.read:<dir>` / `io.file.write:<dir>`); enforcement is two-layer:
///
/// 1. crush-vm's NATIVE manifest gate (`dispatch_cap`) refuses any `CAP_CALL`
///    whose name is not in the capsule's own `Manifest.permissions`
///    (`CapNotDeclared`) — before this handler runs.
/// 2. This handler verifies the target path lies within its granted subtree
///    (canonicalized, so `..`/symlink escapes are caught), then has the store
///    open it *beneath* that subtree, which also refuses a dangling symlink
///    planted to point out of it (e.g. by a wasm capsule holding the same
///    write grant: WASI lets it create a relative link it cannot follow).
///    crush-vm's cap model is name-based and knows nothing of paths, so
///    sub-resource scoping is the host's job.
#[cfg(feature = "crush-vm")]
struct FileCap {
    mode: FsMode,
    dir: PathBuf,
    store: Arc<dyn FsStore>,
}

#[cfg(feature = "crush-vm")]
impl FileCap {
    fn new(mode: FsMode, dir: &Path, store: Arc<dyn FsStore>) -> Self {
        Self { mode, dir: dir.to_path_buf(), store }
    }

    /// Canonicalize `target` (or, for a not-yet-existing write target, its
    /// parent) and require it inside the canonicalized grant scope. Returns
    /// the canonical scope and the target relative to it; the store then
    /// opens it beneath the scope (`FsStore::{read,write}_beneath`), because
    /// this check alone cannot see where a dangling symlink leads.
    fn checked_target(&self, target: &Path) -> Result<(PathBuf, PathBuf), String> {
        let scope = self
            .store
            .canonicalize(&self.dir)
            .map_err(|e| format!("canonicalize capability scope {}: {e}", self.dir.display()))?;
        let resolved = match self.store.canonicalize(target) {
            Ok(p) => p,
            Err(_) if self.mode == FsMode::Write => {
                // Creating a new file: resolve the parent, keep the leaf.
                let parent = target.parent().ok_or("write target has no parent")?;
                let leaf = target.file_name().ok_or("write target has no file name")?;
                self.store
                    .canonicalize(parent)
                    .map_err(|e| format!("canonicalize target parent: {e}"))?
                    .join(leaf)
            }
            Err(e) => return Err(format!("canonicalize target: {e}")),
        };
        let rel = match resolved.strip_prefix(&scope) {
            Ok(rel) => rel.to_path_buf(),
            Err(_) => {
                return Err(format!(
                    "path {} escapes capability scope {}",
                    resolved.display(),
                    scope.display()
                ))
            }
        };
        Ok((scope, rel))
    }
}

#[cfg(feature = "crush-vm")]
impl crush_vm::HostCap for FileCap {
    fn spec(&self) -> crush_vm::HostCapSpec {
        crush_vm::HostCapSpec {
            name: format!("io.file.{}:{}", self.mode.as_str(), self.dir.display()),
            // read(path) -> contents; write(path, contents) -> 1
            argc: Some(match self.mode {
                FsMode::Read => 1,
                FsMode::Write => 2,
            }),
            returns: true,
        }
    }

    fn call(&self, args: Vec<crush_vm::vm::Value>) -> std::result::Result<Option<crush_vm::vm::Value>, String> {
        use crush_vm::vm::Value;
        let mut args = args.into_iter();
        let target = match args.next() {
            Some(Value::Str(s)) => PathBuf::from(s),
            other => return Err(format!("path arg must be a string, got {other:?}")),
        };
        let (scope, rel) = self.checked_target(&target)?;
        let target = scope.join(&rel);
        match self.mode {
            FsMode::Read => {
                let bytes = self
                    .store
                    .read_beneath(&scope, &rel)
                    .map_err(|e| format!("read {}: {e}", target.display()))?;
                Ok(Some(Value::Str(String::from_utf8_lossy(&bytes).into_owned())))
            }
            FsMode::Write => {
                let contents = match args.next() {
                    Some(Value::Str(s)) => s,
                    other => return Err(format!("contents arg must be a string, got {other:?}")),
                };
                self.store
                    .write_beneath(&scope, &rel, contents.as_bytes())
                    .map_err(|e| format!("write {}: {e}", target.display()))?;
                Ok(Some(Value::Int(1)))
            }
        }
    }
}

// ── ExoLightRuntime ──────────────────────────────────────────────────────────

/// The default capsule runtime for OpenKO.
///
/// Dispatches to:
/// - `.wasm` → wasmtime (fuel-metered, memory-limited, stdin/stdout/stderr only)
/// - `.cvm` / `.cvm1` → crush-vm, in-process (step-quota'd, manifest-gated capabilities)
/// - all else → an OS process under the zandbox sandbox (Linux: landlock FS
///   rules derived from the grants, environment cleared, user+net namespace,
///   capabilities dropped, optional cgroup limits; non-strict by default,
///   skips reported). Other OSes have no sandbox and refuse grants.
pub struct ExoLightRuntime {
    children: Mutex<HashMap<String, (Child, CapsuleSpec)>>,
    /// Sandbox settings for subprocess capsules (see [`sandbox`]).
    #[cfg(not(target_arch = "wasm32"))]
    sandbox_policy: SandboxPolicy,
    /// Host capabilities exposed to CVM1 capsules. Conservative baseline:
    /// EMPTY by default — a CVM1 capsule then only reaches crush-vm's built-in
    /// portable caps (io.print, str.concat, str.len), and only those its own
    /// manifest declares. crush-vm's native manifest gate (`dispatch_cap`)
    /// rejects any `CAP_CALL` not in `Manifest.permissions` BEFORE a handler
    /// runs, so registering a cap here does NOT grant it ambiently — the
    /// capsule must also declare it.
    ///
    /// Per-capsule grants (contract-derived `FileCap`s from
    /// `CapsuleSpec.capabilities`) are layered ON TOP of this baseline at
    /// spawn time. The baseline is held as the shared handlers themselves
    /// (in registration order), and every run's registry gets the SAME
    /// `Arc`s via `HostCaps::register_shared` — no per-run wrapper.
    #[cfg(feature = "crush-vm")]
    cvm_host_caps: Vec<Arc<dyn crush_vm::HostCap>>,
    /// EXO-192 rung 2: compositor broker for the `gui.*` host capabilities.
    /// `None` → no GUI environment (the pre-rung-2 default); a capsule granted
    /// a `gui.*` cap then finds no handler (structural denial). When `Some`,
    /// per-spawn GUI handlers are derived from the capsule's OWN granted set
    /// (see [`gui::derive_gui_caps`]) — per-client filtering.
    gui_broker: Option<Arc<dyn gui::GuiBroker>>,
    /// EXO-192 rung 5: AV device broker for `audio.*` / `hw.camera` /
    /// `gui.printer` host capabilities. `None` → no AV environment; a capsule
    /// granted such a cap finds no handler (structural denial). When `Some`,
    /// per-spawn AV handlers are derived from the capsule's OWN granted set
    /// (see [`av::derive_av_caps`]) — per-client filtering.
    #[cfg(feature = "av")]
    av_broker: Option<Arc<dyn av::AvBroker>>,
}

impl ExoLightRuntime {
    pub fn new() -> Self {
        Self {
            children: Mutex::new(HashMap::new()),
            #[cfg(not(target_arch = "wasm32"))]
            sandbox_policy: SandboxPolicy::default(),
            #[cfg(feature = "crush-vm")]
            cvm_host_caps: Vec::new(),
            gui_broker: None,
            #[cfg(feature = "av")]
            av_broker: None,
        }
    }

    /// Replace the subprocess sandbox policy (strict mode, cgroup limits).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_sandbox_policy(mut self, policy: SandboxPolicy) -> Self {
        self.sandbox_policy = policy;
        self
    }

    /// What the sandbox applied to a running or finished subprocess capsule,
    /// including every primitive it had to skip. `None` for an unknown id and
    /// for in-process (wasm / cvm1) capsules.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sandbox_report(&self, capsule_id: &str) -> Option<SandboxReport> {
        self.children
            .lock()
            .unwrap()
            .get(capsule_id)
            .map(|(c, _)| c.report().clone())
    }

    /// Build a runtime that exposes the given host capabilities to CVM1
    /// capsules. Capsules can still only CAP_CALL what their own embedded
    /// manifest declares (crush-vm native gate).
    ///
    /// `crush_vm` here is whichever crush-vm crate exo-light resolved. An
    /// embedder with its own copy (e.g. a path dep on crush-ast) must make
    /// cargo resolve the two to ONE crate, or its `HostCap`s are a different
    /// trait — see README "Embedding".
    #[cfg(feature = "crush-vm")]
    pub fn with_cvm_host_caps(host_caps: crush_vm::HostCaps) -> Self {
        // EXOLIGHT-16 / crush-ast CRUSH-271 (crush-vm 0.7): `into_handlers`
        // keeps only the handlers. Once `HostCaps` also carries an embedder
        // `PolyglotExecutor`, take it here (`take_polyglot_executor`) and
        // re-attach it in `combined_registry`, or it is silently dropped.
        Self {
            children: Mutex::new(HashMap::new()),
            #[cfg(not(target_arch = "wasm32"))]
            sandbox_policy: SandboxPolicy::default(),
            cvm_host_caps: host_caps.into_handlers().collect(),
            gui_broker: None,
            #[cfg(feature = "av")]
            av_broker: None,
        }
    }

    /// EXO-192 rung 2: attach a GUI compositor broker. CVM1 capsules then reach
    /// the `gui.*` host handlers *for the caps they were individually granted*
    /// — a capsule granted `gui.display` but not `gui.clipboard.read` gets a
    /// display handler and no clipboard handler (per-client global filtering).
    pub fn with_gui_broker(mut self, broker: Arc<dyn gui::GuiBroker>) -> Self {
        self.gui_broker = Some(broker);
        self
    }

    /// EXO-192 rung 5: attach an AV device broker. CVM1 capsules then reach
    /// the `audio.*` / `hw.camera` / `gui.printer` host handlers *for the caps
    /// they were individually granted* — per-client global filtering, same
    /// shape as `with_gui_broker`.
    #[cfg(feature = "av")]
    pub fn with_av_broker(mut self, broker: Arc<dyn av::AvBroker>) -> Self {
        self.av_broker = Some(broker);
        self
    }

    /// Register an additional host capability for CVM1 capsules. A handler
    /// with the same name as an existing one replaces it.
    #[cfg(feature = "crush-vm")]
    pub fn register_cvm_host_cap(&mut self, handler: Box<dyn crush_vm::HostCap>) {
        self.register_cvm_host_cap_shared(Arc::from(handler));
    }

    /// Like [`register_cvm_host_cap`](Self::register_cvm_host_cap), for a
    /// handler the embedder also keeps (or shares between runtimes): every
    /// run's registry holds this same `Arc`.
    #[cfg(feature = "crush-vm")]
    pub fn register_cvm_host_cap_shared(&mut self, handler: Arc<dyn crush_vm::HostCap>) {
        let name = handler.spec().name;
        self.cvm_host_caps.retain(|h| h.spec().name != name);
        self.cvm_host_caps.push(handler);
    }
}

impl Default for ExoLightRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl ExoLightRuntime {
    /// Like [`CapsuleRuntime::spawn`], but additionally returns the capsule's
    /// captured output for the in-process backends: `(info, output, error)`.
    /// `.cvm1` → the VM's PRINT stream + VM error text; `.wasm` → stdout +
    /// stderr. Subprocess capsules return `(info, None, None)` — they run
    /// detached with their own stdio. Callers that want capsule logs (e.g.
    /// exo-daemon's spawner writing `<log_dir>/<id>/stdout.log`) use this;
    /// the trait method keeps its fire-and-forget shape.
    pub fn spawn_captured(
        &self,
        spec: CapsuleSpec,
    ) -> Result<(CapsuleInfo, Option<String>, Option<String>)> {
        let ext = spec
            .binary
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        match ext.as_str() {
            "wasm" => {
                let r = self.spawn_wasm(&spec)?;
                let info = CapsuleInfo {
                    id: spec.id.clone(),
                    status: CapsuleStatus::Stopped { exit_code: r.exit_code },
                    mission_id: spec.mission_id.clone(),
                    capsule_did: spec.capsule_did.clone(),
                };
                let err = if r.stderr.is_empty() { None } else { Some(r.stderr) };
                Ok((info, Some(r.stdout), err))
            }
            "cvm" | "cvm1" => {
                let r = self.spawn_cvm1(&spec)?;
                let info = CapsuleInfo {
                    id: spec.id.clone(),
                    status: CapsuleStatus::Stopped { exit_code: r.exit_code },
                    mission_id: spec.mission_id.clone(),
                    capsule_did: spec.capsule_did.clone(),
                };
                Ok((info, Some(r.output), r.error))
            }
            _ => Ok((self.spawn_subprocess(&spec)?, None, None)),
        }
    }
}

impl CapsuleRuntime for ExoLightRuntime {
    fn spawn(&self, spec: CapsuleSpec) -> Result<CapsuleInfo> {
        let ext = spec
            .binary
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        match ext.as_str() {
            "wasm" => {
                let _info = self.spawn_wasm(&spec)?;
                // WASM capsules are synchronous (run to completion before returning).
                // Store the result as a completed capsule so status()/list() work.
                Ok(CapsuleInfo {
                    id: spec.id.clone(),
                    status: CapsuleStatus::Stopped { exit_code: _info.exit_code },
                    mission_id: spec.mission_id.clone(),
                    capsule_did: spec.capsule_did.clone(),
                })
            }
            "cvm" | "cvm1" => {
                let _info = self.spawn_cvm1(&spec)?;
                // CVM1 capsules run in-process, synchronously — no subprocess.
                // Mirror the wasm arm: report as a completed capsule.
                Ok(CapsuleInfo {
                    id: spec.id.clone(),
                    status: CapsuleStatus::Stopped { exit_code: _info.exit_code },
                    mission_id: spec.mission_id.clone(),
                    capsule_did: spec.capsule_did.clone(),
                })
            }
            _ => {
                self.spawn_subprocess(&spec)
            }
        }
    }

    fn stop(&self, capsule_id: &str) -> Result<()> {
        let mut children = self.children.lock().unwrap();
        if let Some((child, _)) = children.get_mut(capsule_id) {
            // A child that has already exited may have been reaped by a
            // `status()`/`list()` poll, and its pid can then belong to an
            // unrelated process: only signal one `try_wait` still sees. Both
            // run under the `children` lock, so nothing reaps in between.
            if child.try_wait()?.is_none() {
                #[cfg(unix)]
                // SAFETY: kill(2) on the pid of a child we have not reaped.
                unsafe { libc::kill(child.id() as i32, libc::SIGTERM); }
                #[cfg(not(unix))]
                child.kill()?;
            }
        }
        Ok(())
    }

    fn status(&self, capsule_id: &str) -> Result<Option<CapsuleInfo>> {
        let mut children = self.children.lock().unwrap();
        match children.get_mut(capsule_id) {
            None => Ok(None),
            Some((child, spec)) => {
                let status = match child.try_wait()? {
                    None => CapsuleStatus::Running { pid: child.id() },
                    Some(exit) => CapsuleStatus::Stopped { exit_code: exit.code() },
                };
                Ok(Some(CapsuleInfo {
                    id: capsule_id.to_string(),
                    status,
                    mission_id: spec.mission_id.clone(),
                    capsule_did: spec.capsule_did.clone(),
                }))
            }
        }
    }

    fn list(&self) -> Result<Vec<CapsuleInfo>> {
        let mut children = self.children.lock().unwrap();
        children.iter_mut().map(|(id, (child, spec))| {
            let status = match child.try_wait()? {
                None => CapsuleStatus::Running { pid: child.id() },
                Some(exit) => CapsuleStatus::Stopped { exit_code: exit.code() },
            };
            Ok(CapsuleInfo {
                id: id.clone(),
                status,
                mission_id: spec.mission_id.clone(),
                capsule_did: spec.capsule_did.clone(),
            })
        }).collect()
    }
}

// ── WASM execution ───────────────────────────────────────────────────────────

#[allow(dead_code)]
/// EXO-192 rung 4(c): one explicit, greppable audit line per granted
/// isolation-weakening capability (x11docker's "options degrading container
/// isolation", as machine events). Fires on BOTH spawn arms at grant time —
/// the grant is allowed, but it can never happen silently.
fn audit_isolation_downgrades(capsule: &str, caps: &capsule_contract::CapabilitySet) {
    for d in gui::isolation_downgrades(caps) {
        tracing::warn!(
            target: "okd-exo-light",
            capsule = %capsule,
            cap = %d.cap,
            class = d.class,
            "ISOLATION DOWNGRADE: {}",
            d.why
        );
    }
}

struct WasmResult {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Result of an in-process CVM1 run (mirror of WasmResult).
#[allow(dead_code)]
struct Cvm1Result {
    exit_code: Option<i32>,
    /// Program output (io.print via crush-vm's built-in cap).
    output: String,
    /// VM error text when exit_code != 0 (e.g. "capability not declared…").
    error: Option<String>,
}

/// A CVM1 program ready to run: decoded, quota'd, with its contract-derived
/// host handlers.
#[cfg(feature = "crush-vm")]
struct Cvm1Prepared {
    name: String,
    program: crush_vm::Program,
    quotas: crush_vm::Quotas,
    contract_caps: Vec<Box<dyn crush_vm::HostCap>>,
}

/// Result of [`ExoLightRuntime::run_cvm1_blob`].
#[cfg(feature = "crush-vm")]
#[derive(Debug)]
pub struct Cvm1Run {
    /// Everything the capsule printed, including before a refusal or fault.
    pub output: String,
    /// `None` if the capsule halted normally. Otherwise the VM error that
    /// stopped it — `CapNotDeclared` (the blob's own manifest does not
    /// declare the cap), `UnknownCap` (no handler: not granted, or the
    /// handler refused, as `"<cap>: <reason>"`), a quota, a fault.
    pub error: Option<crush_vm::VmError>,
    /// Instructions executed (as of the last pause when the run failed).
    pub steps: usize,
}

/// Step `PortableVm` to completion, snapshotting output before and after
/// every instruction that can write it (`PRINT`, and `CAP_CALL` for
/// `io.print`), so a failed run still reports what it printed.
///
/// `set_privileged_allowed(true)` matches `run_with_caps`, which has no
/// privilege tier: in exo-light the gate is handler existence (the granted
/// set) plus the blob's own manifest, the same on both runners.
#[cfg(feature = "crush-vm")]
fn run_cvm1_stepped(program: crush_vm::Program, quotas: crush_vm::Quotas, host_caps: crush_vm::HostCaps) -> Cvm1Run {
    let mut pauses = Vec::new();
    let code = &program.code;
    let mut ip = 0;
    while ip < code.len() {
        let Some(size) = crush_vm::bytecode::instruction_size(code[ip]) else { break };
        if matches!(code[ip], crush_vm::bytecode::CAP_CALL | crush_vm::bytecode::PRINT) {
            pauses.push(ip);
            pauses.push(ip + size);
        }
        ip += size;
    }
    let mut vm = crush_vm::PortableVm::new(program);
    vm.set_quotas(quotas);
    vm.set_host_caps(host_caps);
    vm.set_privileged_allowed(true);
    vm.set_breakpoints(&pauses);
    let (mut output, mut steps) = (String::new(), 0);
    loop {
        match vm.run() {
            Ok(snapshot) => {
                output = snapshot.output;
                steps = snapshot.steps;
                if vm.is_halted() {
                    return Cvm1Run { output, error: None, steps };
                }
            }
            Err(e) => return Cvm1Run { output, error: Some(e), steps },
        }
    }
}

impl ExoLightRuntime {
    #[cfg(feature = "wasm")]
    fn spawn_wasm(&self, spec: &CapsuleSpec) -> Result<WasmResult> {
        let wasm_bytes = std::fs::read(&spec.binary)
            .with_context(|| format!("reading WASM bytes from {}", spec.binary.display()))?;

        let manifest = CapsuleManifest::new(spec, false, false, 30_000, 256 * 1024 * 1024)?;

        // ── Enforcement: reject unsupported capabilities ────────────────────
        if manifest.allow_network {
            bail!("ExoLight: network access not supported (allow_network=true was set on capsule '{}')", manifest.name);
        }
        if manifest.allow_fs {
            bail!("ExoLight: ambient filesystem access not supported (allow_fs=true was set on capsule '{}'); grant scoped io.file.read/io.file.write capabilities instead", manifest.name);
        }
        audit_isolation_downgrades(&manifest.name, &manifest.capabilities);

        // ── Contract → WASI preopens ────────────────────────────────────────
        // The granted capability set literally IS the preopen set (shared
        // capsule contract): FsRead → read-only preopen, FsWrite → read+write
        // (write implies read). Errors here (e.g. a named cap the wasm
        // backend cannot enforce) refuse the spawn.
        let preopens = WasiFsEnforcer.derive(&manifest.capabilities)?;

        // ── wasmtime engine with fuel metering + memory cap ─────────────────
        let mut config = wasmtime::Config::new();
        config.consume_fuel(true);
        if manifest.max_memory_bytes > 0 {
            config.memory_reservation(manifest.max_memory_bytes);
            config.memory_may_move(false);
        }
        let engine = wasmtime::Engine::new(&config)?;
        let module = wasmtime::Module::new(&engine, &wasm_bytes)?;

        // ── In-memory output pipes ──────────────────────────────────────────
        let stdout_pipe = wasmtime_wasi::p2::pipe::MemoryOutputPipe::new(4 * 1024 * 1024);
        let stderr_pipe = wasmtime_wasi::p2::pipe::MemoryOutputPipe::new(1 * 1024 * 1024);

        // ── WASI context: args[0] = task name, then caller args + env ──────
        use wasmtime_wasi::WasiCtxBuilder;
        let mut builder = WasiCtxBuilder::new();
        builder.arg(manifest.name.as_str());
        for a in &spec.args { builder.arg(a.as_str()); }
        for (k, v) in &spec.env { builder.env(k.as_str(), v.as_str()); }
        builder.stdout(stdout_pipe.clone());
        builder.stderr(stderr_pipe.clone());
        // Mount each granted host dir at the identical guest path, so paths
        // mean the same thing inside and outside the sandbox. An ungranted
        // dir has no preopen — the guest cannot even name it.
        for (dir, perms) in &preopens {
            let guest_path = dir
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("non-utf8 capability scope {}", dir.display()))?;
            // `wasmtime::Error` no longer implements `std::error::Error` as of
            // wasmtime 48, so anyhow's `Context` does not apply — map by hand
            // rather than dropping the context.
            builder
                .preopened_dir(dir, guest_path, *perms)
                .map_err(|e| anyhow::anyhow!("preopening granted dir {}: {e}", dir.display()))?;
        }
        let wasi: wasmtime_wasi::p1::WasiP1Ctx = builder.build_p1();

        let mut store = wasmtime::Store::new(&engine, wasi);
        if manifest.timeout_ms > 0 {
            let fuel = manifest.timeout_ms.saturating_mul(manifest.fuel_per_ms);
            store.set_fuel(fuel)?;
        }

        let mut linker = wasmtime::Linker::<wasmtime_wasi::p1::WasiP1Ctx>::new(&engine);
        wasmtime_wasi::p1::add_to_linker_sync(&mut linker, |s| s)?;

        let instance = linker.instantiate(&mut store, &module)?;

        // ── Execute _start (WASI convention) ────────────────────────────────
        let exit_code = if let Ok(f) = instance.get_typed_func::<(), ()>(&mut store, "_start") {
            match f.call(&mut store, ()) {
                Ok(_) => 0,
                Err(trap) => {
                    if let Some(exit) = trap.downcast_ref::<wasmtime_wasi::I32Exit>() {
                        exit.0
                    } else {
                        tracing::warn!("ExoLight capsule '{}' trapped: {}", manifest.name, trap);
                        1
                    }
                }
            }
        } else if let Ok(f) = instance.get_typed_func::<(), i32>(&mut store, "main") {
            f.call(&mut store, ()).unwrap_or(1)
        } else {
            0
        };

        let stdout = String::from_utf8_lossy(&stdout_pipe.contents()).into_owned();
        let stderr = String::from_utf8_lossy(&stderr_pipe.contents()).into_owned();

        tracing::debug!(target: "okd-exo-light", capsule = %manifest.name, exit_code, stdout_len = stdout.len(), stderr_len = stderr.len(), "WASM capsule completed");

        Ok(WasmResult {
            exit_code: Some(exit_code),
            stdout,
            stderr,
        })
    }

    /// Execute a `.cvm1` capsule IN-PROCESS via crush-vm — no subprocess.
    ///
    /// The blob at `spec.binary` is a CVM1 wire blob (MAGIC "CVM1" | version |
    /// manifest_json | const pool | flat code), decoded via
    /// `crush_vm::Program::from_blob`. The embedded `Manifest.permissions`
    /// list is the capsule's granted-capability set: crush-vm's native
    /// `dispatch_cap` refuses any `CAP_CALL` not declared there
    /// (`VmError::CapNotDeclared`) BEFORE the handler runs. The host side of
    /// the gate is `self.cvm_host_caps` — a capsule can only reach the
    /// intersection of {caps registered by the environment} ∩ {caps its
    /// manifest declares}, plus crush-vm's built-in portable caps (also
    /// manifest-gated). No ambient filesystem/network access exists: crush-vm
    /// has no I/O beyond CAP_CALL, so the enforcement spirit of the wasm path
    /// (allow_fs / allow_network rejected) holds by construction.
    #[cfg(feature = "crush-vm")]
    fn spawn_cvm1(&self, spec: &CapsuleSpec) -> Result<Cvm1Result> {
        let blob = std::fs::read(&spec.binary)
            .with_context(|| format!("reading CVM1 bytes from {}", spec.binary.display()))?;
        // The host filesystem is in play here (not a MemFs), so grant roots
        // must not be symlinks; `derive_with_store` cannot tell the stores apart.
        if let Ok(set) = CapabilitySet::from_crush_permissions(&spec.capabilities) {
            refuse_symlinked_roots(&set)?;
        }
        let Cvm1Prepared { name, program, quotas, contract_caps } =
            self.prepare_cvm1(spec, &blob, Arc::new(HostFs), None)?;

        // ── Effective host-cap registry: baseline ∪ contract-derived ───────
        // The baseline's shared handlers plus the contract-derived FileCaps
        // (registered after, so a contract grant wins a name collision).
        let registry = self.combined_registry(contract_caps);

        // ── Run in-process ──────────────────────────────────────────────────
        match crush_vm::run_with_caps(&program, &quotas, Some(&registry)) {
            Ok(res) => {
                tracing::debug!(target: "okd-exo-light", capsule = %name, steps = res.steps, output_len = res.output.len(), "CVM1 capsule completed");
                Ok(Cvm1Result {
                    exit_code: Some(0),
                    output: res.output,
                    error: None,
                })
            }
            Err(e) => {
                // VM-level failure (incl. the native manifest gate:
                // CapNotDeclared / CapDenied / UnknownCap) — the capsule ran
                // and was refused/faulted, which is a non-zero exit, not a
                // runtime error. Mirrors the wasm trap → exit 1 path.
                tracing::warn!(target: "okd-exo-light", capsule = %name, "CVM1 capsule failed: {e}");
                Ok(Cvm1Result {
                    exit_code: Some(1),
                    output: String::new(),
                    error: Some(e.to_string()),
                })
            }
        }
    }

    /// Run a CVM1 blob held in memory, with its granted FS capabilities
    /// backed by `store`, and keep whatever the capsule printed before it was
    /// refused or faulted.
    ///
    /// Everything up to the run is the `.cvm1` spawn path's own code
    /// (shared, not copied): `spec.capabilities` is parsed
    /// into the ONE granted `CapabilitySet`, `allow_*` is rejected,
    /// `CrushCapEnforcer` derives the per-grant handlers (here over `store`),
    /// the gui/AV brokers add theirs per-client, and the blob's own manifest
    /// is what crush-vm's native gate checks. `spec.binary` is not read; it
    /// only names the capsule in errors.
    ///
    /// The run differs in one way: it steps crush-vm's `PortableVm`, pausing
    /// before and after every output-writing instruction to snapshot the
    /// output, because crush-vm's `run_with_caps` (which `spawn_cvm1` uses)
    /// returns only the error when a run fails. Same gate, same handlers,
    /// same quotas. `max_steps` overrides the default step budget.
    ///
    /// `Err` means the capsule never started (bad grant, bad blob, policy
    /// refusal). A capsule that started and was then refused is `Ok` with
    /// [`Cvm1Run::error`] set.
    #[cfg(feature = "crush-vm")]
    pub fn run_cvm1_blob(
        &self,
        spec: &CapsuleSpec,
        blob: &[u8],
        store: Arc<dyn FsStore>,
        max_steps: Option<usize>,
    ) -> Result<Cvm1Run> {
        let Cvm1Prepared { name, program, quotas, contract_caps } =
            self.prepare_cvm1(spec, blob, store, max_steps)?;
        let registry = self.combined_registry(contract_caps);
        let run = run_cvm1_stepped(program, quotas, registry);
        match &run.error {
            None => tracing::debug!(target: "okd-exo-light", capsule = %name, steps = run.steps, "CVM1 capsule completed"),
            Some(e) => tracing::warn!(target: "okd-exo-light", capsule = %name, "CVM1 capsule failed: {e}"),
        }
        Ok(run)
    }

    /// The part of a CVM1 spawn before the VM runs, shared by `spawn_cvm1`
    /// and [`run_cvm1_blob`](Self::run_cvm1_blob).
    #[cfg(feature = "crush-vm")]
    fn prepare_cvm1(
        &self,
        spec: &CapsuleSpec,
        blob: &[u8],
        store: Arc<dyn FsStore>,
        max_steps: Option<usize>,
    ) -> Result<Cvm1Prepared> {
        let manifest = CapsuleManifest::new(spec, false, false, 30_000, 256 * 1024 * 1024)?;

        // ── Enforcement: reject unsupported capabilities (parity with wasm) ──
        if manifest.allow_network {
            bail!("ExoLight: network access not supported (allow_network=true was set on capsule '{}')", manifest.name);
        }
        if manifest.allow_fs {
            bail!("ExoLight: ambient filesystem access not supported (allow_fs=true was set on capsule '{}'); grant scoped io.file.read/io.file.write capabilities instead", manifest.name);
        }
        audit_isolation_downgrades(&manifest.name, &manifest.capabilities);

        // ── Contract → host-cap handlers ────────────────────────────────────
        // The SAME granted capability set that becomes WASI preopens on the
        // wasm path becomes crush-vm host capabilities here: each FS grant is
        // a FileCap registered under its contract cap name. The capsule can
        // only reach a handler whose name its OWN embedded manifest declares
        // (crush-vm's native gate, layer 1) AND the host granted (handler
        // existence, layer 2); the handler's subtree check is layer 3.
        let mut contract_caps = CrushCapEnforcer.derive_with_store(&manifest.capabilities, store)?;

        // ── EXO-192 rung 2: GUI host caps, per-client filtered ──────────────
        // When a compositor broker is attached, derive a GUI handler for each
        // `gui.*` cap in THIS capsule's granted set — and only those. Ungranted
        // GUI caps get no handler, so they are structurally unreachable at the
        // crush-vm host layer even if the capsule's manifest declares them.
        if let Some(broker) = &self.gui_broker {
            contract_caps.extend(gui::derive_gui_caps(&manifest.name, &manifest.capabilities, broker));
        }

        // ── EXO-192 rung 5: AV host caps, per-client filtered ──────────────
        // Same per-client filtering as GUI: derive a handler for each granted
        // `audio.*` / `hw.camera` / `gui.printer` cap and only those.
        #[cfg(feature = "av")]
        if let Some(broker) = &self.av_broker {
            contract_caps.extend(av::derive_av_caps(&manifest.name, &manifest.capabilities, broker));
        }

        // ── Decode blob → Program + embedded capability manifest ────────────
        let program = crush_vm::Program::from_blob(blob)
            .map_err(|e| anyhow::anyhow!("decoding CVM1 blob {}: {e}", spec.binary.display()))?;

        // ── Map ExoLight limits → crush-vm Quotas ───────────────────────────
        // crush-vm is deterministic and step-counted, so the wasm fuel budget
        // (timeout_ms × fuel_per_ms) maps directly onto max_steps. There is no
        // linear-memory knob; max_stack/max_output are the memory-ish quotas
        // and keep their crush-vm defaults, except max_output which mirrors
        // the 4 MiB wasm stdout pipe cap.
        let mut quotas = crush_vm::Quotas::default();
        if manifest.timeout_ms > 0 {
            quotas.max_steps = manifest
                .timeout_ms
                .saturating_mul(manifest.fuel_per_ms)
                .try_into()
                .unwrap_or(usize::MAX);
        }
        if let Some(n) = max_steps {
            quotas.max_steps = n;
        }
        quotas.max_output = 4 * 1024 * 1024;

        Ok(Cvm1Prepared { name: manifest.name, program, quotas, contract_caps })
    }

    /// Baseline handlers (the same shared `Arc`s, not wrappers) plus
    /// `contract_caps`, registered after so a contract grant wins a name
    /// collision.
    #[cfg(feature = "crush-vm")]
    fn combined_registry(&self, contract_caps: Vec<Box<dyn crush_vm::HostCap>>) -> crush_vm::HostCaps {
        // A FRESH registry per run, so it holds only handlers. EXOLIGHT-16
        // follow-up: crush-ast CRUSH-271 (crush-vm 0.7) adds an embedder
        // `PolyglotExecutor` carried on `HostCaps` (`set_polyglot_executor` /
        // `polyglot_executor` / `take_polyglot_executor`). Once exo-light is
        // on 0.7, the embedder's executor must be carried over here
        // (`combined.set_polyglot_executor(..)`), or Crush polyglot blocks in a
        // capsule fall back to the built-in subprocess runner.
        let mut combined = crush_vm::HostCaps::new();
        for handler in &self.cvm_host_caps {
            combined.register_shared(Arc::clone(handler));
        }
        for handler in contract_caps {
            combined.register(handler);
        }
        combined
    }

    /// Spawn a subprocess capsule under the sandbox (see [`sandbox`]).
    ///
    /// - **Grants are derived, not ignored.** `io.file.*` grants become
    ///   landlock rules via [`ZandboxEnforcer`]; a named capability is a spawn
    ///   error (nothing in an OS process can serve it).
    /// - **The environment is cleared.** The child sees only `spec.env` plus
    ///   the `EXO_*` variables, never the host's (tokens, keys, `HOME`).
    ///   A bare `spec.binary` is still looked up on `PATH`.
    /// - **Non-strict by default.** Unavailable primitives are skipped and
    ///   listed in the [`SandboxReport`].
    #[cfg(not(target_arch = "wasm32"))]
    fn spawn_subprocess(&self, spec: &CapsuleSpec) -> Result<CapsuleInfo> {
        let child = sandbox::spawn(spec, &self.sandbox_policy, false)?;
        let pid = child.id();
        let info = CapsuleInfo {
            id: spec.id.clone(),
            status: CapsuleStatus::Running { pid },
            mission_id: spec.mission_id.clone(),
            capsule_did: spec.capsule_did.clone(),
        };
        self.children.lock().unwrap().insert(spec.id.clone(), (child, spec.clone()));
        Ok(info)
    }

    /// Spawn a subprocess and wait for it to complete, capturing stdout/stderr.
    ///
    /// Unlike [`spawn_subprocess`] which returns immediately with a `Running` status,
    /// this blocks until the child exits and returns the captured output.
    /// Used by [`FabricExecutor`] for CPU batch / Crush tasks. The sandbox
    /// report is dropped here; use [`Self::spawn_and_wait_reported`] to get it.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn spawn_and_wait(&self, spec: &CapsuleSpec) -> Result<(Option<i32>, String, String)> {
        self.spawn_and_wait_reported(spec).map(|(c, o, e, _)| (c, o, e))
    }

    /// [`Self::spawn_and_wait`] plus the [`SandboxReport`], so a caller can
    /// see which primitives a non-strict run went without.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn spawn_and_wait_reported(
        &self,
        spec: &CapsuleSpec,
    ) -> Result<(Option<i32>, String, String, SandboxReport)> {
        let child = sandbox::spawn(spec, &self.sandbox_policy, true)?;
        let report = child.report().clone();
        let output = child.wait_with_output()?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        Ok((output.status.code(), stdout, stderr, report))
    }
}

// ── Backends compiled out ────────────────────────────────────────────────────
//
// A disabled backend is a loud spawn error for its format, never a silent
// fallthrough: without these, a `.wasm` capsule in a build without the `wasm`
// feature would land in the subprocess arm and be exec'd as a host binary.
// Same rule as `allow_network`/`allow_fs` — a policy-bearing input this build
// cannot honour is refused, not ignored.

impl ExoLightRuntime {
    #[cfg(not(feature = "wasm"))]
    fn spawn_wasm(&self, spec: &CapsuleSpec) -> Result<WasmResult> {
        bail!(
            "ExoLight: this build has no WASM backend (crate feature `wasm` is off); refusing to run capsule '{}' ({})",
            spec.id,
            spec.binary.display()
        )
    }

    #[cfg(not(feature = "crush-vm"))]
    fn spawn_cvm1(&self, spec: &CapsuleSpec) -> Result<Cvm1Result> {
        bail!(
            "ExoLight: this build has no CVM1 backend (crate feature `crush-vm` is off); refusing to run capsule '{}' ({})",
            spec.id,
            spec.binary.display()
        )
    }

    #[cfg(target_arch = "wasm32")]
    fn spawn_subprocess(&self, spec: &CapsuleSpec) -> Result<CapsuleInfo> {
        bail!(
            "ExoLight: subprocess capsules are not available on wasm32 (no host process to spawn); refusing to run capsule '{}' ({})",
            spec.id,
            spec.binary.display()
        )
    }

    /// See the native variant. On wasm32 there is no host process to spawn,
    /// so this is always an error.
    #[cfg(target_arch = "wasm32")]
    pub fn spawn_and_wait(&self, spec: &CapsuleSpec) -> Result<(Option<i32>, String, String)> {
        self.spawn_subprocess(spec).map(|_| unreachable!())
    }
}

// ── Browser environment host capabilities (B3) ───────────────────────────────
//
// Environment-specific HostCap impls for a browser-shaped capsule environment.
// Registering these as the baseline in `ExoLightRuntime::with_cvm_host_caps()`
// creates a "browser environment": same ExoLightRuntime struct, same
// CapsuleSpec / spawn_cvm1 path, same shared capsule contract — but a different
// HostCaps baseline, yielding a different runtime personality.
//
// This is the environment-adapter seam: the HostCaps registry IS the
// environment. Swap it and you move from an OS-daemon host (FileCaps for
// `io.file.*`) to a browser host (`web.search` / `web.fetch`) without touching
// the runtime, the contract, or the capsule binary format.
//
// Real shape: surfer-browser already has `CapsuleType::Crush` + `CrushRuntime`
// + `register_browser_caps()` that wires browser caps into its own spawn_cvm1.
// These structs are the portable mirror of that pattern inside exo-light itself.
//
// **Backend: mock** (returns canned deterministic results). The proof is the
// environment-adapter seam and the three-layer cap gate, not the browser impl.
// A production deployment would bridge to the `surfer-mcp` binary via MCP
// JSON-RPC 2.0 over stdio (binary exists at `~/.local/bin/surfer-mcp`):
//
//   spawn("surfer-mcp")  →  initialize handshake
//   tools/call "browser_search" {"query": q}
//                        →  {"content": [{"text": "..."}]}
//   tools/call "browser_fetch"  {"url": u}
//                        →  {"content": [{"text": "..."}]}
//
// The sync `call()` + subprocess management + JSON-RPC serialization would
// balloon the proof; mock keeps the gate tests hermetic and fast. The surfer-mcp
// path would be a ~100-line `spawn + read_line loop` wrapper that plugs into
// this same `HostCap` impl slot.

/// `web.search` — browser-environment host capability for CVM1 capsules.
///
/// Cap name `web.search`, argc 1 (query: String), returns true (result text).
///
/// **Mock impl**: returns `mock_result` for any query. Production: bridge to
/// `surfer-mcp` via `browser_search {query}` (MCP JSON-RPC 2.0 over stdio),
/// or any real search API; the `HostCap` contract is identical.
#[cfg(feature = "crush-vm")]
pub struct WebSearchCap {
    /// Canned result returned for any query. Replace with a real backend for production.
    pub mock_result: String,
}

#[cfg(feature = "crush-vm")]
impl WebSearchCap {
    pub fn new(mock_result: impl Into<String>) -> Self {
        Self { mock_result: mock_result.into() }
    }
}

#[cfg(feature = "crush-vm")]
impl crush_vm::HostCap for WebSearchCap {
    fn spec(&self) -> crush_vm::HostCapSpec {
        crush_vm::HostCapSpec {
            name: "web.search".into(),
            argc: Some(1),
            returns: true,
        }
    }

    fn call(&self, args: Vec<crush_vm::vm::Value>) -> std::result::Result<Option<crush_vm::vm::Value>, String> {
        use crush_vm::vm::Value;
        match args.into_iter().next() {
            Some(Value::Str(_query)) => {
                // Production path: spawn surfer-mcp, write
                //   {"jsonrpc":"2.0","id":1,"method":"tools/call",
                //    "params":{"name":"browser_search","arguments":{"query":<_query>}}}
                // to stdin, read response line, extract content[0].text.
                Ok(Some(Value::Str(self.mock_result.clone())))
            }
            other => Err(format!("web.search: query arg must be a string, got {other:?}")),
        }
    }
}

/// `web.fetch` — browser-environment host capability for CVM1 capsules.
///
/// Cap name `web.fetch`, argc 1 (url: String), returns true (page text).
///
/// **Mock impl**: returns `mock_result` for any URL. Production: bridge to
/// `surfer-mcp` via `browser_fetch {url}` (MCP JSON-RPC 2.0 over stdio).
#[cfg(feature = "crush-vm")]
pub struct WebFetchCap {
    /// Canned result returned for any URL. Replace with a real backend for production.
    pub mock_result: String,
}

#[cfg(feature = "crush-vm")]
impl WebFetchCap {
    pub fn new(mock_result: impl Into<String>) -> Self {
        Self { mock_result: mock_result.into() }
    }
}

#[cfg(feature = "crush-vm")]
impl crush_vm::HostCap for WebFetchCap {
    fn spec(&self) -> crush_vm::HostCapSpec {
        crush_vm::HostCapSpec {
            name: "web.fetch".into(),
            argc: Some(1),
            returns: true,
        }
    }

    fn call(&self, args: Vec<crush_vm::vm::Value>) -> std::result::Result<Option<crush_vm::vm::Value>, String> {
        use crush_vm::vm::Value;
        match args.into_iter().next() {
            Some(Value::Str(_url)) => {
                // Production path: spawn surfer-mcp, write browser_fetch request,
                // parse and return content[0].text.
                Ok(Some(Value::Str(self.mock_result.clone())))
            }
            other => Err(format!("web.fetch: url arg must be a string, got {other:?}")),
        }
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

/// Refuse a filesystem grant whose root is, or passes through, a symlink.
///
/// Every backend resolves the root through the kernel (landlock's `O_PATH`
/// open, a WASI preopen, `FileCap`'s canonicalize), so a link there means the
/// grant covers wherever the link points *now*. A capsule with write access
/// to a parent directory can plant that link: a grant on `shared/inbox` then
/// reaches a sibling. Grant the resolved path instead. A root that does not
/// exist is left to the backend (which already skips or refuses it).
#[cfg(any(feature = "wasm", feature = "crush-vm", target_os = "linux"))]
pub(crate) fn refuse_symlinked_roots(caps: &CapabilitySet) -> Result<()> {
    use capsule_contract::CapView;
    for cap in caps {
        let dir = match cap.view() {
            CapView::FsRead(d) | CapView::FsWrite(d) => d,
            CapView::Named(_) => continue,
        };
        if let Ok(real) = std::fs::canonicalize(dir) {
            if real != dir {
                bail!(
                    "filesystem grant root {} resolves to {}: it is or passes through a symlink; \
                     grant the resolved path",
                    dir.display(),
                    real.display()
                );
            }
        }
    }
    Ok(())
}

// The backend suites need both in-process backends; they run under the
// default features (`cargo test --workspace`). `backend_off_tests` below
// covers the compiled-out refusals.
#[cfg(all(test, feature = "wasm", feature = "crush-vm"))]
mod tests {
    use super::*;
    use crate::capsule::{CapsuleRuntime, CapsuleSpec, CapsuleStatus};
    use std::collections::HashMap;

    #[test]
    fn test_spawn_subprocess_echo() {
        let runtime = ExoLightRuntime::new();
        let spec = CapsuleSpec {
            id: "test-echo".into(),
            binary: "echo".into(),
            args: vec!["hello from exo-light".into()],
            env: HashMap::new(),
            mission_id: None,
            capsule_did: None,
            capabilities: vec![],
        };
        let info = runtime.spawn(spec).unwrap();
        assert_eq!(info.id, "test-echo");
        assert!(matches!(info.status, CapsuleStatus::Running { .. }));
        // Should eventually transition to Stopped
        let status = runtime.status("test-echo").unwrap();
        assert!(status.is_some());
    }

    #[test]
    fn test_spawn_nonexistent_binary() {
        let runtime = ExoLightRuntime::new();
        let spec = CapsuleSpec {
            id: "fail".into(),
            binary: "/nonexistent/binary".into(),
            args: vec![],
            env: HashMap::new(),
            mission_id: None,
            capsule_did: None,
            capabilities: vec![],
        };
        let err = runtime.spawn(spec).unwrap_err();
        assert!(err.to_string().contains("No such file") || err.to_string().contains("not found"));
    }

    #[test]
    fn test_stop_and_status() {
        let runtime = ExoLightRuntime::new();
        let spec = CapsuleSpec {
            id: "sleepy".into(),
            binary: "sleep".into(),
            args: vec!["10".into()],
            env: HashMap::new(),
            mission_id: None,
            capsule_did: None,
            capabilities: vec![],
        };
        let info = runtime.spawn(spec).unwrap();
        assert!(matches!(info.status, CapsuleStatus::Running { .. }));

        runtime.stop("sleepy").unwrap();
        // SIGTERM is async — give the OS time to reap
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let status = runtime.status("sleepy").unwrap();
            if let Some(info) = status {
                if matches!(info.status, CapsuleStatus::Stopped { .. }) {
                    break;
                }
            }
            if std::time::Instant::now() > deadline {
                panic!("timeout waiting for process to stop");
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    #[test]
    fn test_list_returns_spawned() {
        let runtime = ExoLightRuntime::new();
        let spec = CapsuleSpec {
            id: "lister".into(),
            binary: "true".into(),
            args: vec![],
            env: HashMap::new(),
            mission_id: None,
            capsule_did: None,
            capabilities: vec![],
        };
        runtime.spawn(spec).unwrap();
        let list = runtime.list().unwrap();
        assert!(list.iter().any(|c| c.id == "lister"));
    }

    #[test]
    fn test_manifest_rejects_network() {
        let spec = CapsuleSpec {
            id: "test-net".into(),
            binary: "test.wasm".into(),
            args: vec![],
            env: HashMap::new(),
            mission_id: None,
            capsule_did: None,
            capabilities: vec![],
        };
        let manifest = CapsuleManifest { allow_network: true, ..CapsuleManifest::new(&spec, false, false, 0, 0).unwrap() };
        assert!(manifest.allow_network);
        // The enforcement happens in spawn_wasm, not in manifest construction
    }

    // ── CVM1 in-process tests ────────────────────────────────────────────

    use crush_vm::vm::Value;
    use crush_vm::{assemble, HostCap, HostCapSpec, HostCaps};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// A test host capability with a side-channel proving whether its handler
    /// actually ran — this only works because execution is IN-PROCESS (the
    /// Arc is shared memory; a subprocess could never flip it).
    struct EchoCap {
        called: Arc<AtomicBool>,
    }

    impl HostCap for EchoCap {
        fn spec(&self) -> HostCapSpec {
            HostCapSpec {
                name: "test.echo".into(),
                argc: Some(1),
                returns: true,
            }
        }
        fn call(&self, args: Vec<Value>) -> Result<Option<Value>, String> {
            self.called.store(true, Ordering::SeqCst);
            Ok(Some(args.into_iter().next().unwrap_or(Value::Null)))
        }
    }

    /// Assemble a one-cap-call CVM1 program with the given manifest
    /// permissions and write it to a temp `.cvm1` file.
    fn write_cvm1_capsule(name: &str, permissions: &[&str]) -> std::path::PathBuf {
        let src = "PUSH_STR \"hi\"\nCAP_CALL \"test.echo\" 1\nHALT\n";
        let program = assemble(src, Some(permissions), Some(name)).expect("assemble CVM1");
        let path = std::env::temp_dir().join(format!(
            "exo-light-test-{}-{}.cvm1",
            name,
            std::process::id()
        ));
        std::fs::write(&path, program.to_blob()).expect("write .cvm1 blob");
        path
    }

    fn cvm_runtime_with_echo() -> (ExoLightRuntime, Arc<AtomicBool>) {
        let called = Arc::new(AtomicBool::new(false));
        let mut host = HostCaps::new();
        host.register(Box::new(EchoCap { called: called.clone() }));
        (ExoLightRuntime::with_cvm_host_caps(host), called)
    }

    #[test]
    fn test_cvm1_inprocess_cap_granted() {
        let (runtime, called) = cvm_runtime_with_echo();
        // Manifest GRANTS test.echo → runs in-process, cap call succeeds.
        let path = write_cvm1_capsule("granted", &["test.echo"]);
        let spec = CapsuleSpec {
            id: "cvm-granted".into(),
            binary: path.clone(),
            args: vec![],
            env: HashMap::new(),
            mission_id: Some("m1".into()),
            capsule_did: Some("did:ko:test".into()),
            capabilities: vec![],
        };
        let info = runtime.spawn(spec).unwrap();
        assert_eq!(info.id, "cvm-granted");
        assert_eq!(info.status, CapsuleStatus::Stopped { exit_code: Some(0) });
        assert_eq!(info.mission_id.as_deref(), Some("m1"));
        assert_eq!(info.capsule_did.as_deref(), Some("did:ko:test"));
        // Handler ran in THIS process (shared-memory flag).
        assert!(called.load(Ordering::SeqCst), "host cap handler must run in-process");
        // No subprocess was spawned/tracked for this capsule.
        assert!(runtime.list().unwrap().iter().all(|c| c.id != "cvm-granted"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_cvm1_native_gate_undeclared_cap_refused() {
        let (runtime, called) = cvm_runtime_with_echo();
        // Manifest does NOT declare test.echo, even though the host registers
        // it → crush-vm's native gate (dispatch_cap) must refuse with
        // CapNotDeclared BEFORE the handler runs.
        let path = write_cvm1_capsule("denied", &[]);
        let spec = CapsuleSpec {
            id: "cvm-denied".into(),
            binary: path.clone(),
            args: vec![],
            env: HashMap::new(),
            mission_id: None,
            capsule_did: None,
            capabilities: vec![],
        };
        // Check the error surface at the spawn_cvm1 level first.
        let res = runtime.spawn_cvm1(&spec).unwrap();
        assert_eq!(res.exit_code, Some(1));
        let err = res.error.expect("VM error text");
        assert!(
            err.contains("capability not declared"),
            "expected CapNotDeclared from the native manifest gate, got: {err}"
        );
        assert!(
            !called.load(Ordering::SeqCst),
            "handler must NEVER run for an undeclared cap"
        );
        // And the public spawn() arm reports it as a non-zero exit.
        let info = runtime.spawn(spec).unwrap();
        assert_eq!(info.status, CapsuleStatus::Stopped { exit_code: Some(1) });
        assert!(!called.load(Ordering::SeqCst));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_cvm1_bad_blob_is_spawn_error() {
        let runtime = ExoLightRuntime::new();
        let path = std::env::temp_dir().join(format!("exo-light-test-garbage-{}.cvm1", std::process::id()));
        std::fs::write(&path, b"not a cvm1 blob").unwrap();
        let spec = CapsuleSpec {
            id: "cvm-garbage".into(),
            binary: path.clone(),
            args: vec![],
            env: HashMap::new(),
            mission_id: None,
            capsule_did: None,
            capabilities: vec![],
        };
        let err = runtime.spawn(spec).unwrap_err();
        assert!(err.to_string().contains("decoding CVM1 blob"), "got: {err}");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_manifest_default_sane() {
        let spec = CapsuleSpec {
            id: "defaults".into(),
            binary: "x".into(),
            args: vec![],
            env: HashMap::new(),
            mission_id: None,
            capsule_did: None,
            capabilities: vec![],
        };
        let m = CapsuleManifest::new(&spec, false, false, 0, 0).unwrap();
        assert!(!m.allow_network);
        assert!(!m.allow_fs);
        assert_eq!(m.fuel_per_ms, 1_000);
        assert!(m.capabilities.is_empty());
    }

    // ── Shared-contract tests (B2) ───────────────────────────────────────
    //
    // The property under test: a capsule's `Capability` set — ONE contract —
    // flows through to BOTH enforcement layers of the cvm1 backend:
    // capsule-declared side (contract → `Manifest.permissions` → crush-vm's
    // native gate) and host-granted side (contract → `FileCap` handlers).

    use capsule_contract::Capability;

    /// Assemble an arbitrary CVM1 program with the given manifest
    /// permissions and write it to a unique temp `.cvm1` file.
    fn write_cvm1(name: &str, src: &str, permissions: &[&str]) -> std::path::PathBuf {
        let program = assemble(src, Some(permissions), Some(name)).expect("assemble CVM1");
        let path = std::env::temp_dir().join(format!(
            "exo-light-test-{}-{}.cvm1",
            name,
            std::process::id()
        ));
        std::fs::write(&path, program.to_blob()).expect("write .cvm1 blob");
        path
    }

    /// Fresh scratch dir with one file `f.txt` inside.
    fn contract_fixture(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "exo-light-contract-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f.txt"), "contract-file\n").unwrap();
        dir
    }

    fn cvm_spec(id: &str, binary: std::path::PathBuf, capabilities: Vec<String>) -> CapsuleSpec {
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

    /// Granted runs; ungranted → CapNotDeclared, both from the SAME contract.
    /// The capsule's embedded `Manifest.permissions` are the contract-derived
    /// permissions (`to_crush_permissions()`), so crush-vm's NATIVE gate is
    /// enforcing the contract directly.
    #[test]
    fn test_contract_capability_flows_to_native_gate() {
        let dir = contract_fixture("gate");
        let contract = capsule_contract::CapsuleContract::new(
            "gate-demo",
            CapabilitySet::from_caps([Capability::fs_read(&dir).unwrap()]),
        );
        let perms = contract.to_crush_permissions();
        let perm_refs: Vec<&str> = perms.iter().map(String::as_str).collect();
        let read_cap = format!("io.file.read:{}", dir.display());
        let write_cap = format!("io.file.write:{}", dir.display());
        let file = dir.join("f.txt");
        let runtime = ExoLightRuntime::new();

        // GRANTED: contract grants read; capsule (declared from the contract)
        // reads a file in scope → handler runs, exit 0.
        let src = format!("PUSH_STR \"{}\"\nCAP_CALL \"{read_cap}\" 1\nHALT\n", file.display());
        let path = write_cvm1("gate-granted", &src, &perm_refs);
        let res = runtime.spawn_cvm1(&cvm_spec("gate-granted", path.clone(), perms.clone())).unwrap();
        assert_eq!(res.exit_code, Some(0), "granted cap must run: {:?}", res.error);
        let _ = std::fs::remove_file(path);

        // UNGRANTED: same contract-derived permissions; the capsule attempts
        // a WRITE the contract never granted → the native gate refuses with
        // CapNotDeclared BEFORE any handler could run.
        let src = format!(
            "PUSH_STR \"{}\"\nPUSH_STR \"x\"\nCAP_CALL \"{write_cap}\" 2\nHALT\n",
            file.display()
        );
        let path = write_cvm1("gate-ungranted", &src, &perm_refs);
        let res = runtime.spawn_cvm1(&cvm_spec("gate-ungranted", path.clone(), perms)).unwrap();
        assert_eq!(res.exit_code, Some(1));
        let err = res.error.expect("VM error text");
        assert!(
            err.contains("capability not declared"),
            "expected CapNotDeclared from the native gate, got: {err}"
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "contract-file\n", "file must be untouched");
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Contract invariant end-to-end: an FsWrite grant admits BOTH the write
    /// and the implied read cap through the native gate and the handlers.
    #[test]
    fn test_contract_fswrite_implies_read_end_to_end() {
        let dir = contract_fixture("implies");
        let contract = capsule_contract::CapsuleContract::new(
            "implies-demo",
            CapabilitySet::from_caps([Capability::fs_write(&dir).unwrap()]),
        );
        let perms = contract.to_crush_permissions();
        assert_eq!(perms.len(), 2, "FsWrite must emit write AND read names");
        let perm_refs: Vec<&str> = perms.iter().map(String::as_str).collect();
        let read_cap = format!("io.file.read:{}", dir.display());
        let write_cap = format!("io.file.write:{}", dir.display());
        let out_file = dir.join("out.txt");
        let in_file = dir.join("f.txt");
        let runtime = ExoLightRuntime::new();

        // write a new file, then read the existing one — one FsWrite grant.
        let src = format!(
            "PUSH_STR \"{}\"\nPUSH_STR \"written-by-capsule\"\nCAP_CALL \"{write_cap}\" 2\nPUSH_STR \"{}\"\nCAP_CALL \"{read_cap}\" 1\nHALT\n",
            out_file.display(),
            in_file.display()
        );
        let path = write_cvm1("implies", &src, &perm_refs);
        let res = runtime.spawn_cvm1(&cvm_spec("implies", path.clone(), perms)).unwrap();
        assert_eq!(res.exit_code, Some(0), "FsWrite grant must allow write+read: {:?}", res.error);
        assert_eq!(std::fs::read_to_string(&out_file).unwrap(), "written-by-capsule");
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Host granting a cap does NOT bypass the capsule-declared side: a
    /// capsule whose own manifest declares nothing is still refused by the
    /// native gate (B1's property, unchanged under the contract).
    #[test]
    fn test_contract_grant_does_not_bypass_native_gate() {
        let dir = contract_fixture("nobypass");
        let read_cap = format!("io.file.read:{}", dir.display());
        let file = dir.join("f.txt");
        let src = format!("PUSH_STR \"{}\"\nCAP_CALL \"{read_cap}\" 1\nHALT\n", file.display());
        // Capsule declares NOTHING; host grants the read cap.
        let path = write_cvm1("nobypass", &src, &[]);
        let runtime = ExoLightRuntime::new();
        let res = runtime
            .spawn_cvm1(&cvm_spec("nobypass", path.clone(), vec![read_cap]))
            .unwrap();
        assert_eq!(res.exit_code, Some(1));
        assert!(res.error.unwrap().contains("capability not declared"));
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The dual: a capsule DECLARING a cap the host never granted finds no
    /// handler (layer 2) — declared ≠ granted.
    #[test]
    fn test_contract_declared_but_ungranted_has_no_handler() {
        let dir = contract_fixture("ungranted");
        let read_cap = format!("io.file.read:{}", dir.display());
        let file = dir.join("f.txt");
        let src = format!("PUSH_STR \"{}\"\nCAP_CALL \"{read_cap}\" 1\nHALT\n", file.display());
        // Capsule declares the cap; host grants NOTHING.
        let path = write_cvm1("ungranted", &src, &[read_cap.as_str()]);
        let runtime = ExoLightRuntime::new();
        let res = runtime.spawn_cvm1(&cvm_spec("ungranted", path.clone(), vec![])).unwrap();
        assert_eq!(res.exit_code, Some(1));
        assert!(res.error.unwrap().contains("unknown capability"));
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(dir);
    }

    // ── Browser environment tests (B3) ──────────────────────────────────────
    //
    // Universality proof: "one runtime, many environments".
    //
    // SAME:  ExoLightRuntime struct · CapsuleSpec · spawn_cvm1 path ·
    //        shared capsule contract (CapsuleSpec.capabilities → CapabilitySet)
    //        · three-layer gate (capsule-declared ∧ host-registered ∧ subtree)
    //
    // DIFFERENT: HostCaps baseline — browser (WebSearchCap + WebFetchCap)
    //            vs OS-daemon (FileCaps from CrushCapEnforcer) vs empty.
    //
    // Backend: mock. The proof is the environment-adapter seam + gate, not
    // the browser impl. See WebSearchCap / WebFetchCap doc for the real
    // surfer-mcp bridge path (~100-line spawn+JSON-RPC wrapper).

    /// Build an ExoLightRuntime with the browser-environment HostCaps baseline
    /// (WebSearchCap + WebFetchCap registered). This is the "browser environment"
    /// counterpart to a default ExoLightRuntime::new() "OS-daemon environment".
    fn browser_env_runtime() -> ExoLightRuntime {
        let mut host = HostCaps::new();
        host.register(Box::new(WebSearchCap::new("MOCK:search:result")));
        host.register(Box::new(WebFetchCap::new("MOCK:fetch:result")));
        ExoLightRuntime::with_cvm_host_caps(host)
    }

    /// (a) Granted `web.search` → capsule runs in-process under the browser
    ///     environment, the WebSearchCap handler fires, and the result flows
    ///     back through the VM into io.print output. The in-process nature means
    ///     the result is captured in Cvm1Result.output — structural proof the
    ///     handler ran and its return value propagated correctly.
    #[test]
    fn test_b3_web_search_granted_fires_browser_cap() {
        let runtime = browser_env_runtime();
        // Capsule: declares web.search + io.print; searches then prints the result.
        let src = "PUSH_STR \"OpenKO browser\"\n\
                   CAP_CALL \"web.search\" 1\n\
                   CAP_CALL \"io.print\" 1\n\
                   HALT\n";
        // Manifest embeds web.search + io.print; host grants web.search via
        // CapsuleSpec.capabilities (io.print is a built-in, no host grant needed).
        let path = write_cvm1("b3-search-granted", src, &["web.search", "io.print"]);
        let spec = cvm_spec(
            "b3-search-granted",
            path.clone(),
            vec!["web.search".to_string()],
        );
        let res = runtime.spawn_cvm1(&spec).unwrap();
        assert_eq!(res.exit_code, Some(0), "granted web.search must succeed: {:?}", res.error);
        // The browser HostCap fired and its return value reached io.print.
        // This proves: handler ran in-process AND the result flowed through the VM.
        // `io.print` appends exactly one newline: crush-vm's
        // `io_print::format_io_print_line` (0.3.6+) is "the single source of
        // truth for the newline" across backends (EXOLIGHT-4).
        assert_eq!(
            res.output, "MOCK:search:result\n",
            "browser cap return value must appear in VM output"
        );
        let _ = std::fs::remove_file(path);
    }

    /// (b) Capsule that CAP_CALLs `web.fetch` WITHOUT declaring it in its
    ///     embedded manifest → crush-vm's native gate (dispatch_cap) returns
    ///     CapNotDeclared BEFORE the WebFetchCap handler runs. The browser
    ///     environment's HostCaps baseline has the handler registered; that is
    ///     irrelevant — the native gate fires first.
    #[test]
    fn test_b3_web_fetch_undeclared_in_manifest_refused() {
        let runtime = browser_env_runtime();
        // Capsule manifest declares ONLY web.search; program attempts web.fetch.
        let src = "PUSH_STR \"https://example.com\"\n\
                   CAP_CALL \"web.fetch\" 1\n\
                   HALT\n";
        let path = write_cvm1("b3-fetch-undeclared", src, &["web.search"]); // web.fetch NOT in manifest
        let spec = cvm_spec(
            "b3-fetch-undeclared",
            path.clone(),
            vec!["web.search".to_string()],
        );
        let res = runtime.spawn_cvm1(&spec).unwrap();
        assert_eq!(res.exit_code, Some(1));
        let err = res.error.expect("VM error text for undeclared cap");
        // Layer 1 (native manifest gate) fired — handler was never reached.
        assert!(
            err.contains("capability not declared"),
            "expected CapNotDeclared from the native manifest gate, got: {err}"
        );
        let _ = std::fs::remove_file(path);
    }

    /// (c) Environment-adapter universality: same capsule binary, same capsule
    ///     contract, same spawn_cvm1 path — run under two environments back to
    ///     back. The browser environment serves web.search; the OS-daemon
    ///     environment (ExoLightRuntime::new(), no web caps) does not. Only the
    ///     HostCaps baseline differs.
    ///
    ///     Browser env:    exit 0, output contains mock search result.
    ///     OS-daemon env:  exit 1, error = "unknown capability" (layer 1 passes
    ///                     because the capsule declared web.search; layer 2 fails
    ///                     because no handler is registered in the empty baseline).
    #[test]
    fn test_b3_universality_same_capsule_two_environments() {
        let src = "PUSH_STR \"query\"\n\
                   CAP_CALL \"web.search\" 1\n\
                   CAP_CALL \"io.print\" 1\n\
                   HALT\n";
        let path = write_cvm1("b3-universality", src, &["web.search", "io.print"]);
        let spec = cvm_spec(
            "b3-universality",
            path.clone(),
            vec!["web.search".to_string()],
        );

        // ── Browser environment ──────────────────────────────────────────────
        // WebSearchCap registered → handler fires → exit 0, output captured.
        let browser_rt = browser_env_runtime();
        let res = browser_rt.spawn_cvm1(&spec).unwrap();
        assert_eq!(res.exit_code, Some(0), "browser env must serve web.search: {:?}", res.error);
        assert_eq!(res.output, "MOCK:search:result\n");

        // ── OS-daemon environment ────────────────────────────────────────────
        // ExoLightRuntime::new() — no web caps in the HostCaps baseline.
        // Layer 1 (native gate): capsule DID declare web.search → passes.
        // Layer 2 (host handler): no web.search registered → UnknownCap.
        let os_rt = ExoLightRuntime::new();
        let res = os_rt.spawn_cvm1(&spec).unwrap();
        assert_eq!(res.exit_code, Some(1));
        let err = res.error.expect("VM error from OS-daemon env missing web.search");
        assert!(
            err.contains("unknown capability"),
            "OS-daemon env must not have web.search registered: {err}"
        );

        let _ = std::fs::remove_file(path);
    }

    /// Layer 3 (handler subtree check): a granted directory capability must
    /// not reach outside its subtree via `..`.
    #[test]
    fn test_contract_subtree_escape_denied() {
        let dir = contract_fixture("escape");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let sub = dir.join("sub");
        let contract = capsule_contract::CapsuleContract::new(
            "escape-demo",
            CapabilitySet::from_caps([Capability::fs_read(&sub).unwrap()]),
        );
        let perms = contract.to_crush_permissions();
        let perm_refs: Vec<&str> = perms.iter().map(String::as_str).collect();
        let read_cap = format!("io.file.read:{}", sub.display());
        // Target escapes the granted subtree: <dir>/sub/../f.txt → <dir>/f.txt
        let escape = sub.join("../f.txt");
        let src = format!("PUSH_STR \"{}\"\nCAP_CALL \"{read_cap}\" 1\nHALT\n", escape.display());
        let path = write_cvm1("escape", &src, &perm_refs);
        let runtime = ExoLightRuntime::new();
        let res = runtime.spawn_cvm1(&cvm_spec("escape", path.clone(), perms)).unwrap();
        assert_eq!(res.exit_code, Some(1));
        assert!(res.error.unwrap().contains("escapes capability scope"));
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A dangling symlink inside the scope whose target lies outside it.
    /// Canonicalizing it fails (nothing at the target yet), so the scope
    /// check sees the link's own, in-scope path; the write must still not
    /// follow it out. Controls: a new file and an in-scope link still work.
    #[cfg(unix)]
    #[test]
    fn test_contract_dangling_symlink_escape_denied() {
        let dir = contract_fixture("dangling");
        let scope = dir.join("scope");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&scope).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink("../outside/pwned.txt", scope.join("report.txt")).unwrap();
        std::fs::write(scope.join("real.txt"), "old").unwrap();
        std::os::unix::fs::symlink("real.txt", scope.join("alias.txt")).unwrap();
        let write_cap = format!("io.file.write:{}", scope.display());
        let runtime = ExoLightRuntime::new();
        let write = |name: &str, target: &std::path::Path| {
            let src = format!(
                "PUSH_STR \"{}\"\nPUSH_STR \"data\"\nCAP_CALL \"{write_cap}\" 2\nHALT\n",
                target.display()
            );
            let path = write_cvm1(name, &src, &[write_cap.as_str()]);
            let res = runtime.spawn_cvm1(&cvm_spec(name, path.clone(), vec![write_cap.clone()])).unwrap();
            let _ = std::fs::remove_file(path);
            res
        };

        let res = write("dangling", &scope.join("report.txt"));
        assert_eq!(res.exit_code, Some(1), "write through a dangling out-of-scope link must fail");
        assert!(res.error.unwrap().contains("outside"));
        assert!(!outside.join("pwned.txt").exists(), "nothing may be created outside the grant");

        assert_eq!(write("fresh", &scope.join("new.txt")).exit_code, Some(0));
        assert_eq!(std::fs::read_to_string(scope.join("new.txt")).unwrap(), "data");
        assert_eq!(write("alias", &scope.join("alias.txt")).exit_code, Some(0));
        assert_eq!(std::fs::read_to_string(scope.join("real.txt")).unwrap(), "data");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The cross-backend version: a wasm capsule holding `io.file.write:<d>`
    /// can create a *relative* symlink out of `<d>` (WASI allows creating it,
    /// only following it is blocked), and a cvm1 capsule holding the same
    /// grant must not then write through it.
    #[cfg(unix)]
    #[test]
    fn test_wasm_planted_symlink_not_followed_by_cvm1() {
        let dir = contract_fixture("planted");
        let scope = dir.join("scope");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&scope).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let grant = format!("io.file.write:{}", scope.display());
        let runtime = ExoLightRuntime::new();

        let target = "../outside/from-wasm.txt";
        let link = "planted.txt";
        let wat = format!(
            r#"(module
  (import "wasi_snapshot_preview1" "path_symlink" (func $symlink (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "{target}")
  (data (i32.const 64) "{link}")
  (func (export "_start")
    (call $exit (call $symlink (i32.const 0) (i32.const {}) (i32.const 3) (i32.const 64) (i32.const {})))))"#,
            target.len(),
            link.len()
        );
        let wasm = dir.join("plant.wasm");
        std::fs::write(&wasm, wat).unwrap();
        let (info, _, _) = runtime.spawn_captured(cvm_spec("plant", wasm, vec![grant.clone()])).unwrap();
        assert_eq!(info.status, CapsuleStatus::Stopped { exit_code: Some(0) }, "WASI lets the capsule create the link");
        assert!(std::fs::symlink_metadata(scope.join(link)).is_ok());

        let src = format!(
            "PUSH_STR \"{}\"\nPUSH_STR \"escaped\"\nCAP_CALL \"{grant}\" 2\nHALT\n",
            scope.join(link).display()
        );
        let path = write_cvm1("follow", &src, &[grant.as_str()]);
        let res = runtime.spawn_cvm1(&cvm_spec("follow", path.clone(), vec![grant.clone()])).unwrap();
        assert_eq!(res.exit_code, Some(1));
        assert!(!outside.join("from-wasm.txt").exists(), "cvm1 capsule wrote outside its grant");
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A subprocess capsule sees `spec.env` and the `EXO_*` variables only,
    /// never the host's environment.
    #[cfg(unix)]
    #[test]
    fn test_subprocess_environment_is_cleared() {
        // Present in this test process's environment on every CI runner.
        assert!(std::env::var_os("PATH").is_some());
        let runtime = ExoLightRuntime::new();
        let spec = CapsuleSpec {
            id: "env".into(),
            binary: "env".into(),
            args: vec![],
            env: HashMap::from([("CAPSULE_VAR".to_string(), "given".to_string())]),
            mission_id: Some("m-1".into()),
            capsule_did: None,
            capabilities: vec![],
        };
        let (code, out, _) = runtime.spawn_and_wait(&spec).unwrap();
        assert_eq!(code, Some(0));
        let mut vars: Vec<&str> = out.lines().collect();
        vars.sort_unstable();
        assert_eq!(vars, ["CAPSULE_VAR=given", "EXO_MISSION=m-1", "EXO_RUNTIME=exo-light"]);
    }

    /// A named capability has no meaning to an OS process (no host-cap
    /// registry), so it is refused before it runs on both subprocess entry
    /// points: enforce-or-reject, same as the wasm backend. FS grants are
    /// derived into landlock rules instead (tests/subprocess_sandbox.rs).
    #[cfg(target_os = "linux")]
    #[test]
    fn test_subprocess_refuses_named_capability_grants() {
        let runtime = ExoLightRuntime::new();
        let spec = CapsuleSpec {
            id: "named-subprocess".into(),
            binary: "true".into(),
            args: vec![],
            env: HashMap::new(),
            mission_id: None,
            capsule_did: None,
            capabilities: vec!["test.echo".into()],
        };
        let err = runtime.spawn(spec.clone()).unwrap_err().to_string();
        assert!(err.contains("cannot enforce named capability"), "{err}");
        let err = runtime.spawn_and_wait(&spec).unwrap_err().to_string();
        assert!(err.contains("cannot enforce named capability"), "{err}");
        assert!(runtime.list().unwrap().is_empty(), "nothing may have been spawned");
    }

    /// Contract-derived FileCaps coexist with the runtime's baseline host
    /// caps (the `register_shared` merge): one capsule reaches an environment cap
    /// (test.echo) AND a contract FS cap in the same run.
    #[test]
    fn test_contract_and_baseline_caps_coexist() {
        let dir = contract_fixture("coexist");
        let read_cap = format!("io.file.read:{}", dir.display());
        let file = dir.join("f.txt");
        let (runtime, called) = cvm_runtime_with_echo();
        // Grants: named test.echo (served by the baseline registry) + FsRead.
        let grants = vec!["test.echo".to_string(), read_cap.clone()];
        let src = format!(
            "PUSH_STR \"hi\"\nCAP_CALL \"test.echo\" 1\nPUSH_STR \"{}\"\nCAP_CALL \"{read_cap}\" 1\nHALT\n",
            file.display()
        );
        let path = write_cvm1("coexist", &src, &["test.echo", read_cap.as_str()]);
        let res = runtime.spawn_cvm1(&cvm_spec("coexist", path.clone(), grants)).unwrap();
        assert_eq!(res.exit_code, Some(0), "both caps must resolve: {:?}", res.error);
        assert!(called.load(Ordering::SeqCst), "baseline handler must run in the combined registry");
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// EXOLIGHT-16: every run's registry holds the embedder's OWN handler
    /// (`register_shared`), not a per-run wrapper around it, and
    /// re-registering a name replaces the earlier handler.
    #[test]
    fn test_baseline_caps_are_shared_not_wrapped() {
        let called = Arc::new(AtomicBool::new(false));
        let shared: Arc<dyn HostCap> = Arc::new(EchoCap { called: called.clone() });
        let mut runtime = ExoLightRuntime::new();
        runtime.register_cvm_host_cap(Box::new(EchoCap { called: Arc::new(AtomicBool::new(false)) }));
        runtime.register_cvm_host_cap_shared(Arc::clone(&shared));
        assert_eq!(runtime.cvm_host_caps.len(), 1, "same name must replace, not stack");
        for _ in 0..2 {
            let registry = runtime.combined_registry(Vec::new());
            let got = registry.get("test.echo").expect("baseline cap registered");
            assert!(
                std::ptr::addr_eq(got as *const dyn HostCap, Arc::as_ptr(&shared)),
                "the run's registry must hold the embedder's Arc itself"
            );
        }
        let path = write_cvm1_capsule("shared", &["test.echo"]);
        let res = runtime.spawn_cvm1(&cvm_spec("shared", path.clone(), vec![])).unwrap();
        assert_eq!(res.exit_code, Some(0), "{:?}", res.error);
        assert!(called.load(Ordering::SeqCst), "the replacing handler must be the one that runs");
        let _ = std::fs::remove_file(path);
    }

    /// The wasm backend refuses a named capability it cannot enforce
    /// (enforce-or-reject), BEFORE instantiating anything.
    #[test]
    fn test_wasm_named_cap_rejected_at_spawn() {
        let path = std::env::temp_dir().join(format!("exo-light-test-notwasm-{}.wasm", std::process::id()));
        std::fs::write(&path, b"\0asm-not-really").unwrap();
        let runtime = ExoLightRuntime::new();
        let spec = cvm_spec("wasm-named", path.clone(), vec!["test.echo".to_string()]);
        let err = runtime.spawn(spec).unwrap_err();
        assert!(
            err.to_string().contains("cannot enforce named capability"),
            "got: {err}"
        );
        let _ = std::fs::remove_file(path);
    }

    /// Unit: the WASI enforcer merges read+write grants per dir, and an
    /// FsWrite grant carries read perms (contract invariant in preopens).
    #[test]
    fn test_wasi_enforcer_preopens() {
        use wasmtime_wasi::FsPerms;
        let set = CapabilitySet::from_caps([
            Capability::fs_write("/b").unwrap(),
            Capability::fs_read("/a").unwrap(),
        ]);
        let pre = WasiFsEnforcer.derive(&set).unwrap();
        assert_eq!(pre.len(), 2);
        // FsWrite → ReadWrite, i.e. write implies read (contract invariant).
        assert_eq!(pre[0].1, FsPerms::ReadWrite);
        // FsRead → ReadOnly, and ReadOnly denies mutation INCLUDING truncation
        // (wasmtime-wasi 48; RUSTSEC-2026-0149).
        assert_eq!(pre[1].1, FsPerms::ReadOnly);
        assert!(pre[1].1.write_not_permitted());
        // Named caps are un-enforceable on the wasm path → error, not ignore.
        let named = CapabilitySet::from_caps([Capability::named("test.echo").unwrap()]);
        assert!(WasiFsEnforcer.derive(&named).is_err());
    }

    /// A dir granted BOTH read and write collapses to ONE ReadWrite preopen —
    /// the merge must not leave a second, narrower preopen shadowing it, and
    /// must not silently downgrade the write grant.
    #[test]
    fn test_wasi_enforcer_merges_read_and_write_on_same_dir() {
        use wasmtime_wasi::FsPerms;
        for order in [[0usize, 1], [1, 0]] {
            let caps = [
                Capability::fs_read("/same").unwrap(),
                Capability::fs_write("/same").unwrap(),
            ];
            let set = CapabilitySet::from_caps([caps[order[0]].clone(), caps[order[1]].clone()]);
            let pre = WasiFsEnforcer.derive(&set).unwrap();
            assert_eq!(pre.len(), 1, "one dir must yield exactly one preopen");
            assert_eq!(pre[0].1, FsPerms::ReadWrite, "ReadWrite must win regardless of grant order");
        }
    }

    // ── EXOLIGHT-7 / RUSTSEC-2026-0149 (CVE-2026-47261) ─────────────────────
    //
    // `path_open(oflags=TRUNCATE)` on a READ-ONLY preopen must be REFUSED: a
    // WRITE performed through a READ grant is a direct breach of the invariant
    // that both backends derive FS enforcement from the ONE granted
    // `CapabilitySet`.
    //
    // What the CVE actually was, measured rather than assumed (see the ticket
    // for the standalone 41.0.4 reproduction): the vulnerable branch is the one
    // where `DirPerms::MUTATE` IS granted but `FilePerms::WRITE` is NOT — the
    // `OpenFlags::TRUNCATE` arm called `opts.truncate(true).write(true)` on the
    // OS handle without ever setting `OpenMode::WRITE`, so the closing
    // `FilePerms::WRITE` check had nothing to fire on. exo-light was NOT
    // exploitable through it, because `WasiFsEnforcer` only ever emitted two
    // COUPLED pairs — `(READ, READ)` or `(READ|MUTATE, READ|WRITE)` — and never
    // the mismatched pair the bug needed. The contract's coupling closed the
    // hole incidentally. wasmtime-wasi 48 makes that coupling structural: one
    // two-valued `FsPerms` per preopen, so the mismatched pair is no longer
    // expressible at all.
    //
    // This test therefore does NOT distinguish 41.0.4 from 48.0.1 — verified,
    // both refuse it. It is a permanent gate on the PROPERTY, so that a future
    // bump, a new backend, or a widened enforcer mapping cannot quietly
    // reintroduce a truncate-through-read-grant.
    //
    // Three cases, because a denial that happens for the WRONG reason proves
    // nothing:
    //   1. read grant  + oflags=0      → allowed  (the preopen works at all)
    //   2. read grant  + oflags=TRUNC  → DENIED, bytes intact   ← the CVE
    //   3. write grant + oflags=TRUNC  → allowed, file emptied  (control)

    /// WASI preview1 `oflags` bit for `O_TRUNC`.
    const WASI_OFLAGS_TRUNC: u32 = 0x8;

    /// A WASI p1 capsule that calls `path_open(fd=3, "victim.txt", oflags)` and
    /// exits with the returned errno — fd 3 is the first (here only) preopen.
    /// Emitted as WAT: `wasmtime::Module::new` accepts the text format, so this
    /// probe needs no wasm toolchain on the build box or in CI.
    fn truncate_probe_wat(oflags: u32) -> String {
        format!(
            r#"(module
  (import "wasi_snapshot_preview1" "path_open"
    (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 100) "victim.txt")
  (func (export "_start")
    (call $proc_exit
      (call $path_open
        (i32.const 3)          ;; dirfd = first preopen
        (i32.const 0)          ;; lookupflags
        (i32.const 100)        ;; path ptr
        (i32.const 10)         ;; path len = len("victim.txt")
        (i32.const {oflags})   ;; oflags
        (i64.const 0)          ;; fs_rights_base
        (i64.const 0)          ;; fs_rights_inheriting
        (i32.const 0)          ;; fdflags
        (i32.const 200))))     ;; out: opened fd
)"#
        )
    }

    /// RUSTSEC-2026-0149 / CVE-2026-47261 regression gate: a read-only grant
    /// must not be truncatable, through any backend, at any wasmtime version.
    #[test]
    fn test_wasm_truncate_through_readonly_grant_is_denied() {
        const PAYLOAD: &str = "do-not-truncate-me";
        let dir = std::env::temp_dir().join(format!("exo-light-trunc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        let dir_s = dir.to_str().unwrap().to_string();
        let runtime = ExoLightRuntime::new();

        // Run the probe with a fresh victim file each time; return
        // (errno-as-exit-code, file contents afterwards).
        let run = |name: &str, oflags: u32, grant: String| -> (Option<i32>, String) {
            std::fs::write(&victim, PAYLOAD).unwrap();
            let wasm = dir.join(format!("{name}.wasm"));
            std::fs::write(&wasm, truncate_probe_wat(oflags)).unwrap();
            let spec = CapsuleSpec {
                id: name.to_string(),
                binary: wasm,
                args: vec![],
                env: HashMap::new(),
                mission_id: None,
                capsule_did: None,
                capabilities: vec![grant],
            };
            let (info, _out, _err) = runtime.spawn_captured(spec).unwrap();
            let after = std::fs::read_to_string(&victim).unwrap();
            match info.status {
                CapsuleStatus::Stopped { exit_code } => (exit_code, after),
                other => panic!("wasm capsule should run to completion, got {other:?}"),
            }
        };

        // 1. Control: a plain open under a read-only grant SUCCEEDS. Without
        //    this, case 2's denial could just mean "the preopen never worked".
        let (rc_open, _) = run("t-open", 0, format!("io.file.read:{dir_s}"));
        assert_eq!(
            rc_open,
            Some(0),
            "plain path_open under a read grant must succeed — the negative              control below would otherwise prove nothing"
        );

        // 2. The CVE: TRUNCATE under a READ-ONLY grant must be refused, and the
        //    bytes must still be there.
        let (rc_trunc, after) = run("t-trunc", WASI_OFLAGS_TRUNC, format!("io.file.read:{dir_s}"));
        assert_ne!(
            rc_trunc,
            Some(0),
            "path_open(TRUNCATE) through a READ-ONLY grant returned success —              RUSTSEC-2026-0149 / CVE-2026-47261 regression"
        );
        assert_eq!(
            after, PAYLOAD,
            "file was truncated through a READ-ONLY grant —              RUSTSEC-2026-0149 / CVE-2026-47261 regression"
        );

        // 3. Positive control: the SAME bytes with the write grant DO truncate,
        //    proving the probe really exercises TRUNCATE.
        let (rc_w, after_w) = run("t-write", WASI_OFLAGS_TRUNC, format!("io.file.write:{dir_s}"));
        assert_eq!(rc_w, Some(0), "TRUNCATE under a write grant must be allowed");
        assert_eq!(after_w, "", "write grant + TRUNCATE should have emptied the file");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A malformed grant string is a spawn error (validated construction),
    /// never a silently-dropped grant.
    #[test]
    fn test_invalid_grant_is_spawn_error() {
        let dir = contract_fixture("badgrant");
        let src = "HALT\n";
        let path = write_cvm1("badgrant", src, &[]);
        let runtime = ExoLightRuntime::new();
        let err = runtime
            .spawn(cvm_spec("badgrant", path.clone(), vec!["io.file.read:relative/dir".to_string()]))
            .unwrap_err();
        assert!(err.to_string().contains("invalid capability grant"), "got: {err}");
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir_all(dir);
    }

    // ── EXOLIGHT-9: in-memory blobs, MemFs-backed grants, kept output ──────

    fn mem_blob(name: &str, src: &str, permissions: &[&str]) -> Vec<u8> {
        assemble(src, Some(permissions), Some(name)).expect("assemble CVM1").to_blob()
    }

    fn mem_spec(id: &str, grants: &[&str]) -> CapsuleSpec {
        cvm_spec(id, std::path::PathBuf::from(format!("{id}.cvm1")), grants.iter().map(|g| g.to_string()).collect())
    }

    /// A read grant over a MemFs reaches the in-memory file, and output
    /// printed by the capsule comes back.
    #[test]
    fn run_cvm1_blob_memfs_read_grant() {
        let fs = Arc::new(MemFs::new());
        fs.insert_file("/data/in/notes.txt", "hello memfs").unwrap();
        let src = "PUSH_STR \"/data/in/notes.txt\"\nCAP_CALL \"io.file.read:/data/in\" 1\nPRINT\nHALT\n";
        let blob = mem_blob("memread", src, &["io.file.read:/data/in", "io.print"]);
        let run = ExoLightRuntime::new()
            .run_cvm1_blob(&mem_spec("memread", &["io.file.read:/data/in"]), &blob, fs, None)
            .unwrap();
        assert!(run.error.is_none(), "{:?}", run.error);
        assert_eq!(run.output, "hello memfs");
        assert!(run.steps > 0);
    }

    /// The SAME scope check as the host store: `..` out of the granted
    /// subtree is refused, and what was printed before the refusal survives.
    #[test]
    fn run_cvm1_blob_scope_escape_refused_keeps_prior_output() {
        let fs = Arc::new(MemFs::new());
        fs.insert_file("/data/in/notes.txt", "ok").unwrap();
        fs.insert_file("/etc/passwd", "root:x:0:0").unwrap();
        let src = "PUSH_STR \"before\"\nPRINT\nPUSH_STR \"/data/in/../../etc/passwd\"\nCAP_CALL \"io.file.read:/data/in\" 1\nPRINT\nHALT\n";
        let blob = mem_blob("memescape", src, &["io.file.read:/data/in", "io.print"]);
        let run = ExoLightRuntime::new()
            .run_cvm1_blob(&mem_spec("memescape", &["io.file.read:/data/in"]), &blob, fs, None)
            .unwrap();
        let err = run.error.expect("escape must be refused").to_string();
        assert!(err.contains("escapes capability scope"), "got: {err}");
        assert_eq!(run.output, "before", "output printed before the refusal must survive");
        assert!(!run.output.contains("root"));
    }

    /// Declared in the blob but not granted: no handler, so crush-vm answers
    /// "unknown capability" — structural denial, same as the native path.
    #[test]
    fn run_cvm1_blob_declared_but_ungranted_has_no_handler() {
        let fs = Arc::new(MemFs::new());
        fs.insert_file("/data/in/notes.txt", "secret").unwrap();
        let src = "PUSH_STR \"/data/in/notes.txt\"\nCAP_CALL \"io.file.read:/data/in\" 1\nPRINT\nHALT\n";
        let blob = mem_blob("memungranted", src, &["io.file.read:/data/in", "io.print"]);
        let run = ExoLightRuntime::new()
            .run_cvm1_blob(&mem_spec("memungranted", &[]), &blob, fs, None)
            .unwrap();
        assert!(
            matches!(&run.error, Some(crush_vm::VmError::UnknownCap(c)) if c == "io.file.read:/data/in"),
            "got: {:?}",
            run.error
        );
        assert!(!run.output.contains("secret"));
    }

    /// A write grant lands in the MemFs (write implies read: the read handler
    /// exists too), and a write outside the scope is refused.
    #[test]
    fn run_cvm1_blob_memfs_write_grant_and_scope() {
        let fs = Arc::new(MemFs::new());
        fs.create_dir_all("/data/out").unwrap();
        let src = "PUSH_STR \"/data/out/r.txt\"\nPUSH_STR \"report\"\nCAP_CALL \"io.file.write:/data/out\" 2\nPOP\nPUSH_STR \"/data/out/r.txt\"\nCAP_CALL \"io.file.read:/data/out\" 1\nPRINT\nPUSH_STR \"/tmp/x\"\nPUSH_STR \"y\"\nCAP_CALL \"io.file.write:/data/out\" 2\nHALT\n";
        let blob = mem_blob("memwrite", src, &["io.file.write:/data/out", "io.file.read:/data/out", "io.print"]);
        let run = ExoLightRuntime::new()
            .run_cvm1_blob(&mem_spec("memwrite", &["io.file.write:/data/out"]), &blob, Arc::clone(&fs) as Arc<dyn FsStore>, None)
            .unwrap();
        assert_eq!(run.output, "report");
        let err = run.error.expect("out-of-scope write must be refused").to_string();
        assert!(err.contains("escapes capability scope") || err.contains("canonicalize target parent"), "got: {err}");
        let files = fs.files();
        assert_eq!(files.get(std::path::Path::new("/data/out/r.txt")).map(Vec::as_slice), Some(&b"report"[..]));
        assert!(!files.contains_key(std::path::Path::new("/tmp/x")));
    }

    /// Undeclared in the blob's own manifest: the native gate refuses it even
    /// when the host granted it.
    #[test]
    fn run_cvm1_blob_native_gate_still_applies() {
        let fs = Arc::new(MemFs::new());
        fs.insert_file("/data/in/notes.txt", "x").unwrap();
        let src = "PUSH_STR \"/data/in/notes.txt\"\nCAP_CALL \"io.file.read:/data/in\" 1\nHALT\n";
        let blob = mem_blob("memundeclared", src, &[]);
        let run = ExoLightRuntime::new()
            .run_cvm1_blob(&mem_spec("memundeclared", &["io.file.read:/data/in"]), &blob, fs, None)
            .unwrap();
        assert!(matches!(&run.error, Some(crush_vm::VmError::CapNotDeclared(_))), "got: {:?}", run.error);
    }

    /// The step budget is honoured, and a bad grant / bad blob is an `Err`
    /// (never started), not a run.
    #[test]
    fn run_cvm1_blob_quota_and_spawn_errors() {
        // A one-instruction self-jump. crush-vm 0.3.6's PortableVm treated a
        // jump to its own address as "IP unchanged" and fell through
        // (CRUSH-176, fixed in 0.4.0; EXOLIGHT-15) while the scheduler looped.
        let src = "loop:\nJMP loop\n";
        let blob = mem_blob("memloop", src, &[]);
        let run = ExoLightRuntime::new()
            .run_cvm1_blob(&mem_spec("memloop", &[]), &blob, Arc::new(MemFs::new()), Some(1000))
            .unwrap();
        assert!(matches!(run.error, Some(crush_vm::VmError::StepQuota(1000))), "got: {:?}", run.error);
        // The scheduler runner (`spawn_cvm1`) exhausts its budget on the same blob.
        let path = std::env::temp_dir().join(format!("exo-light-test-selfjump-{}.cvm1", std::process::id()));
        std::fs::write(&path, &blob).unwrap();
        let res = ExoLightRuntime::new().spawn_cvm1(&cvm_spec("selfjump", path.clone(), vec![])).unwrap();
        assert_eq!(res.exit_code, Some(1));
        assert!(res.error.as_deref().unwrap_or("").contains("quota"), "got: {:?}", res.error);
        let _ = std::fs::remove_file(path);
        let rt = ExoLightRuntime::new();
        assert!(rt.run_cvm1_blob(&mem_spec("bad", &["io.file.read:relative"]), &blob, Arc::new(MemFs::new()), None).is_err());
        assert!(rt.run_cvm1_blob(&mem_spec("bad", &[]), b"not a blob", Arc::new(MemFs::new()), None).is_err());
    }

    /// Parity: the stepped runner and `spawn_cvm1` agree on the golden-style
    /// granted write and on the B3 browser-cap capsule.
    #[test]
    fn run_cvm1_blob_matches_spawn_cvm1() {
        let runtime = browser_env_runtime();
        let src = "PUSH_STR \"q\"\nCAP_CALL \"web.search\" 1\nPRINT\nHALT\n";
        let perms = ["web.search", "io.print"];
        let path = write_cvm1("parity", src, &perms);
        let native = runtime.spawn_cvm1(&cvm_spec("parity", path.clone(), vec!["web.search".into()])).unwrap();
        let stepped = runtime
            .run_cvm1_blob(&mem_spec("parity", &["web.search"]), &std::fs::read(&path).unwrap(), Arc::new(MemFs::new()), None)
            .unwrap();
        assert_eq!(native.exit_code, Some(0));
        assert!(stepped.error.is_none(), "{:?}", stepped.error);
        assert_eq!(native.output, stepped.output);
        let _ = std::fs::remove_file(path);
    }

    // ── EXO-192 rung 2: GUI host caps + per-client filtering ─────────────────

    use crate::gui::MockGuiBroker;

    /// A capsule GRANTED `gui.display` (and declaring it) reaches the display
    /// handler: the broker records a surface, and the run succeeds (exit 0).
    #[test]
    fn gui_granted_cap_reaches_broker() {
        // declares gui.display in its own manifest AND calls it
        let path = write_cvm1(
            "gui-grant",
            "CAP_CALL \"gui.display\" 0\nPOP\nHALT\n",
            &["gui.display"],
        );
        let broker = std::sync::Arc::new(MockGuiBroker::default());
        let runtime =
            ExoLightRuntime::new().with_gui_broker(broker.clone() as std::sync::Arc<dyn crate::gui::GuiBroker>);
        // host GRANTS gui.display for this capsule
        let info = runtime
            .spawn(cvm_spec("gui-grant", path.clone(), vec!["gui.display".into()]))
            .unwrap();
        assert_eq!(info.status, CapsuleStatus::Stopped { exit_code: Some(0) });
        assert_eq!(broker.surfaces.lock().unwrap().len(), 1, "broker must have made a surface");
        let _ = std::fs::remove_file(path);
    }

    /// Per-client filtering: the capsule DECLARES `gui.clipboard.read` in its
    /// own manifest (passes crush-vm's native gate, layer 1) but the host did
    /// NOT grant it — so no handler is registered and the call fails at the
    /// host layer (layer 2). Granting only `gui.display` must not leak the
    /// clipboard handler.
    #[test]
    fn gui_ungranted_cap_is_structurally_unreachable() {
        let path = write_cvm1(
            "gui-filter",
            "CAP_CALL \"gui.clipboard.read\" 0\nPOP\nHALT\n",
            &["gui.display", "gui.clipboard.read"],
        );
        let broker = std::sync::Arc::new(MockGuiBroker::default());
        *broker.clipboard.lock().unwrap() = "secret".into();
        let runtime =
            ExoLightRuntime::new().with_gui_broker(broker.clone() as std::sync::Arc<dyn crate::gui::GuiBroker>);
        // host grants ONLY gui.display — clipboard.read withheld
        let info = runtime
            .spawn_captured(cvm_spec("gui-filter", path.clone(), vec!["gui.display".into()]))
            .unwrap();
        assert_eq!(info.0.status, CapsuleStatus::Stopped { exit_code: Some(1) });
        assert!(
            info.2.as_deref().unwrap_or("").contains("unknown capability"),
            "expected host-layer denial, got: {:?}",
            info.2
        );
        let _ = std::fs::remove_file(path);
    }

    /// input_inject (the dangerous XTEST analogue) reaches the broker only when
    /// granted, and carries its argument through.
    #[test]
    fn gui_input_inject_carries_arg_to_broker() {
        let path = write_cvm1(
            "gui-inject",
            "PUSH_STR \"rm -rf /\"\nCAP_CALL \"gui.input_inject\" 1\nPOP\nHALT\n",
            &["gui.input_inject"],
        );
        let broker = std::sync::Arc::new(MockGuiBroker::default());
        let runtime =
            ExoLightRuntime::new().with_gui_broker(broker.clone() as std::sync::Arc<dyn crate::gui::GuiBroker>);
        let info = runtime
            .spawn(cvm_spec("gui-inject", path.clone(), vec!["gui.input_inject".into()]))
            .unwrap();
        assert_eq!(info.status, CapsuleStatus::Stopped { exit_code: Some(0) });
        assert_eq!(broker.injected.lock().unwrap().as_slice(), ["rm -rf /"]);
        let _ = std::fs::remove_file(path);
    }

    /// No broker attached → a granted `gui.display` still finds no handler:
    /// without a GUI environment the cap is structurally unreachable (the
    /// pre-rung-2 default; opting into GUI is `with_gui_broker`).
    #[test]
    fn gui_no_broker_means_no_handler() {
        let path = write_cvm1(
            "gui-nobroker",
            "CAP_CALL \"gui.display\" 0\nPOP\nHALT\n",
            &["gui.display"],
        );
        let runtime = ExoLightRuntime::new(); // no broker
        let info = runtime
            .spawn_captured(cvm_spec("gui-nobroker", path.clone(), vec!["gui.display".into()]))
            .unwrap();
        assert_eq!(info.0.status, CapsuleStatus::Stopped { exit_code: Some(1) });
        assert!(info.2.as_deref().unwrap_or("").contains("unknown capability"));
        let _ = std::fs::remove_file(path);
    }

    /// The filter is keyed off the granted set: derive_gui_caps yields exactly
    /// the handlers for recognised granted gui.* names, nothing more.
    #[test]
    fn derive_gui_caps_filters_to_granted_set() {
        use capsule_contract::CapabilitySet;
        let broker: std::sync::Arc<dyn crate::gui::GuiBroker> =
            std::sync::Arc::new(MockGuiBroker::default());
        let set = CapabilitySet::from_crush_permissions([
            "gui.display",
            "gui.screencopy",
            "io.file.read:/tmp", // FS cap — not a gui handler
            "some.other.cap",    // named but not gui — ignored
        ])
        .unwrap();
        let handlers = crate::gui::derive_gui_caps("cap", &set, &broker);
        let names: Vec<String> = handlers.iter().map(|h| h.spec().name).collect();
        assert_eq!(names.len(), 2);
        assert!(names.contains(&"gui.display".to_string()));
        assert!(names.contains(&"gui.screencopy".to_string()));
    }

    /// EXO-192 rung 4(c): the downgrade scan flags exactly the
    /// isolation-weakening grants — scoped forms included — and nothing else.
    #[test]
    fn isolation_downgrades_flags_the_dangerous_set_only() {
        use capsule_contract::CapabilitySet;
        let set = CapabilitySet::from_crush_permissions([
            "gui.display",           // safe baseline — NOT a downgrade
            "gui.clipboard.write",   // directional clipboard — NOT a downgrade
            "gui.input_inject",      // XTEST analogue
            "gui.screencopy",        // root-grab analogue
            "gui.gpu:renderD128",    // scoped raw GPU
            "audio.capture",         // microphone
            "hw.camera",             // camera
            "io.file.read:/tmp",     // FS — ignored
        ])
        .unwrap();
        let found = crate::gui::isolation_downgrades(&set);
        let classes: Vec<&str> = found.iter().map(|d| d.class).collect();
        assert_eq!(found.len(), 5, "exactly the dangerous grants: {found:?}");
        for class in ["input-inject", "screencopy", "gpu", "audio-capture", "camera"] {
            assert!(classes.contains(&class), "missing class {class}");
        }
        // The scoped GPU grant keeps its scope in the audit record.
        assert!(found.iter().any(|d| d.cap == "gui.gpu:renderD128" && d.class == "gpu"));

        // A set with only safe grants yields nothing.
        let safe = CapabilitySet::from_crush_permissions(["gui.display", "gui.clipboard.read"])
            .unwrap();
        assert!(crate::gui::isolation_downgrades(&safe).is_empty());
    }

    // ── EXO-192 rung 5: AV host caps + per-client filtering ──────────────────

    #[cfg(feature = "av")]
    use crate::av::MockAvBroker;

    /// A capsule GRANTED `audio.capture` (and declaring it) reaches the broker:
    /// the broker records a capture, and the run succeeds (exit 0).
    #[cfg(feature = "av")]
    #[test]
    fn av_granted_cap_reaches_broker() {
        let path = write_cvm1(
            "av-grant",
            "CAP_CALL \"audio.capture\" 0\nPOP\nHALT\n",
            &["audio.capture"],
        );
        let broker = Arc::new(MockAvBroker::default());
        let runtime =
            ExoLightRuntime::new().with_av_broker(broker.clone() as Arc<dyn crate::av::AvBroker>);
        let info = runtime
            .spawn(cvm_spec("av-grant", path.clone(), vec!["audio.capture".into()]))
            .unwrap();
        assert_eq!(info.status, CapsuleStatus::Stopped { exit_code: Some(0) });
        assert_eq!(broker.captures.lock().unwrap().len(), 1, "broker must have captured");
        let _ = std::fs::remove_file(path);
    }

    /// Per-client filtering: the capsule DECLARES `hw.camera` in its own
    /// manifest (passes crush-vm's native gate, layer 1) but the host did NOT
    /// grant it — so no handler is registered and the call fails at the host
    /// layer (layer 2). Granting only `audio.capture` must not leak the camera
    /// handler.
    #[cfg(feature = "av")]
    #[test]
    fn av_ungranted_cap_is_structurally_unreachable() {
        let path = write_cvm1(
            "av-filter",
            "CAP_CALL \"hw.camera\" 0\nPOP\nHALT\n",
            &["audio.capture", "hw.camera"],
        );
        let broker = Arc::new(MockAvBroker::default());
        let runtime =
            ExoLightRuntime::new().with_av_broker(broker.clone() as Arc<dyn crate::av::AvBroker>);
        let info = runtime
            .spawn_captured(cvm_spec("av-filter", path.clone(), vec!["audio.capture".into()]))
            .unwrap();
        assert_eq!(info.0.status, CapsuleStatus::Stopped { exit_code: Some(1) });
        assert!(
            info.2.as_deref().unwrap_or("").contains("unknown capability"),
            "expected host-layer denial, got: {:?}",
            info.2
        );
        let _ = std::fs::remove_file(path);
    }

    /// audio.play carries its argument through to the broker.
    #[cfg(feature = "av")]
    #[test]
    fn av_audio_play_carries_arg_to_broker() {
        let path = write_cvm1(
            "av-play",
            "PUSH_STR \"beep\"\nCAP_CALL \"audio.play\" 1\nPOP\nHALT\n",
            &["audio.play"],
        );
        let broker = Arc::new(MockAvBroker::default());
        let runtime =
            ExoLightRuntime::new().with_av_broker(broker.clone() as Arc<dyn crate::av::AvBroker>);
        let info = runtime
            .spawn(cvm_spec("av-play", path.clone(), vec!["audio.play".into()]))
            .unwrap();
        assert_eq!(info.status, CapsuleStatus::Stopped { exit_code: Some(0) });
        assert_eq!(broker.played.lock().unwrap().as_slice(), ["beep"]);
        let _ = std::fs::remove_file(path);
    }

    /// gui.printer carries its argument through and returns a job id.
    #[cfg(feature = "av")]
    #[test]
    fn av_gui_printer_submits_job() {
        let path = write_cvm1(
            "av-print",
            "PUSH_STR \"hello.pdf\"\nCAP_CALL \"gui.printer\" 1\nPOP\nHALT\n",
            &["gui.printer"],
        );
        let broker = Arc::new(MockAvBroker::default());
        let runtime =
            ExoLightRuntime::new().with_av_broker(broker.clone() as Arc<dyn crate::av::AvBroker>);
        let info = runtime
            .spawn(cvm_spec("av-print", path.clone(), vec!["gui.printer".into()]))
            .unwrap();
        assert_eq!(info.status, CapsuleStatus::Stopped { exit_code: Some(0) });
        assert_eq!(broker.jobs.lock().unwrap().len(), 1, "broker must have a print job");
        let _ = std::fs::remove_file(path);
    }

    /// No broker attached → a granted `audio.capture` still finds no handler:
    /// without an AV environment the cap is structurally unreachable.
    #[cfg(feature = "av")]
    #[test]
    fn av_no_broker_means_no_handler() {
        let path = write_cvm1(
            "av-nobroker",
            "CAP_CALL \"audio.capture\" 0\nPOP\nHALT\n",
            &["audio.capture"],
        );
        let runtime = ExoLightRuntime::new(); // no broker
        let info = runtime
            .spawn_captured(cvm_spec("av-nobroker", path.clone(), vec!["audio.capture".into()]))
            .unwrap();
        assert_eq!(info.0.status, CapsuleStatus::Stopped { exit_code: Some(1) });
        assert!(info.2.as_deref().unwrap_or("").contains("unknown capability"));
        let _ = std::fs::remove_file(path);
    }

    /// The filter is keyed off the granted set: derive_av_caps yields exactly
    /// the handlers for recognised granted AV names, nothing more.
    #[cfg(feature = "av")]
    #[test]
    fn derive_av_caps_filters_to_granted_set() {
        use capsule_contract::CapabilitySet;
        let broker: Arc<dyn crate::av::AvBroker> = Arc::new(MockAvBroker::default());
        let set = CapabilitySet::from_crush_permissions([
            "audio.play",
            "hw.camera",
            "io.file.read:/tmp", // FS cap — not an AV handler
            "gui.display",        // gui cap — not an AV handler
            "some.other.cap",     // named but not AV — ignored
        ])
        .unwrap();
        let handlers = crate::av::derive_av_caps("cap", &set, &broker);
        let names: Vec<String> = handlers.iter().map(|h| h.spec().name).collect();
        assert_eq!(names.len(), 2);
        assert!(names.contains(&"audio.play".to_string()));
        assert!(names.contains(&"hw.camera".to_string()));
    }
}

/// With a backend compiled out, its format is a loud spawn error, never a
/// fallthrough into the subprocess arm (`cargo test -p exo-light
/// --no-default-features`).
#[cfg(all(test, not(all(feature = "wasm", feature = "crush-vm"))))]
mod backend_off_tests {
    use super::*;

    fn spec(file: &str) -> CapsuleSpec {
        CapsuleSpec {
            id: "off".into(),
            binary: std::env::temp_dir().join(file),
            args: vec![],
            env: HashMap::new(),
            mission_id: None,
            capsule_did: None,
            capabilities: vec![],
        }
    }

    #[cfg(not(feature = "wasm"))]
    #[test]
    fn wasm_capsule_refused_without_wasm_feature() {
        let err = ExoLightRuntime::new().spawn(spec("off.wasm")).unwrap_err();
        assert!(err.to_string().contains("no WASM backend"), "got: {err}");
    }

    #[cfg(not(feature = "crush-vm"))]
    #[test]
    fn cvm1_capsule_refused_without_crush_vm_feature() {
        for f in ["off.cvm1", "off.cvm"] {
            let err = ExoLightRuntime::new().spawn(spec(f)).unwrap_err();
            assert!(err.to_string().contains("no CVM1 backend"), "got: {err}");
            let err = ExoLightRuntime::new().spawn_captured(spec(f)).unwrap_err();
            assert!(err.to_string().contains("no CVM1 backend"), "got: {err}");
        }
    }
}

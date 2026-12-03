//! The subprocess backend's OS sandbox (RUNTIME-1, exo-light#14).
//!
//! `capsule-contract`'s [`CapabilitySet`] is derived into a [`zandbox::Profile`]
//! by [`ZandboxEnforcer`], the third `Enforcer` impl next to `WasiFsEnforcer`
//! (WASI preopens) and `CrushCapEnforcer` (host-cap handlers). Like them it is
//! derived from the SAME granted set and honours every capability or refuses
//! the spawn:
//!
//! | contract capability   | zandbox primitive                              |
//! |-----------------------|------------------------------------------------|
//! | `io.file.read:<dir>`  | landlock read rule (`allow_read`)              |
//! | `io.file.write:<dir>` | landlock read+write rule (`allow_write`)       |
//! | a named capability    | **refused at spawn** (an OS process has no     |
//! |                       | host-cap registry to serve it)                 |
//!
//! On top of the grants, [`SandboxPolicy`] adds the parts that are not
//! capabilities: `env_clear`, a user + network namespace (no network, ever,
//! until the contract grows a network capability), all Linux capabilities
//! dropped, and optional cgroup v2 limits.
//!
//! **Non-strict by default.** A primitive the host cannot provide (landlock
//! disabled, user namespaces off in a container, no delegated cgroup) is
//! skipped, not fatal, and listed in [`SandboxReport::skipped`], which the
//! runtime keeps per capsule ([`crate::ExoLightRuntime::sandbox_report`]) and
//! logs at `warn`. [`SandboxPolicy::strict`] turns every skip into a spawn
//! error. The one thing a skip must never do is hide: a caller that cares
//! reads the report.
//!
//! Denial is structural where the OS allows it: landlock handles every
//! filesystem access right, so an ungranted path is denied outright, system
//! included. The only paths allowed besides the grants are the capsule's own
//! binary and the read-only roots needed to load it (see
//! [`SandboxPolicy::system_read_roots`]).

use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use anyhow::{bail, Result};
use capsule_contract::{CapView, CapabilitySet, Enforcer};

use crate::capsule::CapsuleSpec;

/// One primitive the host could not provide, from `zandbox::Report::skipped`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedPrimitive {
    pub primitive: String,
    pub reason: String,
}

/// What the sandbox actually applied to one capsule.
///
/// `complete()` is true only when nothing was skipped, i.e. every requested
/// primitive is in force. On a host without landlock or user namespaces a
/// non-strict capsule runs with whatever is left, and this is the only place
/// that says so.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxReport {
    /// The policy's `strict` flag when the capsule was spawned.
    pub strict: bool,
    /// Primitives requested but not applied. Empty = fully enforced.
    pub skipped: Vec<SkippedPrimitive>,
    /// Landlock ABI in force; `None` when landlock was not applied.
    pub landlock_abi: Option<u32>,
    /// `false` when this OS has no sandbox at all (non-Linux): then
    /// `skipped` names the whole sandbox.
    pub sandboxed: bool,
}

impl SandboxReport {
    pub fn complete(&self) -> bool {
        self.sandboxed && self.skipped.is_empty()
    }
}

/// Runtime-level sandbox settings for subprocess capsules.
#[derive(Debug, Clone)]
pub struct SandboxPolicy {
    /// Fail the spawn when any primitive is unavailable. Default `false`.
    pub strict: bool,
    /// cgroup v2 `memory.max`, bytes.
    pub memory_max: Option<u64>,
    /// cgroup v2 `cpu.max` as `(quota_us, period_us)`.
    pub cpu_max: Option<(u64, u64)>,
    /// cgroup v2 `pids.max`.
    pub pids_max: Option<u64>,
    /// Existing, delegated cgroup directory to create the capsule's cgroup
    /// under. `None` lets zandbox pick its default.
    pub cgroup_parent: Option<PathBuf>,
    /// Read-only roots every capsule gets so a dynamically linked binary can
    /// load. Roots that do not exist on this host are dropped, not reported.
    pub system_read_roots: Vec<PathBuf>,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        let roots = [
            "/usr",
            "/lib",
            "/lib32",
            "/lib64",
            "/bin",
            "/sbin",
            // All of /etc, read-only. bash reads /etc/bash.bashrc on every
            // `-c`, git and TLS clients read /etc/ssl and /etc/gitconfig, and
            // name/user lookups read passwd, resolv.conf, nsswitch: without it
            // every shell capsule prints a Permission denied and anything that
            // does TLS fails. The cost: a capsule can read world-readable host
            // config (hostname, user names, resolv.conf). Narrow it per host
            // via `SandboxPolicy::system_read_roots` if that matters.
            "/etc",
            "/dev/zero",
            "/dev/urandom",
            "/dev/random",
        ];
        Self {
            strict: false,
            memory_max: None,
            cpu_max: None,
            pids_max: None,
            cgroup_parent: None,
            system_read_roots: roots.iter().map(PathBuf::from).collect(),
        }
    }
}

impl SandboxPolicy {
    /// A policy whose unavailable primitives are spawn errors.
    pub fn strict() -> Self {
        Self {
            strict: true,
            ..Self::default()
        }
    }
}

/// `capsule-contract` → [`zandbox::Profile`]: the grant half of the sandbox.
///
/// Only the filesystem grants are derived here; the policy half (namespaces,
/// env, limits) is [`SandboxPolicy`]'s. `FsWrite` yields a read+write rule,
/// which is the contract's "write implies read" invariant verbatim (zandbox's
/// `allow_write` is read+write). A named capability is a derive error, the
/// same enforce-or-reject rule the wasm backend applies.
///
/// Landlock's read right includes EXECUTE, so `io.file.read:<dir>` also lets
/// the capsule exec a binary under `<dir>`. The wasm and cvm1 backends have no
/// exec at all; this is the one place the same grant reaches slightly further.
#[cfg(target_os = "linux")]
pub struct ZandboxEnforcer;

#[cfg(target_os = "linux")]
impl Enforcer for ZandboxEnforcer {
    type Enforcement = zandbox::Profile;
    type Error = anyhow::Error;

    fn derive(&self, caps: &CapabilitySet) -> Result<Self::Enforcement> {
        crate::refuse_symlinked_roots(caps)?;
        let mut profile = zandbox::Profile::new();
        for cap in caps {
            profile = match cap.view() {
                CapView::FsRead(d) => profile.allow_read(d),
                CapView::FsWrite(d) => profile.allow_write(d),
                CapView::Named(n) => bail!(
                    "ExoLight subprocess backend cannot enforce named capability '{n}' \
                     (an OS process has no host-cap registry); refusing to spawn rather \
                     than silently ignore a grant"
                ),
            };
        }
        Ok(profile)
    }
}

/// Resolve the file `Command` would exec, so landlock can be told about it.
#[cfg(target_os = "linux")]
fn resolve_binary(spec: &CapsuleSpec) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let bin = &spec.binary;
    if bin.components().count() > 1 || bin.is_absolute() {
        return Some(bin.clone());
    }
    // A bare name is looked up on PATH: the child's if the spec sets one,
    // else the host's (what `Command` does after `env_clear` + `envs`).
    let path = spec
        .env
        .get("PATH")
        .cloned()
        .or_else(|| std::env::var("PATH").ok())?;
    std::env::split_paths(&path).map(|d| d.join(bin)).find(|p| {
        std::fs::metadata(p)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    })
}

/// A running subprocess capsule, sandboxed where the OS allows.
///
/// Same method names as `std::process::Child` for the ones the runtime uses.
#[cfg(target_os = "linux")]
pub struct SandboxedChild {
    inner: zandbox::Child,
    report: SandboxReport,
}

#[cfg(target_os = "linux")]
impl SandboxedChild {
    pub fn id(&self) -> u32 {
        self.inner.id()
    }
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.inner.try_wait()
    }
    pub fn kill(&mut self) -> io::Result<()> {
        self.inner.kill()
    }
    pub fn report(&self) -> &SandboxReport {
        &self.report
    }
    pub fn wait_with_output(self) -> io::Result<std::process::Output> {
        self.inner.wait_with_output()
    }
}

#[cfg(target_os = "linux")]
fn convert(r: &zandbox::Report) -> SandboxReport {
    SandboxReport {
        strict: r.strict,
        skipped: r
            .skipped
            .iter()
            .map(|s| SkippedPrimitive {
                primitive: s.primitive.to_string(),
                reason: s.reason.clone(),
            })
            .collect(),
        landlock_abi: r.landlock_abi,
        sandboxed: true,
    }
}

/// Build the profile for `spec` and spawn it. `capture` pipes stdout/stderr.
#[cfg(target_os = "linux")]
pub(crate) fn spawn(
    spec: &CapsuleSpec,
    policy: &SandboxPolicy,
    capture: bool,
) -> Result<SandboxedChild> {
    let caps = CapabilitySet::from_crush_permissions(&spec.capabilities)
        .map_err(|e| anyhow::anyhow!("invalid capability grant for capsule '{}': {e}", spec.id))?;
    let mut profile = ZandboxEnforcer.derive(&caps)?;

    // The capsule's own binary and the roots to load it. Existing paths only:
    // a missing one would otherwise show up as a (harmless) landlock skip on
    // every spawn and bury the skips that matter.
    for root in &policy.system_read_roots {
        if root.exists() {
            profile = profile.allow_read(root);
        }
    }
    if let Some(bin) = resolve_binary(spec) {
        if bin.exists() {
            profile = profile.allow_read(bin);
        }
    }
    if Path::new("/dev/null").exists() {
        profile = profile.allow_write("/dev/null");
    }

    // user + net namespace: the "no network" half of the sandbox. zandbox
    // 0.1.1 probes by trying; where the host refuses `unshare` (container
    // seccomp, LSM) non-strict skips it and lists it in the report, strict
    // refuses the spawn. Nothing here second-guesses that.
    //
    // pid_ns: the capsule is PID 1 of its own pid namespace, so no host pid
    // can be named and no host process signalled (a user namespace maps to
    // the host uid, and signal permission is checked on the kernel uid).
    // Stopping the capsule's reaper takes the whole tree down.
    //
    // seccomp `Default` (it has no socket syscalls) with a denying errno: a
    // net namespace isolates IP and abstract sockets but not pathname unix
    // sockets, which are filesystem objects (the session bus, pipewire, an
    // ssh-agent) that zandbox 0.1's landlock rights do not cover. With no
    // socket syscalls there is nothing to connect with. Where seccomp is
    // unavailable non-strict skips it and says so in the report; strict
    // refuses the spawn. The denying errno is ENOTSOCK on purpose: bash
    // decides it was started by sshd/rshd (and sources ~/.bashrc) when
    // `getpeername(0)` fails with anything but ENOTSOCK or EBADF.
    profile = profile
        .user_ns(true)
        .pid_ns(true)
        .net_ns(true)
        .seccomp(
            zandbox::seccomp::Seccomp::new(zandbox::SeccompProfile::Default)
                .action(zandbox::seccomp::SeccompAction::Errno(libc::ENOTSOCK as u16)),
        )
        .drop_capabilities([])
        .env_clear()
        .strict(policy.strict);
    for (k, v) in &spec.env {
        profile = profile.env(k, v);
    }
    profile = profile.env("EXO_RUNTIME", "exo-light");
    if let Some(did) = &spec.capsule_did {
        profile = profile.env("EXO_CAPSULE_DID", did);
    }
    if let Some(mission) = &spec.mission_id {
        profile = profile.env("EXO_MISSION", mission);
    }
    if let Some(m) = policy.memory_max {
        profile = profile.memory_max(m);
    }
    if let Some((q, p)) = policy.cpu_max {
        profile = profile.cpu_max(q, p);
    }
    if let Some(n) = policy.pids_max {
        profile = profile.pids_max(n);
    }
    if let Some(parent) = &policy.cgroup_parent {
        profile = profile.cgroup_parent(parent);
    }

    // stdin is /dev/null, never the host's: `CapsuleSpec` has no stdin, so
    // inheriting it was an accident, and an ambient channel (a capsule reading
    // the host terminal). It also made bash behave differently by host: with
    // a socket on stdin (ssh, some harnesses) a non-interactive `bash -c`
    // sources ~/.bashrc, which the sandbox denies.
    let mut cmd = zandbox::Command::new(&spec.binary, profile)
        .args(&spec.args)
        .stdin(std::process::Stdio::null());
    if capture {
        cmd = cmd
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
    }
    let inner = cmd.spawn()?;
    let report = convert(inner.report());
    if !report.skipped.is_empty() {
        for s in &report.skipped {
            tracing::warn!(
                capsule = %spec.id,
                primitive = %s.primitive,
                reason = %s.reason,
                "subprocess sandbox primitive skipped (non-strict): capsule runs without it"
            );
        }
    }
    Ok(SandboxedChild { inner, report })
}

// ── Non-Linux: no sandbox, so grants are refused, as before ─────────────────

#[cfg(all(not(target_os = "linux"), not(target_arch = "wasm32")))]
pub struct SandboxedChild {
    inner: std::process::Child,
    report: SandboxReport,
}

#[cfg(all(not(target_os = "linux"), not(target_arch = "wasm32")))]
impl SandboxedChild {
    pub fn id(&self) -> u32 {
        self.inner.id()
    }
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.inner.try_wait()
    }
    pub fn kill(&mut self) -> io::Result<()> {
        self.inner.kill()
    }
    pub fn report(&self) -> &SandboxReport {
        &self.report
    }
    pub fn wait_with_output(self) -> io::Result<std::process::Output> {
        self.inner.wait_with_output()
    }
}

#[cfg(all(not(target_os = "linux"), not(target_arch = "wasm32")))]
pub(crate) fn spawn(
    spec: &CapsuleSpec,
    policy: &SandboxPolicy,
    capture: bool,
) -> Result<SandboxedChild> {
    if !spec.capabilities.is_empty() || policy.strict {
        bail!(
            "ExoLight: this OS has no subprocess sandbox; refusing capsule '{}' \
             (granted {:?}, strict={}). Run it as .wasm or .cvm1 to use grants",
            spec.id,
            spec.capabilities,
            policy.strict
        );
    }
    let mut cmd = std::process::Command::new(&spec.binary);
    cmd.args(&spec.args)
        .env_clear()
        .envs(&spec.env)
        .stdin(std::process::Stdio::null());
    cmd.env("EXO_RUNTIME", "exo-light");
    if let Some(did) = &spec.capsule_did {
        cmd.env("EXO_CAPSULE_DID", did);
    }
    if let Some(mission) = &spec.mission_id {
        cmd.env("EXO_MISSION", mission);
    }
    if capture {
        cmd.stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
    }
    let inner = cmd.spawn()?;
    let report = SandboxReport {
        strict: false,
        skipped: vec![SkippedPrimitive {
            primitive: "sandbox".into(),
            reason: "no subprocess sandbox on this OS".into(),
        }],
        landlock_abi: None,
        sandboxed: false,
    };
    Ok(SandboxedChild { inner, report })
}

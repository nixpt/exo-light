//! # capsule-contract — OpenKO's shared capsule capability contract
//!
//! ONE capability model, MANY enforcement backends. This crate is the single
//! source of truth for *what a capsule is allowed to do*; each runtime backend
//! (crush-vm's object-capability gate, wasmtime's WASI preopens, and later the
//! nakshatra kernel's landlock rules) derives its enforcement mechanism from
//! the same granted [`Capability`] set via the [`Enforcer`] seam.
//!
//! The model is promoted from the capability-equivalence prototype
//! (`cap-equiv-proto`), which verified that the same `Capability` spec
//! produces identical allow/deny decisions across crush-vm `HostCaps`,
//! wasmtime WASI preopens, and Linux landlock (11/11 matrix cells).
//!
//! ## The two proven invariants (encoded in the types, not just docs)
//!
//! 1. **FS capabilities are name-scoped.** A filesystem grant is a directory
//!    subtree, spelled `io.file.read:<dir>` / `io.file.write:<dir>`. This is
//!    the wire form because crush-vm's object-capability model is *name*-based
//!    (`Manifest.permissions: Vec<String>`): the scope must live in the cap
//!    name for the native gate to see it. [`Capability::name`] and
//!    [`Capability::parse`] are the only way in/out of the string form, and
//!    construction validates the scope (absolute, non-empty, no characters
//!    that would corrupt the name or the CVM1 assembler's quoting).
//!
//! 2. **`FsWrite` implies read.** A pure write-only directory capability is
//!    expressible in landlock but NOT in wasmtime-wasi (`open_at` requires
//!    `DirPerms::READ` unconditionally for path lookup), so the shared
//!    contract defines write as read+write — the least upper bound every
//!    backend can implement identically. This is encoded in code three ways:
//!    * [`CapabilitySet::grant`] normalizes `FsRead(d)` away when
//!      `FsWrite(d)` is present (it adds nothing);
//!    * [`CapabilitySet::allows_fs`] answers `true` for a read query under an
//!      `FsWrite` scope;
//!    * [`CapabilitySet::to_crush_permissions`] emits BOTH the write and the
//!      read cap name for an `FsWrite` grant, so crush-vm's native gate
//!      admits the implied read.
//!
//! ## Relation to existing types
//!
//! * `crush_vm::bytecode::Manifest.permissions: Vec<String>` — derived FROM
//!   the contract via [`CapsuleContract::to_crush_permissions`]; parsed back
//!   via [`CapsuleContract::from_crush_manifest`]. The conversion is
//!   *normalizing* (a hand-written write-without-read permission pair comes
//!   back as the canonical `FsWrite`, which re-emits both names).
//! * `okd_core::capsule::CapsuleSpec.capabilities: Vec<String>` — carries the
//!   granted cap names on the daemon spawn path; exo-light parses them with
//!   [`CapabilitySet::from_crush_permissions`] and derives both of its
//!   backends' enforcement from the result.
//! * ESA-ABI (`specs/storage/spec.md`) — storage adapters mount backends at
//!   VFS paths; a capsule's access to a mount is exactly an `FsRead`/`FsWrite`
//!   directory capability on the mount point, so the storage story needs no
//!   parallel type. Generalizing the adapter side is deferred (spec-only
//!   today; no `esa-abi` crate exists yet).

use std::fmt;
use std::path::{Path, PathBuf};

/// Name prefix for scoped filesystem-read capabilities.
pub const FS_READ_PREFIX: &str = "io.file.read:";
/// Name prefix for scoped filesystem-write capabilities.
pub const FS_WRITE_PREFIX: &str = "io.file.write:";
/// The namespace reserved for contract-managed FS capabilities. A [`Named`]
/// capability may never start with this — it must round-trip as an FS cap.
///
/// [`Named`]: CapView::Named
pub const FS_NAMESPACE: &str = "io.file.";

// ── Errors ───────────────────────────────────────────────────────────────────

/// Validation failure constructing a [`Capability`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContractError {
    /// FS capability scope was empty.
    EmptyScope,
    /// FS capability scope must be an absolute path (subtree containment is
    /// meaningless against an unanchored relative path).
    RelativeScope(PathBuf),
    /// FS capability scope contains a `..` component. Containment is decided
    /// on path components, while backends resolve the scope through the
    /// kernel, so `/data/in/../../etc` would look inside `/data/in` and mean
    /// `/etc`.
    ParentDirScope(PathBuf),
    /// The scope or name contains a character that would corrupt the cap
    /// name string or the CVM1 assembler's quoting (`"`, newline, NUL).
    IllegalChar { text: String, ch: char },
    /// Named capability was empty.
    EmptyName,
    /// Named capability used the reserved `io.file.` namespace but did not
    /// parse as a valid FS capability.
    ReservedNamespace(String),
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContractError::EmptyScope => write!(f, "filesystem capability scope is empty"),
            ContractError::RelativeScope(p) => write!(
                f,
                "filesystem capability scope must be absolute, got: {}",
                p.display()
            ),
            ContractError::ParentDirScope(p) => write!(
                f,
                "filesystem capability scope must not contain `..`, got: {}",
                p.display()
            ),
            ContractError::IllegalChar { text, ch } => {
                write!(f, "illegal character {ch:?} in capability text {text:?}")
            }
            ContractError::EmptyName => write!(f, "named capability is empty"),
            ContractError::ReservedNamespace(n) => write!(
                f,
                "capability name {n:?} is in the reserved `{FS_NAMESPACE}` namespace \
                 but is not a valid scoped FS capability"
            ),
        }
    }
}

impl std::error::Error for ContractError {}

// ── Capability ───────────────────────────────────────────────────────────────

/// Filesystem access mode, for [`CapabilitySet::allows_fs`] queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FsMode {
    Read,
    Write,
}

impl FsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            FsMode::Read => "read",
            FsMode::Write => "write",
        }
    }
}

/// One granted capability. Construct via [`Capability::fs_read`],
/// [`Capability::fs_write`], [`Capability::named`], or [`Capability::parse`]
/// — construction VALIDATES (invariant 1: name-scoping), so a `Capability`
/// value is always well-formed and round-trips through its string name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Capability(CapKind);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CapKind {
    /// Read access to the subtree beneath the (absolute) directory.
    FsRead(PathBuf),
    /// Read+write access to the subtree beneath the (absolute) directory.
    /// WRITE IMPLIES READ (invariant 2) — see the crate docs.
    FsWrite(PathBuf),
    /// An opaque name-scoped capability outside the `io.file.` namespace
    /// (e.g. crush-vm built-ins like `io.print`, or host caps like
    /// `test.echo`). The contract carries it verbatim; only backends that
    /// have a handler for the name can enforce/serve it.
    Named(String),
}

/// Borrowed view of a [`Capability`] for exhaustive matching in enforcers.
/// (The owning enum is private so that all construction goes through the
/// validating constructors.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapView<'a> {
    FsRead(&'a Path),
    FsWrite(&'a Path),
    Named(&'a str),
}

fn check_chars(text: &str) -> Result<(), ContractError> {
    for ch in text.chars() {
        if ch == '"' || ch == '\n' || ch == '\r' || ch == '\0' {
            return Err(ContractError::IllegalChar {
                text: text.to_string(),
                ch,
            });
        }
    }
    Ok(())
}

/// `Path::is_absolute` is false for EVERY path on `wasm32-unknown-unknown`
/// (std counts a rooted path as absolute only on unix/wasi, or with a
/// Windows-style prefix), so the browser capsule runner could grant no
/// filesystem scope at all. There, paths are `/`-separated and a leading `/`
/// is what absolute means; everywhere else the platform's answer stands.
fn is_absolute_scope(dir: &Path) -> bool {
    if cfg!(all(target_arch = "wasm32", target_os = "unknown")) {
        dir.has_root()
    } else {
        dir.is_absolute()
    }
}

fn check_scope(dir: PathBuf) -> Result<PathBuf, ContractError> {
    let s = dir.to_string_lossy();
    if s.is_empty() {
        return Err(ContractError::EmptyScope);
    }
    check_chars(&s)?;
    if !is_absolute_scope(&dir) {
        return Err(ContractError::RelativeScope(dir));
    }
    if dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ContractError::ParentDirScope(dir));
    }
    Ok(dir)
}

impl Capability {
    /// Read capability for the subtree beneath `dir` (must be absolute).
    pub fn fs_read(dir: impl Into<PathBuf>) -> Result<Self, ContractError> {
        Ok(Capability(CapKind::FsRead(check_scope(dir.into())?)))
    }

    /// Read+write capability for the subtree beneath `dir` (must be
    /// absolute). By contract, write implies read.
    pub fn fs_write(dir: impl Into<PathBuf>) -> Result<Self, ContractError> {
        Ok(Capability(CapKind::FsWrite(check_scope(dir.into())?)))
    }

    /// An opaque named capability outside the reserved `io.file.` namespace.
    pub fn named(name: impl Into<String>) -> Result<Self, ContractError> {
        let name = name.into();
        if name.is_empty() {
            return Err(ContractError::EmptyName);
        }
        check_chars(&name)?;
        if name.starts_with(FS_NAMESPACE) {
            return Err(ContractError::ReservedNamespace(name));
        }
        Ok(Capability(CapKind::Named(name)))
    }

    /// Parse a capability from its canonical name string — the inverse of
    /// [`Capability::name`]. `io.file.read:<dir>` / `io.file.write:<dir>`
    /// become FS capabilities; anything else outside the reserved namespace
    /// becomes a named capability.
    pub fn parse(s: &str) -> Result<Self, ContractError> {
        if let Some(scope) = s.strip_prefix(FS_READ_PREFIX) {
            Capability::fs_read(scope)
        } else if let Some(scope) = s.strip_prefix(FS_WRITE_PREFIX) {
            Capability::fs_write(scope)
        } else if s.starts_with(FS_NAMESPACE) {
            Err(ContractError::ReservedNamespace(s.to_string()))
        } else {
            Capability::named(s)
        }
    }

    /// Borrowed view for matching in backend enforcers.
    pub fn view(&self) -> CapView<'_> {
        match &self.0 {
            CapKind::FsRead(d) => CapView::FsRead(d),
            CapKind::FsWrite(d) => CapView::FsWrite(d),
            CapKind::Named(n) => CapView::Named(n),
        }
    }

    /// The canonical (crush-vm-compatible) cap name. NOTE: for `FsWrite`
    /// this is the *write* name only; the implied read name is emitted at
    /// the set level by [`CapabilitySet::to_crush_permissions`].
    pub fn name(&self) -> String {
        match &self.0 {
            CapKind::FsRead(d) => format!("{FS_READ_PREFIX}{}", d.display()),
            CapKind::FsWrite(d) => format!("{FS_WRITE_PREFIX}{}", d.display()),
            CapKind::Named(n) => n.clone(),
        }
    }

    /// The FS scope directory, if this is an FS capability.
    pub fn fs_scope(&self) -> Option<&Path> {
        match &self.0 {
            CapKind::FsRead(d) | CapKind::FsWrite(d) => Some(d),
            CapKind::Named(_) => None,
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

// ── CapabilitySet ────────────────────────────────────────────────────────────

/// A normalized, ordered set of granted capabilities.
///
/// Normalization encodes invariant 2 (write implies read): granting
/// `FsRead(d)` when `FsWrite(d)` is already present is a no-op, and granting
/// `FsWrite(d)` absorbs an existing `FsRead(d)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapabilitySet {
    caps: Vec<Capability>,
}

impl CapabilitySet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a set from capabilities (normalizing).
    pub fn from_caps(caps: impl IntoIterator<Item = Capability>) -> Self {
        let mut set = Self::new();
        for c in caps {
            set.grant(c);
        }
        set
    }

    /// Parse a set from cap name strings — the crush-vm
    /// `Manifest.permissions` form. Normalizing: `write:<d>` + `read:<d>`
    /// collapse to the canonical `FsWrite(d)` regardless of order.
    pub fn from_crush_permissions<S: AsRef<str>>(
        perms: impl IntoIterator<Item = S>,
    ) -> Result<Self, ContractError> {
        let mut set = Self::new();
        for p in perms {
            set.grant(Capability::parse(p.as_ref())?);
        }
        Ok(set)
    }

    /// Grant a capability (normalizing, idempotent).
    pub fn grant(&mut self, cap: Capability) {
        match &cap.0 {
            CapKind::FsRead(d) => {
                // Invariant 2: an existing FsWrite(d) already implies read.
                let implied = self.caps.iter().any(|c| match &c.0 {
                    CapKind::FsWrite(w) => w == d,
                    CapKind::FsRead(r) => r == d,
                    CapKind::Named(_) => false,
                });
                if !implied {
                    self.caps.push(cap);
                }
            }
            CapKind::FsWrite(d) => {
                // Invariant 2: FsWrite(d) absorbs FsRead(d).
                self.caps
                    .retain(|c| !matches!(&c.0, CapKind::FsRead(r) if r == d));
                if !self.caps.contains(&cap) {
                    self.caps.push(cap);
                }
            }
            CapKind::Named(_) => {
                if !self.caps.contains(&cap) {
                    self.caps.push(cap);
                }
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.caps.is_empty()
    }

    pub fn len(&self) -> usize {
        self.caps.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Capability> {
        self.caps.iter()
    }

    /// Does this set contain any FS capability?
    pub fn has_fs(&self) -> bool {
        self.caps.iter().any(|c| c.fs_scope().is_some())
    }

    /// Would the contract allow `mode` access to `path`?
    ///
    /// Pure subtree-containment on the *granted scopes* (component-wise
    /// `Path::starts_with`). Symlink/`..` escapes are the enforcing
    /// backend's job (canonicalize before asking, or enforce structurally
    /// like WASI preopens).
    ///
    /// Invariant 2 lives here too: a read query under an `FsWrite` scope is
    /// allowed.
    pub fn allows_fs(&self, mode: FsMode, path: &Path) -> bool {
        self.caps.iter().any(|c| match &c.0 {
            CapKind::FsRead(d) => mode == FsMode::Read && path.starts_with(d),
            CapKind::FsWrite(d) => path.starts_with(d),
            CapKind::Named(_) => false,
        })
    }

    /// Is the exact named capability granted? (FS caps answer by their
    /// canonical name; for `FsWrite` grants the implied read name also
    /// answers true — invariant 2.)
    pub fn allows_name(&self, name: &str) -> bool {
        self.to_crush_permissions().iter().any(|p| p == name)
    }

    /// Derive the crush-vm `Manifest.permissions` list — the name-based
    /// grant set crush-vm's native gate (`dispatch_cap`) enforces.
    ///
    /// Invariant 2 in wire form: an `FsWrite(d)` grant emits BOTH
    /// `io.file.write:<d>` AND `io.file.read:<d>`.
    pub fn to_crush_permissions(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut push = |name: String| {
            if !out.contains(&name) {
                out.push(name);
            }
        };
        for c in &self.caps {
            match &c.0 {
                CapKind::FsRead(d) => push(format!("{FS_READ_PREFIX}{}", d.display())),
                CapKind::FsWrite(d) => {
                    push(format!("{FS_WRITE_PREFIX}{}", d.display()));
                    push(format!("{FS_READ_PREFIX}{}", d.display()));
                }
                CapKind::Named(n) => push(n.clone()),
            }
        }
        out
    }
}

impl<'a> IntoIterator for &'a CapabilitySet {
    type Item = &'a Capability;
    type IntoIter = std::slice::Iter<'a, Capability>;
    fn into_iter(self) -> Self::IntoIter {
        self.caps.iter()
    }
}

// ── CapsuleContract ──────────────────────────────────────────────────────────

/// A capsule's capability contract: its identity plus the granted set.
///
/// This is the single source the backend manifests derive from:
/// * crush-vm: `Manifest { name, permissions: contract.to_crush_permissions(), .. }`
/// * wasmtime: the WASI preopen set (via an [`Enforcer`] impl)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapsuleContract {
    pub name: String,
    pub capabilities: CapabilitySet,
}

impl CapsuleContract {
    pub fn new(name: impl Into<String>, capabilities: CapabilitySet) -> Self {
        Self {
            name: name.into(),
            capabilities,
        }
    }

    /// The crush-vm `Manifest.permissions` this contract grants.
    pub fn to_crush_permissions(&self) -> Vec<String> {
        self.capabilities.to_crush_permissions()
    }

    /// Reconstruct a contract from a crush-vm manifest's fields (the
    /// capsule-declared side). Normalizing — see
    /// [`CapabilitySet::from_crush_permissions`].
    pub fn from_crush_manifest<S: AsRef<str>>(
        name: Option<&str>,
        permissions: impl IntoIterator<Item = S>,
    ) -> Result<Self, ContractError> {
        Ok(Self {
            name: name.unwrap_or_default().to_string(),
            capabilities: CapabilitySet::from_crush_permissions(permissions)?,
        })
    }
}

// ── Enforcer seam ────────────────────────────────────────────────────────────

/// The backend seam: derive a backend-specific enforcement artifact from a
/// granted capability set.
///
/// Each runtime backend is ONE impl:
/// * crush-vm → host-capability handlers (+ the capsule-declared permission
///   names checked by the VM's native gate);
/// * wasmtime → the WASI preopen set;
/// * nakshatra kernel (later) → a landlock ruleset.
///
/// An enforcer that cannot faithfully enforce a granted capability MUST
/// return an error rather than silently ignore it — "enforce or reject" is
/// the exo-light doctrine this seam inherits.
pub trait Enforcer {
    /// The backend-specific enforcement artifact (preopen list, host-cap
    /// registry, landlock ruleset, ...).
    type Enforcement;
    type Error;

    fn derive(&self, caps: &CapabilitySet) -> Result<Self::Enforcement, Self::Error>;
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn rd(p: &str) -> Capability {
        Capability::fs_read(p).unwrap()
    }
    fn wr(p: &str) -> Capability {
        Capability::fs_write(p).unwrap()
    }

    // ── Invariant 1: name-scoping ───────────────────────────────────────

    #[test]
    fn fs_caps_are_name_scoped() {
        assert_eq!(rd("/data/in").name(), "io.file.read:/data/in");
        assert_eq!(wr("/data/out").name(), "io.file.write:/data/out");
    }

    #[test]
    fn name_parse_roundtrip() {
        for cap in [rd("/a"), wr("/b/c"), Capability::named("test.echo").unwrap()] {
            assert_eq!(Capability::parse(&cap.name()).unwrap(), cap);
        }
    }

    #[test]
    fn construction_validates_scope() {
        assert_eq!(
            Capability::fs_read("").unwrap_err(),
            ContractError::EmptyScope
        );
        assert!(matches!(
            Capability::fs_read("relative/dir").unwrap_err(),
            ContractError::RelativeScope(_)
        ));
        assert!(matches!(
            Capability::fs_write("/di\"r").unwrap_err(),
            ContractError::IllegalChar { .. }
        ));
        assert!(matches!(
            Capability::fs_write("/di\nr").unwrap_err(),
            ContractError::IllegalChar { .. }
        ));
    }

    #[test]
    fn named_cannot_squat_fs_namespace() {
        assert!(matches!(
            Capability::named("io.file.read:/x").unwrap_err(),
            ContractError::ReservedNamespace(_)
        ));
        // An unknown io.file.* mode is rejected outright by parse.
        assert!(matches!(
            Capability::parse("io.file.exec:/x").unwrap_err(),
            ContractError::ReservedNamespace(_)
        ));
        // parse() of a valid FS name yields the FS variant, never Named.
        let c = Capability::parse("io.file.write:/x").unwrap();
        assert!(matches!(c.view(), CapView::FsWrite(_)));
    }

    #[test]
    fn named_validates() {
        assert_eq!(Capability::named("").unwrap_err(), ContractError::EmptyName);
        assert!(Capability::named("io.print").is_ok());
        assert!(Capability::named("test.echo").is_ok());
    }

    // ── Invariant 2: FsWrite implies read ───────────────────────────────

    #[test]
    fn fswrite_implies_read_in_allows() {
        let set = CapabilitySet::from_caps([wr("/data")]);
        assert!(set.allows_fs(FsMode::Write, Path::new("/data/f.txt")));
        assert!(set.allows_fs(FsMode::Read, Path::new("/data/f.txt")));
        assert!(set.allows_fs(FsMode::Read, Path::new("/data/sub/nested.txt")));
    }

    #[test]
    fn fsread_does_not_allow_write() {
        let set = CapabilitySet::from_caps([rd("/data")]);
        assert!(set.allows_fs(FsMode::Read, Path::new("/data/f.txt")));
        assert!(!set.allows_fs(FsMode::Write, Path::new("/data/f.txt")));
    }

    #[test]
    fn scope_containment_is_component_wise() {
        let set = CapabilitySet::from_caps([rd("/data/in")]);
        assert!(set.allows_fs(FsMode::Read, Path::new("/data/in/x")));
        assert!(!set.allows_fs(FsMode::Read, Path::new("/data/inother/x")));
        assert!(!set.allows_fs(FsMode::Read, Path::new("/elsewhere/x")));
        assert!(!set.allows_fs(FsMode::Read, Path::new("/data")));
    }

    #[test]
    fn fswrite_emits_both_crush_permissions() {
        let set = CapabilitySet::from_caps([wr("/data")]);
        assert_eq!(
            set.to_crush_permissions(),
            vec![
                "io.file.write:/data".to_string(),
                "io.file.read:/data".to_string()
            ]
        );
        assert!(set.allows_name("io.file.read:/data"));
        assert!(set.allows_name("io.file.write:/data"));
    }

    #[test]
    fn grant_normalizes_write_absorbs_read_both_orders() {
        // read then write
        let a = CapabilitySet::from_caps([rd("/d"), wr("/d")]);
        assert_eq!(a.len(), 1);
        assert!(matches!(a.iter().next().unwrap().view(), CapView::FsWrite(_)));
        // write then read
        let b = CapabilitySet::from_caps([wr("/d"), rd("/d")]);
        assert_eq!(a, b);
        // idempotent
        let c = CapabilitySet::from_caps([wr("/d"), wr("/d"), rd("/d")]);
        assert_eq!(a, c);
        // distinct dirs stay distinct
        let d = CapabilitySet::from_caps([wr("/d"), rd("/e")]);
        assert_eq!(d.len(), 2);
    }

    // ── Conversion round-trips ──────────────────────────────────────────

    #[test]
    fn crush_permissions_roundtrip() {
        let set = CapabilitySet::from_caps([
            wr("/data/out"),
            rd("/data/in"),
            Capability::named("io.print").unwrap(),
            Capability::named("test.echo").unwrap(),
        ]);
        let perms = set.to_crush_permissions();
        let back = CapabilitySet::from_crush_permissions(&perms).unwrap();
        assert_eq!(back, set);
        // and the wire form is stable
        assert_eq!(back.to_crush_permissions(), perms);
    }

    #[test]
    fn from_crush_permissions_normalizes_handwritten_pairs() {
        // A hand-authored manifest that lists read+write separately comes
        // back as the canonical FsWrite (invariant 2 as normalization).
        let back = CapabilitySet::from_crush_permissions([
            "io.file.read:/d",
            "io.file.write:/d",
        ])
        .unwrap();
        assert_eq!(back.len(), 1);
        assert!(matches!(
            back.iter().next().unwrap().view(),
            CapView::FsWrite(_)
        ));
        // ...and re-emits both names.
        assert_eq!(
            back.to_crush_permissions(),
            vec!["io.file.write:/d".to_string(), "io.file.read:/d".to_string()]
        );
    }

    #[test]
    fn contract_from_crush_manifest() {
        let contract = CapsuleContract::from_crush_manifest(
            Some("caps-demo"),
            ["io.file.read:/in", "io.print"],
        )
        .unwrap();
        assert_eq!(contract.name, "caps-demo");
        assert_eq!(
            contract.to_crush_permissions(),
            vec!["io.file.read:/in".to_string(), "io.print".to_string()]
        );
    }

    #[test]
    fn invalid_permission_string_is_rejected() {
        assert!(CapabilitySet::from_crush_permissions(["io.file.read:relative"]).is_err());
        assert!(CapabilitySet::from_crush_permissions(["io.file.read:"]).is_err());
        assert!(CapabilitySet::from_crush_permissions([""]).is_err());
    }

    /// EXO-192 rung 1: the compositor-brokered GUI cap family lives outside the
    /// reserved `io.file.` namespace, so it flows through the contract as named
    /// capabilities — parsed, validated, and round-tripping to the exact grant
    /// name the compositor (rung 2) will match. Includes the `:scope` form
    /// (`gui.gpu:renderD128`) which is NOT an FS cap and stays a named cap.
    #[test]
    fn gui_cap_family_round_trips_as_named() {
        for s in [
            "gui.display",
            "gui.input_inject",
            "gui.screencopy",
            "gui.clipboard.read",
            "gui.clipboard.write",
            "gui.gpu:renderD128",
            "audio.play",
            "audio.capture",
            "hw.camera",
        ] {
            let cap = Capability::parse(s).unwrap_or_else(|e| panic!("{s}: {e:?}"));
            assert_eq!(cap.name(), s, "lossy round-trip for {s}");
            assert!(
                matches!(cap.view(), CapView::Named(_)),
                "{s} must be a named cap, not FS"
            );
            // And it survives a full set normalization untouched.
            let set = CapabilitySet::from_crush_permissions([s]).unwrap();
            assert!(set.to_crush_permissions().iter().any(|p| p == s));
            assert!(set.allows_name(s));
        }
    }
}

//! The filesystem a `FileCap` reads and writes through.
//!
//! `io.file.read:<dir>` / `io.file.write:<dir>` grants become `FileCap` host
//! handlers (see `CrushCapEnforcer`). The handler's scope check — canonicalize
//! the grant directory and the target, require the target inside the scope —
//! is the same whatever the files are backed by; only the three primitives
//! below differ. [`HostFs`] is `std::fs`, the native default. [`MemFs`] is an
//! in-memory tree for hosts that have no filesystem to hand a capsule: the
//! browser capsule runner (`exo-light-web`) on `wasm32-unknown-unknown`, where
//! `std::fs` is a stub that fails every call.
//!
//! A store is not a permission check. It never decides whether a capsule may
//! touch a path — the granted capability set and `FileCap`'s scope check do
//! that, identically for every store.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

/// The primitives `FileCap` needs. `canonicalize` must resolve `.`/`..` (and,
/// where the store has them, symlinks) so the scope check sees the real
/// location, and must fail with `NotFound` for a path that does not exist —
/// `FileCap` relies on that to fall back to the parent when creating a file.
pub trait FsStore: Send + Sync {
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf>;
    fn read(&self, path: &Path) -> io::Result<Vec<u8>>;
    fn write(&self, path: &Path, contents: &[u8]) -> io::Result<()>;

    /// Read `rel` (relative) inside the canonical directory `scope`, never
    /// leaving it. `FileCap` calls this after its scope check, so a store
    /// with symlinks must not follow one out of `scope` here — the check saw
    /// a link whose target did not exist yet as the link's own (in-scope)
    /// path. The default joins the two and calls [`FsStore::read`], which is
    /// right for a store without symlinks ([`MemFs`]).
    fn read_beneath(&self, scope: &Path, rel: &Path) -> io::Result<Vec<u8>> {
        self.read(&scope.join(rel))
    }

    /// [`FsStore::read_beneath`] for writes.
    fn write_beneath(&self, scope: &Path, rel: &Path, contents: &[u8]) -> io::Result<()> {
        self.write(&scope.join(rel), contents)
    }
}

/// The host filesystem (`std::fs`). The default store for native spawns.
#[derive(Debug, Default, Clone, Copy)]
pub struct HostFs;

impl FsStore for HostFs {
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        std::fs::canonicalize(path)
    }
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        std::fs::read(path)
    }
    fn write(&self, path: &Path, contents: &[u8]) -> io::Result<()> {
        std::fs::write(path, contents)
    }

    /// Opens `rel` relative to `scope` with `cap-std`, which resolves every
    /// component itself and fails rather than leave `scope` through `..` or a
    /// symlink — including a dangling one, which `std::fs::write` would
    /// follow to create a file outside the grant. Also closes the window
    /// between `FileCap`'s check and the open, since nothing is re-resolved
    /// from `/`.
    #[cfg(all(feature = "crush-vm", not(target_arch = "wasm32")))]
    fn read_beneath(&self, scope: &Path, rel: &Path) -> io::Result<Vec<u8>> {
        open_scope(scope)?.read(rel)
    }

    /// See [`HostFs::read_beneath`].
    #[cfg(all(feature = "crush-vm", not(target_arch = "wasm32")))]
    fn write_beneath(&self, scope: &Path, rel: &Path, contents: &[u8]) -> io::Result<()> {
        open_scope(scope)?.write(rel, contents)
    }
}

#[cfg(all(feature = "crush-vm", not(target_arch = "wasm32")))]
fn open_scope(scope: &Path) -> io::Result<cap_std::fs::Dir> {
    cap_std::fs::Dir::open_ambient_dir(scope, cap_std::ambient_authority())
}

/// An in-memory directory tree: absolute paths to file contents, plus the
/// directories that exist. No symlinks, so canonicalization is lexical: `.` is
/// dropped and `..` pops a component (never above `/`), which is exactly what
/// the scope check needs to see `/data/in/../../etc/passwd` as `/etc/passwd`.
///
/// A directory exists if it is `/`, was created with [`MemFs::create_dir_all`],
/// or is an ancestor of a file. Writing a file requires its parent directory
/// to exist, like `std::fs::write`.
#[derive(Debug, Default)]
pub struct MemFs {
    inner: Mutex<MemFsInner>,
}

#[derive(Debug, Default)]
struct MemFsInner {
    files: BTreeMap<PathBuf, Vec<u8>>,
    dirs: BTreeSet<PathBuf>,
}

impl MemFsInner {
    fn is_dir(&self, p: &Path) -> bool {
        p == Path::new("/")
            || self.dirs.contains(p)
            || self.files.keys().any(|f| f != p && f.starts_with(p))
            || self.dirs.iter().any(|d| d != p && d.starts_with(p))
    }
}

impl MemFs {
    pub fn new() -> Self {
        Self::default()
    }

    /// Lexically normalize an absolute path. Relative paths are rejected:
    /// there is no working directory to resolve them against.
    pub fn normalize(path: &Path) -> io::Result<PathBuf> {
        let mut out = PathBuf::from("/");
        let mut absolute = false;
        for c in path.components() {
            match c {
                Component::RootDir => absolute = true,
                Component::CurDir => {}
                Component::ParentDir => {
                    out.pop();
                }
                Component::Normal(s) => out.push(s),
                Component::Prefix(_) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "path prefixes are not supported"))
                }
            }
        }
        if !absolute {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("path {} is not absolute", path.display()),
            ));
        }
        Ok(out)
    }

    /// Create a file (and every ancestor directory), replacing any previous
    /// contents. For seeding the tree before a run.
    pub fn insert_file(&self, path: impl AsRef<Path>, contents: impl Into<Vec<u8>>) -> io::Result<()> {
        let p = Self::normalize(path.as_ref())?;
        let mut inner = self.inner.lock().unwrap();
        if inner.is_dir(&p) {
            return Err(io::Error::new(io::ErrorKind::Other, format!("{} is a directory", p.display())));
        }
        inner.files.insert(p, contents.into());
        Ok(())
    }

    /// Create a directory and its ancestors.
    pub fn create_dir_all(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let p = Self::normalize(path.as_ref())?;
        let mut inner = self.inner.lock().unwrap();
        if inner.files.contains_key(&p) {
            return Err(io::Error::new(io::ErrorKind::Other, format!("{} is a file", p.display())));
        }
        inner.dirs.insert(p);
        Ok(())
    }

    /// Every file, by absolute path.
    pub fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        self.inner.lock().unwrap().files.clone()
    }
}

impl FsStore for MemFs {
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        let p = Self::normalize(path)?;
        let inner = self.inner.lock().unwrap();
        if inner.files.contains_key(&p) || inner.is_dir(&p) {
            Ok(p)
        } else {
            Err(io::Error::new(io::ErrorKind::NotFound, format!("{} does not exist", p.display())))
        }
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let p = Self::normalize(path)?;
        let inner = self.inner.lock().unwrap();
        match inner.files.get(&p) {
            Some(bytes) => Ok(bytes.clone()),
            None if inner.is_dir(&p) => Err(io::Error::new(io::ErrorKind::Other, format!("{} is a directory", p.display()))),
            None => Err(io::Error::new(io::ErrorKind::NotFound, format!("{} does not exist", p.display()))),
        }
    }

    fn write(&self, path: &Path, contents: &[u8]) -> io::Result<()> {
        let p = Self::normalize(path)?;
        let mut inner = self.inner.lock().unwrap();
        if inner.is_dir(&p) {
            return Err(io::Error::new(io::ErrorKind::Other, format!("{} is a directory", p.display())));
        }
        let parent = p.parent().unwrap_or(Path::new("/"));
        if !inner.is_dir(parent) {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("directory {} does not exist", parent.display())));
        }
        inner.files.insert(p, contents.to_vec());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_resolves_dots_and_refuses_relative() {
        assert_eq!(MemFs::normalize(Path::new("/data/in/../../etc/passwd")).unwrap(), PathBuf::from("/etc/passwd"));
        assert_eq!(MemFs::normalize(Path::new("/../../x")).unwrap(), PathBuf::from("/x"));
        assert_eq!(MemFs::normalize(Path::new("/a/./b/")).unwrap(), PathBuf::from("/a/b"));
        assert!(MemFs::normalize(Path::new("data/in")).is_err());
    }

    #[test]
    fn dirs_exist_by_creation_or_ancestry() {
        let fs = MemFs::new();
        fs.insert_file("/data/in/notes.txt", "hi").unwrap();
        fs.create_dir_all("/data/out").unwrap();
        assert_eq!(fs.canonicalize(Path::new("/data/in")).unwrap(), PathBuf::from("/data/in"));
        assert_eq!(fs.canonicalize(Path::new("/data")).unwrap(), PathBuf::from("/data"));
        assert_eq!(fs.canonicalize(Path::new("/data/out")).unwrap(), PathBuf::from("/data/out"));
        assert_eq!(fs.canonicalize(Path::new("/data/in/notes.txt")).unwrap(), PathBuf::from("/data/in/notes.txt"));
        let err = fs.canonicalize(Path::new("/etc/passwd")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn write_needs_parent_dir_and_read_round_trips() {
        let fs = MemFs::new();
        fs.create_dir_all("/data/out").unwrap();
        fs.write(Path::new("/data/out/r.txt"), b"ok").unwrap();
        assert_eq!(fs.read(Path::new("/data/out/r.txt")).unwrap(), b"ok");
        assert_eq!(fs.write(Path::new("/nope/r.txt"), b"x").unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(fs.write(Path::new("/data/out"), b"x").is_err(), "a directory is not writable as a file");
        assert!(fs.read(Path::new("/data")).is_err());
        assert_eq!(fs.files().len(), 1);
    }
}

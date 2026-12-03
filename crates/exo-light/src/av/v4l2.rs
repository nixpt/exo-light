//! Real V4L2 camera backend for `hw.camera` (EXO-192-5C).
//!
//! Opens a `/dev/videoN` capture node and negotiates a capture format
//! against the kernel V4L2 ioctl ABI directly (`VIDIOC_QUERYCAP` +
//! `VIDIOC_S_FMT`), hand-rolled on top of `libc::ioctl` rather than a
//! bindgen-based V4L2 crate — the same "reimplemented here so this helper
//! stays dependency-free" posture `exo/container/src/gpu_device.rs` (a
//! sibling repo, read-only reference) uses for GPU render-node resolution
//! (EXO-192-4). `exo-light` otherwise depends on nothing beyond `libc`, and a
//! bindgen-based crate would add a build-time `libclang` requirement this
//! module avoids entirely.
//!
//! Like `gpu_device::resolve_render_node`'s `refuse_card` gate, device
//! selection is a hard **allow-list**, not a deny-list: only `/dev/videoN`
//! capture nodes are ever opened. `/dev/media*` (pipeline topology
//! reconfiguration) and `/dev/v4l-subdev*` (raw sensor register access) are
//! structurally unreachable through this broker, independent of whatever a
//! caller might pass — there is currently no caller-supplied scope (`camera_open`
//! takes only a `capsule_id`), so this is defense-in-depth against a future
//! one, mirrored here for parity with the reference posture.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::AvBroker;

// ── V4L2 kernel ABI (linux/videodev2.h) ─────────────────────────────────────
//
// The `v4l` / `v4l2-sys` crates generate these via bindgen; we hand-encode
// the ioctl request numbers and mirror the on-wire struct layouts instead so
// this module has no build-time dependency beyond `libc`. Struct sizes here
// are load-bearing: the V4L2 core allocates its ioctl copy buffer using the
// size encoded in the request number (`video_usercopy`), so a struct that's
// smaller than the kernel's would let the kernel copy past the end of it.

/// `_IOC` request-number encoding (`asm-generic/ioctl.h`).
const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;

const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u32, nr: u32, size: u32) -> u32 {
    (dir << IOC_DIRSHIFT) | (ty << IOC_TYPESHIFT) | (nr << IOC_NRSHIFT) | (size << IOC_SIZESHIFT)
}

const fn ior(ty: u32, nr: u32, size: usize) -> u32 {
    ioc(IOC_READ, ty, nr, size as u32)
}

const fn iowr(ty: u32, nr: u32, size: usize) -> u32 {
    ioc(IOC_READ | IOC_WRITE, ty, nr, size as u32)
}

const V4L_TYPE: u32 = b'V' as u32;

/// `struct v4l2_capability` (videodev2.h) — 104 bytes on every arch (no
/// pointer-sized fields), so the layout is arch-independent.
#[repr(C)]
#[derive(Clone, Copy)]
struct V4l2Capability {
    driver: [u8; 16],
    card: [u8; 32],
    bus_info: [u8; 32],
    version: u32,
    capabilities: u32,
    device_caps: u32,
    reserved: [u32; 3],
}

/// `struct v4l2_pix_format` (videodev2.h) — 48 bytes.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct V4l2PixFormat {
    width: u32,
    height: u32,
    pixelformat: u32,
    field: u32,
    bytesperline: u32,
    sizeimage: u32,
    colorspace: u32,
    priv_: u32,
    flags: u32,
    ycbcr_enc: u32,
    quantization: u32,
    xfer_func: u32,
}

/// `struct v4l2_format` (videodev2.h). The kernel's `fmt` member is a union
/// capped at 200 bytes (`raw_data[200]`); we only ever populate the `pix`
/// variant, so `_pad` reproduces the union's full footprint without a real
/// Rust `union` (which would need unsafe field access everywhere it's read).
///
/// The union also has a `struct v4l2_window` variant carrying `void *`
/// members, so on a 64-bit kernel the union (and thus `fmt`) is 8-byte
/// aligned — the kernel inserts 4 bytes of padding after `type` to satisfy
/// that alignment (`offsetof(struct v4l2_format, fmt) == 8`, confirmed
/// against `/usr/include/linux/videodev2.h` on this box: `sizeof(struct
/// v4l2_format) == 208`, not the naively-expected 4 + 200 = 204).
/// `_align_pad` reproduces that gap explicitly rather than relying on
/// `#[repr(C, align(8))]`, which would align the *whole* struct but not by
/// itself relocate `pix` to offset 8.
#[repr(C)]
#[derive(Clone, Copy)]
struct V4l2Format {
    type_: u32,
    _align_pad: u32,
    pix: V4l2PixFormat,
    _pad: [u8; 200 - std::mem::size_of::<V4l2PixFormat>()],
}

const VIDIOC_QUERYCAP: libc::Ioctl = ior(V4L_TYPE, 0, std::mem::size_of::<V4l2Capability>()) as libc::Ioctl;
const VIDIOC_S_FMT: libc::Ioctl = iowr(V4L_TYPE, 5, std::mem::size_of::<V4l2Format>()) as libc::Ioctl;

const V4L2_BUF_TYPE_VIDEO_CAPTURE: u32 = 1;
const V4L2_FIELD_ANY: u32 = 0;
const V4L2_CAP_VIDEO_CAPTURE: u32 = 0x0000_0001;
/// Set in `capabilities` when a driver reports per-device-node capabilities
/// in `device_caps` instead — the spec-mandated way to read `capabilities`
/// on a modern (post-3.4) kernel.
const V4L2_CAP_DEVICE_CAPS: u32 = 0x8000_0000;

/// `v4l2_fourcc('Y','U','Y','V')` — packed YUYV 4:2:2, the most broadly
/// supported uncompressed capture format. `VIDIOC_S_FMT` never hard-fails on
/// an unsupported pixel format; the driver substitutes its nearest match and
/// we read back whatever it actually chose (see [`V4l2Device::set_format`]).
const V4L2_PIX_FMT_YUYV: u32 = fourcc(b'Y', b'U', b'Y', b'V');

const fn fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}

const DEFAULT_WIDTH: u32 = 640;
const DEFAULT_HEIGHT: u32 = 480;

impl V4l2Capability {
    fn effective_capabilities(&self) -> u32 {
        if self.capabilities & V4L2_CAP_DEVICE_CAPS != 0 {
            self.device_caps
        } else {
            self.capabilities
        }
    }
}

/// An open `/dev/videoN` node. Closes the fd on drop.
///
/// Held as an `OwnedFd` opened through std, which sets `O_CLOEXEC`: a
/// descriptor that outlives this call must never reach a subprocess capsule
/// spawned meanwhile.
struct V4l2Device {
    fd: OwnedFd,
}

impl V4l2Device {
    fn open(path: &Path) -> io::Result<Self> {
        // O_NONBLOCK: we only negotiate capability/format here, never read
        // frames, so a driver that would otherwise block open() until a
        // signal source is present must not wedge this call.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        Ok(Self { fd: file.into() })
    }

    fn query_cap(&self) -> io::Result<V4l2Capability> {
        // SAFETY: V4l2Capability is plain integers and byte arrays; all-zero
        // is a valid value.
        let mut cap: V4l2Capability = unsafe { std::mem::zeroed() };
        // SAFETY: the fd is open for the life of `self`; QUERYCAP writes one
        // `V4l2Capability` through the pointer, which is exactly `cap`.
        let ret = unsafe { libc::ioctl(self.fd.as_raw_fd(), VIDIOC_QUERYCAP, &mut cap) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cap)
    }

    /// `VIDIOC_S_FMT` for `V4L2_BUF_TYPE_VIDEO_CAPTURE`. Returns the format
    /// the driver actually settled on, which may differ from what was
    /// requested (resolution/pixel format get silently downgraded to the
    /// nearest supported combination — that's normal V4L2 semantics, not an
    /// error case).
    fn set_format(&self, width: u32, height: u32, pixelformat: u32) -> io::Result<V4l2Format> {
        // SAFETY: V4l2Format is plain integers; all-zero is a valid value.
        let mut fmt: V4l2Format = unsafe { std::mem::zeroed() };
        fmt.type_ = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        fmt.pix.width = width;
        fmt.pix.height = height;
        fmt.pix.pixelformat = pixelformat;
        fmt.pix.field = V4L2_FIELD_ANY;
        // SAFETY: the fd is open for the life of `self`; S_FMT reads and
        // writes one `V4l2Format` through the pointer, which is exactly `fmt`.
        let ret = unsafe { libc::ioctl(self.fd.as_raw_fd(), VIDIOC_S_FMT, &mut fmt) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fmt)
    }
}

const DEFAULT_DEV_DIR: &str = "/dev";

/// Glob `<dev_dir>/videoN`, sorted for deterministic "first" selection —
/// same rationale as `gpu_device::enumerate_render_nodes`: node numbering
/// isn't guaranteed stable across boots/replugs, so callers re-enumerate on
/// each open rather than caching.
fn enumerate_video_nodes(dev_dir: &Path) -> Vec<PathBuf> {
    let mut nodes: Vec<PathBuf> = std::fs::read_dir(dev_dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| is_video_node_name(p))
        .collect();
    nodes.sort();
    nodes
}

fn is_video_node_name(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()).map(is_video_name).unwrap_or(false)
}

fn is_video_name(name: &str) -> bool {
    match name.strip_prefix("video") {
        Some(suffix) => !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

/// Hard-refuse anything that isn't a `videoN` capture node. Enforced in code
/// as a second, path-based check independent of the enumeration filter above
/// (decision 4 in `gpu_device::refuse_card`'s doc comment: refuse at the
/// point a path would otherwise be honored, not just via the enumeration
/// glob) — defense in depth against `/dev/media*` or `/dev/v4l-subdev*`
/// ever reaching `open()`.
fn refuse_non_video(path: &Path) -> Result<(), String> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if !is_video_name(name) {
        return Err(format!(
            "hw.camera: refusing non-capture device node '{name}' — only /dev/videoN \
             capture nodes may be opened, never media*/v4l-subdev*/other"
        ));
    }
    Ok(())
}

/// Resolve the first enumerated `/dev/videoN` capture node under `dev_dir`.
fn resolve_capture_node_in(dev_dir: &Path) -> Result<PathBuf, String> {
    let path = enumerate_video_nodes(dev_dir).into_iter().next().ok_or_else(|| {
        format!("hw.camera: no /dev/videoN capture nodes found under {}", dev_dir.display())
    })?;
    refuse_non_video(&path)?;
    Ok(path)
}

/// Real V4L2 camera backend for `hw.camera`. Opens the first `/dev/videoN`
/// node under `dev_dir`, confirms `V4L2_CAP_VIDEO_CAPTURE` via
/// `VIDIOC_QUERYCAP`, and negotiates a basic capture format via
/// `VIDIOC_S_FMT`.
///
/// This broker's device class is camera only — the `audio.*` / `gui.printer`
/// methods are out of scope for a V4L2 backend (see EXO-192-5A/5B) and return
/// a clear "not supported" error rather than silently no-opping, so a
/// misconfigured broker wiring fails loudly instead of pretending to work.
pub struct V4l2AvBroker {
    dev_dir: PathBuf,
    /// Handles issued so far — parity with `MockAvBroker`'s recording
    /// posture, useful for tests/debugging.
    opened: Mutex<Vec<String>>,
}

impl V4l2AvBroker {
    pub fn new() -> Self {
        Self::with_dev_dir(PathBuf::from(DEFAULT_DEV_DIR))
    }

    /// Same as [`V4l2AvBroker::new`] but against an explicit `/dev`-shaped
    /// directory — the seam tests use so they don't touch the real host
    /// device tree.
    pub fn with_dev_dir(dev_dir: PathBuf) -> Self {
        Self { dev_dir, opened: Mutex::new(Vec::new()) }
    }
}

impl Default for V4l2AvBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl AvBroker for V4l2AvBroker {
    fn audio_play(&self, _capsule_id: &str, _text: &str) -> Result<(), String> {
        Err("audio.play: not supported by V4l2AvBroker (camera-only backend)".to_string())
    }

    fn audio_capture(&self, _capsule_id: &str) -> Result<String, String> {
        Err("audio.capture: not supported by V4l2AvBroker (camera-only backend)".to_string())
    }

    fn camera_open(&self, capsule_id: &str) -> Result<String, String> {
        let path = resolve_capture_node_in(&self.dev_dir)?;
        let dev = V4l2Device::open(&path)
            .map_err(|e| format!("hw.camera: open {} failed: {e}", path.display()))?;

        let cap = dev
            .query_cap()
            .map_err(|e| format!("hw.camera: VIDIOC_QUERYCAP {} failed: {e}", path.display()))?;
        if cap.effective_capabilities() & V4L2_CAP_VIDEO_CAPTURE == 0 {
            return Err(format!(
                "hw.camera: {} does not report V4L2_CAP_VIDEO_CAPTURE",
                path.display()
            ));
        }

        let fmt = dev
            .set_format(DEFAULT_WIDTH, DEFAULT_HEIGHT, V4L2_PIX_FMT_YUYV)
            .map_err(|e| format!("hw.camera: VIDIOC_S_FMT {} failed: {e}", path.display()))?;

        let handle = format!(
            "v4l2:{capsule_id}:{}:{}x{}",
            path.display(),
            fmt.pix.width,
            fmt.pix.height
        );
        self.opened.lock().unwrap().push(handle.clone());
        Ok(handle)
    }

    fn printer_submit(&self, _capsule_id: &str, _text: &str) -> Result<String, String> {
        Err("gui.printer: not supported by V4l2AvBroker (camera-only backend)".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch(dir: &Path, name: &str) {
        std::fs::write(dir.join(name), b"").expect("create fixture node");
    }

    #[test]
    fn resolves_first_video_node() {
        let dir = tempfile::tempdir().expect("tempdir");
        touch(dir.path(), "media0");
        touch(dir.path(), "video0");
        touch(dir.path(), "video1");

        let resolved = resolve_capture_node_in(dir.path()).expect("resolve");
        assert_eq!(resolved, dir.path().join("video0"));
    }

    #[test]
    fn refuses_media_node() {
        let dir = tempfile::tempdir().expect("tempdir");
        touch(dir.path(), "media0");

        let err = resolve_capture_node_in(dir.path()).expect_err("no video* nodes present");
        assert!(err.contains("videoN"), "error should name what was missing: {err}");
    }

    #[test]
    fn refuses_v4l_subdev_node() {
        let dir = tempfile::tempdir().expect("tempdir");
        touch(dir.path(), "v4l-subdev0");

        let err = resolve_capture_node_in(dir.path()).expect_err("subdev nodes must be refused");
        assert!(err.contains("videoN"));
    }

    #[test]
    fn errors_cleanly_when_no_video_nodes_exist() {
        let dir = tempfile::tempdir().expect("tempdir");

        let err = resolve_capture_node_in(dir.path()).expect_err("empty dir should error");
        assert!(err.contains("videoN"));
    }

    #[test]
    fn errors_cleanly_when_dev_dir_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("does-not-exist");

        let err = resolve_capture_node_in(&missing).expect_err("missing dir should error");
        assert!(err.contains("videoN"));
    }

    #[test]
    fn ioctl_request_numbers_match_kernel_uapi() {
        // Cross-check the hand-encoded request numbers against the well-known
        // constants from linux/videodev2.h (verified independently against a
        // running kernel's header expansion) — catches a struct-size typo
        // silently producing the wrong ioctl number.
        assert_eq!(VIDIOC_QUERYCAP as u32, 0x80685600);
        assert_eq!(VIDIOC_S_FMT as u32, 0xc0d05605);
    }

    #[test]
    fn struct_sizes_match_kernel_uapi() {
        assert_eq!(std::mem::size_of::<V4l2Capability>(), 104);
        assert_eq!(std::mem::size_of::<V4l2Format>(), 208);
    }

    /// Exercises the real open + `VIDIOC_QUERYCAP` + `VIDIOC_S_FMT` path
    /// against an actual `/dev/videoN` node when one is present on the box.
    /// Skips (with an explicit message, not a silent pass) when none is —
    /// CI/sandboxed workers commonly have no camera device node.
    #[test]
    fn live_camera_open_negotiates_real_device_when_present() {
        let dev_dir = Path::new(DEFAULT_DEV_DIR);
        let nodes = enumerate_video_nodes(dev_dir);
        if nodes.is_empty() {
            eprintln!("skipping live_camera_open_negotiates_real_device_when_present: no /dev/videoN node on this box");
            return;
        }

        let broker = V4l2AvBroker::new();
        let handle = broker.camera_open("live-test-capsule").expect("camera_open against a real device");
        assert!(handle.starts_with("v4l2:live-test-capsule:"), "unexpected handle: {handle}");
        assert!(broker.opened.lock().unwrap().contains(&handle));
    }
}

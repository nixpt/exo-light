//! Audio / camera / printer host capabilities for CVM1 capsules
//! (EXO-192 rung 5).
//!
//! The broker-brokered analogue of the [`crate::gui`] host caps, covering the
//! remaining hardware-mediated device classes on x11docker's capability list:
//!
//! - **audio** — playback (`audio.play`) and capture (`audio.capture`).
//! - **camera** — webcam access (`hw.camera`).
//! - **printer** — document submission to a host print spooler
//!   (`gui.printer`).
//!
//! Each handler brokers to an [`AvBroker`], the trait a real device broker
//! (PipeWire, V4L2, CUPS, …) implements. [`MockAvBroker`] is the deterministic
//! backend used for the gate proof — the same "mechanism-not-backend" split
//! the GUI and browser `web.*` caps use. [`CupsAvBroker`] is the production
//! counterpart for `gui.printer` — it submits real jobs to a host CUPS
//! instance via `lp`; the other three AV device families (audio, camera)
//! are out of its scope and it errors rather than faking them.
//!
//! Like the GUI module, handlers are registered **per-client, keyed off the
//! capsule's granted set** via [`derive_av_caps`]. A capsule that was not
//! granted `audio.capture` never gets a capture handler, so even if its own
//! embedded manifest declares the cap, the crush-vm host layer answers
//! "unknown capability" — denial is structural.
//!
//! ## Capability → handler map
//!
//! | grant name      | handler              | args → return           |
//! |-----------------|----------------------|-------------------------|
//! | `audio.play`    | [`AudioPlayCap`]     | (text) → 1              |
//! | `audio.capture` | [`AudioCaptureCap`] | () → capture handle     |
//! | `hw.camera`     | [`HwCameraCap`]      | () → camera handle      |
//! | `gui.printer`   | [`GuiPrinterCap`]    | (text) → job id         |

#[cfg(feature = "crush-vm")]
use std::sync::Arc;

#[cfg(feature = "crush-vm")]
use capsule_contract::{CapView, CapabilitySet};
#[cfg(feature = "crush-vm")]
use crush_vm::vm::Value;
#[cfg(feature = "crush-vm")]
use crush_vm::{HostCap, HostCapSpec};

mod cups;
pub use cups::CupsAvBroker;
mod pipewire_broker;
pub use pipewire_broker::PipeWireAvBroker;
#[cfg(target_os = "linux")]
pub mod v4l2;
#[cfg(target_os = "linux")]
pub use v4l2::V4l2AvBroker;

// Grant-name constants — the literal strings rung 1 locked in.
pub const AUDIO_PLAY: &str = "audio.play";
pub const AUDIO_CAPTURE: &str = "audio.capture";
pub const HW_CAMERA: &str = "hw.camera";
pub const GUI_PRINTER: &str = "gui.printer";

/// The seam to a real device broker. A production impl bridges to PipeWire
/// (audio), V4L2 (camera), CUPS (printer); [`MockAvBroker`] returns canned
/// deterministic values so the per-client-filter gate is testable hermetically.
///
/// Every method returns `Result<_, String>` so a broker can *deny at runtime*
/// (e.g. device busy) distinctly from *deny structurally* (handler never
/// registered). All methods take `&self`: brokers are shared (`Arc`) across a
/// capsule's cap handlers and must be internally synchronised.
pub trait AvBroker: Send + Sync {
    /// `audio.play` — play a tone/clip identified by `text`; returns 1 on ok.
    fn audio_play(&self, capsule_id: &str, text: &str) -> Result<(), String>;
    /// `audio.capture` — open the microphone; returns a capture handle.
    fn audio_capture(&self, capsule_id: &str) -> Result<String, String>;
    /// `hw.camera` — open the camera; returns a camera handle.
    fn camera_open(&self, capsule_id: &str) -> Result<String, String>;
    /// `gui.printer` — submit `text` to the print spooler; returns a job id.
    fn printer_submit(&self, capsule_id: &str, text: &str) -> Result<String, String>;
}

/// Deterministic in-memory broker for the gate proof + tests. Records plays,
/// capture/camera opens, and print jobs so a test can assert the handler
/// actually reached the broker (not just that the cap gate passed).
#[derive(Default)]
pub struct MockAvBroker {
    pub played: std::sync::Mutex<Vec<String>>,
    pub captures: std::sync::Mutex<Vec<String>>,
    pub cameras: std::sync::Mutex<Vec<String>>,
    pub jobs: std::sync::Mutex<Vec<String>>,
}

impl AvBroker for MockAvBroker {
    fn audio_play(&self, _capsule_id: &str, text: &str) -> Result<(), String> {
        self.played.lock().unwrap().push(text.to_string());
        Ok(())
    }
    fn audio_capture(&self, capsule_id: &str) -> Result<String, String> {
        let id = format!("audiocap:{capsule_id}:0");
        self.captures.lock().unwrap().push(id.clone());
        Ok(id)
    }
    fn camera_open(&self, capsule_id: &str) -> Result<String, String> {
        let id = format!("camera:{capsule_id}:0");
        self.cameras.lock().unwrap().push(id.clone());
        Ok(id)
    }
    fn printer_submit(&self, capsule_id: &str, text: &str) -> Result<String, String> {
        let job = format!("job:{capsule_id}:{}", text.len());
        self.jobs.lock().unwrap().push(job.clone());
        Ok(job)
    }
}

// ── HostCap handlers ─────────────────────────────────────────────────────────

#[cfg(feature = "crush-vm")]
macro_rules! str_arg {
    ($cap:literal, $args:expr) => {
        match $args.into_iter().next() {
            Some(Value::Str(s)) => s,
            other => return Err(format!(concat!($cap, ": text arg must be a string, got {:?}"), other)),
        }
    };
}

#[cfg(feature = "crush-vm")]
pub struct AudioPlayCap {
    pub capsule_id: String,
    pub broker: Arc<dyn AvBroker>,
}
#[cfg(feature = "crush-vm")]
impl HostCap for AudioPlayCap {
    fn spec(&self) -> HostCapSpec {
        HostCapSpec { name: AUDIO_PLAY.into(), argc: Some(1), returns: true }
    }
    fn call(&self, args: Vec<Value>) -> Result<Option<Value>, String> {
        let text = str_arg!("audio.play", args);
        self.broker.audio_play(&self.capsule_id, &text)?;
        Ok(Some(Value::Int(1)))
    }
}

#[cfg(feature = "crush-vm")]
pub struct AudioCaptureCap {
    pub capsule_id: String,
    pub broker: Arc<dyn AvBroker>,
}
#[cfg(feature = "crush-vm")]
impl HostCap for AudioCaptureCap {
    fn spec(&self) -> HostCapSpec {
        HostCapSpec { name: AUDIO_CAPTURE.into(), argc: Some(0), returns: true }
    }
    fn call(&self, _args: Vec<Value>) -> Result<Option<Value>, String> {
        Ok(Some(Value::Str(self.broker.audio_capture(&self.capsule_id)?)))
    }
}

#[cfg(feature = "crush-vm")]
pub struct HwCameraCap {
    pub capsule_id: String,
    pub broker: Arc<dyn AvBroker>,
}
#[cfg(feature = "crush-vm")]
impl HostCap for HwCameraCap {
    fn spec(&self) -> HostCapSpec {
        HostCapSpec { name: HW_CAMERA.into(), argc: Some(0), returns: true }
    }
    fn call(&self, _args: Vec<Value>) -> Result<Option<Value>, String> {
        Ok(Some(Value::Str(self.broker.camera_open(&self.capsule_id)?)))
    }
}

#[cfg(feature = "crush-vm")]
pub struct GuiPrinterCap {
    pub capsule_id: String,
    pub broker: Arc<dyn AvBroker>,
}
#[cfg(feature = "crush-vm")]
impl HostCap for GuiPrinterCap {
    fn spec(&self) -> HostCapSpec {
        HostCapSpec { name: GUI_PRINTER.into(), argc: Some(1), returns: true }
    }
    fn call(&self, args: Vec<Value>) -> Result<Option<Value>, String> {
        let text = str_arg!("gui.printer", args);
        Ok(Some(Value::Str(self.broker.printer_submit(&self.capsule_id, &text)?)))
    }
}

/// Per-client filter: from the capsule's granted set, produce an AV host
/// handler for **each recognised `audio.*` / `hw.camera` / `gui.printer` named
/// grant and no others**. This is the rung-5 security property — a handler
/// exists for a capsule iff that capsule was granted the cap, so ungranted AV
/// caps are structurally unreachable (crush-vm host layer answers "unknown
/// capability").
///
/// Unrecognised named caps (including `gui.*` caps served by [`crate::gui`])
/// and FS caps are ignored here.
#[cfg(feature = "crush-vm")]
pub fn derive_av_caps(
    capsule_id: &str,
    set: &CapabilitySet,
    broker: &Arc<dyn AvBroker>,
) -> Vec<Box<dyn HostCap>> {
    let mut out: Vec<Box<dyn HostCap>> = Vec::new();
    for cap in set.iter() {
        let CapView::Named(name) = cap.view() else { continue };
        let id = capsule_id.to_string();
        let b = Arc::clone(broker);
        let handler: Option<Box<dyn HostCap>> = match name {
            AUDIO_PLAY => Some(Box::new(AudioPlayCap { capsule_id: id, broker: b })),
            AUDIO_CAPTURE => Some(Box::new(AudioCaptureCap { capsule_id: id, broker: b })),
            HW_CAMERA => Some(Box::new(HwCameraCap { capsule_id: id, broker: b })),
            GUI_PRINTER => Some(Box::new(GuiPrinterCap { capsule_id: id, broker: b })),
            _ => None,
        };
        if let Some(h) = handler {
            out.push(h);
        }
    }
    out
}

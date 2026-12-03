//! GUI host capabilities for CVM1 capsules (EXO-192 rung 2).
//!
//! The compositor-brokered analogue of the browser-environment `web.*` caps.
//! Rung 1 made `gui.*` first-class *grant names*; this module registers the
//! *host handlers* those names reach — and, critically, registers them
//! **per-client, keyed off the capsule's granted set**. A capsule that was not
//! granted `gui.screencopy` never gets a screencopy handler, so even if its own
//! embedded manifest declares the cap, the crush-vm host layer answers
//! "unknown capability" — denial is structural, exactly like an unpreopened
//! WASI dir on the wasm path.
//!
//! ## The broker seam
//!
//! Each handler brokers to a [`GuiBroker`], the trait a real compositor
//! (exo-compositor, smithay/Wayland) implements. [`MockGuiBroker`] is the
//! deterministic backend used for the gate proof — the same
//! "mechanism-not-backend" split the browser `web.*` caps use. A production
//! deployment swaps in a broker that talks the Wayland protocol / a control
//! socket to exo-compositor; the `HostCap` contract is unchanged.
//!
//! ## Capability → handler map (x11docker doctrine, see
//! `exosphere/docs/GUI-CAPSULE-CAPABILITIES.md`)
//!
//! | grant name            | handler                | args → return          |
//! |-----------------------|------------------------|------------------------|
//! | `gui.display`         | [`GuiDisplayCap`]      | () → surface id        |
//! | `gui.clipboard.read`  | [`GuiClipboardReadCap`]| () → clipboard text    |
//! | `gui.clipboard.write` | [`GuiClipboardWriteCap`]| (text) → 1            |
//! | `gui.screencopy`      | [`GuiScreencopyCap`]   | () → capture handle    |
//! | `gui.input_inject`    | [`GuiInputInjectCap`]  | (text) → 1             |

#[cfg(feature = "crush-vm")]
use std::sync::Arc;

use capsule_contract::{CapView, CapabilitySet};
#[cfg(feature = "crush-vm")]
use crush_vm::vm::Value;
#[cfg(feature = "crush-vm")]
use crush_vm::{HostCap, HostCapSpec};

pub mod proto;
// The control socket is a Unix-domain socket; there is no such thing on
// wasm32 or Windows, so the production broker only exists where it can work.
#[cfg(unix)]
mod socket_broker;
#[cfg(unix)]
pub use socket_broker::SocketGuiBroker;

// Grant-name constants — the literal strings rung 1 locked in and the
// compositor matches.
pub const GUI_DISPLAY: &str = "gui.display";
pub const GUI_CLIPBOARD_READ: &str = "gui.clipboard.read";
pub const GUI_CLIPBOARD_WRITE: &str = "gui.clipboard.write";
pub const GUI_SCREENCOPY: &str = "gui.screencopy";
pub const GUI_INPUT_INJECT: &str = "gui.input_inject";

/// The seam to a real compositor. A production impl bridges to exo-compositor
/// (Wayland globals / control socket); [`MockGuiBroker`] returns canned
/// deterministic values so the per-client-filter gate is testable hermetically.
///
/// Every method returns `Result<_, String>` so a broker can *deny at runtime*
/// (e.g. compositor offline) distinctly from *deny structurally* (handler never
/// registered). All methods take `&self`: brokers are shared (`Arc`) across a
/// capsule's cap handlers and must be internally synchronised.
pub trait GuiBroker: Send + Sync {
    /// `gui.display` — allocate a surface for the capsule; returns a surface id.
    fn create_surface(&self, capsule_id: &str) -> Result<String, String>;
    /// `gui.clipboard.read` — read the clipboard (host→capsule direction).
    fn clipboard_read(&self, capsule_id: &str) -> Result<String, String>;
    /// `gui.clipboard.write` — write the clipboard (capsule→host direction).
    fn clipboard_write(&self, capsule_id: &str, text: &str) -> Result<(), String>;
    /// `gui.screencopy` — capture the capsule's surface; returns a capture handle.
    fn screencopy(&self, capsule_id: &str) -> Result<String, String>;
    /// `gui.input_inject` — inject synthetic input (the XTEST analogue; the
    /// most dangerous cap — type `text` into the focused surface).
    fn input_inject(&self, capsule_id: &str, text: &str) -> Result<(), String>;
}

/// Deterministic in-memory broker for the gate proof + tests. Records writes
/// and injected input so a test can assert the handler actually reached the
/// broker (not just that the cap gate passed).
#[derive(Default)]
pub struct MockGuiBroker {
    pub clipboard: std::sync::Mutex<String>,
    pub injected: std::sync::Mutex<Vec<String>>,
    pub surfaces: std::sync::Mutex<Vec<String>>,
}

impl GuiBroker for MockGuiBroker {
    fn create_surface(&self, capsule_id: &str) -> Result<String, String> {
        let id = format!("surface:{capsule_id}:0");
        self.surfaces.lock().unwrap().push(id.clone());
        Ok(id)
    }
    fn clipboard_read(&self, _capsule_id: &str) -> Result<String, String> {
        Ok(self.clipboard.lock().unwrap().clone())
    }
    fn clipboard_write(&self, _capsule_id: &str, text: &str) -> Result<(), String> {
        *self.clipboard.lock().unwrap() = text.to_string();
        Ok(())
    }
    fn screencopy(&self, capsule_id: &str) -> Result<String, String> {
        Ok(format!("capture:{capsule_id}:0"))
    }
    fn input_inject(&self, _capsule_id: &str, text: &str) -> Result<(), String> {
        self.injected.lock().unwrap().push(text.to_string());
        Ok(())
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
pub struct GuiDisplayCap {
    pub capsule_id: String,
    pub broker: Arc<dyn GuiBroker>,
}
#[cfg(feature = "crush-vm")]
impl HostCap for GuiDisplayCap {
    fn spec(&self) -> HostCapSpec {
        HostCapSpec { name: GUI_DISPLAY.into(), argc: Some(0), returns: true }
    }
    fn call(&self, _args: Vec<Value>) -> Result<Option<Value>, String> {
        Ok(Some(Value::Str(self.broker.create_surface(&self.capsule_id)?)))
    }
}

#[cfg(feature = "crush-vm")]
pub struct GuiClipboardReadCap {
    pub capsule_id: String,
    pub broker: Arc<dyn GuiBroker>,
}
#[cfg(feature = "crush-vm")]
impl HostCap for GuiClipboardReadCap {
    fn spec(&self) -> HostCapSpec {
        HostCapSpec { name: GUI_CLIPBOARD_READ.into(), argc: Some(0), returns: true }
    }
    fn call(&self, _args: Vec<Value>) -> Result<Option<Value>, String> {
        Ok(Some(Value::Str(self.broker.clipboard_read(&self.capsule_id)?)))
    }
}

#[cfg(feature = "crush-vm")]
pub struct GuiClipboardWriteCap {
    pub capsule_id: String,
    pub broker: Arc<dyn GuiBroker>,
}
#[cfg(feature = "crush-vm")]
impl HostCap for GuiClipboardWriteCap {
    fn spec(&self) -> HostCapSpec {
        HostCapSpec { name: GUI_CLIPBOARD_WRITE.into(), argc: Some(1), returns: true }
    }
    fn call(&self, args: Vec<Value>) -> Result<Option<Value>, String> {
        let text = str_arg!("gui.clipboard.write", args);
        self.broker.clipboard_write(&self.capsule_id, &text)?;
        Ok(Some(Value::Int(1)))
    }
}

#[cfg(feature = "crush-vm")]
pub struct GuiScreencopyCap {
    pub capsule_id: String,
    pub broker: Arc<dyn GuiBroker>,
}
#[cfg(feature = "crush-vm")]
impl HostCap for GuiScreencopyCap {
    fn spec(&self) -> HostCapSpec {
        HostCapSpec { name: GUI_SCREENCOPY.into(), argc: Some(0), returns: true }
    }
    fn call(&self, _args: Vec<Value>) -> Result<Option<Value>, String> {
        Ok(Some(Value::Str(self.broker.screencopy(&self.capsule_id)?)))
    }
}

#[cfg(feature = "crush-vm")]
pub struct GuiInputInjectCap {
    pub capsule_id: String,
    pub broker: Arc<dyn GuiBroker>,
}
#[cfg(feature = "crush-vm")]
impl HostCap for GuiInputInjectCap {
    fn spec(&self) -> HostCapSpec {
        HostCapSpec { name: GUI_INPUT_INJECT.into(), argc: Some(1), returns: true }
    }
    fn call(&self, args: Vec<Value>) -> Result<Option<Value>, String> {
        let text = str_arg!("gui.input_inject", args);
        self.broker.input_inject(&self.capsule_id, &text)?;
        Ok(Some(Value::Int(1)))
    }
}

/// One isolation-weakening grant found in a capsule's capability set
/// (EXO-192 rung 4(c) — x11docker's "options degrading container isolation"
/// list, as machine events instead of README prose).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationDowngrade {
    /// The granted cap name as written (scope included, e.g. `gui.gpu:renderD128`).
    pub cap: String,
    /// Stable machine key for filtering/alerting (`gpu`, `input-inject`, …).
    pub class: &'static str,
    /// Human line for the audit log: what isolation property is weakened.
    pub why: &'static str,
}

/// Scan a granted set for capabilities that weaken capsule isolation. Pure —
/// the spawn path logs one explicit warn line per entry, so every downgrade
/// is a named, greppable event at grant time (not something an operator has
/// to know to look for). Granting is still allowed; the point is that it can
/// never happen silently.
pub fn isolation_downgrades(set: &CapabilitySet) -> Vec<IsolationDowngrade> {
    let mut out = Vec::new();
    for cap in set.iter() {
        let CapView::Named(name) = cap.view() else { continue };
        let hit: Option<(&'static str, &'static str)> = match name {
            GUI_INPUT_INJECT => Some((
                "input-inject",
                "synthetic input into the seat (XTEST analogue) — can drive other apps' focus",
            )),
            GUI_SCREENCOPY => Some((
                "screencopy",
                "reads rendered screen content (root-window-grab analogue)",
            )),
            "gui.display.nested" => Some((
                "nested-display",
                "hosts a sub-compositor/Xwayland — X11's no-isolation model lives inside this capsule",
            )),
            "audio.capture" => Some(("audio-capture", "microphone access")),
            n if n == "gui.gpu" || n.starts_with("gui.gpu:") => Some((
                "gpu",
                "raw GPU access — palinopsia VRAM-leak class; prefer virtio-gpu, scope to renderD*, never card*",
            )),
            n if n == "hw.camera" || n.starts_with("hw.camera:") => {
                Some(("camera", "camera access"))
            }
            _ => None,
        };
        if let Some((class, why)) = hit {
            out.push(IsolationDowngrade { cap: name.to_string(), class, why });
        }
    }
    out
}

/// Per-client filter: from the capsule's granted set, produce a GUI host
/// handler for **each recognised `gui.*` named grant and no others**. This is
/// the rung-2 security property — a handler exists for a capsule iff that
/// capsule was granted the cap, so ungranted GUI caps are structurally
/// unreachable (crush-vm host layer answers "unknown capability").
///
/// Unrecognised `gui.*` names (e.g. `gui.gpu:renderD128`, brokered elsewhere)
/// and non-gui named caps are ignored here — they are not compositor
/// input/output handlers.
#[cfg(feature = "crush-vm")]
pub fn derive_gui_caps(
    capsule_id: &str,
    set: &CapabilitySet,
    broker: &Arc<dyn GuiBroker>,
) -> Vec<Box<dyn HostCap>> {
    let mut out: Vec<Box<dyn HostCap>> = Vec::new();
    for cap in set.iter() {
        let CapView::Named(name) = cap.view() else { continue };
        let id = capsule_id.to_string();
        let b = Arc::clone(broker);
        let handler: Option<Box<dyn HostCap>> = match name {
            GUI_DISPLAY => Some(Box::new(GuiDisplayCap { capsule_id: id, broker: b })),
            GUI_CLIPBOARD_READ => Some(Box::new(GuiClipboardReadCap { capsule_id: id, broker: b })),
            GUI_CLIPBOARD_WRITE => Some(Box::new(GuiClipboardWriteCap { capsule_id: id, broker: b })),
            GUI_SCREENCOPY => Some(Box::new(GuiScreencopyCap { capsule_id: id, broker: b })),
            GUI_INPUT_INJECT => Some(Box::new(GuiInputInjectCap { capsule_id: id, broker: b })),
            _ => None,
        };
        if let Some(h) = handler {
            out.push(h);
        }
    }
    out
}

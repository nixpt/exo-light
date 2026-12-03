//! GUI control protocol — the wire contract between a [`GuiBroker`] client and
//! a compositor control server (EXO-192 rung 2b).
//!
//! **Transport:** newline-delimited JSON over a `SOCK_STREAM` Unix socket. The
//! client writes one [`Request`] object followed by `\n`, then reads one
//! [`Response`] line. One request/response per line; the connection is reused.
//!
//! **Authority model:** the compositor is the authority — it owns the seat,
//! clipboard, and surfaces. The broker is a gated client: exo-light only ever
//! sends a request for a cap the capsule was individually granted (per-client
//! filtering happens *before* the broker is reached, in [`super::derive_gui_caps`]).
//! So this protocol carries no capability field — being able to send a request
//! already implies the grant. The `capsule` field is for the compositor's own
//! bookkeeping / audit, not an access decision.
//!
//! The compositor (`exo-compositor`) mirrors these structs; keep the two in
//! sync. This module is the normative definition.
//!
//! [`GuiBroker`]: super::GuiBroker

use serde::{Deserialize, Serialize};

/// Default control-socket path the compositor listens on and the broker dials.
pub const DEFAULT_SOCKET_PATH: &str = "/run/exo-compositor.sock";

/// Env var overriding [`DEFAULT_SOCKET_PATH`] (both sides read it).
pub const SOCKET_ENV: &str = "EXO_COMPOSITOR_SOCK";

/// A control request from the broker to the compositor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// `gui.display` — allocate a surface for `capsule`; reply `value` = surface id.
    CreateSurface { capsule: String },
    /// `gui.clipboard.read` — read the clipboard; reply `value` = text.
    ClipboardRead { capsule: String },
    /// `gui.clipboard.write` — set the clipboard to `text`; reply `value` = "".
    ClipboardWrite { capsule: String, text: String },
    /// `gui.screencopy` — capture `capsule`'s surface; reply `value` = capture handle.
    ScreenCopy { capsule: String },
    /// `gui.input_inject` — inject `text` as synthetic input; reply `value` = "".
    InputInject { capsule: String, text: String },
}

/// The compositor's reply. `ok=true` carries `value`; `ok=false` carries `error`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

impl Response {
    pub fn ok(value: impl Into<String>) -> Self {
        Response { ok: true, value: value.into(), error: String::new() }
    }
    pub fn err(error: impl Into<String>) -> Self {
        Response { ok: false, value: String::new(), error: error.into() }
    }
}

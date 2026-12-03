//! [`PipeWireAvBroker`] — a real [`AvBroker`] that brokers `audio.play` and
//! `audio.capture` through a live PipeWire server (EXO-192 rung 5B).
//!
//! Unlike [`super::MockAvBroker`], both are genuine PipeWire clients opened
//! via the [`pipewire`] crate (the official `libpipewire` bindings):
//! `audio_play` opens a playback stream, synthesizes a short sine tone keyed
//! off the requested `text`, and feeds it to the stream's `process` callback
//! exactly as [`pipewire`]'s own `tone.rs` example does; `audio_capture`
//! opens a record stream the same way [`pipewire`]'s own `audio-capture.rs`
//! example does. Both block until their fixed short duration elapses before
//! returning — mirroring the synchronous request/round-trip shape of
//! [`super::super::gui::socket_broker::SocketGuiBroker`].
//!
//! `hw.camera` and `gui.printer` are out of scope for this ticket (they
//! belong to EXO-192-5C/5A) — this broker answers them with a runtime "not
//! implemented" error rather than silently succeeding or panicking.

use std::f64::consts::PI;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use pipewire as pw;
use pw::{properties::properties, spa};
use spa::pod::Pod;

use super::AvBroker;

const RATE: u32 = 44100;
const CHANNELS: u32 = 2;
const CHAN_SIZE: usize = std::mem::size_of::<i16>();
const PI_2: f64 = PI * 2.0;
const VOLUME: f64 = 0.7;

/// Every `audio.play` tone plays for a fixed, short duration — long enough
/// to be audible, short enough that a broker call returns promptly.
const TONE_DURATION: Duration = Duration::from_millis(350);

/// Every `audio.capture` open records for a fixed, short duration — long
/// enough to receive real frames and prove the stream is live, short enough
/// to respect the sensitivity of an always-on microphone capability (see
/// `docs/GUI-CAPSULE-CAPABILITIES.md`'s `audio.capture` sensitivity note).
///
/// 1000ms, not the originally-tried 300ms: PipeWire suspends an idle ALSA
/// source (power saving) and only resumes it once a client actually
/// connects — confirmed live on this box via `pactl list sources short`
/// showing the real input (`alsa_input.pci-0000_00_1f.3.analog-stereo`) in
/// `SUSPENDED` state at rest. The ALSA device-open + resume latency ate the
/// entire 300ms window with zero frames delivered before the timer fired
/// (reproduced: `pipewire_audio_capture_receives_real_frames_from_the_live_server`
/// failed with 0 bytes captured). 1000ms leaves real margin after resume.
const CAPTURE_DURATION: Duration = Duration::from_millis(1000);

/// Monotonic per-process counter so every capture handle
/// [`PipeWireAvBroker::audio_capture`] returns is unique, even across
/// repeated calls from the same capsule.
static NEXT_CAPTURE_ID: AtomicU32 = AtomicU32::new(0);

/// A real [`AvBroker`] backed by a live PipeWire server.
///
/// Each `audio_play` call opens its own mainloop/context/stream scoped to
/// that call rather than holding one open across calls: PipeWire
/// mainloops must be driven (`run()`'d) on the thread that owns them, and a
/// fresh connect/disconnect per short clip is cheap and keeps the broker
/// `Send + Sync` with no shared mutable mainloop state to synchronize.
#[derive(Default)]
pub struct PipeWireAvBroker;

impl PipeWireAvBroker {
    pub fn new() -> Self {
        Self
    }

    /// Map `text` to an audible tone frequency in `[220, 880)` Hz —
    /// deterministic per distinct `text`, so the same request always plays
    /// the same tone (the "tone/clip identified by text" the trait docs
    /// describe).
    fn freq_for(text: &str) -> f64 {
        let hash = text
            .bytes()
            .fold(0u32, |acc, b| acc.wrapping_mul(31).wrapping_add(b as u32));
        220.0 + (hash % 660) as f64
    }
}

impl AvBroker for PipeWireAvBroker {
    fn audio_play(&self, _capsule_id: &str, text: &str) -> Result<(), String> {
        play_tone(Self::freq_for(text), TONE_DURATION)
    }

    fn audio_capture(&self, capsule_id: &str) -> Result<String, String> {
        capture_audio(CAPTURE_DURATION)?;
        let id = NEXT_CAPTURE_ID.fetch_add(1, Ordering::Relaxed);
        Ok(format!("audiocap:{capsule_id}:{id}"))
    }

    fn camera_open(&self, _capsule_id: &str) -> Result<String, String> {
        Err("hw.camera: not brokered by PipeWireAvBroker (EXO-192-5C)".to_string())
    }

    fn printer_submit(&self, _capsule_id: &str, _text: &str) -> Result<String, String> {
        Err("gui.printer: not brokered by PipeWireAvBroker (EXO-192-5A)".to_string())
    }
}

/// Play a sine tone of `freq` Hz through PipeWire for `duration`, blocking
/// until the clip has finished. A direct client of `libpipewire` (via the
/// `pipewire` crate's stream API) — not a mock, not a `pw-play` subprocess.
fn play_tone(freq: f64, duration: Duration) -> Result<(), String> {
    pw::init();

    let mainloop =
        pw::main_loop::MainLoopRc::new(None).map_err(|e| format!("pipewire mainloop: {e}"))?;
    let context = pw::context::ContextRc::new(&mainloop, None)
        .map_err(|e| format!("pipewire context: {e}"))?;
    let core = context
        .connect_rc(None)
        .map_err(|e| format!("pipewire core connect: {e}"))?;

    let stream = pw::stream::StreamBox::new(
        &core,
        "exo-light-audio-play",
        properties! {
            *pw::keys::MEDIA_TYPE => "Audio",
            *pw::keys::MEDIA_ROLE => "Music",
            *pw::keys::MEDIA_CATEGORY => "Playback",
            *pw::keys::AUDIO_CHANNELS => "2",
        },
    )
    .map_err(|e| format!("pipewire stream create: {e}"))?;

    let acc: f64 = 0.0;
    let _listener = stream
        .add_local_listener_with_user_data(acc)
        .process(move |stream, acc| match stream.dequeue_buffer() {
            None => {}
            Some(mut buffer) => {
                let datas = buffer.datas_mut();
                let stride = CHAN_SIZE * CHANNELS as usize;
                let data = &mut datas[0];
                let n_frames = if let Some(slice) = data.data() {
                    let n_frames = slice.len() / stride;
                    for i in 0..n_frames {
                        *acc += PI_2 * freq / RATE as f64;
                        if *acc >= PI_2 {
                            *acc -= PI_2;
                        }
                        let val = (f64::sin(*acc) * VOLUME * 16767.0) as i16;
                        for c in 0..CHANNELS {
                            let start = i * stride + (c as usize * CHAN_SIZE);
                            let end = start + CHAN_SIZE;
                            let chan = &mut slice[start..end];
                            chan.copy_from_slice(&i16::to_le_bytes(val));
                        }
                    }
                    n_frames
                } else {
                    0
                };
                let chunk = data.chunk_mut();
                *chunk.offset_mut() = 0;
                *chunk.stride_mut() = stride as _;
                *chunk.size_mut() = (stride * n_frames) as _;
            }
        })
        .register()
        .map_err(|e| format!("pipewire listener register: {e}"))?;

    let mut audio_info = spa::param::audio::AudioInfoRaw::new();
    audio_info.set_format(spa::param::audio::AudioFormat::S16LE);
    audio_info.set_rate(RATE);
    audio_info.set_channels(CHANNELS);
    let mut position = [0; spa::param::audio::MAX_CHANNELS];
    position[0] = spa::sys::SPA_AUDIO_CHANNEL_FL;
    position[1] = spa::sys::SPA_AUDIO_CHANNEL_FR;
    audio_info.set_position(position);

    let values: Vec<u8> = pw::spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &pw::spa::pod::Value::Object(pw::spa::pod::Object {
            type_: spa::sys::SPA_TYPE_OBJECT_Format,
            id: spa::sys::SPA_PARAM_EnumFormat,
            properties: audio_info.into(),
        }),
    )
    .map_err(|e| format!("pipewire pod serialize: {e:?}"))?
    .0
    .into_inner();

    let mut params = [Pod::from_bytes(&values).ok_or("pipewire: bad format pod")?];

    stream
        .connect(
            spa::utils::Direction::Output,
            None,
            pw::stream::StreamFlags::AUTOCONNECT
                | pw::stream::StreamFlags::MAP_BUFFERS
                | pw::stream::StreamFlags::RT_PROCESS,
            &mut params,
        )
        .map_err(|e| format!("pipewire stream connect: {e}"))?;

    // Quit the mainloop after `duration` — the timer callback runs on the
    // same thread driving `mainloop.run()`, so a plain Rc clone (no
    // cross-thread signaling) is enough to stop it.
    let mainloop_for_timer = mainloop.clone();
    let timer = mainloop.loop_().add_timer(move |_| mainloop_for_timer.quit());
    timer
        .update_timer(Some(duration), None)
        .into_result()
        .map_err(|e| format!("pipewire timer arm: {e}"))?;

    mainloop.run();

    Ok(())
}

/// Open a real PipeWire record stream for `duration`, blocking until the
/// window has elapsed, and return the number of frames actually delivered
/// by the `process` callback. A direct client of `libpipewire` (record
/// variant of [`play_tone`], following the same shape as the [`pipewire`]
/// crate's own `audio-capture.rs` example) — not a mock, not a `pw-record`
/// subprocess.
///
/// Frame *content* is never read, stored, or logged — only the delivered
/// byte count is observed, which is enough to prove the stream is live
/// without persisting anything captured from the microphone (see
/// `docs/GUI-CAPSULE-CAPABILITIES.md`'s `audio.capture` sensitivity note).
fn capture_audio(duration: Duration) -> Result<u64, String> {
    pw::init();

    let mainloop =
        pw::main_loop::MainLoopRc::new(None).map_err(|e| format!("pipewire mainloop: {e}"))?;
    let context = pw::context::ContextRc::new(&mainloop, None)
        .map_err(|e| format!("pipewire context: {e}"))?;
    let core = context
        .connect_rc(None)
        .map_err(|e| format!("pipewire core connect: {e}"))?;

    let stream = pw::stream::StreamBox::new(
        &core,
        "exo-light-audio-capture",
        properties! {
            *pw::keys::MEDIA_TYPE => "Audio",
            *pw::keys::MEDIA_ROLE => "Communication",
            *pw::keys::MEDIA_CATEGORY => "Capture",
        },
    )
    .map_err(|e| format!("pipewire stream create: {e}"))?;

    let bytes_captured = Arc::new(AtomicU64::new(0));
    let bytes_captured_cb = Arc::clone(&bytes_captured);
    let _listener = stream
        .add_local_listener_with_user_data(())
        .process(move |stream, ()| match stream.dequeue_buffer() {
            None => {}
            Some(mut buffer) => {
                let datas = buffer.datas_mut();
                if let Some(data) = datas.first_mut() {
                    bytes_captured_cb.fetch_add(data.chunk().size() as u64, Ordering::Relaxed);
                }
            }
        })
        .register()
        .map_err(|e| format!("pipewire listener register: {e}"))?;

    // Leave rate/channels unset so the stream accepts whatever the graph's
    // native capture format is (the `audio-capture.rs` example's approach),
    // rather than forcing a specific format the default source may not offer.
    let mut audio_info = spa::param::audio::AudioInfoRaw::new();
    audio_info.set_format(spa::param::audio::AudioFormat::F32LE);

    let values: Vec<u8> = pw::spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &pw::spa::pod::Value::Object(pw::spa::pod::Object {
            type_: spa::sys::SPA_TYPE_OBJECT_Format,
            id: spa::sys::SPA_PARAM_EnumFormat,
            properties: audio_info.into(),
        }),
    )
    .map_err(|e| format!("pipewire pod serialize: {e:?}"))?
    .0
    .into_inner();

    let mut params = [Pod::from_bytes(&values).ok_or("pipewire: bad format pod")?];

    stream
        .connect(
            spa::utils::Direction::Input,
            None,
            pw::stream::StreamFlags::AUTOCONNECT
                | pw::stream::StreamFlags::MAP_BUFFERS
                | pw::stream::StreamFlags::RT_PROCESS,
            &mut params,
        )
        .map_err(|e| format!("pipewire stream connect: {e}"))?;

    let mainloop_for_timer = mainloop.clone();
    let timer = mainloop.loop_().add_timer(move |_| mainloop_for_timer.quit());
    timer
        .update_timer(Some(duration), None)
        .into_result()
        .map_err(|e| format!("pipewire timer arm: {e}"))?;

    mainloop.run();

    Ok(bytes_captured.load(Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pure, hermetic: no PipeWire connection involved.
    #[test]
    fn freq_for_is_deterministic_and_in_range() {
        let a = PipeWireAvBroker::freq_for("hello");
        let b = PipeWireAvBroker::freq_for("hello");
        assert_eq!(a, b, "same text must map to the same tone");
        assert!((220.0..880.0).contains(&a));

        let c = PipeWireAvBroker::freq_for("goodbye");
        assert_ne!(a, c, "distinct text should (typically) map to a distinct tone");
    }

    #[test]
    fn unimplemented_caps_return_runtime_errors_not_panics() {
        let broker = PipeWireAvBroker::new();
        assert!(broker.camera_open("cap1").is_err());
        assert!(broker.printer_submit("cap1", "doc").is_err());
    }

    /// Returns the live PipeWire socket path this box would connect to, or
    /// `None` if no server is reachable — shared by every "live server"
    /// test so each documents+skips identically rather than failing.
    fn live_pipewire_socket() -> Option<std::path::PathBuf> {
        let runtime_dir =
            std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/run/user/1000".to_string());
        let socket = std::path::Path::new(&runtime_dir).join("pipewire-0");
        socket.exists().then_some(socket)
    }

    /// Exercises the real client-protocol code path end to end against
    /// whatever PipeWire server is reachable in this environment. If none is
    /// reachable (no `pipewire-0` socket in `XDG_RUNTIME_DIR`), the test
    /// documents that explicitly and skips rather than failing the suite —
    /// per EXO-192-5B's done-condition, this box does have a live daemon, so
    /// in practice this asserts a real, audible round trip.
    #[test]
    fn pipewire_audio_play_reaches_the_live_server() {
        let Some(socket) = live_pipewire_socket() else {
            eprintln!("no PipeWire server reachable — skipping live audio_play test");
            return;
        };
        eprintln!("using live PipeWire server at {}", socket.display());

        let broker = PipeWireAvBroker::new();
        broker
            .audio_play("cap-test", "hermetic-tone")
            .expect("audio_play should reach the live PipeWire server");
    }

    /// Exercises the real record-stream client-protocol code path end to
    /// end and asserts real frames were actually delivered by the live
    /// server's `process` callback — not just that the connect calls
    /// succeeded. Skips (documenting why) if no PipeWire server is
    /// reachable, same as the `audio_play` live test above.
    #[test]
    fn pipewire_audio_capture_receives_real_frames_from_the_live_server() {
        let Some(socket) = live_pipewire_socket() else {
            eprintln!("no PipeWire server reachable — skipping live audio_capture test");
            return;
        };
        eprintln!("using live PipeWire server at {}", socket.display());

        let bytes = capture_audio(CAPTURE_DURATION)
            .expect("capture_audio should reach the live PipeWire server");
        assert!(
            bytes > 0,
            "expected the live server to deliver at least one real frame of capture data"
        );
    }

    /// Hermetic: exercises the public `audio_capture` handle-generation
    /// contract (uniqueness, capsule scoping) without asserting on live
    /// server reachability — `capture_audio` itself either succeeds (frames
    /// delivered or not) or fails clearly, and `audio_capture` only needs a
    /// successful connect to mint a handle.
    #[test]
    fn audio_capture_handles_are_unique_and_capsule_scoped() {
        let Some(_socket) = live_pipewire_socket() else {
            eprintln!("no PipeWire server reachable — skipping audio_capture handle test");
            return;
        };

        let broker = PipeWireAvBroker::new();
        let first = broker
            .audio_capture("cap-a")
            .expect("audio_capture should reach the live PipeWire server");
        let second = broker
            .audio_capture("cap-a")
            .expect("audio_capture should reach the live PipeWire server");
        let other_capsule = broker
            .audio_capture("cap-b")
            .expect("audio_capture should reach the live PipeWire server");

        assert_ne!(first, second, "repeated calls must mint distinct handles");
        assert!(first.contains("cap-a"));
        assert!(other_capsule.contains("cap-b"));
    }
}

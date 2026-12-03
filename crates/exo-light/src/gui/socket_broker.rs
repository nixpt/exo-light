//! [`SocketGuiBroker`] — a real [`GuiBroker`] that brokers to a compositor
//! control server over the [`proto`] Unix-socket protocol (EXO-192 rung 2b).
//!
//! This is the production counterpart to `MockGuiBroker`: every method is a
//! synchronous request/response round-trip to `exo-compositor`. The connection
//! is held open and reused (one `Mutex<BufReader<UnixStream>>`); a broker is
//! shared (`Arc`) across a capsule's cap handlers, and cap calls are already
//! serialized by crush-vm's single-threaded VM, but the mutex keeps it correct
//! if a broker is ever shared across concurrent capsules.
//!
//! Failure of the round-trip (compositor down, malformed reply) surfaces as the
//! handler's `Err(String)` — a *runtime* denial, distinct from the *structural*
//! denial of an ungranted cap (which never reaches a broker at all).
//!
//! [`GuiBroker`]: super::GuiBroker
//! [`proto`]: super::proto

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Mutex;

use super::proto::{Request, Response, DEFAULT_SOCKET_PATH, SOCKET_ENV};
use super::GuiBroker;

pub struct SocketGuiBroker {
    conn: Mutex<BufReader<UnixStream>>,
}

impl SocketGuiBroker {
    /// Connect to the compositor control socket at `path`.
    pub fn connect(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        Ok(Self { conn: Mutex::new(BufReader::new(stream)) })
    }

    /// Connect using [`SOCKET_ENV`] if set, else [`DEFAULT_SOCKET_PATH`].
    /// Returns `None` if the socket is absent/unconnectable — the caller then
    /// runs with no GUI environment (safe default), rather than failing.
    pub fn connect_default() -> Option<Self> {
        let path = std::env::var(SOCKET_ENV).unwrap_or_else(|_| DEFAULT_SOCKET_PATH.to_string());
        match Self::connect(&path) {
            Ok(b) => Some(b),
            Err(e) => {
                tracing::debug!(target: "exo-light-gui", %path, error = %e,
                    "no compositor control socket — GUI caps will be unavailable");
                None
            }
        }
    }

    /// One request → one response round-trip.
    fn call(&self, req: &Request) -> Result<String, String> {
        let mut line = serde_json::to_string(req).map_err(|e| format!("serialize request: {e}"))?;
        line.push('\n');
        let mut guard = self.conn.lock().map_err(|_| "broker connection poisoned".to_string())?;
        guard
            .get_mut()
            .write_all(line.as_bytes())
            .map_err(|e| format!("compositor socket write: {e}"))?;
        let mut resp_line = String::new();
        let n = guard
            .read_line(&mut resp_line)
            .map_err(|e| format!("compositor socket read: {e}"))?;
        if n == 0 {
            return Err("compositor closed the control connection".to_string());
        }
        let resp: Response =
            serde_json::from_str(resp_line.trim_end()).map_err(|e| format!("bad compositor reply: {e}"))?;
        if resp.ok {
            Ok(resp.value)
        } else {
            Err(resp.error)
        }
    }
}

impl GuiBroker for SocketGuiBroker {
    fn create_surface(&self, capsule_id: &str) -> Result<String, String> {
        self.call(&Request::CreateSurface { capsule: capsule_id.to_string() })
    }
    fn clipboard_read(&self, capsule_id: &str) -> Result<String, String> {
        self.call(&Request::ClipboardRead { capsule: capsule_id.to_string() })
    }
    fn clipboard_write(&self, capsule_id: &str, text: &str) -> Result<(), String> {
        self.call(&Request::ClipboardWrite { capsule: capsule_id.to_string(), text: text.to_string() })
            .map(|_| ())
    }
    fn screencopy(&self, capsule_id: &str) -> Result<String, String> {
        self.call(&Request::ScreenCopy { capsule: capsule_id.to_string() })
    }
    fn input_inject(&self, capsule_id: &str, text: &str) -> Result<(), String> {
        self.call(&Request::InputInject { capsule: capsule_id.to_string(), text: text.to_string() })
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    /// Minimal stub of the compositor control server: echoes protocol replies
    /// so the broker's request/response round-trip is exercised for real over a
    /// socket (not a mock). Serves one connection, N requests, then exits.
    fn stub_server(path: std::path::PathBuf, requests: usize) -> std::thread::JoinHandle<Vec<Request>> {
        let listener = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut seen = Vec::new();
            for _ in 0..requests {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                let req: Request = serde_json::from_str(line.trim_end()).unwrap();
                let resp = match &req {
                    Request::CreateSurface { capsule } => Response::ok(format!("surface:{capsule}")),
                    Request::ClipboardRead { .. } => Response::ok("clip-contents"),
                    Request::ClipboardWrite { .. } => Response::ok(""),
                    Request::ScreenCopy { capsule } => Response::ok(format!("capture:{capsule}")),
                    Request::InputInject { .. } => Response::ok(""),
                };
                let mut out = serde_json::to_string(&resp).unwrap();
                out.push('\n');
                writer.write_all(out.as_bytes()).unwrap();
                seen.push(req);
            }
            seen
        })
    }

    #[test]
    fn socket_broker_round_trips_every_op() {
        let path = std::env::temp_dir().join(format!("exo-gui-test-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let server = stub_server(path.clone(), 5);
        // Give the listener a moment to bind before connecting.
        let broker = loop {
            if let Ok(b) = SocketGuiBroker::connect(&path) {
                break b;
            }
            std::thread::yield_now();
        };

        assert_eq!(broker.create_surface("cap1").unwrap(), "surface:cap1");
        assert_eq!(broker.clipboard_read("cap1").unwrap(), "clip-contents");
        assert!(broker.clipboard_write("cap1", "hello").is_ok());
        assert_eq!(broker.screencopy("cap1").unwrap(), "capture:cap1");
        assert!(broker.input_inject("cap1", "typed").is_ok());

        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 5);
        assert_eq!(
            seen[2],
            Request::ClipboardWrite { capsule: "cap1".into(), text: "hello".into() }
        );
        assert_eq!(
            seen[4],
            Request::InputInject { capsule: "cap1".into(), text: "typed".into() }
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn connect_default_absent_socket_is_none() {
        std::env::set_var(SOCKET_ENV, "/nonexistent/exo-compositor.sock");
        assert!(SocketGuiBroker::connect_default().is_none());
        std::env::remove_var(SOCKET_ENV);
    }
}

//! [`CupsAvBroker`] — a real [`AvBroker`] for `gui.printer`, submitting jobs
//! to a host CUPS instance via the `lp` command-line client (EXO-192-5A).
//!
//! This is the production counterpart to `MockAvBroker`, mirroring how
//! [`SocketGuiBroker`](crate::gui::socket_broker::SocketGuiBroker) is the
//! production counterpart to `MockGuiBroker`: `printer_submit` is a real
//! round-trip to a CUPS spooler, not a synthesized value.
//!
//! `lp` is used rather than hand-rolled IPP because CUPS ships `lp` as its
//! own IPP client — invoking it *is* a real IPP-over-the-CUPS-socket
//! request, without pulling in an IPP crate this workspace doesn't otherwise
//! depend on. `text` is piped to `lp` on stdin (so no temp file is needed);
//! CUPS's real job id is parsed out of `lp`'s "request id is …" reply.
//!
//! Only `printer_submit` is real here — `audio_play`/`audio_capture`/
//! `camera_open` are out of this broker's device family (CUPS speaks
//! printers, not PipeWire/V4L2) and return `Err` rather than silently
//! succeeding against a device this broker never talks to.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::AvBroker;

/// Broker that submits `gui.printer` jobs to a host CUPS instance by
/// shelling out to `lp`. The `lp` binary is looked up by name (`PATH`)
/// unless overridden via [`CupsAvBroker::with_lp_command`] — the override
/// exists so tests can point at a fake `lp` script and assert the real
/// invocation/parsing path without a live CUPS instance.
pub struct CupsAvBroker {
    lp_command: PathBuf,
}

impl CupsAvBroker {
    /// Submit jobs via `lp` resolved from `PATH`.
    pub fn new() -> Self {
        Self { lp_command: PathBuf::from("lp") }
    }

    /// Submit jobs via the `lp`-compatible command at `path` instead of the
    /// `PATH`-resolved `lp`. Used by tests to substitute a fake `lp`.
    pub fn with_lp_command(path: impl AsRef<Path>) -> Self {
        Self { lp_command: path.as_ref().to_path_buf() }
    }
}

impl Default for CupsAvBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl AvBroker for CupsAvBroker {
    fn audio_play(&self, _capsule_id: &str, _text: &str) -> Result<(), String> {
        Err("CupsAvBroker: audio.play is not supported (this broker only talks to CUPS)".into())
    }
    fn audio_capture(&self, _capsule_id: &str) -> Result<String, String> {
        Err("CupsAvBroker: audio.capture is not supported (this broker only talks to CUPS)".into())
    }
    fn camera_open(&self, _capsule_id: &str) -> Result<String, String> {
        Err("CupsAvBroker: hw.camera is not supported (this broker only talks to CUPS)".into())
    }

    fn printer_submit(&self, capsule_id: &str, text: &str) -> Result<String, String> {
        let mut child = Command::new(&self.lp_command)
            .arg("-t")
            .arg(format!("exo-capsule-{capsule_id}"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", self.lp_command.display()))?;

        child
            .stdin
            .take()
            .expect("stdin was piped")
            .write_all(text.as_bytes())
            .map_err(|e| format!("write job text to {} stdin: {e}", self.lp_command.display()))?;

        let output = child
            .wait_with_output()
            .map_err(|e| format!("wait for {}: {e}", self.lp_command.display()))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "{} exited with {}: {}",
                self.lp_command.display(),
                output.status,
                stderr.trim()
            ));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_lp_job_id(&stdout).ok_or_else(|| format!("could not parse job id from lp output: {stdout:?}"))
    }
}

/// Parse CUPS's `request id is <job-id> (N file(s))` line out of `lp`'s
/// stdout, returning just `<job-id>`.
fn parse_lp_job_id(stdout: &str) -> Option<String> {
    stdout.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("request id is ")?;
        rest.split_whitespace().next().map(str::to_string)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Write an executable fake `lp` at `path`. It reads all of stdin,
    /// writes it verbatim to `capture_path` (so a test can assert on
    /// exactly what was submitted), then behaves per `exit_code`/`reply`.
    /// Mirrors real `lp`: a success reply ("request id is ...") goes to
    /// stdout (what `parse_lp_job_id` reads); a failure reply goes to
    /// stderr (what `printer_submit`'s error message reads).
    fn write_fake_lp(path: &Path, capture_path: &Path, exit_code: i32, reply: &str) {
        let redirect = if exit_code == 0 { "" } else { " >&2" };
        let script = format!(
            "#!/bin/sh\ncat > {captured:?}\nprintf '%s' {reply:?}{redirect}\nexit {exit_code}\n",
            captured = capture_path.to_str().unwrap(),
            reply = reply,
            redirect = redirect,
            exit_code = exit_code,
        );
        std::fs::write(path, script).unwrap();
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    #[test]
    fn parse_lp_job_id_extracts_from_real_lp_reply_shape() {
        assert_eq!(
            parse_lp_job_id("request id is exo-printer-42 (1 file(s))\n"),
            Some("exo-printer-42".to_string())
        );
        assert_eq!(
            parse_lp_job_id("junk\nrequest id is HP_LaserJet-7\nmore junk"),
            Some("HP_LaserJet-7".to_string())
        );
        assert_eq!(parse_lp_job_id("lp: no default destination\n"), None);
        assert_eq!(parse_lp_job_id(""), None);
    }

    #[test]
    fn printer_submit_parses_job_id_and_forwards_text_over_stdin() {
        let dir = tempfile::tempdir().unwrap();
        let lp_path = dir.path().join("fake-lp");
        let capture_path = dir.path().join("captured-job.txt");
        write_fake_lp(&lp_path, &capture_path, 0, "request id is exo-printer-99 (1 file(s))\n");

        let broker = CupsAvBroker::with_lp_command(&lp_path);
        let job_id = broker.printer_submit("cap-1", "hello from capsule cap-1").unwrap();

        assert_eq!(job_id, "exo-printer-99");
        // Prove the real invocation path — the fake lp actually received the
        // submitted text on stdin, not a synthesized string.
        let captured = std::fs::read_to_string(&capture_path).unwrap();
        assert_eq!(captured, "hello from capsule cap-1");
    }

    #[test]
    fn printer_submit_surfaces_lp_failure_as_runtime_denial() {
        let dir = tempfile::tempdir().unwrap();
        let lp_path = dir.path().join("fake-lp-fail");
        let capture_path = dir.path().join("captured-job-fail.txt");
        write_fake_lp(&lp_path, &capture_path, 1, "lp: Unable to contact server\n");

        let broker = CupsAvBroker::with_lp_command(&lp_path);
        let err = broker.printer_submit("cap-1", "text").unwrap_err();

        assert!(err.contains("Unable to contact server"), "unexpected error: {err}");
    }

    #[test]
    fn printer_submit_errors_when_lp_binary_is_missing() {
        let broker = CupsAvBroker::with_lp_command("/nonexistent/lp-binary-does-not-exist");
        let err = broker.printer_submit("cap-1", "text").unwrap_err();
        assert!(err.contains("spawn"), "unexpected error: {err}");
    }

    #[test]
    fn other_av_methods_are_out_of_scope_for_this_broker() {
        let broker = CupsAvBroker::new();
        assert!(broker.audio_play("cap-1", "x").is_err());
        assert!(broker.audio_capture("cap-1").is_err());
        assert!(broker.camera_open("cap-1").is_err());
    }
}

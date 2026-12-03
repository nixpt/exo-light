use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapsuleSpec {
    pub id: String,
    pub binary: PathBuf,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub mission_id: Option<String>,
    pub capsule_did: Option<String>,
    /// Capabilities GRANTED to this capsule by the host, as capsule-contract
    /// cap names (the same name-scoped strings crush-vm manifests use, e.g.
    /// `io.file.read:/data/in`, `io.file.write:/data/out`, `test.echo`).
    /// Parsed and validated by the `okd-capsule-contract` crate at the
    /// runtime boundary; each backend derives its enforcement from the set
    /// (wasmtime → WASI preopens, crush-vm → host-cap handlers). Empty =
    /// no grants beyond the runtime's environment baseline (the pre-contract
    /// behavior).
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum CapsuleStatus {
    Running { pid: u32 },
    Stopped { exit_code: Option<i32> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapsuleInfo {
    pub id: String,
    pub status: CapsuleStatus,
    pub mission_id: Option<String>,
    pub capsule_did: Option<String>,
}

// The seam: Phase 1 = LocalRuntime, Phase 2 = ExosphereRuntime.
// Both implement this trait; swap at DaemonState construction in okd.
pub trait CapsuleRuntime: Send + Sync {
    fn spawn(&self, spec: CapsuleSpec) -> Result<CapsuleInfo>;
    fn stop(&self, capsule_id: &str) -> Result<()>;
    fn status(&self, capsule_id: &str) -> Result<Option<CapsuleInfo>>;
    fn list(&self) -> Result<Vec<CapsuleInfo>>;
}

#[cfg(test)]
mod tests {
    use super::CapsuleSpec;

    #[test]
    fn parses_complete_capsule_spec() {
        let spec: CapsuleSpec = serde_json::from_str(
            r#"{
                "id": "worker",
                "binary": "/usr/bin/worker",
                "args": ["--once"],
                "env": {"MODE": "test"},
                "mission_id": "mission-1",
                "capsule_did": "did:exo:worker",
                "capabilities": ["io.file.read:/data/in", "test.echo"]
            }"#,
        )
        .expect("complete capsule spec should deserialize");

        assert_eq!(spec.id, "worker");
        assert_eq!(spec.binary.to_string_lossy(), "/usr/bin/worker");
        assert_eq!(spec.args, ["--once"]);
        assert_eq!(spec.env.get("MODE").map(String::as_str), Some("test"));
        assert_eq!(spec.mission_id.as_deref(), Some("mission-1"));
        assert_eq!(spec.capsule_did.as_deref(), Some("did:exo:worker"));
        assert_eq!(spec.capabilities, ["io.file.read:/data/in", "test.echo"]);
    }

    #[test]
    fn omitted_optional_fields_use_empty_defaults() {
        let spec: CapsuleSpec = serde_json::from_str(
            r#"{
                "id": "minimal",
                "binary": "/bin/true",
                "args": [],
                "env": {}
            }"#,
        )
        .expect("minimal capsule spec should deserialize");

        assert_eq!(spec.mission_id, None);
        assert_eq!(spec.capsule_did, None);
        assert!(spec.capabilities.is_empty());
    }

    #[test]
    fn rejects_missing_required_or_malformed_fields() {
        let missing_binary =
            serde_json::from_str::<CapsuleSpec>(r#"{"id":"broken","args":[],"env":{}}"#);
        let malformed_args = serde_json::from_str::<CapsuleSpec>(
            r#"{"id":"broken","binary":"/bin/true","args":"--once","env":{}}"#,
        );

        assert!(missing_binary.is_err());
        assert!(malformed_args.is_err());
    }
}

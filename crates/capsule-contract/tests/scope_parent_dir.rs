//! A scope with a `..` component is refused: containment (`allows_fs`) is
//! decided on path components, while backends resolve the scope through the
//! kernel, so `/data/in/../../etc` would look inside `/data/in` and mean `/etc`.
use capsule_contract::{Capability, CapabilitySet, ContractError};

#[test]
fn parent_dir_scope_is_refused() {
    for s in [
        "io.file.read:/data/in/../../etc",
        "io.file.write:/data/../etc",
    ] {
        assert!(
            matches!(
                CapabilitySet::from_crush_permissions([s]),
                Err(ContractError::ParentDirScope(_))
            ),
            "{s}"
        );
    }
    assert!(matches!(
        Capability::fs_read("/a/../b"),
        Err(ContractError::ParentDirScope(_))
    ));
    assert!(Capability::fs_read("/data/in").is_ok());
}

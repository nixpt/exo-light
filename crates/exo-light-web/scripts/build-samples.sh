#!/usr/bin/env bash
# Rebuild (or, with --check, verify) samples/*/capsule.cvm1 from source.casm.
# See examples/build_samples.rs.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec cargo run --quiet --manifest-path "${here}/Cargo.toml" --example build_samples -- "$@"

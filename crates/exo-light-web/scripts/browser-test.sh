#!/usr/bin/env bash
# Build exo-light-web for wasm32, generate the JS glue, stage a site with the
# harness and the samples, and run the scenarios in headless Chromium.
#
#   WASM_BINDGEN=/path/to/wasm-bindgen scripts/browser-test.sh [site-dir]
#
# Needs: the wasm32-unknown-unknown target, a wasm-bindgen CLI whose version
# matches the crate's pinned `wasm-bindgen` dependency, and python3 with
# playwright + its Chromium.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
wb="${WASM_BINDGEN:-wasm-bindgen}"
want="$(sed -n 's/^wasm-bindgen = "=\(.*\)"$/\1/p' "${here}/Cargo.toml")"
have="$("${wb}" --version | awk '{print $2}')"
if [[ "${have}" != "${want}" ]]; then
  echo "wasm-bindgen CLI is ${have}, crate pins ${want}: install the matching CLI" >&2
  exit 1
fi
cargo build --release --target wasm32-unknown-unknown --manifest-path "${here}/Cargo.toml"
target="$(cargo metadata --format-version 1 --no-deps --manifest-path "${here}/Cargo.toml" | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
site="${1:-${target}/exo-light-web-site}"
rm -rf "${site}" && mkdir -p "${site}"
"${wb}" --target web --out-dir "${site}/pkg" "${target}/wasm32-unknown-unknown/release/exo_light_web.wasm"
cp "${here}/www/index.html" "${site}/"
cp -r "${here}/samples" "${site}/"
python3 "${here}/scripts/browser_test.py" "${site}"

# exo-light

Format-dispatching capsule runtime — the universal dispatcher of the LiteVM
stack. One facade, three backends, selected by capsule format:

| entry format | backend | isolation |
|---|---|---|
| `.cvm1` / `.cvm` | crush-vm, **in-process** | object-capability gate (3 layers) + step quotas |
| `.wasm` | wasmtime, in-process | fuel-metered WASI sandbox, preopen-scoped FS |
| anything else | subprocess | OS process under [zandbox](https://crates.io/crates/zandbox) (Linux): `io.file.*` grants become landlock rules, cleared environment, user+net namespace (no network), optional cgroup v2 limits via `SandboxPolicy`. Non-strict by default: a primitive the host lacks is skipped and listed in `SandboxReport::skipped` (`ExoLightRuntime::sandbox_report`); `SandboxPolicy::strict()` refuses instead. Named capabilities are refused at spawn. Other OSes: no sandbox, grants refused |

## Crates

- **`capsule-contract`** — the shared capability model (zero deps, by design).
  `Capability` / `CapabilitySet` / the `Enforcer` seam. Both backends derive
  their enforcement from ONE granted set: FS grants become WASI preopens on
  the wasm path and scoped `FileCap` host handlers on the crush-vm path.
  Proven rules: FS caps are name-scoped (`io.file.read:<dir>`), and
  `FsWrite` implies read (the least-upper-bound both enforcers share).
- **`exo-light-web`** (`crates/exo-light-web`, excluded from the workspace;
  its own resolution root) — runs `.cvm1` capsules **in the browser** with
  real grants over an in-memory filesystem: `run_capsule({ spec, blob,
  grants, files })`. A thin wasm-bindgen layer over exo-light's own crush-vm
  path, no permission logic of its own. Three samples, a headless-Chromium
  test. See its `README.md`.
- **`exo-light`** — the dispatcher (`ExoLightRuntime`) + its own capsule API
  (`capsule::{CapsuleSpec, CapsuleInfo, CapsuleStatus, CapsuleRuntime}`).
- *(Ephemeral native/script capsule provisioning — `node@^20`, `python@3.11`,
  … — is NOT in this repo. That surface is **[buckets](https://github.com/nixpt/buckets)**,
  a standalone CLI. exo-light briefly carried an `exo-hydra` port of the same
  pkgx-derived idea; it was dropped before release because it had no consumers
  and duplicated buckets. See `LICENSING.md`.)*

## Building

A fresh clone builds on its own: `crush-vm` comes from crates.io
(`version = "0.6"`, `default-features = false`), so no sibling checkout is
needed (`EXOLIGHT-2`, closed).

```sh
git clone https://github.com/nixpt/exo-light.git
cd exo-light && cargo check --workspace
```

The default feature set is `wasm` + `crush-vm` + `av`. The `av` feature links
libpipewire through bindgen, so it also needs libpipewire dev headers,
`pkg-config`, and libclang; build without `av` if you don't need audio.

Every feature combination builds, and CI checks them (`EXOLIGHT-1`):

```sh
cargo check -p exo-light --no-default-features                      # subprocess arm only
cargo check -p exo-light --no-default-features --features crush-vm  # .cvm1 only
cargo check -p exo-light --no-default-features --features wasm      # .wasm only
cargo check --target wasm32-unknown-unknown -p exo-light \
    --no-default-features --features crush-vm                       # browser shape
```

A backend that is compiled out refuses its format at spawn ("this build has
no CVM1 backend …"); it never falls through to the subprocess arm. On wasm32
the subprocess arm and the Unix-socket GUI broker are compiled out, and
subprocess capsules are refused the same way.

## Project docs

| file | what's in it |
|---|---|
| `STATE.md` | what is shipped vs. designed-but-not-built, and **what is currently red** |
| `CONTRIBUTING.md` | the enforced rules, the build gotcha above, PR expectations |
| `CHANGELOG.md` | versions, and why the baseline is 0.2.0 |
| `LICENSING.md` | `MIT OR Apache-2.0` for every crate, and the licence history |
| `.jagent/planning/` | roadmap, task board, `EXOLIGHT-N` tickets |
| `.dejavue/` | architectural memory — run `dejavue context` for the boot packet |

## Consumers

Extracted from openko (LiteVM v0.1 Track B → convergence, EXO-193) so that
every project consumes the SAME crate via peer path-deps:

- **exosphere** `exo-daemon` — system-service capsules with `.cvm1`/`.wasm`
  entries dispatch through exo-light (`system_service_supervisor.rs`).
- **openko** `runtime/exo-light` (`okd-exo-light`) — thin adapter keeping
  okd's `CapsuleRuntime` trait surface + `FabricExecutor`.

Dependency: `crush-vm` 0.6.x from crates.io. An embedder that has its own
crush-vm by path must unify the two (see Embedding).

## Embedding

To hand your own host capabilities to CVM1 capsules, build a `HostCaps` and
pass it to `ExoLightRuntime::with_cvm_host_caps` (or call
`register_cvm_host_cap` / `register_cvm_host_cap_shared`). Each run's registry
holds your handler `Arc`s themselves, not wrappers. A capsule reaches a
baseline cap only if its own embedded manifest declares it.

**Your `HostCap` must come from the same crush-vm crate exo-light resolved.**
Cargo treats crush-vm from crates.io and crush-vm from a path (or git) as two
different crates, even at the same version, so a `HostCap` from one is not a
`HostCap` of the other (`error[E0308]: mismatched types ... multiple different
versions of crate crush_vm`). If you use crates.io's crush-vm, depend on a
version exo-light's `"0.6"` requirement accepts. If you use crush-vm by path
(like surfer-browser, which builds against a crush-ast checkout), redirect
exo-light's registry dependency to the same path in your workspace root:

```toml
[dependencies]
# exo-light is not on crates.io: a git dep (or a path to your checkout).
exo-light = { git = "https://github.com/nixpt/exo-light", default-features = false, features = ["crush-vm"] }
crush-vm  = { path = "../crush-ast/crates/crush-vm", default-features = false }

[patch.crates-io]
crush-vm = { path = "../crush-ast/crates/crush-vm" }
```

The patched crate's version must still satisfy exo-light's requirement
(0.6.x). `cargo tree -i crush-vm` should then show one crush-vm, with both
exo-light and your crate under it. Checked for EXOLIGHT-16 with a scratch
crate: a path-crate `HostCap` registered through `with_cvm_host_caps` ran in
both `spawn_captured` and `run_cvm1_blob`; without the `[patch]` the same
crate fails to compile with E0308.

## Golden capsule

`crates/exo-light/examples/` holds the LiteVM v0.1 golden-path reference
capsule: `golden.casm` (source), `build_golden` (assembles + embeds the
declared cap set), `run_golden` (Level-1 standalone acceptance: granted run
writes `/tmp/litevm-golden.txt`; same bytes with the grant withheld are
refused by the crush-vm native gate).

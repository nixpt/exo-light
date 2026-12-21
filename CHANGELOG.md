# Changelog

All notable changes to exo-light are recorded here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/) — dates in UTC, versions match
the `v*` git tags `bump-version` maintains. Entries below `[Unreleased]` are
appended mechanically by `scripts/bump-version.sh` on every push to `master`;
don't hand-edit past entries.

## [Unreleased]

## [0.4.2] - 2026-12-21

- test(sandbox): zero-grant subprocess capsule cannot connect() to a host pathname unix socket



## [0.4.1] - 2026-12-02

- Merge pull request #16 from nixpt/agent/neo/SECFIX-1-exolight
- fix: harden the subprocess capsule sandbox and grant handling (SECFIX-1)



## [0.4.0] - 2026-12-02

- Merge pull request #15 from nixpt/agent/neo/RUNTIME-1
- build(exo-light): zandbox 0.1.0 -> 0.1.1, drop the userns probe workaround
- fix(exo-light): read-only /etc and a null stdin for subprocess capsules (#15 review)
- feat(exo-light): zandbox enforcer for subprocess capsules (RUNTIME-1, #14)
- build: crush-vm 0.6 -> 0.7 (exo-light and exo-light-web) (#11)



## [0.3.0] - 2026-10-16

- feat(crush-vm): crush-vm 0.6 + register_shared for embedder host caps (EXOLIGHT-16) (#10)
- planning: EXOLIGHT-16..19 — native browser host (surfer-browser) (#9)



## [0.2.3] - 2026-10-16

- fix(security): FileCap can't follow a symlink out of its grant; subprocess capsules clear env and refuse grants (#8)
- EXOLIGHT-9: exo-light-web — run capsules in the browser with real grants (#7)
- EXOLIGHT-1: make every feature combination build (incl. wasm32 crush-vm-only) (#5)
- chore(license): relicense exo-light to MIT OR Apache-2.0 (EXOLIGHT-8) (#4)
- ci: scope the release gate to subject lines, not whole commit bodies
- ci: release only on feat/fix/breaking, not every push



- fix(security): a CVM1 capsule's `io.file.write:<dir>` / `io.file.read:<dir>`
  can no longer reach outside `<dir>` through a symlink (`EXOLIGHT-10`). A
  dangling link — which a wasm capsule holding the same write grant can create
  — used to pass the scope check and be followed by the write. `FileCap` now
  opens the target beneath the scope with `cap-std`, the library wasmtime-wasi's
  preopens use.
- fix(security): subprocess capsules run with a cleared environment (only
  `spec.env` and `EXO_*`), as documented, and a subprocess capsule given any
  capability grant is refused instead of running unconfined (`EXOLIGHT-11`).
  **Callers that relied on inherited variables must pass them in `spec.env`.**
- chore(license): relicense `exo-light` from OCPL-1.1 to `MIT OR Apache-2.0`
  (`EXOLIGHT-8`, captain decision s474). The whole repo is now dual-licensed;
  the OCPL `LICENSE` file is removed and every earlier version is re-granted
  under `MIT OR Apache-2.0`. See `LICENSING.md` § License History.

## [0.2.2] - 2026-08-25

- docs: reconcile all docs to the shipped v0.2.0 state



## [0.2.1] - 2026-08-25

- chore(security): harden .gitignore before going public
- merge: PR #3 — capsule spec deserialization coverage (MREAL-1, opencode)
- chore: record MREAL-1 handoff
- test(exo-light): cover capsule spec deserialization



## [0.2.0] - 2026-08-25

**The first version this repo has ever set deliberately, and its first tag.**

### Why 0.2.0

`bump-version` refuses to invent a starting version — a repo picks one by hand
once, then the tool owns it. Two facts decided this one:

1. There were **zero git tags** and no publication. Nothing has ever pinned an
   exo-light version, so no number is owed to a consumer.
2. All three crates said `0.1.0`. That was honest for the extraction commit
   (`8bf7d7a`) and has been false ever since — `spawn_captured`, the entire
   EXO-192 `gui`/`audio`/`hw` capability arc with four real device backends,
   the `exo-hydra` port, and EXO-209's feature split all landed on top of it.

Re-tagging today's state `0.1.0` would assert nothing changed since the
extraction. Back-filling ~`0.6.0` by replaying the bump doctrine across the 22
commits would mint five version numbers that were never releases and that no
tag will ever back. `0.2.0` says what is true: one release, containing
everything since the extraction.

Licensing is settled as of this release: `capsule-contract` and the (now
removed) provisioning crate are `MIT OR Apache-2.0`; **`exo-light` itself is
OCPL-1.1**, captain-ratified. The reasoning is in `LICENSING.md` — the
integration surface a developer builds against is `capsule-contract`, which is
permissive, so adoptability never required weakening the enforcement layer's
licence.

Mechanically, the root `Cargo.toml` gained a `[workspace.package]` table —
which it did not have at all before, so `bump-version` had no version surface
to read — and all three crates now inherit via `version.workspace = true`.

### Added

- `.dejavue/` — repo-local architectural memory. 7 invariants, 4 decisions,
  3 patterns, 3 rules, 5 open findings, and a codebase map, seeded from what
  the code and `LICENSING.md` already stated rather than from templates.
- `.jagent/planning/` — execution board with `EXOLIGHT-1`..`EXOLIGHT-7`, each
  filed from a command actually run and its real output.
- `.github/workflows/ci.yml` — two jobs. `contract` builds and tests
  `capsule-contract` detached from the workspace, with no sibling repo,
  proving the zero-dependency claim. `workspace` checks out `nixpt/crush-ast`
  (public) at the sibling path the manifest expects, then runs
  `cargo check`/`cargo test --workspace`.
- `.github/workflows/release.yml` + `scripts/bump-version.sh` — automatic
  version bump and `vX.Y.Z` tag on every push to `master`, classified from
  conventional-commit prefixes.
- `.gitattributes` — union-merge drivers for dejavue's append-only files.
- `CONTRIBUTING.md`, `STATE.md`, `AGENTS.md`, `CLAUDE.md`, this file.

### Removed

- `crates/exo-hydra` — the unwired pkgx-derived provisioning port, deleted
  before release (`a6b95c1`, closing `EXOLIGHT-6`). It had no consumers in
  this workspace and duplicated the already-public `buckets`, which is the
  supported surface. It also carried the workspace's entire heavy dependency
  surface — bundled SQLite, `reqwest`, `tokio`, `serde_yaml`,
  `async-compression`, `tokio-tar` — all compiled on every check and every CI
  run for code nothing called. The workspace is two crates now:
  `capsule-contract` (zero dependencies) and `exo-light`.

### Security

- **`wasmtime` / `wasmtime-wasi` 41 → 48** (`EXOLIGHT-7`). A seven-major
  migration through the enforcement layer. Advisories go **19 → 0**
  (`khukuri audit`): all 23 findings cleared, 19 of them High. Broader than
  the wasmtime family alone — the bump also carried `crossbeam-epoch`, `h2`,
  `tokio-tar`, `im-rc`, `sized-chunks` and `bitmaps` to patched versions.
- **A permanent negative-control test on the FS boundary**:
  `test_wasm_truncate_through_readonly_grant_is_denied`. A WAT probe capsule
  calls `path_open` three ways — read grant with no flags must *succeed*, read
  grant with `TRUNCATE` must be *denied* with bytes intact, write grant with
  `TRUNCATE` must *succeed* and empty the file. Before this, the wasm path had
  no FS test that instantiated a module at all.
  It deliberately does **not** distinguish 41 from 48 (both refuse it) and says
  so in its doc comment, so it is never mistaken for version-delta evidence.
  It guards the *property*, which no version number protects: a future bump or
  a new `Enforcer` impl could quietly reintroduce truncate-through-read-grant.
- `test_wasi_enforcer_merges_read_and_write_on_same_dir` — a directory granted
  both read and write must collapse to ONE `ReadWrite` preopen in either grant
  order, with no narrower preopen shadowing it.

**On `RUSTSEC-2026-0149` / `CVE-2026-47261`, honestly:** this was the headline
reason for the bump and **exo-light was never exploitable through it.** Measured
against a standalone `wasmtime-wasi = "=41.0.4"` probe, the flaw needs
`DirPerms::MUTATE` *granted* with `FilePerms::WRITE` *withheld*. `WasiFsEnforcer`
only ever emitted coupled pairs — `(READ, READ)` or `(READ|MUTATE, READ|WRITE)`
— so the capsule contract's own coupling closed the hole incidentally. Wasmtime
48 makes that structural by removing the ability to express the mismatched pair.
`cargo audit` flagged it because the advisory enumerates patched ranges
`24.0.9+`/`36.0.10+`/`44.0.2+`/`45.0.0+` and the non-LTS 41 line is simply not
listed. **The other 15 advisories are genuine**, 13 with floors at 42/43/44 that
the 41 line never received.

### Fixed

- **A bare clone now builds.** `crush-vm 0.3.6` was published to crates.io and
  the manifest takes the registry version instead of the
  `../../../crush-ast` peer path-dep (`EXOLIGHT-2`). Verified by cloning to a
  fresh path with no sibling `crush-ast` reachable. CI dropped its sibling
  checkout accordingly.
  Pinned `0.3.6`, **not** `"0.3"`: the published 0.3.0 has no `[features]`
  table, so `crush-vm?/native-plugins` fails to resolve and
  `default-features = false` degrades to a no-op that pulls ONNX Runtime into
  a capsule sandbox.

### Known-red at release (tracked, not hidden)

- `cargo test --workspace` does **not** pass: 53 of 55 green, two CVM1 tests
  assert VM output without `io.print`'s trailing newline (`EXOLIGHT-4`). This
  ships red **by decision, not oversight** — the failure is a true report of
  real peer drift, and a red badge naming a documented failure beats a green
  badge over a suite that does not pass. Not `#[ignore]`d, not
  `continue-on-error`.
- `cargo check -p exo-light --no-default-features` fails with 53 errors —
  EXO-209 added the `crush-vm` feature but never made the source optional
  (`EXOLIGHT-1`).
- `Cargo.lock` is gitignored (conventional for a library), so an audit reflects
  whatever a given checkout resolved. This same commit measured 17, then 1,
  then 0 advisories at three lock states. **Resolve fresh before quoting a
  security number for this repo.**

---

## Pre-release history (untagged)

Everything below shipped before this repo had a version policy. **No tag
exists or will be created for any of it** — these are the arcs `0.2.0`
contains, dated so they are not lost.

### 2026-08 — licensing and feature split

- `23b332d` — OCPL-1.1 + MIT/Apache texts and the two-tier licence map:
  `capsule-contract`/`exo-hydra` on `MIT OR Apache-2.0` (Contract tier, the
  surface third parties integrate against), `exo-light` on OCPL-1.1 via
  `license-file` (Runtime tier, where the enforcement invariants are
  mechanically real).
- `9c5818a` — gate the `av`/PipeWire module behind its own feature (#2).
- `9417031` — EXO-209: `[features]` for the `wasm` / `crush-vm` / `av` stacks
  (#1). The `crush-vm` half was never finished — see `EXOLIGHT-1`.

### 2026-07 — real device backends (EXO-192 rung 5)

- `509227a` — real PipeWire `audio.capture` backend for `AvBroker`
  (EXO-192-5B-CAPTURE).
- `2124a25` — real V4L2 camera backend for `hw.camera` (EXO-192-5C).
  Hand-rolled on `libc::ioctl` rather than a bindgen V4L2 crate, with a hard
  `/dev/videoN` allow-list.
- `b4372ba` — real PipeWire `AvBroker` for `audio.play` (EXO-192-5B).
- `dde0dc4` — CUPS printer backend for `gui.printer` (EXO-192-5A), via CUPS's
  own `lp` client rather than a hand-rolled IPP dependency.

### 2026-07 — provisioning port

- `6e6e6be` — port the `exo-hydra` provisioning crate from exosphere.
- `5eb9ba2`, `b882078` — document it, and note `buckets` as the adopted
  alternative. Still unwired; see `EXOLIGHT-6`.

### 2026-07 — the capability arc (EXO-192 rungs 1–5)

- `2356f74` — rung 5 mechanism: the audio/camera/printer broker seam with
  per-client filtering.
- `40ed57e` — rung 4(c): isolation-downgrade audit at grant time.
- `9d2d7ca` — rung 2b: `SocketGuiBroker` + the GUI control protocol.
- `f3161dd` — rung 2: GUI host-cap handlers, registered per-client off the
  granted set so denial is structural rather than conditional.
- `9171445` — rung 1: lock the `gui`/`audio`/`hw` capability family into
  `capsule-contract` as named caps, before any handler existed.

### 2026-07 — extraction

- `4ffad76` — `spawn_captured`: spawn plus captured output for the in-process
  backends.
- `8bf7d7a` — extract the capsule dispatcher from openko as a first-class peer
  (LiteVM v0.1). The EXO-193 convergence: exosphere and openko consume ONE
  crate instead of two dispatchers drifting toward the same shape.

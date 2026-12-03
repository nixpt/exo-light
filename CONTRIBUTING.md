# Contributing to exo-light

exo-light is a capability-enforcement runtime with two in-fleet consumers
(exosphere's `exo-daemon`, openko's `okd-exo-light`). The bar for a change is
therefore a little unusual: a contribution should either make the existing
enforcement *more correct*, or extend the capability model in a way that every
backend can honour identically. A feature only one backend can implement is
not a feature this project can take — see "What NOT to contribute".

This file has two audiences, humans and AI coding agents. Both are welcome;
where the expectations differ it is called out.

## Before you start — read this first, it will save you an hour

**A fresh clone builds on its own.** `crush-vm` comes from crates.io as
`version = "0.6"` with `default-features = false` (no ONNX Runtime; crush-vm
dropped `ort` entirely in 0.5). It is a caret requirement on purpose: an
embedder that `[patch]`es crush-vm to its own path copy needs any 0.6.x to
satisfy it (README, "Embedding"). No sibling checkout is needed (`EXOLIGHT-2`).

**Every feature combination must keep building** (`EXOLIGHT-1`; CI's
`features` job runs the matrix):

```sh
cargo check -p exo-light --no-default-features
cargo check -p exo-light --no-default-features --features crush-vm
cargo check -p exo-light --no-default-features --features wasm
cargo check --target wasm32-unknown-unknown -p exo-light --no-default-features --features crush-vm
cargo test  -p exo-light --no-default-features   # the compiled-out refusals
```

Gate wasmtime/WASI code behind `feature = "wasm"`, crush-vm code behind
`feature = "crush-vm"`, Unix-only code behind `cfg(unix)`, and host-process
spawning behind `cfg(not(target_arch = "wasm32"))`. A backend that is compiled
out must refuse its format at spawn with an error naming the feature.

The `av` feature (on by default) links libpipewire via bindgen, so you also
need `libpipewire` dev headers, `pkg-config` and `libclang`. If you don't have
them and don't need audio, build without `av`.

Then:

1. Read `README.md` for the shape — two crates, one contract, three
   dispatch targets.
2. Read `STATE.md` for what is shipped vs. designed-but-not-built, **including
   what is currently red**. The test suite does not pass today
   (`EXOLIGHT-4`); that is known and tracked, not something you broke.
3. Read `.jagent/planning/TASKS.md` and `.jagent/planning/tickets/`. Most
   non-trivial follow-up already has an `EXOLIGHT-N` ticket with a problem
   statement, reproduction, success criteria, and explicit non-goals. Read the
   relevant ticket first — it may already have settled things you would
   otherwise re-litigate.
4. Run `dejavue context` for the boot packet (fallback:
   `python3 .dejavue/dejavue.py context`). It carries the *why* behind
   decisions that a diff cannot show you.

## The rules that actually matter (enforced, not just suggested)

These come from `.dejavue/invariants.md` and `.dejavue/rules.md` — the
project's standing constraints, not restated for effect.

- **`capsule-contract` has zero dependencies.** Not "few" — zero, and CI
  asserts it (the `contract` job fails if the resolved graph has more than one
  package). Its `[dependencies]` table is empty on purpose: it is the
  crate a third party integrates against, and
  zero-friction adoption is its entire value. If your change to it needs
  `serde`/`thiserror`/anything, the code belongs in `exo-light`.
- **Enforcement is derived from one granted set, never re-specified.** Both
  backends read the same `CapabilitySet`: wasm → WASI preopens
  (`WasiFsEnforcer`), cvm1 → per-client host-cap handlers (`CrushCapEnforcer`).
  Never add a policy knob one backend honours and the other silently ignores.
  That exact bug shipped once already — the legacy `fabric-exo_light` backend
  parsed `allow_network`/`allow_fs` and did nothing with them, which is why
  `ExoLightRuntime` now rejects both at spawn.
- **Denial is structural, not conditional.** An ungranted capability must be
  *unreachable*, not checked-and-refused. An ungranted directory gets no WASI
  preopen so the guest cannot name it; an ungranted `gui.*`/`audio.*`/`hw.*`
  name gets no registered handler so crush-vm answers "unknown capability" —
  even when the capsule's own manifest declares it. New cap families register
  handlers per-client off the granted set (`gui::derive_gui_caps`,
  `av::derive_av_caps`); they do not register everything and gate inside.
- **`FsWrite` implies read.** Write is defined as read+write because a
  write-only directory capability is expressible in landlock but not in
  wasmtime-wasi (`open_at` requires `DirPerms::READ` for path lookup). The
  contract only defines capabilities every backend can honour identically.
  Do not "fix" the normalization in `CapabilitySet::grant`.
- **A broker handed a device family it does not speak returns `Err`.** It
  never fakes a plausible success. `CupsAvBroker` implements `printer_submit`
  for real and errors on audio/camera, deliberately.
- **New cap families get their grant names locked into `capsule-contract`
  first**, before any handler exists (the EXO-192 rung-1 step). The literal
  strings are a wire contract shared with whatever is on the other side;
  minting them in the handler module lets the name and the contract drift.

## Workflow

```sh
cargo check --workspace                      # must stay green
cargo test  --workspace                      # 51/53 today — see EXOLIGHT-4
cargo run -p exo-light --example build_golden
cargo run -p exo-light --example run_golden  # the enforcement acceptance pair
```

**The golden capsule is part of the definition of done.** Any change to
`capsule-contract`'s normalization rules or to either `Enforcer` impl re-runs
`run_golden`: the granted run must write `/tmp/litevm-golden.txt`, and the
same bytes with the grant withheld must be refused by crush-vm's native gate.
A contract change that still compiles and still passes `cargo test` can
absolutely still break the gate — that pair is the only thing that catches it.

Versioning is automatic. `scripts/bump-version.sh` +
`.github/workflows/release.yml` bump `[workspace.package] version` and tag
`vX.Y.Z` on every push to `master`, classified from conventional-commit
subjects — `feat:` → minor, `fix:`/`perf:`/`refactor:`/anything else → patch,
`feat!:` or `BREAKING CHANGE` → major. Prefer those prefixes so the
classification is right. **Never hand-edit a version**, in the workspace
table or in a crate.

## Opening a PR

- Branch from `master`, one logical change per PR.
- If your PR closes an `EXOLIGHT-N` ticket, say so and update the ticket's own
  `Status` field plus its `TASKS.md` line **in the same PR**, not as a
  follow-up.
- Update `README.md`/`STATE.md` in the same PR as the code. Stale docs on a
  security-enforcement crate are worse than stale docs elsewhere — someone
  will make a trust decision based on them.
- CI must pass. If you are touching `crates/exo-light/Cargo.toml`, check with
  a maintainer first: the wasmtime pin is under active work (`EXOLIGHT-7`).
- Found a bug while fixing something else? File it as its own ticket
  (`templates/ticket.md`, next ID). Do not fold it silently into the same
  commit — it needs its own verify-before-fix cycle.

## For AI coding agents specifically

- `CLAUDE.md` and `AGENTS.md` are **generated** from `.dejavue/context.md` via
  `dejavue export --target <tool>`. If one of them looks wrong or stale, fix
  `context.md` and regenerate (`dejavue export --target <tool> --replace`) —
  hand-editing the generated block gets silently overwritten next time.
- Run `dejavue context` before non-trivial changes, and record real decisions
  as you make them (`dejavue decision "<title>" --reason "..."`). Mechanical
  edits don't need it; a genuine architectural choice does.
- Capture what you find but don't fix: `dejavue plan "<finding>"`, immediately.
- **Verify, don't assert.** Every claim in a report should be something you
  ran. If you didn't run it, write "not verified" — that is a perfectly
  acceptable thing to say and much better than a confident guess. This
  project's own docs follow that rule: `STATE.md` says which checks have a
  baseline and which have never been run.
- Don't invent scope. If a task implies a much larger change than asked, say
  so and confirm rather than silently expanding the PR.

## What NOT to contribute

- **A network capability.** `allow_network` exists only for ExoFull
  compatibility and setting it is a spawn error. Adding a real one means
  answering what it means *identically* under WASI preview 1 (which has no
  socket API at all), crush-vm, and landlock. Until there's an answer that
  holds for all three, no half-version.
- **Ambient filesystem access.** `allow_fs: true` is rejected at spawn. Scoped
  name-based grants are the only filesystem story.
- **A write-only filesystem capability.** See the `FsWrite`-implies-read rule
  above.
- **cgroups, namespaces, or seccomp.** The subprocess backend is
  `std::process::Command` with a cleared environment; OS-level confinement is
  the caller's job. That split is the whole reason exo-light exists separately
  from ExoFull, and adding it here would make the crate Linux-only.
- **A dependency added for convenience.** `capsule-contract` has zero;
  `exo-light` has six plus its two optional backends. The V4L2 backend is
  hand-rolled on `libc::ioctl` and the CUPS backend shells out to `lp`
  specifically to avoid a second bindgen requirement and an IPP crate. New
  dependencies earn their place the way `pipewire` did — the official
  upstream-maintained bindings, for a capability with no other real
  implementation.

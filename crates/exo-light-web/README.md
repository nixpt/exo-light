# exo-light-web

Run exo-light CVM1 capsules in the browser with real capability grants.

A capsule **requests** capabilities (`io.file.read:/data/in`, …). The host
**grants** a subset: in a playground, the boxes the user ticked. The granted
set alone drives enforcement, against an in-memory filesystem. A call to an
ungranted capability is refused, and so is a granted one used outside its
scope. Whatever the capsule printed before the refusal is kept.

This crate is a thin wasm-bindgen surface over exo-light's own crush-vm path
(`ExoLightRuntime::run_cvm1_blob`). It contains **no permission logic**. The
grants become a `capsule_contract::CapabilitySet`, and exo-light's
`CrushCapEnforcer` derives one `FileCap` handler per grant, the same as
natively. Only the backing store differs: here it is `exo_light::MemFs`
rather than `std::fs`, with the same canonicalize-and-contain scope check. An
ungranted capability has no handler, so crush-vm answers "unknown
capability". An undeclared one is refused by crush-vm's native manifest
gate.

The crate does check the *request* before anything runs:

- every grant must be covered by the spec's requested set. A grant can
  narrow a request (a subdirectory, or read under a requested write), never
  widen it, and a widening grant is an error rather than a silent widen;
- every filesystem scope must be in normal form (no `..`).

## JS API

```js
import init, { run_capsule, inspect_capsule, version } from "./pkg/exo_light_web.js";
await init();

const result = run_capsule({
  spec:   { id: "wordcount", capabilities: ["io.file.read:/data/in"] }, // what it requests
  blob:   new Uint8Array(await (await fetch("capsule.cvm1")).arrayBuffer()),
  grants: ["io.file.read:/data/in"],              // what the user ticked; ⊆ spec.capabilities
  files:  { "/data/in/notes.txt": "..." },         // the in-memory filesystem
  max_steps: 1_000_000,                            // optional, default 10,000,000
});
// → { ok, output, error?, denied: [{ cap, detail }], files: {...after writes...}, steps }

inspect_capsule(blob); // → { name, entry, permissions }  (the blob's own manifest)
version();             // → "0.1.0"
```

- `ok` means the capsule halted normally. `run_capsule` throws only if the
  request object itself is malformed. A refused grant, a refused call, a bad
  blob or a quota hit all come back as a result with `ok: false`.
- `denied` names the capability that was refused, at most one per run,
  because a run stops at its first refusal. `detail` is one of:
  `not granted (no host handler)`;
  `not declared in the capsule's own manifest (crush-vm native gate)`; or
  the handler's own reason, e.g. `path /etc/passwd escapes capability scope /data/in`.
- `files` is the whole filesystem after the run: the inputs plus anything
  written. A granted directory exists even if no file was given under it,
  much like a preopen mount point.
- `output` includes what was printed before a refusal. This is why the
  runner steps crush-vm's `PortableVm` instead of calling `run_with_caps`,
  which drops the output when a run fails.

## Samples

`samples/<name>/` holds `source.casm`, `spec.json` (`{ id, capabilities }`),
`files.json` (the filesystem to demo against) and the compiled
`capsule.cvm1`.

| sample | requests | grant all | withhold / misuse |
|---|---|---|---|
| `wordcount` | `io.file.read:/data/in` | `reading …` then `words: 16` | no grant: `reading …` prints, then the read is refused (`not granted`) |
| `report` | `io.file.read:/data/in`, `io.file.write:/data/out` | writes `/data/out/report.txt` (`bytes: 90`, `lines: 3`) | read only: `read 90 bytes` prints, then the write is refused |
| `passwd` | `io.file.read:/data/in` | reads its notes, then uses the `/data/in` grant on `/etc/passwd` (which exists in its filesystem) and is refused: `escapes capability scope` | granting `io.file.read:/etc` too is an error before anything runs: it was not requested |

Rebuild the blobs after editing a source (`--check` fails if any is stale):

```sh
crates/exo-light-web/scripts/build-samples.sh [--check]
```

The samples are CASM, assembled with crush-vm's own assembler at the
version the runtime links. Crush source has no syntax for a scoped
capability name such as `io.file.read:/data/in`: a dotted call like
`io.file.read(p)` compiles to the unscoped name. The blob's manifest
declares the spec's requested capabilities, plus the crush-vm built-ins
the source calls (`io.print`, `str.len`, `str.concat`), which need declaring
but not granting.

## Building and testing

This crate is excluded from the exo-light workspace. It is its own
resolution root, so its wasm32 build never pulls in exo-light's native
default features.

```sh
cd crates/exo-light-web
cargo test                                               # grant / deny / scope, natively
cargo build --release --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir pkg \
    <target-dir>/wasm32-unknown-unknown/release/exo_light_web.wasm
```

`scripts/browser-test.sh` does the whole loop. It builds, runs
`wasm-bindgen`, stages `www/index.html` with the samples, and runs the
scenarios in headless Chromium through Playwright
(`scripts/browser_test.py`), failing on any unexpected allow or deny. The
`wasm-bindgen` CLI version must equal the crate's exact `wasm-bindgen` pin
(`WASM_BINDGEN=/path/to/cli` to choose one). `www/index.html` is also a
small interactive page: pick a sample, tick grants, run.

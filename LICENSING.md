# exo-light Licensing

**Every crate in this repository is licensed `MIT OR Apache-2.0`**, at your
option. The texts are `LICENSE-MIT` and `LICENSE-APACHE` at the repo root.

| Crate | License |
|---|---|
| `capsule-contract` | `MIT OR Apache-2.0` |
| `exo-light` | `MIT OR Apache-2.0` |

There is one tier. Contributions are accepted under the same terms: unless you
say otherwise, anything you submit for inclusion is dual-licensed as above,
with no additional terms or conditions.

## License History

| Crate | Releases | License |
|---|---|---|
| both | commits before `23b332d` (2026-07-04 → 2026-08-25) | no license file |
| `capsule-contract` | from `23b332d` (2026-08-25) on, every release | `MIT OR Apache-2.0` |
| `exo-light` | `23b332d` through v0.2.2 (2026-08-25 → 2026-10-07) | OpenKO Cooperative Protocol License (OCPL) 1.1 |
| `exo-light` | everything after v0.2.2 (from 2026-10-07) | `MIT OR Apache-2.0` |

On 2026-10-07 (s474) the captain, who is the sole copyright holder (every
commit in this repository is by the captain or by agents the captain
operates, including the openko LiteVM code it was extracted from in
`8bf7d7a`; there are no outside contributions and no vendored third-party
code), moved the runtime crate `exo-light` from OCPL-1.1 to
`MIT OR Apache-2.0` (`EXOLIGHT-8`). The OCPL text was no longer publicly
reachable, so the crate could not be adopted or audited under it. This
retires the two-tier scheme (Runtime = OCPL-1.1, Contract = permissive) that
was applied s441 and ratified for `exo-light` in `EXOLIGHT-5`; the repo-root
OCPL `LICENSE` file was removed in the same change. Grants made under the
earlier license are irrevocable and remain valid for the releases that
carried them.

**Earlier versions are also available under `MIT OR Apache-2.0`.** The
captain additionally makes every earlier release, commit and copy of
`exo-light` and its documentation (including the unlicensed commits before
`23b332d`, the OCPL-era v0.2.0–v0.2.2, and copies vendored into other
repositories) available under the MIT License or
the Apache License 2.0, at the recipient's option. This adds a license and
revokes none: a recipient of an OCPL-era copy may use it under either.

## `exo-hydra` was dropped before release

Captain-decided (s441): **`exo-hydra` is removed from this repo.
[`buckets`](https://github.com/nixpt/buckets) is the supported surface.**

It was one of three near-copies of the same pkgx-derived provisioning idea:

| where | form | status |
|---|---|---|
| `exosphere/crates/exo/hydra` | the original | not wired into `exo-daemon` |
| `exo-light/crates/exo-hydra` | this port | **deleted s441** — never wired in, nothing depended on it |
| `nixpt/buckets` | standalone CLI, further diverged | **public, live for the fleet** |

exo-light is therefore a **two-crate** workspace: `capsule-contract` (the
capability contract) and `exo-light` (the runtime).

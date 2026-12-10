# Work in progress — not ready for prime time

This is a **personal development fork** of
[unslothai/unsloth](https://github.com/unslothai/unsloth), used to build and
test **desktop remote pairing for Unsloth Studio** on the
`desktop-remote-pairing` branch.

Everything here is a work in progress. It is not a release, it is not
supported, it has not been shipped to anyone, and it is nowhere near prime
time. Expect the branch to be rewritten, rebased, or force-pushed at any time.
This fork is not affiliated with or endorsed by Unsloth AI.

## What this branch adds

Desktop Studio can pair with a Studio hub that already runs on another machine
(reached over a user-managed Tailscale or cloudflared tunnel — no bundled mesh
client, no discovery, no network installer):

- hub profiles with profile-scoped sign-in, isolated credentials, and session
  recovery that never falls back silently to a local backend
- a native public-origin mirror so the webview CSP allows exactly the verified
  hub origins (pre-CSP health verification, origin-only entries)
- remote startup that never starts, adopts, repairs, or stops a local backend
- Settings hub management, including an explicit confirmation before using a
  non-loopback plain-HTTP hub
- an account transition on profile switch, so hub-to-hub and local-to-hub
  switches reset account-scoped state even when both hubs use the same
  `unsloth` owner name

Remote mode is **plain model chat only** unless the chat is pinned to a
paired executor node. Execution tools, MCP, RAG, skills, web search,
provider-hosted execution, and computer use are stripped from remote
requests and disabled with a visible notice; a pinned chat gets the
terminal (and, where the node advertises it, computer use) on that node
only, through the authenticated executor channel — see the executor
design doc (`docs/superpowers/specs/2026-11-28-remote-executor-design.md`).

The branch also carries the earlier mesh work: passive external-connection
inventory, hub health endpoints, and verified managed Studio node registration.
New mesh modules are MIT-0; the combined Studio fork stays AGPL-3.0-only.

## What is actually verified

Automated checks on the machine that built this branch:

- 17,808 of 17,819 frontend tests passed, 0 failed, 11 environment-dependent
  skips (branch rebased onto current upstream `main`)
- focused remote-pairing, login, and scope-gate set: 151/151; backend mesh
  tests: 33/33; typecheck and production build pass
- Rust compiles: `cargo check --all-targets` and `--release` pass, and
  `cargo test --no-fail-fast` runs 756 tests with 0 failures, including the
  native hub-origin and verifier tests
- a Tauri debug build produces a runnable `unsloth-studio.exe`
- an isolated two-backend smoke over loopback: profile sign-in, cross-hub
  session isolation, expired-session recovery, hub restart, and the
  external-vs-managed mesh distinction
- **a live two-machine session (2026-12-09)**: two real installs (Linux VM
  + Mac Mini) over a tunnel — sign-in, a real model chat, refresh
  rotation and revocation, hub restart with session/thread/channel
  recovery, cross-install isolation, and the full executor flow (pairing
  with key pinning and one-time codes, terminal runs in the node's OS
  sandbox, destructive Allow/Deny, file transfer, revoke, a model-driven
  remote run). The native crate's full test suite also passed on the Mac
  (785 tests). Full transcript:
  `docs/superpowers/verification/2026-11-26-desktop-remote-pairing.md`,
  "Live two-machine run (2026-12-09)".

## What is not verified

- **No packaged webview CSP run.** The native mirror logic is unit-tested
  on real hardware and hub origin verification ran live during pairing,
  but no packaged desktop session has driven a real webview through the
  add-hub → relaunch → blocked-origin sequence (completion path A2).
- **macOS Seatbelt confinement for node runs fails its live probe** in
  the tested setup (`sandbox-exec` cannot exec the interpreter); the
  system refuses the run rather than running it unsandboxed. Linux
  (bubblewrap) confinement is verified live; Windows is unverified.
- A screenshot from a paired Mac node reached the OS permission
  boundary (Screen Recording not granted to the test process); no frame
  was captured.

The executor (cross-device terminal and computer use) is implemented —
see the executor design doc — and was exercised live in the 2026-12-09
run above.

## Safety notes

- A non-loopback plain-HTTP hub sends your bearer token (and your password at
  sign-in) in cleartext. The UI warns; the transport is yours to secure.
- Auth, session, and lifecycle behavior is experimental. Do not point this at a
  hub whose data you care about.
- No secrets, tokens, keys, or personal data are stored in this repository.
  Local build artifacts and the development ledger are excluded by
  `.gitignore`.

## Licenses

- This repository (upstream): Apache-2.0, see [LICENSE](LICENSE).
- `studio/`: AGPL-3.0-only, see [studio/LICENSE.AGPL-3.0](studio/LICENSE.AGPL-3.0).
- New mesh modules under `studio/backend/mesh/`: MIT-0.

## Upstream

All credit for Unsloth, Unsloth Studio, and the surrounding codebase belongs to
the Unsloth team and its contributors. If you want a working product, use
[upstream](https://github.com/unslothai/unsloth), not this fork.

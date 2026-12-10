# Completion path — desktop remote pairing

**Date:** 2026-11-28
**Status of the branch:** implemented and automatically verified; rebased onto
upstream `b2d44f9b75` (379 commits after the original base). Native desktop
verification is still missing.
**Related:** `docs/superpowers/specs/2026-11-26-desktop-remote-pairing-design.md`,
`docs/superpowers/verification/2026-11-26-desktop-remote-pairing.md`

This file is the ordered list of what is left. It separates three different
finish lines, because "complete" means different things for each:

- **A. Finish this slice** — make the plain-chat pairing trustworthy on a real
  desktop against a real hub.
- **B. Land it upstream** — turn a 10k-line fork branch into reviewable changes.
- **C. The actual end goal** — authenticated terminal and computer use on other
  machines. That is a separate project, not a remainder of this one.

## Where the branch stands

- Full frontend suite: 17,819 tests, 17,808 passed, 0 failed, 11 skipped.
- Focused remote-pairing/login/scope-gate set: 151/151. Backend mesh: 33/33.
- Typecheck and production build pass. Working tree is clean.
- Native Rust/Tauri: compiles and its 756 tests pass; a debug
  `unsloth-studio.exe` was built. Runtime behaviour (webview CSP against a live
  hub, packaged two-machine session) is still unexercised.

## A. Finish this slice

### A1. Native build and Rust tests (done 2026-11-28)

`cargo check --all-targets`, `cargo check --all-targets --release`, and
`cargo test --no-fail-fast` (756 tests) pass, and
`tauri build --debug --no-bundle` produced a runnable
`unsloth-studio.exe`. The toolchain used: rustc 1.100.1
(`aarch64-pc-windows-msvc`), VS Build Tools 17.14 / MSVC 14.44, LLVM
`clang`/`clang-cl`.

Still open from this item: nothing on the build side. The remaining native gap
is runtime behaviour — see A2 and A3.

Original instructions, kept for a fresh machine: install Rust plus the C++
build tools and LLVM, then run the same gates upstream CI uses in
`.github/workflows/studio-tauri-native-ci.yml`:

```bash
cd studio/src-tauri
cargo test --no-fail-fast
cargo check --all-targets --release

cd ..
npm ci --prefix studio --no-fund --no-audit
npx --prefix studio tauri build --debug --no-bundle
```

Why it matters: `remote_profiles.rs` writes the CSP origin mirror and the
verifier decides whether a hub URL becomes a trusted origin. A type error, a
panic on a malformed URL, or a redirect that is not refused would only show up
here. Read for these specifically:

- origin normalization (scheme/host/port only, no path, query, or userinfo);
- redirect refusal during verification and the timeout path;
- the mirror write being atomic and read before webview creation;
- no secret ever written to the mirror file.

Acceptance: `cargo test` green, `cargo check --release` green, debug Tauri build
produces a runnable app.

### A2. Real CSP behaviour

**Status 2026-12-09: verified by substitute; the literal webview sequence
is still open.** The live two-machine run (see the verification record,
"Live two-machine run (2026-12-09)") compiled the native crate on a real
Mac and ran its full test suite — 785 passed, 0 failed — including the
`remote_profiles` mirror tests that decide which origins the launch CSP
allows, and exercised hub origin verification live during pairing. What
remains is the packaged-app sequence itself:

With a packaged or debug build, add a hub over a tunnel and confirm:

- the renderer can call the verified origin after the single allowed relaunch;
- an unverified origin is still blocked by CSP;
- removing the hub and relaunching drops the origin from the launch CSP.

This is the behaviour that frontend source assertions currently stand in for.

### A3. Two-machine live flow

**Status 2026-12-09: done, at the API level.** Two Studio installs on two
machines (Linux VM + Mac Mini over a tunnel), distinct install IDs, same
`unsloth` owner, completed all five steps below; the full transcript is in
the verification record ("Live two-machine run (2026-12-09)"). The desktop
client role was played through the same HTTP calls the webview makes;
profile-object and webview state remain covered by the frontend suites.
The run also fixed three bugs a loopback smoke could not have caught
(backend-only installs could not pair at all; health never reported their
install id; live run records dropped the node's sandbox report) and
exercised the executor end to end (pairing, channel, terminal, files,
revoke, model-driven run).

Two Studio installs on two machines, distinct install IDs, same `unsloth`
owner, one exposed through Tailscale:

1. sign in from desktop A to hub B;
2. chat, reload, restart the desktop, confirm profile restoration;
3. expire/revoke the refresh token, confirm the sign-in screen and the
   "Use this computer" action;
4. restart the hub, confirm reconnection and that no local backend starts;
5. switch A between hub B and local, then between two hubs, and confirm the
   account state resets rather than leaking across profiles.

Acceptance: a recorded transcript of those five steps with the observed UI.

### A4. Close the known verification holes

Done after the rebase:

- a committed test for a missing `studio_root_id`;
- a committed test for verifier redirect refusal (also asserts `redirect:
  "manual"`);
- chat-tools fixtures containing `mcp_image`, title, and translation shapes.

Still open:

- a StrictMode relaunch-idempotency test; the marker is currently cleared only
  on success.

### A5. UI residuals

Done after the rebase:

- the compare composer hides MCP/Skills pills and disables their menu rows in
  remote mode, and the Files pill consults the remote flag through
  `useRagToolDisabled()`;
- the compact-pill CSS rules reach pills inside the remote-mode `fieldset`.

### A6. Deferred minors worth doing before upstream

Ordered by risk, from the final review's triage:

1. Clear the profile session and account state when a hub is removed, and sync
   the native mirror.
2. Bind profile sessions to `{profileId, origin}` so changing a hub URL cannot
   reuse the old hub's tokens.
3. Check the target identity before clearing tokens in the synchronous
   rejected-refresh path, so a profile switch cannot sign out the new profile.
4. Make the post-auth single-mode shortcut local-only.
5. Hide "Continue as owner" when the target is remote; show the hub name on the
   sign-in page.
6. Add a low-frequency hub health check, or fold transport failures into the
   remote status and tray.

The rest of the ledger items are cosmetic or test hygiene and can ride along
with related work.

## B. Land it upstream

Upstream takes small, reviewable changes; it will not take one 10k-line commit.
Before any PR, split the branch into an ordered series, each independently
green:

1. mesh: passive external inventory, health endpoints, node DB (MIT-0 modules);
2. mesh: managed Studio registration and lifecycle;
3. frontend: API target and profile session plumbing (`api-target`,
   `profile-sessions`, `session-boundary`);
4. native: public-origin mirror plus pre-CSP verification;
5. frontend: hydration-gated remote startup, recovery, and lifecycle isolation;
6. frontend: Settings hub management, HTTP warning, account transition;
7. frontend: plain-chat guard and the visible disabled-tool state;
8. docs: `MESH_NODES.md`, design, verification, this file.

Then run the repository's own gates, not just the ones used here:

```bash
cd studio/frontend
npm run lint
npm run biome:check
npm run typecheck
npm run i18n:check
npm run bundle:check
python ../../scripts/lockfile_supply_chain_audit.py
```

and the CI workflows that already exist for this area: `studio-frontend-ci`,
`studio-backend-ci`, `studio-tauri-native-ci`, `studio-ui-smoke`,
`studio-tauri-smoke`.

Other PR requirements:

- Keep the SPDX headers: AGPL-3.0-only on Studio files, MIT-0 on the new mesh
  modules. State in the PR that the combined work remains AGPL-3.0-only.
- Describe the plain-chat boundary as deliberate, with the reason (no executor
  yet), so reviewers do not read the field stripping as a bug.
- Keep the native CSP change small and explain the one allowed relaunch; that
  is the part most likely to attract scrutiny.

## C. The end goal: authenticated cross-device execution

This slice intentionally stops at plain chat. The end goal — running terminal
commands and computer use on another of the same user's machines — needs its own
design before code, and should cover:

- **Selection:** per-chat target, defaulting to plain chat, persisted, changeable
  at any time; in-flight actions keep their original machine; an unavailable
  machine blocks with a visible error and never falls back.
- **Authority:** the desktop the user sits at authorizes the machine. A
  compromised hub must not be able to obtain local execution.
- **Transport:** an executor agent per machine, authenticated as the same user
  over the existing tunnel, with a capability handshake and version pinning.
- **Approval:** per-action confirmation for destructive commands, an allowlist
  for routine ones, and a visible audit trail.
- **Failure model:** offline, revoked, mid-action disconnect, timeout, cancel,
  and machine switching during a run.

Suggested slicing: (1) machine registry and per-chat target state; (2)
authenticated executor transport; (3) terminal tool with approval; (4) files and
computer use; (5) audit and limits; (6) failure/UX matrix.

## Operating the fork meanwhile

- `origin` is upstream, `fork` is `hzumbru1/unsloth`; the feature branch tracks
  `fork/desktop-remote-pairing` and is the fork's default branch.
- Keep it linear so upstreaming stays cheap:

```bash
git fetch origin
git rebase origin/main
```

- Re-run the frontend suite, backend mesh tests, typecheck, and build after each
  rebase; upstream moves fast (379 commits in about two days here).
- Push with `git push --force-with-lease fork desktop-remote-pairing` after a
  rebase.

## Definition of done for this slice

- Native `cargo test`, `cargo check --release`, and a Tauri build pass. **Done
  2026-11-28** (756 tests, debug build produced).
- One real two-machine session completes the five steps in A3.
- No known failing gate; the deferred list is either closed or consciously
  accepted.
- The verification record states runtime evidence, not just compile and test
  evidence.

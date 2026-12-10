# Desktop remote pairing — verification

**Date:** 2026-11-28
**Scope:** Task 6 of the desktop remote-pairing slice (Tasks 1–5 implementation)
**Spec:** `docs/superpowers/specs/2026-11-26-desktop-remote-pairing-design.md`
**Verdict:** pass with limitations. The automated slice checks and an isolated
two-Studio backend smoke pass. The native Rust code now compiles and its 756
tests pass, and a Tauri debug build was produced (see "Native verification"
below). A live webview CSP run, the packaged desktop flow, and a two-machine
session were not executed.

This record is a verification artifact, not a new runtime feature. No commit,
push, publication, or upstream comment was made.

## Environment

- Windows, git worktree on branch `desktop-remote-pairing`.
- Base commit at initial verification: `b37489f23118501d32f67edb6dd42466a45a5362`.
  The branch was later rebased onto upstream `b2d44f9b75`; see
  "Post-rebase re-verification" below for the current results.
- Node `v24.22.2` (portable toolchain under
  `<TEMP>\unsloth-node`).
- TypeScript `7.0.2`.
- Python `3.12.16` in the isolated mesh/backend virtual environment
  `<TEMP>\unsloth-mesh-venv`.
- At Task 6 time `cargo` and `rustc` were absent (`where.exe cargo`/`rustc` exit
  1; no `%USERPROFILE%\.cargo\bin` toolchain). The toolchain was installed later;
  see "Native verification".

## Automated verification

All frontend commands ran from `studio/frontend`; backend commands ran from
`studio/backend`. Logs are retained under
`<TEMP>`.

### New remote-pairing suites

```text
node --experimental-strip-types --test tests/remote-pairing-targets.test.ts tests/remote-pairing-sessions.test.ts tests/remote-pairing-auth.test.ts tests/remote-pairing-lifecycle.test.ts tests/remote-pairing-ui.test.ts tests/remote-pairing-chat-tools.test.ts
```

Observed: exit 0, 89 tests, 89 passed, 0 failed, 0 skipped, 9.28 s.
Output: `task-6-remote-pairing.log`.

These suites cover URL normalization and wrong-service inputs, profile-scoped
sessions and account identity, verified hub sign-in and redirect refusal, cold
launch/restoration with no local lifecycle under remote mode, profile switching
with identical usernames, startup recovery actions, and the plain-chat payload
guard. The guard tests assert `enable_tools === false` and the absence of the
execution fields and tool names represented in their fixtures; local payloads
are returned unchanged.

#### Chat payload guard coverage caveats

- The remote policy also deletes `mcp_image`, `session_id`, and
  `sandbox_attachments`, so a remote turn cannot display MCP-sourced images or
  reuse a sandbox session.
- Historical `tool_calls` embedded in replayed messages remain; the guard
  removes request-level execution fields, not prior conversation content.
- The chat-tools fixtures now carry `mcp_image`, `title`, and `translation`
  shapes. The guard test asserts `mcp_image` is removed and the benign `title`
  and `translation` metadata survives, so the field-level claim is evidenced for
  those shapes rather than only for scalars.

### Focused regression set

```text
node --experimental-strip-types --test tests/remote-pairing-ui.test.ts tests/remote-pairing-chat-tools.test.ts tests/remote-pairing-lifecycle.test.ts tests/remote-pairing-targets.test.ts tests/remote-pairing-auth.test.ts tests/remote-pairing-sessions.test.ts tests/managed-environment-wait.test.ts tests/repair-single-flight.test.ts tests/forced-repair-retry.test.ts tests/install-disk-full-flag.test.ts tests/desktop-stop-intent.test.ts tests/desktop-closing-overlay.test.ts tests/managed-server-port-wake.test.ts tests/tray-server-status.test.ts tests/export-unsupported-text.test.ts tests/chat-only-full-install.test.ts tests/linked-folders-lease-gate.test.ts tests/account-desktop-auth.test.ts tests/tauri-backend-transport-failure.test.ts tests/sandbox-level.test.ts tests/skills-token-count-discovery.test.ts tests/chat-context-command.test.ts tests/context-usage-recount.test.ts tests/current-date-context-usage.test.ts tests/connections-status-and-gallery.test.ts tests/connections-shared-by-owner.test.ts tests/connection-model-list-older-fold.test.ts tests/connection-form-hints.test.ts tests/connections-empty-opens-form.test.ts tests/chat-adapter-scan-cost.test.ts tests/external-sampling-payload.test.ts
```

The combined 31-file run aborted on Vite transport timeouts in
`connections-status-and-gallery.test.ts` before printing a summary. It was
re-run as two pieces:

- The same command without `connections-status-and-gallery.test.ts`: 324 tests,
  323 passed, 1 failed, 211.3 s. The failure is the known stale
  `connections-shared-by-owner.test.ts` source assertion recorded since Task 4
  (it expects a `showShareToggle` expression shape that the current provider
  page no longer has). Output: `task-6-focused-regression-2.log`.
- `node --experimental-strip-types --test tests/connections-status-and-gallery.test.ts`:
  17 tests, 17 passed. Output: `task-6-connections-status.log`.

Net: 341 tests executed across the set, 340 passed, 1 known pre-existing
failure.

The modified auth/session/chat test files that were outside that 31-file set
were run together:

```text
node --experimental-strip-types --test tests/account-session-routing.test.ts tests/auth-refresh-transient.test.ts tests/chat-search-index-hint.test.ts tests/credential-persistence.test.ts tests/download-session-boundary.test.ts tests/tauri-update-schedule.test.ts tests/tts-custom-connections-disabled.test.ts
```

Observed: exit 0, 121 tests, 121 passed, 1.64 s. Output:
`task-6-supplementary-auth.log`.

### Full frontend suite

```text
npm.cmd test
```

Two full runs were made.

**Run A** (before the `chat-rewind` test-only correction): exit 1; 17,545
tests, 17,494 passed, 40 failed, 11 skipped, 379.6 s.
Output: `task-6-full-frontend.log`.

A Vite WebSocket error (`Port 24678 is already in use`) appeared during the run.
The runner then reported long 60–120 s module-load waits in several Vite-rendered
suites. Every failing file was re-run alone, serially:

| File (run alone) | Result alone | Run A failures |
|---|---|---|
| `connection-model-list-older-fold.test.ts` | 7/7 pass | 7 |
| `connections-catalog-model-lists.test.ts` | 3/3 pass | 3 |
| `connections-status-and-gallery.test.ts` | 17/17 pass | 17 |
| `custom-provider-api-type.test.ts` | 6/6 pass | 1 |
| `custom-reasoning.test.ts` | 6/6 pass | 1 |
| `decision-connections.test.ts` | 1/1 pass | 1 |
| `engine-install-last-attempt.test.ts` | 5/5 pass | 5 |
| `markdown-cut-reply-repair.test.ts` | 1/1 pass | 1 |
| `chat-barrel-module-scope-reads.test.ts` | 16/17 pass | 1 |
| `connections-shared-by-owner.test.ts` | 3/4 pass | 1 |
| `download-transport-source-switch.test.ts` | 0/1 pass | 1 |
| `chat-rewind.test.ts` | 9/10 before correction, 10/10 after | 1 |

The 8 files in the table that pass fully account for 36 of Run A's 40 failures;
those failures were environmental Vite/port contention and are not reproducible
serially. The remaining four:

- `chat-barrel-module-scope-reads.test.ts` is the repo-wide module-scope-read
  gate. It already failed in Task 2's full run and lists pre-existing reads
  across many features, not only this slice. Not changed by Task 6.
- `connections-shared-by-owner.test.ts` is the stale source assertion described
  above, recorded since Task 4. Not changed by Task 6.
- `download-transport-source-switch.test.ts` fails because its test sets
  `window` to a bare `EventTarget` with no `location`, while `api-base.ts`
  evaluates `detectTauri()` at import. It already failed in Task 2's full run and
  is outside Task 6's runtime scope.
- `chat-rewind.test.ts` was a stale source assertion caused by Task 5's guarded
  durable send. The test expected `requestPayload,`; the implementation now uses
  `requestPayload: durablePayload,` so the remote tool policy is applied before
  the durable send. The assertion was updated to the new send-site shape and the
  file passes 10/10 alone.

**Run B** (final tree, after that correction): exit 1; 17,545 tests, 17,525
passed, 9 failed, 11 skipped, 285.8 s.
Output: `task-6-full-frontend-2.log`.

The final run had the same Vite port-conflict warning. Its nine failures were:

- `connections-catalog-model-lists.test.ts`: 3 failures (passes 3/3 alone).
- `custom-provider-api-type.test.ts`: 1 failure (passes 6/6 alone).
- `custom-reasoning.test.ts`: 1 failure (passes 6/6 alone).
- `decision-connections.test.ts`: 1 failure (passes 1/1 alone).
- `chat-barrel-module-scope-reads.test.ts`: 1 known failure.
- `connections-shared-by-owner.test.ts`: 1 known failure.
- `download-transport-source-switch.test.ts`: 1 known failure.

Thus the final full-suite state has six environmental Vite/port-contention
failures that pass serially and three documented pre-existing/known failures.
No Task 6-caused/new failure remains after the test-only correction: there is no
clean baseline, and earlier known failures originated within the slice.

No full-suite failure is claimed to be unrelated without a clean-tree baseline.
The three known failures are unchanged by Task 6; none was altered to make the
task look green.

### Typecheck

```text
UNSLOTH_TYPECHECK=tsc node scripts/typecheck.mjs --tests
```

Observed: exit 0, TypeScript 7.0.2, no compiler errors. Final output:
`task-6-typecheck-final.log`.

### Production build

```text
npm.cmd run build
```

Observed: exit 0, Vite/Rolldown bundle emitted, `✓ built in 8.34s`, only the
existing chunk-size warnings. Output: `task-6-build-final.log`.

### ESLint (review aid, not a gate)

ESLint on the six new remote-pairing modules and the changed
`api-base.ts`, `use-tauri-backend.ts`, and `chat-adapter.ts` reports 21 errors
and 7 warnings. The errors are the pre-existing `chat-adapter.ts`
import-restriction/unused/empty-block lines documented in Task 5; the new guard
and send-site lines are not among them. The 7 warnings are two
`react-refresh/only-export-components` warnings on the profile panel and five
existing `exhaustive-deps` warnings in `use-tauri-backend.ts`. Output:
`task-6-eslint.log`. The worktree's lint state is not green and is not presented
as a passing gate.

### Backend mesh tests

```text
python -m pytest tests/test_mesh_nodes_db.py tests/test_mesh_registry.py tests/test_mesh_routes.py tests/test_studio_node_client.py -q
```

Observed: 33 passed in 6.86 s, exit 0. Output: `task-6-mesh-backend.log`.

### Python compilation

A no-bytecode `compile()` check covered the changed/new backend Python files:

```text
python -c "import pathlib; files=['studio/backend/core/inference/external_provider.py','studio/backend/main.py','studio/backend/models/providers.py','studio/backend/routes/providers.py','studio/backend/routes/mesh.py']+[str(p) for p in pathlib.Path('studio/backend/mesh').glob('*.py')]+[str(p) for p in pathlib.Path('studio/backend/tests').glob('test_mesh*.py')]+['studio/backend/tests/test_studio_node_client.py']; [compile(pathlib.Path(f).read_text(encoding='utf-8'), f, 'exec') for f in files]; print(f'compiled {len(files)} files')"
```

Observed: `compiled 13 files`, exit 0.

### Whitespace

```text
git diff --check
```

Observed: exit 0. The two new untracked documentation files were also checked
for trailing whitespace when this record was written.

## Isolated two-Studio live smoke

The smoke is a backend-level harness, not the desktop UI. It started two real
Studio backends from this worktree with separate temporary homes and distinct
install identities:

- Hub: `http://127.0.0.1:8890`, home `.../task-6-live-root/hub`.
- Node: `http://127.0.0.1:8891`, home `.../task-6-live-root/node`.
- Both launched with `--api-only --disable-tools`; each home contains a distinct
  64-hex `share/studio_install_id`.

Command:

```text
<TEMP>\unsloth-mesh-venv\Scripts\python.exe <TEMP>\task-6-live-smoke.py
```

Observed: `checks=43 failures=0`, `LIVE_SMOKE_OK`, exit 0. Output:
`task-6-live-smoke.log`; per-server logs `task-6-hub*.log`,
`task-6-node*.log`, and `task-6-hub-restart*.log`.

The harness scripts, temporary homes, and logs live only under
`<TEMP>`; they are ephemeral, not committed
to the repository, and may disappear on cleanup. The commands and checks above
are the reproducible record; no committed harness was added in this
documentation round.

Verified live:

- Both `/api/health` payloads report `status=healthy`,
  `service=Unsloth UI Backend`, and their own distinct `studio_root_id`; the
  payload is a live Studio health response.
- The shipped renderer verifier (`verifyStudioHub` from
  `src/features/auth/remote-hub.ts`, loaded with only `@/lib/api-target` stubbed)
  accepted both live hubs. Against live loopback servers it rejected a
  wrong-service health response, a response without `studio_root_id`, and a
  credential-bearing URL before any request. Harness: `task-6-live-verify.mjs`.
- Both hubs signed in with the identical username `unsloth` and different
  passwords. Each received a bearer session; each token read protected state only
  on its own hub, the other hub returned 401, and the hub's refresh token was
  rejected by the node. This is the live protocol half of profile switching.
- Before any mesh registration, desktop-style health/sign-in/protected-read
  traffic left the hub's mesh inventory at its own local `studio:*` node only.
- A passively created external `vllm` connection appeared as `external:*` with
  `managed: false`, `kind: external`, and exactly
  `["models.list", "inference.chat"]`; its model-unload route returned 400.
- A Studio registration with an RSA-encrypted node API key returned 201 with
  `managed: true`, `kind: studio`, a `studio-node:*` ID, and
  `remote_id` equal to the node's verified install identity. Its capabilities
  included `models.load` and `models.unload`.
- An expired access token (generated against the hub's own auth store) returned
  401; signing in again restored protected access.
- The hub was stopped, confirmed unreachable, restarted with the same home and no
  password argument. Its install identity was unchanged, the pre-restart access
  token still read protected state, the pre-restart refresh token rotated, and
  the external and managed mesh records persisted.

Limitations of this smoke:

- It did not run the Tauri shell, so it cannot prove native CSP behavior, the
  packaged desktop flow, or the absence of real local lifecycle invocations. The
  no-local-lifecycle claim for remote mode rests on the lifecycle suite and
  mocked Tauri commands, not this smoke.
- The temporary homes had no loaded model, so no live chat completion was sent.
  The request-payload guarantee rests on the chat-tools suite, which inspects the
  serialized payloads for every branch.
- It did not exercise the UI recovery actions. Those are covered by the UI suite
  and the real startup-screen render test.
- The isolated Python environment lacks `sqlite_vec`, so Studio logged `RAG
  unavailable`; no RAG path was exercised or claimed.

## Native/Tauri limitation

`cargo` and `rustc` are not installed on this machine. The following were
therefore **not** run:

- `cargo check`, `cargo test`, or any Rust unit test, including the tests in
  `studio/src-tauri/src/remote_profiles.rs`.
- A native Tauri build or packaged desktop launch.
- A real webview CSP load, a real native relaunch after adding a hub origin, or
  the live two-profile desktop flow.

The Rust additions are covered only by frontend source assertions (command name,
native health verification, redirect policy, health path, identity checks,
registration) and by mocked Tauri commands in the frontend suites. No native CSP,
packaged-desktop, or live desktop behavior is claimed as verified.

## Deferred minor findings

Recorded during Tasks 1–5 in `.superpowers/sdd/2026-11-26-desktop-remote-pairing/progress.md`.
Status is as of this verification.

Open at final review:

1. `studio/src-tauri/tauri.conf.json` `copyright` carries an inappropriate
   modification sentence; revert it to the original copyright in final cleanup
   (Task 4 minor).
2. Inherited launch CSP can retain removed origins after an in-app relaunch
   (Task 4 minor).
3. The StrictMode hydration effect can duplicate a relaunch; clear the marker on
   failure (Task 4 minor; also recorded as the Task 5 StrictMode
   relaunch-idempotency minor).
4. The readiness target read is non-reactive (Task 4 minor).
5. Retry clears the hydration error before its synchronization settles; a
   separate in-flight gate would make the ordering strict (Task 5 minor).
6. If every stored hub fails hydration, the previous mirror is left untouched
   (Task 5 minor).
7. The panel's active-target summary does not subscribe to target changes
   (Task 5 minor).
8. An explicit HTTP off-box hub places the bearer token in cleartext; Tailscale
   remains a user-managed transport (Task 5 final-review finding).
9. The native mirror file is a launch-time trust input (Task 5 final-review
   finding).
10. Startup health costs one request per stored hub, bounded by the 8 s per-hub
    timeout (Task 5 final-review finding).
11. Elevation events after remote activation are dropped (Task 5 final-review
    finding).
12. The chat guard is adapter-level, not a fetch-site guard (Task 5
    final-review finding).
13. Tests over-assert source ordering and lack real StrictMode coverage;
    recovery now has a real startup-screen render test (Task 4 minor; the
    fix-round switch test is partly a source assertion).
14. Renaming a profile to its existing name still writes storage (Task 5 minor,
    no-op persistence).
15. The `unsloth:connection-profile-selected` event name is duplicated as a
    literal in the panel and the hook instead of one shared constant (Task 5
    minor).
16. ~~The chat-tools fixtures omit `mcp_image`, title, and translation payload
    shapes.~~ Resolved after the rebase: the fixture now carries all three and
    the test asserts `mcp_image` is stripped while `title`/`translation` survive.
17. A dead generation stub remains in the Task 5 test harness (Task 5 minor).
18. Recovery copy is literal English rather than i18n keys (Task 5 minor).
19. Historical replayed `tool_calls` remain in prior message content and are not
    stripped; this is noted, not fixed (Task 5 minor; see the coverage caveat
    above).

Resolved by later tasks, for context:

- Non-empty/unique profile IDs are validated (Task 2).
- Retry re-runs mirror sync and hub verification has a timeout (Task 5).
- Only verified/selected origins are synchronized; unverified stored URLs are
  excluded (Task 5).
- Local crash/install/repair events and managed-start publication are guarded
  after remote activation (Task 5).
- Server-port/managed-start settle across remote/local switches (Task 5).

## Explicit non-claims

This slice remains plain remote model chat. It does **not** provide:

- cross-device computer use, terminal commands, browser tools, or a local
  executor;
- per-chat machine selection, executor claims, or remote tool delegation;
- automatic hub discovery, Tailscale/cloudflared installation, or network
  provisioning;
- SSO, hub failover, multi-hub synchronization, or local/remote chat migration;
- a managed mesh node merely from adding a desktop hub profile;
- verified native CSP, packaged-desktop behavior, or a live desktop two-profile
  run on this machine.

## Final review notes

- **Credentials:** no private keys, API keys, or hard-coded tokens were found in
  the changed files. Profile records hold only `{id, name, hubUrl}`; passwords
  are not persisted. Access/refresh tokens are profile-scoped, and the native
  mirror contains only public origins. The live smoke confirmed cross-hub token
  and refresh rejection.
- **Lifecycle:** remote hydration gates the local preflight; the lifecycle suite
  covers cold launch, local recovery, managed-start suppression, and late
  install/crash/repair events. Native lifecycle behavior remains unverified.
- **Mesh:** the live smoke showed desktop-style traffic does not register a mesh
  node, and the passive external/managed Studio distinction is intact.
  `studio/MESH_NODES.md` now states that desktop hub pairing is not mesh
  registration. No mesh transport or lifecycle protocol was changed by Task 6.
- **Formatting:** `git diff --check` is clean. Only the documentation files and
  one stale test assertion were changed by Task 6; no unrelated formatting was
  introduced.
- **Commits:** none at the time of this record; later rebased and committed as
  described in "Post-rebase re-verification".

## Post-rebase re-verification (2026-11-28)

The branch was rebased onto upstream `b2d44f9b75` (379 commits after the
original base `b37489f231`). Conflicts were limited to four files, each resolved
as the branch's structure plus upstream's new code:

- `auth-form.tsx`: kept the branch's `getApiTarget` import and upstream's new
  `formatApiErrorBody` import.
- `session.ts`: kept the branch's profile-scoped `sessionMark` write, since
  upstream only reworded a comment in the conflicting hunk.
- `providers-api.ts`: dropped the upstream-deleted local `parseErrorText` and
  kept the branch's `MeshNodeRegistration` interface.
- `login-account-modes.test.ts`: kept both the upstream error-formatting stub and
  the branch's connection-profiles stub.

One test-only adaptation was required: upstream made `auth-form.tsx` and
`change-password-dialog.tsx` import `@/lib/format-fastapi-error`, so the
module-stub harness in `remote-pairing-auth.test.ts` now stubs that module. No
product code changed for the merge beyond the conflict resolutions above.

Results on the rebased tree:

- `node scripts/typecheck.mjs --tests`: exit 0.
- Full frontend suite, `node --experimental-strip-types --test 'tests/**/*.test.ts'`:
  17,816 tests, 17,805 passed, 0 failed, 11 skipped.
- Focused remote-pairing, login, and scope-gate set: 151/151.
- Backend mesh tests (`test_mesh_nodes_db`, `test_mesh_registry`,
  `test_mesh_routes`, `test_studio_node_client`): 33/33.
- Production build (`vite build`): exit 0; only the repository's existing
  chunk-size warning.
- Native Rust/Tauri: the Rust toolchain is now installed (`rustup` 1.29.3,
  `rustc` 1.100.1, `aarch64-pc-windows-msvc`), but the MSVC linker is still
  missing, so `cargo check`, `cargo test`, and the Tauri build have not run.

### Closures after the rebase

- Hub verification now has committed tests for a health identity without
  `studio_root_id` and for a redirect answer; the redirect test also asserts
  `redirect: "manual"` is requested. Both reject with the not-a-Studio error.
- The chat-tools fixture now includes `mcp_image`, `title`, and `translation`;
  the guard test asserts `mcp_image` is removed and the benign metadata
  survives (deferred item 16 closed).
- The compare composer now hides MCP and Skills pills and disables their
  overflow-menu rows in remote mode, and `useRagToolDisabled()` includes remote
  plain chat, so the Files pill is disabled there too.
- The compact-pill CSS rules now also match pills inside the remote-mode
  `fieldset`, restoring narrow-width sizing.
- `remote-plain-chat.test.ts` asserts each of those gates, including the CSS
  selector.

## Native verification (2026-11-28)

The native toolchain was installed on the development machine specifically to
close this gap:

- `rustup` 1.29.3, `rustc`/`cargo` 1.100.1, host
  `aarch64-pc-windows-msvc`;
- Visual Studio Build Tools 17.14 with MSVC 14.44
  (`link.exe` for Hostarm64/arm64);
- LLVM `clang`/`clang-cl`, required by `ring` and `aws-lc-sys` on
  Windows ARM64.

Commands ran with `vcvarsall.bat arm64` and both toolchains on `PATH`:

| Command | Result |
| --- | --- |
| `cargo check --all-targets` | exit 0, 17 warnings (pre-existing `cfg`-gated unused imports/vars) |
| `cargo check --all-targets --release` | exit 0 |
| `cargo test --no-fail-fast` | 756 passed, 0 failed, 0 ignored |
| `npx --prefix studio tauri build --debug --no-bundle` | exit 0, `unsloth-studio.exe` built (50.6 MB) in 55 s |

The four `remote_profiles` unit tests that this slice added all pass:

- `origins_drop_paths_and_reject_credentials_and_non_http_urls`
- `health_url_keeps_proxy_paths_and_rejects_credentials`
- `sync_persists_only_public_origins_and_marks_only_new_origins_for_reload`
- `launch_environment_merges_public_mirror_and_explicit_configuration`

This closes the "never compiled" limitation. It does **not** prove runtime
behaviour: no webview CSP was exercised against a live hub, no packaged desktop
session ran, and the two-machine flow is still unexecuted.

Remaining work and the native gates are listed in
`docs/superpowers/plans/2026-11-28-completion-path.md`.

## Live chat watch (2026-11-28)

Plan: `docs/superpowers/plans/2026-11-28-live-chat-watch.md`.

This is the first slice of the executor project and it is independent of
execution: it reduces the lag between two devices viewing one chat.

- `POST /api/chat/watch` streams `{"revision": <int>, "threads": {<id>: <int>}}`
  frames over SSE, one per observed change, with a comment keepalive. It is POST
  because Quick Tunnels buffer a GET stream until it closes; GET is not served.
- The server reads the existing revision counters every 750 ms per open watcher,
  emits a baseline snapshot when the client's cursor is ahead (a reset database),
  raises 400 above 50 thread ids, requires a session, pins the request's account
  before streaming for managed-account installs (covered by a test that forces a
  non-owner account), and serves at most 16 concurrent watch streams per process,
  answering 429 above that. The keepalive interval is a server dependency, not a
  request parameter.
- The frontend subscribes, uses each frame only to run the existing
  `sync.poll()`, adopts `frame.revision` verbatim (it can go backwards), caps the
  watched set at 50, pauses while the tab is hidden and resumes from the last
  revision, and reconnects with 15/30/60 s backoff. Liveness is measured by the
  SSE reader, so a keepalive resets the 45 s deadline: only 45 s with no bytes at
  all ends a stream. The same 45 s bounds the wait for response headers, so a
  proxy that accepts a connection and never answers reconnects instead of hanging.
- The 4 s revision poll and `GET /api/chat/revision` remain as the fallback, and
  the sync engine's own-write suppression is untouched.

Evidence:

- Backend: `pytest` on the watch, chat-history, route-prefix, SSE-header, route
  import and tunnel suites: 136 passed.
- Frontend: full suite 17,853 tests, 17,842 passed, 0 failed, 11 skipped.
- Typecheck and production build pass; ESLint is clean on the touched files.
- Review found and fixed: a GET stream would have failed over a tunnel; a stall
  abort left the controller set so reconnect never fired; hidden tabs kept the
  stream open; an idle chat reconnected roughly once a minute because the liveness
  timer could not see keepalive bytes; the managed-account pinning branch had no
  test; concurrent streams were unbounded; and two teardown guards were unpinned
  by mutation.

Not claimed:

- No wall-clock latency was measured. The tests prove behaviour (one frame per
  change, one poll per frame, no re-emission), not an observed first-frame time.
- Server-side DB reads rise: roughly 1.33 counter reads per second per open
  watcher, against one client request per 4 s before. A shared server-side poller
  fanned out to subscribers is the follow-up if that matters.
- `unsupported` is sticky for the page's lifetime; an older hub is never retried
  until reload.
- The 50-id cap is client-side only. Above it the stream sends nothing, and the
  fallback `GET /api/chat/revision` also rejects more than 50 ids, so more than 50
  watched threads would update not at all today. It is unreachable with the
  current watch sites (the open chat plus the global sidebar watch), but it is a
  real ceiling rather than a fallback.
- A stream whose promise never settles leaves the watcher idle; the interval
  still polls.
- No live two-device run was performed.

## Node identity and grants (2026-12-02)

Plan: `docs/superpowers/plans/2026-11-28-node-identity-grants.md`.

This is plan two of the executor project. It gives a machine an identity and a
revocable pairing with another machine; it executes nothing.

- **Role:** an install stores `main` (the default) or `node` at
  `<studio_root>/share/executor/role.json`, written atomically with `0600`
  (best-effort on Windows). `GET/PUT /api/executor/role`, session-scoped.
- **Identity:** an Ed25519 keypair created once with `O_EXCL` at
  `share/executor/node_key.pem` (`0600`, never rotated). `GET
  /api/executor/identity` returns the install id and the base64 public key, never
  the private key; the private key is excluded from the dataclass `repr`.
- **Pairing:** the hub issues a ten-minute, single-use code stored only as
  SHA-256, pruned when a new code is issued. The node's own backend verifies the
  hub (`/api/health`, service and 64-hex root id, redirects refused, 8 s timeout;
  credentials, paths and non-loopback `http://` refused), redeems outbound at
  `<hub>/api/executor/pair` with its install id, public key and name, then records
  the hub. The hub records the node and returns its identity. `/pair` is
  unauthenticated because the node has no session yet; the one-time code is the
  credential. A different key for an existing, active grant is refused with 409,
  so re-pairing cannot silently rebind a machine. Role changes, code issuance,
  node and grant listing, pairing and revoking require the owner **and** an
  interactive UI session; an owner API key cannot pair or mint codes. `GET
  /identity` is session-scoped and returns public material only.
- **Revocation:** each side lists and revokes its own grants; re-pairing with a
  fresh code clears a previous revoke. The far side learns at its next contact,
  which is plan three's channel.
- **Panel:** "This machine" in the Settings remote/LAN tab — role selector; main
  view issues a code and lists machines; node view takes hub URL plus code and
  lists grants. A remote target shows "switch to Local mode" and makes no calls,
  because a paired node's UI is served by the hub and cannot reach its own
  backend; every mutation re-checks the target and the panel follows live target
  changes.

Evidence:

- Backend: 156 passed, 2 skipped, across `test_install_role`,
  `test_executor_identity`, `test_executor_grants_db`, `test_hub_verify`,
  `test_executor_routes`, `test_route_prefix_guard`,
  `test_route_import_fallbacks_agree` and `test_mesh_routes`. The multi-account
  route matrix reports 180 factory-covered, 16 skipped, 0 uncovered; the two new
  object DELETEs are declared install-level, not account-scoped.
- Frontend: full suite 17,861 tests, 17,850 passed, 0 failed, 11 skipped.
- Typecheck, production build and `git diff --check` pass.

Not claimed:

- No channel and no execution: no command runs anywhere.
- A revocation is not pushed to the far side yet; it applies when that side next
  contacts.
- No two-machine pairing was performed. Pairing tests stub the outbound call or
  use loopback.
- File and database permission modes are best-effort on Windows; the strict
  assertions are POSIX-only.
- `/api/health` publishes no key, so the hub's key is learned at pair time and
  pinned then; there is no earlier trust anchor.
- Neither side proves possession of its key during pairing. The hub learns the
  node's key from the request and the node pins the hub's key from the response;
  proof of possession is plan three's handshake.
- A pair can half-succeed: the hub records the node before the node records the
  hub, so a lost response leaves a hub-side grant with no node-side counterpart.
  There is no reconciliation until the channel exists.
- The panel's visual design was not reviewed in a running app.

## Live two-machine run (2026-12-09) — completion path A2/A3

The parked live test was run end to end between two real machines. This
section is the recorded transcript the completion path asks for; per-item
verdicts are stated plainly, including where a substitute check stands in
for the packaged-desktop UI.

### Topology

- **Hub B:** Studio backend (this branch, `--api-only`) on Harrison's Mac
  Mini (macOS 27, arm64), `127.0.0.1:18931`, isolated install home
  `~/unsloth-pairing-test/hub-home`. Install id
  `3fed2d4f049f8deb11cf12ae6bc6ce25e18c3ae4880563a5a537ac44b6a9a9aa`.
- **Desktop/node A:** Studio backend (same branch, `--api-only`) on a
  Linux VM, `127.0.0.1:18932`, isolated install home
  `~/workspace/pairing-test/node-home`. Install id
  `c369b48a81c165b55acacea57aec0fb42dd59ac0f93bf8b610c954b9d912a4f7`.
  Distinct install ids, same `unsloth` owner name on both, as A3 requires.
- **Network path:** the VM reaches the Mac over Tailscale (MagicDNS name
  `harrisons-mac-mini` via the tailnet egress proxy); the Studio traffic
  itself rode an SSH local forward (`-L 18931`) for VM→Mac traffic and a
  reverse forward (`-R 18933`) when the Mac paired back as a node to the
  VM hub. Adaptation, recorded: the design intends a user-managed
  Tailscale or cloudflared tunnel; an SSH forward over the tailnet
  connection is the same class of user-managed tunnel, and neither
  endpoint needed a public listener — both backends bound loopback only.
- The desktop client role was played at the HTTP API level (the same
  calls the desktop webview makes). Profile objects, the native mirror,
  and the webview itself are desktop-shell state; where an A3 step is
  about that state, the verdict says so.

### Bugs found by the live run, fixed in-slice

1. **A backend-only install could never pair.** `node_identity()` required
   `share/studio_install_id`, a file only the Tauri launcher creates, so a
   headless hub or node hard-failed every identity/pairing call. Fixed:
   a missing id is created atomically on first use (O_EXCL, `0600`,
   concurrent creator wins); a malformed id remains a hard error
   (`661dbedf7`).
2. **`/api/health` never reported the id on such installs.** The health
   `studio_root_id` was cached at import, so hub verification on the
   pairing node always failed with "did not report a valid
   studio_root_id" even after the identity existed. Fixed: while the
   cached id is empty, the health path asks the identity store to ensure
   the id exists (`dfc3abfeb`).
3. **Run records lost the node's sandbox report.** The node sends
   `sandbox {level, backend, os_isolated}` in its `tool_result`, but the
   hub's `_resolve_tool_answer` rebuilt the outcome without it, so live
   run records kept `sandbox_backend`/`os_isolated` NULL (only the
   dispatch-expected level survived), and `ExecutorRunResponse` stripped
   the fields from the runs API the frontend renders. Fixed: the outcome
   carries the sandbox block through (non-dict drops to None) and the
   response model exposes the three fields (`a3abcc5c1`). Verified live
   after the fix: a Linux node run at `high` records
   `bubblewrap`/`os_isolated: true`; a macOS node run at `low` records
   `os_isolated: false`.

### Findings (not fixed in-slice)

- **macOS Seatbelt sandbox does not work yet for a node run this way.**
  The live probe fails: `sandbox-exec` cannot exec the (uv-managed)
  Python (`exit 71: execvp() ... Operation not permitted`). The system
  failed closed exactly as designed — the hub refused the run with
  `sandbox_unavailable` naming the probe failure, and nothing ran
  unsandboxed. The owner-set level `low` then ran the same command under
  the policy jail, recorded honestly as not OS-isolated. Diagnosing the
  Seatbelt profile against arbitrary interpreter paths is follow-up
  work; the slice-10 caveat "macOS unverified" now has a concrete
  failure mode attached.
- **Node folders have no product surface.** `set_node_folders` (the
  `share/executor/folders.json` writer) has no caller outside tests:
  no API route and no panel control, so a node owner cannot change the
  allowed roots or default folder except by editing the file. The live
  run did exactly that (owner editing the node's own config) to give a
  pinned chat a confinable default folder.
- **Refresh-token reuse grace is deliberate.** A rotated refresh token
  stays exchangeable for 60 s (bounded, `REFRESH_REUSE_MAX = 8`) for
  racing tabs; revocation (logout) kills it immediately. Observed live
  and confirmed in `auth/storage.py`; not a defect.

### A3 steps

1. **Sign in from desktop A to hub B — verified live (API level).**
   `POST /api/auth/login` from the VM to the Mac hub over the tunnel
   returned owner access/refresh tokens. Cross-install isolation: hub
   B's token is rejected (401) by install A and vice versa.
2. **Chat, reload, restart, profile restoration — verified live with a
   substitute for the desktop restart.** A real model chat completed
   end to end: Qwen3.5-4B GGUF loaded on hub B (llama.cpp),
   `POST /api/inference/chat/completions` from machine A answered
   "pairing works". A pinned thread was created on hub B, was not
   visible on install A (404), and survived a hub restart with its
   executor pin intact. "Restart the desktop" was substituted by fresh
   client processes re-authenticating and by refresh rotation; the
   webview's own profile restoration remains covered by the frontend
   suites, not by this run.
3. **Expire/revoke the refresh token — verified live (API level).**
   Rotation issues a new pair; logout revoked the refresh token and the
   next `/api/auth/refresh` returned 401; re-login succeeded. The
   desktop's "Use this computer" action is UI state and was not
   exercised; install A's own backend stayed independently usable
   throughout, which is the server-side fact that action relies on.
4. **Restart the hub — verified live.** After a hub restart: the
   pre-restart access token still authenticated (200), the pinned
   thread and its durable runs were intact, the node's executor channel
   reconnected on its own (backoff), and no backend process appeared on
   machine A beyond its own node backend — no local backend was started,
   adopted, or stopped by any hub action.
5. **Switch between hub B and local, then between two hubs — verified
   live at the server level.** The same client held independent
   sessions on installs A and B; tokens, threads, and executor state
   did not leak across (401/404 above). The account-state reset on
   profile switch is frontend behaviour (A6 items, covered by the
   frontend suites); the server-side isolation it depends on is what
   this run proves.

### Executor live checks (completion path C, exercised over the same pairing)

- **Pairing:** wrong code refused ("The hub refused the pairing code.");
  correct code paired, hub key pinned on the node and node key pinned on
  the hub; the same code replayed was refused (single-use); the same
  install id presenting a *different* public key was refused 409
  (key pinning); re-pairing the same node after a revoke succeeded with
  a fresh code.
- **Channel:** node-initiated WebSocket connected after the executor
  switch was enabled; hub reported the node `live: true`, protocol v1;
  the channel reconnected unaided after restarts of either side.
- **Terminal:** a hub-dispatched command ran on the VM node inside its
  bubblewrap sandbox (`whoami` → the sandbox user) and returned output;
  a blocked command (`rm`) was refused even with approval; a
  destructive command was refused `destructive_denied` without an
  approval bound to the request and ran with one (file contents checked
  before/after); a write outside the working folder was refused
  `jail_escape` and created nothing; every outcome appeared in the hub
  audit log.
- **Model-driven run:** in the pinned chat, the hub's model emitted the
  terminal tool call, which executed on the node and the model reported
  the node's own hostname back. The first attempt was refused
  `sandbox_workdir_unsafe` (the node's default folder was its home,
  which contains a nested host mount) — the fail-closed behaviour the
  sandbox slice promised, with the reason in the audit log.
- **Files:** upload hub→node and download node→hub completed with
  matching SHA-256 end to end.
- **Screenshot/computer:** the VM node is headless and answered visibly
  ("no desktop session here (no DISPLAY)"). The Mac also paired back
  as a node to the VM hub (reverse pairing over the reverse tunnel) and
  advertised `screenshot`/`computer`; a screenshot request reached the
  macOS backend, which reported that Screen Recording permission has
  not been granted to the test process — the path works to the OS
  permission boundary; no frame was captured, and no permission was
  changed to force one.
- **Revoke:** deleting the node on the hub closed the live channel on
  both sides at once; a later tool request was refused as `revoked`
  and target resolution reported `revoked`.

### A2 (CSP) verdict

**Verified by substitute; the literal webview sequence remains
unverified.** On the Mac, the native crate compiled with the branch's
code and `cargo test --no-fail-fast` in `studio/src-tauri` passed
**785 tests, 0 failed** (rustc 1.100.1, macOS arm64), including the
`remote_profiles` mirror tests (origin normalization, credential/path
rejection, mirror sync semantics) — the logic that decides which
origins the launch CSP allows. Hub origin verification was also
exercised live during pairing (health + install-id match before any
code was redeemed). What was not run: a packaged/debug Tauri app
driving a real webview through the add-hub → relaunch → blocked
unverified origin → remove-hub sequence. That needs a GUI-driven
desktop session; it remains the one runtime gap, and no claim is made
for it here.

### What remains after this run

- The A2 webview/CSP sequence in a packaged desktop app (above).
- macOS Seatbelt confinement for node runs (finding above).
- A product surface for node folders (finding above).
- Windows sandbox verification on a real node (unchanged caveat).
- The branch is otherwise runtime-verified for the pairing and
  executor flows described here; upstreaming (completion path B) is
  unblocked by this run except for the A2 desktop item.

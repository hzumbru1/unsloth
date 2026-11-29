# Desktop remote pairing — design

**Status:** implemented; automated, isolated-backend, and native
compile/unit verification recorded; live desktop runtime unverified
**Date:** 2026-11-26
**Verification:** `docs/superpowers/verification/2026-11-26-desktop-remote-pairing.md`
(2026-11-28)

## Intent

Allow the Unsloth Studio desktop application to use a remote Studio hub while
preserving a clear boundary between remote chat/model state and the user's local
machine. This is the first desktop-pairing slice, not the local-executor slice.

The end goal explicitly includes authenticated terminal commands and computer
use on other user-owned computers. A later executor slice will let the same user
select and authorize a specific machine for a session. Until that exists, this
pairing slice is plain model chat: no execution-capable tools are requested from
any chat branch. Plain chat is an interim safety boundary, not a replacement for
the remote-execution goal.

Execution targeting is per chat, not a global hub-wide setting. A chat starts in
plain-chat mode, remembers a user-selected machine across restarts, and permits
changing that machine later. A running action never migrates silently: the new
selection applies to the next action, while in-flight work remains identified
with its original machine. An unavailable selected machine blocks execution with
a visible error but does not interrupt ordinary chat or trigger fallback.

The previously selected hub profile restores after an app restart with its own
refresh session. Startup waits for profile hydration before any local lifecycle
call. If the hub is unavailable or its session expires, the app offers retry,
sign-in, or an explicit switch to local mode; it never falls back silently.

## Goals

- Offer a local-profile/remote-hub choice in the desktop app.
- Connect to an explicitly configured Studio URL and verify it is Studio before
  authentication.
- Use the hub's existing username/password session flow; do not invent SSO or
  copy credentials between profiles.
- Route chat, models, accounts, and hub-owned state to the selected remote hub.
- Keep native file selection and other Tauri-native UI behavior on the desktop.
- Show the active target and connection state, and provide a safe way back to
  local mode when the hub is unavailable or authentication expires.
- Preserve existing local behavior as the default.

## Non-goals

- Local computer-use or browser-tool execution through a remote session.
- A local executor, per-session executor claims, or remote tool delegation.
- Automatic hub discovery, Tailscale/cloudflared installation, or network
  provisioning.
- SSO, hub failover, multi-hub synchronization, or local/remote chat migration.
- Changes to the mesh inference transport or managed-node lifecycle protocol.

## Safety constraints

- Never silently execute backend-driven computer or browser tools on the hub in
  remote mode. Those tools are disabled with a visible explanation until the
  local-executor slice exists.
- Never start, adopt, stop, or repair a local backend merely because a remote
  profile is active. Existing independently running local Studio processes are
  left alone.
- Passwords are not persisted. Access and refresh sessions are isolated per
  connection profile and are never sent to another hub.
- Hub URLs accept only HTTP(S), omit userinfo/query/fragment, and are normalized
  without embedding credentials. Plain HTTP requires an explicit warning;
  Tailscale remains a user-managed transport.
- Switching profiles retires in-flight work and resets account-scoped state
  before any request is made for the new profile.

## Current integration points

- `frontend/src/lib/api-base.ts` currently constructs a loopback URL from a
  port. It needs an absolute remote target alongside the unchanged local path.
- `frontend/src/hooks/use-tauri-backend.ts` currently adopts or starts a local
  backend through `desktop_preflight`. A remote profile bypasses that lifecycle.
- `frontend/src/features/auth/api.ts` already centralizes authenticated requests,
  refresh, and Tauri reauthentication. Remote profiles need profile-scoped
  session selection rather than the ambient local session.
- Backend `/api/health` already identifies the Studio service without requiring
  authentication.

## Approaches considered

### Chosen: remote pairing first

Build hub profiles, authentication, routing, switching, and status now. Disable
computer/browser execution in remote mode. Add a separately reviewed local
executor later.

Tradeoff: the first slice deliberately does not provide cross-device computer
use. It is smaller and cannot accidentally execute tools on the wrong machine.

### Dual hub and local executor now

Run the hub connection and a local execution channel together, with per-session
executor claims and authenticated delegation.

Tradeoff: this completes the larger vision in one project, but adds a second
security-sensitive transport and substantially more protocol and lifecycle work.

### Remote webview only

Load a remote UI in the desktop shell.

Tradeoff: it does not solve session isolation or local execution and is not a
useful implementation of the requirement, so it is ruled out.

## Proposed implementation

1. Add a normalized `Local | Remote` API target abstraction while preserving
   existing local-port callers.
2. Add a desktop connection-profile store containing a stable profile ID,
   display name, normalized hub URL, and profile-scoped session references.
3. Add hub verification through `/api/health` and the existing sign-in flow.
4. Bypass local backend preflight/start/stop for an active remote profile and
   report remote health separately.
5. Reset account-scoped state on profile switches and isolate access/refresh
   tokens by profile.
6. Disable backend-driven computer/browser tools in remote mode with copy that
   points to the future local-executor capability.
7. Expose the active profile in Settings and provide a local-mode recovery path
   on connection or authentication failure.

Exact component placement and naming can follow existing Settings and onboarding
patterns; that is a builder decision unless it changes the behavior above.

## Builder-review constraints

The builder review verified the following constraints against the current code:

- Remote transport must deliberately update the desktop CSP in
  `src-tauri/tauri.conf.json`; changing the API URL alone cannot reach a hub.
  Media/frame policy must remain separate from the connect policy.
- Profile loading must complete before the current native-events-ready preflight
  in `use-tauri-backend.ts`. A cold restored remote launch must not run local
  adoption or startup while the profile is loading.
- Account identity and browser data cleanup must include the profile ID. The
  existing owner username/account IDs can be identical on local and remote hubs.
  Direct global-token readers must be migrated, not only `authFetch`.
- Login, refresh, and absolute-URL requests must enforce the active target and
  reject credential-carrying cross-origin redirects. Late results must be fenced
  by profile generation; protected refresh POSTs are not blindly aborted.
- Persistent native path leases are excluded with the executor slice. Explicit
  byte-based file upload/save pickers may remain local.
- Verification must inspect outgoing payloads in every chat branch, not just
  check that execution controls look disabled.

The behavior decisions are now incorporated: this pairing slice is plain chat;
the selected hub restores after restart; and the later executor uses a
persistent, changeable per-chat machine selection with no silent migration or
fallback.

## Verification

- Unit tests for URL normalization, wrong-service rejection, and credential-free
  URL handling.
- Tests proving sessions cannot cross profiles and profile switches retire old
  requests.
- Lifecycle tests proving remote mode never starts, adopts, repairs, or stops a
  local backend.
- Tests proving remote mode disables backend-driven execution controls.
- Existing auth, desktop lifecycle, mesh, and provider regression suites.
- Production frontend build and a live remote-hub sign-in/switch/recovery smoke
  test using isolated Studio homes.

## Implementation status

Tasks 1–5 are implemented in the worktree: the `Local | Remote` target, profile
records and scoped sessions, verified hub authentication and request routing,
remote startup/restoration with local-lifecycle isolation, the Settings profile
panel, and plain-chat payload enforcement.

The verification record lists the exact automated suites, the isolated
two-Studio backend smoke, and the native-toolchain limitation. In particular:

- verifier tests cover wrong-service rejection and timeout. The live case for a
  missing `studio_root_id` was checked by the temporary verification harness, not
  a committed suite. Credential-bearing URLs are rejected by `normalizeHubUrl`;
  verifier redirect rejection is implemented but not directly tested. The native
  verifier implements the same checks but was not compiled on this machine;
- two Studio homes with distinct install identities keep distinct sessions even
  with the same username, and a profile's session cannot be used on another hub;
- the backend session survives a hub restart in the live smoke; desktop profile
  restoration/reconnect is separately covered by the lifecycle suite. An expired
  session recovers by signing in again, and local mode remains an explicit
  choice;
- remote chat and token-count payloads carry no execution-capable request
  fields, while local payloads are unchanged. The guard also removes `mcp_image`,
  `session_id`, and `sandbox_attachments`, so remote turns cannot display
  MCP-sourced images or reuse a sandbox session; historical `tool_calls` in
  replayed message content remain. The chat-tools fixtures do not yet cover
  `mcp_image`, title, or translation shapes, so that coverage is an open
  verification limitation;
- desktop profile traffic does not create managed mesh nodes or acquire model
  lifecycle rights.

This is still the plain-chat pairing slice. A local executor, per-chat machine
selection, automatic discovery, SSO, network provisioning, automatic failover,
and chat migration remain outside it. Cross-device computer use and terminal
execution are **not** complete. Native CSP behavior and the packaged desktop
flow were not executed because `cargo`/`rustc` are unavailable on the
verification machine; the Rust additions are covered by frontend source
assertions and mocked commands, not by a native build.

## Approval

The user approved this design and selected subagent-driven execution. Commits,
publication, and upstream submission still require separate confirmation.

# Desktop Remote Pairing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add safe, restorable remote-hub profiles to the Studio desktop app while preserving local lifecycle ownership and preventing all execution-capable tool requests in this slice.

**Architecture:** Introduce an explicit local/remote API target and persistent connection profiles. Profile-scoped authentication and account identity feed the existing auth/request stack; remote startup bypasses local backend lifecycle. The existing Tauri frontend remains local, with explicit CSP and redirect policy for the selected hub.

**Tech Stack:** TypeScript, React, Tauri 2/Rust configuration, existing FastAPI `/api/health` and session endpoints, Node `node:test`, Vite, Python backend smoke scripts.

**Spec:** `docs/superpowers/specs/2026-11-26-desktop-remote-pairing-design.md`

## Global Constraints

- Local mode remains the initial default; a user-selected remote profile is restored after restart only after profile hydration.
- Remote mode never starts, adopts, repairs, or stops a local backend.
- Passwords are never persisted. Access/refresh sessions and account identity are namespaced by stable profile ID.
- No token, password, or refresh body may cross to another origin through an absolute URL or redirect.
- This slice is plain model chat: no Python, terminal, file edit, MCP, skill, RAG/tool-call, web-search, provider-hosted execution, browser, or computer tool is requested in any chat branch.
- No local executor is built here. Later per-chat execution defaults to chat, persists its selected machine, allows changes, and never migrates or falls back silently.
- No SSO, discovery, network-installer automation, Open WebUI, or Tether code/design/protocol is used.
- Preserve the existing mesh implementation and public APIs.
- Do not commit, push, or publish without separate explicit user confirmation.

## Review Focus

- Cold launch with a restored remote profile must not run local preflight before hydration; Task 4 tests this ordering.
- Local and remote owners may both be `unsloth`; Task 2 tests composite profile/account identity and cleanup.
- Login/refresh redirects and absolute request URLs can leak credentials; Task 3 tests both rejection paths.
- Remote media/CSP policy can accidentally weaken unrelated content rules; Task 1 tests that only required hub origins are added.
- Non-obvious chat branches can still emit tools; Task 5 inspects outgoing payloads rather than only controls.

---

### Task 1: API Targets, Profile Records, and Desktop CSP

**Files:**
- Create: `studio/frontend/src/lib/api-target.ts`
- Create: `studio/frontend/src/features/auth/connection-profiles.ts`
- Modify: `studio/frontend/src/lib/api-base.ts`
- Modify: `studio/src-tauri/tauri.conf.json`
- Modify: `studio/src-tauri/src/main.rs` (use the existing `csp_sources_from` and `append_connect_sources` helpers)
- Test: `studio/frontend/tests/remote-pairing-targets.test.ts`

**Interfaces:**
- Produces `normalizeHubUrl(input: string): string`, rejecting non-HTTP(S), userinfo, query, fragment, and empty hosts, and removing trailing slashes.
- Produces `ApiTarget = { kind: "local"; port: number } | { kind: "remote"; profileId: string; baseUrl: string }`.
- Produces `ConnectionProfile = { id: string; name: string; hubUrl: string }` plus `loadConnectionProfiles()`, `saveConnectionProfiles(profiles)`, and `selectConnectionProfile(profileId | null)` for startup and Settings.
- Produces `setRemoteApiBase(profileId: string, baseUrl: string)` and `getApiTarget()`; preserves the existing local `setApiBase(port: number)` signature while exposing the selected absolute base to `apiUrl(path)`.

- [ ] **Step 1: Write failing target/profile tests**

Cover valid HTTPS and Tailscale HTTP URLs, rejection of embedded credentials and malformed targets, stable profile IDs, local-default selection, selected-profile persistence, and path joining. Add a source assertion that the CSP change adds only explicit hub origins to `connect-src` and does not broaden `default-src`.

- [ ] **Step 2: Run the target tests and verify failure**

Run: `node --experimental-strip-types --test tests/remote-pairing-targets.test.ts`
Expected: FAIL because the target/profile modules do not exist.

- [ ] **Step 3: Implement the target and profile stores**

Use `URL` parsing and a versioned local-storage record. Keep passwords out of profile records. Add a small Tauri CSP helper only if existing native policy requires it; do not introduce a wildcard remote origin. Add dated modification notices to existing AGPL files.

- [ ] **Step 4: Run target tests and existing API-base tests**

Run the new test plus existing tests that import `api-base.ts`; expect all PASS. Typecheck the frontend tests.

- [ ] **Step 5: Review checkpoint**

Inspect the diff for credential-free URLs and unchanged local URL behavior. No commit without user confirmation.

---

### Task 2: Profile-Scoped Sessions and Account Identity

**Files:**
- Create: `studio/frontend/src/features/auth/profile-sessions.ts`
- Modify: `studio/frontend/src/features/auth/session.ts`
- Modify: `studio/frontend/src/lib/account-transition.ts`
- Modify: `studio/frontend/src/config/env.ts`
- Modify: `studio/frontend/src/lib/hub-fetch.ts`
- Test: `studio/frontend/tests/remote-pairing-sessions.test.ts`

**Interfaces:**
- Consumes the stable profile ID from Task 1.
- Produces `readProfileSession(profileId)`, `writeProfileSession(profileId, session)`, and `clearProfileSession(profileId)` for access/refresh/session-mark data used by all request paths.
- Produces a composite browser identity `{profileId, accountId, username}` so identical usernames on different hubs still trigger cleanup.
- Keeps the current local session format compatible with existing installations.

- [ ] **Step 1: Write failing session-isolation tests**

Store two sessions for local and remote profiles; prove reads/writes cannot cross. Switch between two accounts both named `unsloth` and prove cleanup still occurs. Cover direct `env.ts` and `hub-fetch.ts` readers. Prove late results from an older profile generation are rejected without cancelling a protected refresh POST blindly.

- [ ] **Step 2: Run the tests and verify failure**

Run: `node --experimental-strip-types --test tests/remote-pairing-sessions.test.ts`
Expected: FAIL because profile-scoped sessions and composite identity do not exist.

- [ ] **Step 3: Implement session namespace and transition identity**

Route token access through the active profile, migrate direct readers, and include profile ID in transition markers and account-keyed data. Preserve local refresh behavior and existing session markers. Do not persist passwords.

- [ ] **Step 4: Run new and existing auth/account tests**

Run the new suite plus existing session, account-transition, and auth API tests. Expect all PASS and no old local-session regression.

- [ ] **Step 5: Review checkpoint**

Search for remaining unscoped token reads and verify no absolute request can select another profile implicitly. No commit without user confirmation.

---

### Task 3: Verified Hub Authentication and Safe Request Routing

**Files:**
- Modify: `studio/frontend/src/features/auth/login-client.ts`
- Modify: `studio/frontend/src/features/auth/api.ts`
- Create: `studio/frontend/src/features/auth/remote-hub.ts`
- Test: `studio/frontend/tests/remote-pairing-auth.test.ts`

**Interfaces:**
- Consumes normalized targets and profile sessions from Tasks 1–2.
- Produces `verifyStudioHub(baseUrl: string): Promise<{service: string; studioRootId: string}>` using `/api/health` and rejecting non-Studio responses.
- Produces remote login/refresh behavior that follows the active profile target and refuses credential-carrying cross-origin redirects.

- [ ] **Step 1: Write failing authentication and redirect tests**

Cover correct Studio health identification, wrong-service rejection, password login to the selected hub only, refresh to the same hub only, 307/308 rejection for credential-bearing requests, and `authFetch` refusal to attach the active token to an absolute foreign URL.

- [ ] **Step 2: Run the tests and verify failure**

Run: `node --experimental-strip-types --test tests/remote-pairing-auth.test.ts`
Expected: FAIL on missing verification and unsafe redirect/target handling.

- [ ] **Step 3: Implement verification and request pinning**

Use manual redirect handling for login/refresh and explicit same-target enforcement in `authFetch`. Keep existing Tauri auto-auth local-only. Preserve password-change behavior and refresh serialization. Never log credentials or raw session tokens.

- [ ] **Step 4: Run auth tests and typecheck**

Run the new suite and existing auth/API suites, then `node scripts/typecheck.mjs --tests`. Expect all PASS.

- [ ] **Step 5: Review checkpoint**

Trace login, refresh, password change, and ordinary requests through the selected target. No commit without user confirmation.

---

### Task 4: Remote Startup, Restoration, and Local Lifecycle Isolation

**Files:**
- Modify: `studio/frontend/src/hooks/use-tauri-backend.ts`
- Modify: `studio/frontend/src/features/native-intents/use-native-readiness.ts`
- Create: `studio/src-tauri/src/remote_profiles.rs` for a public hub-origin mirror and pre-webview reader
- Modify: `studio/src-tauri/src/main.rs` to load the mirror into `UNSLOTH_STUDIO_HUB_URLS` before webview creation and expose synchronized updates
- Test: `studio/frontend/tests/remote-pairing-lifecycle.test.ts`

**Interfaces:**
- Consumes selected-profile hydration and hub verification from Tasks 1–3.
- Produces a startup state in which local lifecycle begins only for a hydrated local profile.
- Produces a native public hub-origin mirror read before webview creation; adding a previously unknown origin may trigger one explicit webview reload, while existing origins require no reload.
- Produces remote connected/error states and an explicit local-mode recovery action.
- Keeps persistent native path leases off in remote mode; explicit byte-based native pickers remain available.

- [ ] **Step 1: Write failing cold-launch and recovery tests**

Verify a restored remote profile causes no `desktop_preflight`, start, adopt, repair, or stop call. Verify an unhydrated profile is gated, a failed hub offers retry/sign-in/local, and switching local performs exactly one normal preflight. Verify native readiness never combines remote hub health with local native capability.

- [ ] **Step 2: Run the lifecycle tests and verify failure**

Run: `node --experimental-strip-types --test tests/remote-pairing-lifecycle.test.ts`
Expected: FAIL because current native-ready startup calls local preflight immediately.

- [ ] **Step 3: Implement profile hydration and lifecycle split**

Gate the native-events-ready effect on the profile store. Keep remote health separate from local native readiness. Preserve all existing local install/repair states and do not stop independently running local servers on remote exit.

- [ ] **Step 4: Run lifecycle and existing desktop-backend tests**

Run the new suite plus existing `use-tauri-backend` and native-readiness tests; then typecheck. Expect all PASS.

- [ ] **Step 5: Review checkpoint**

Inspect every local lifecycle entry point for a remote-profile guard. No commit without user confirmation.

---

### Task 5: Profile UI and Plain-Chat Payload Enforcement

**Files:**
- Create: `studio/frontend/src/features/settings/components/connection-profiles-panel.tsx`
- Modify: `studio/frontend/src/features/settings/tabs/remote-lan-tab.tsx`
- Modify: `studio/frontend/src/app/provider.tsx`
- Modify: `studio/frontend/src/components/tauri/startup-screen.tsx`
- Modify: `studio/frontend/src/hooks/use-tauri-backend.ts` for Task 4 switch-race handoffs
- Modify: `studio/frontend/src/features/chat/api/chat-adapter.ts`
- Modify: `studio/src-tauri/src/remote_profiles.rs` and `studio/src-tauri/src/main.rs` for native pre-CSP hub verification
- Modify: `studio/src-tauri/Cargo.toml` only if an existing native HTTP capability requires it
- Test: `studio/frontend/tests/remote-pairing-ui.test.ts`
- Test: `studio/frontend/tests/remote-pairing-chat-tools.test.ts`

**Interfaces:**
- Consumes profile selection, verification, session, startup, and recovery interfaces from Tasks 1–4.
- Produces Settings UI to add/select/rename/remove a hub and show the active target without exposing credentials.
- Produces `applyRemoteChatToolPolicy(payload, target)` at the common payload boundary, forcing execution-capable fields off when `target.kind === "remote"`.
- Produces exported `ConnectionProfilesPanel` for the existing Remote & LAN Settings tab.
- Wires Task 4's `remoteRecovery` into `app/provider.tsx` and `startup-screen.tsx`, so failed cold-start hubs expose retry, sign-in, and explicit local recovery.
- Calls the native `sync_remote_profiles` command before using a newly added or newly selected hub in the current process.
- Verifies a new hub origin through native code before adding it to CSP, avoiding the renderer-fetch-before-CSP cycle.
- Syncs the origins of all verified stored profiles, never an unverified URL.

- [ ] **Step 1: Write failing UI and payload tests**

Cover add/select/remove/recovery behavior, visible active hub, local-default behavior, password-free profile records, failed cold-start retry/sign-in/local actions rendered by the real startup screen, native origin sync before first use, and syncing only verified/selected origins. Also cover Task 4 switch-race handoffs: an already-running managed-server start cannot publish local state after remote activation; switching to local while a suppressed stale preflight is pending eventually restarts preflight instead of staying at `checking`; and the preflight generation guard distinguishes remote activation from a benign target mutation so a valid local probe is not silently lost. For every chat-adapter branch, assert remote mode emits no enabled execution tools, no MCP/skills/RAG/deep-research armament, and no provider-hosted execution. Assert ordinary model/messages/stream fields remain intact.

- [ ] **Step 2: Run the UI/chat tests and verify failure**

Run both new suites. Expected: FAIL because the panel and centralized guard do not exist.

- [ ] **Step 3: Implement the panel and outgoing-chat guard**

Follow existing Settings component patterns. Thread `remoteRecovery` through the provider into a remote-specific startup error variant. Invoke `sync_remote_profiles` after verification and before exposing a new hub as active. Close the Task 4 switch-race handoffs with target-generation/remote-activity guards and a local-preflight restart path; do not leave a valid local probe lost because a benign target mutation advanced the generation. Place the execution guard at the common payload-construction boundary rather than relying on toggle visibility. Do not alter local-mode payloads. Do not build the future per-chat executor in this task.

- [ ] **Step 4: Run all relevant tests and production build**

Run the new suites, existing connections/chat-adapter tests, `node scripts/typecheck.mjs --tests`, and `npm run build`. Expect all PASS and a successful production bundle.

- [ ] **Step 5: Review checkpoint**

Inspect actual outgoing payload fixtures and confirm no execution branch bypasses the guard. No commit without user confirmation.

---

### Task 6: Live Two-Profile Smoke Test and Documentation

**Files:**
- Modify: `docs/superpowers/specs/2026-11-26-desktop-remote-pairing-design.md`
- Modify: `studio/MESH_NODES.md`
- Create: `docs/superpowers/verification/2026-11-26-desktop-remote-pairing.md`

**Interfaces:**
- Uses the completed implementation from Tasks 1–5.
- Produces a reproducible verification record, not a new runtime feature.

- [ ] **Step 1: Run the complete relevant automated verification**

Run all new remote-pairing suites, existing auth/desktop/connections/mesh regressions, frontend typecheck, production build, backend mesh tests, Python compilation, and `git diff --check`. Record exact commands and results.

- [ ] **Step 2: Run isolated live hub verification**

Use temporary Studio homes and loopback servers. Verify cold launch/restoration order, wrong-service rejection, sign-in, profile switching with identical usernames, reconnect after restart, expired-session recovery, local-mode recovery, and absence of local backend lifecycle calls. Verify remote chat payloads contain no execution capability.

- [ ] **Step 3: Document results and limitations**

Update the design status and record the tests. Document that local executor functionality, automatic discovery, SSO, and network provisioning remain outside this slice. Do not claim cross-device execution is complete.

- [ ] **Step 4: Final review and user handoff**

Review the complete diff for credential leakage, lifecycle regressions, unintended mesh changes, and unrelated formatting. No commit, push, issue comment, or PR without explicit user confirmation.

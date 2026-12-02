# Node Identity and Grants Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let an install declare itself a main machine or a node, give a node a stable keypair, and let a hub and a node pair through a one-time code with a grant either side can revoke.

**Architecture:** The install identity already exists (`share/studio_install_id`, 64 hex). This plan adds a small install-level store under `share/executor/` holding the role, the node keypair, one-time pairing codes, paired nodes (hub view) and paired hubs (node view). The hub issues a code; the node redeems it outbound over the hub origin it already verified, so no inbound port is needed. Execution itself is the next plan; nothing here runs a command.

**Tech Stack:** Python 3.12 / FastAPI / SQLite / `cryptography` (Ed25519, already a dependency), TypeScript + React.

**Spec:** `docs/superpowers/specs/2026-11-28-remote-executor-design.md` (Architecture, "Registration and grant", Permission tiers are later).

## Verified interfaces

- Install id: `<studio_root>/share/studio_install_id`, 64 lowercase hex, created once and preserved (`studio/src-tauri/src/desktop_backend_owner.rs:199-341`; read in `studio/backend/main.py:415-436`).
- `studio_root()` at `studio/backend/utils/paths/storage_roots.py:206-224`; per-account `studio.db` is **not** install-wide (`:297-298`), so install state belongs under `share/` or `auth.db`.
- `auth.db` at `studio_root()/auth/auth.db` is install-wide (`storage_roots.py:289-294`) but carries auth concerns; this plan uses its own `share/executor/executor.db`.
- Existing one-time code precedent: `issue_account_setup_code` (`studio/backend/auth/storage.py:783-846`) — random `token_urlsafe(32)`, hashed, 60-minute expiry, single use.
- Encrypted-secret precedent with `0700` dir / `0600` file: `studio/backend/storage/credential_secrets.py:45-77`.
- Settings tab mount: `studio/frontend/src/features/settings/tabs/remote-lan-tab.tsx:38-64` mounts `ConnectionProfilesPanel` at `:55`; panel pattern in `settings/components/connection-profiles-panel.tsx`.
- Hub verification for a node URL: `verifyStudioHub` in `studio/frontend/src/features/auth/remote-hub.ts`.
- Router auth dependency and mount convention: `studio/backend/routes/mesh.py:39`, mounted at `main.py:2294`.

## Global Constraints

- New Python modules are AGPL-3.0-only with the SPDX header used by `routes/mesh.py`; the combined tree stays AGPL-3.0-only.
- Install-level state lives under `share/executor/` with `0700` directory and `0600` files/database. The private key never leaves the machine and is never returned by an API.
- Pairing codes are stored hashed, single use, and expire in 10 minutes. A code is never logged.
- The node redeems outbound to the hub. No endpoint in this plan accepts an inbound node connection.
- No command execution, no tool routing, no channel: that is plan three.
- No new Python dependency: `cryptography` is already present.
- Backend tests use the project venv; frontend tests use `node --experimental-strip-types --test`.

## Review Focus

- The private key must never appear in an API response, a log line, or a test fixture committed to the repo.
- A pairing code must not be redeemable twice, after expiry, or by a different install id.
- Revoking on either side must be reflected on that side immediately, even though the other side learns later (plan three adds the channel).
- Two installs on one machine (different `STUDIO_HOME`) must not share identity or grants.
- A node whose hub URL fails verification must not be paired.

---

### Task 1: Install role store and API

**Files:**
- Create: `studio/backend/utils/install_role.py`
- Create: `studio/backend/routes/executor.py`
- Modify: `studio/backend/main.py` (register `executor_router` under `/api/executor`)
- Test: `studio/backend/tests/test_install_role.py`

**Interfaces:**
- Produces: `get_install_role() -> str` (`"main"` when the file is missing), `set_install_role(role: str) -> str` (raises `ValueError` on anything else), file at `<studio_root>/share/executor/role.json` containing `{"role": "main"|"node"}`, written atomically with `0600`.
- Produces: `GET /api/executor/role -> {"role": str}` and `PUT /api/executor/role` with body `{"role": "main"|"node"}`.

- [ ] **Step 1: Write the failing tests**

```python
def test_role_defaults_to_main_when_absent(tmp_studio_root): ...
def test_role_round_trips_and_is_private(tmp_studio_root): ...   # 0600 on POSIX; no world-read bit
def test_role_rejects_unknown_values(tmp_studio_root): ...
def test_role_route_requires_a_session(client): ...
```

- [ ] **Step 2: Run, expect failure** — `pytest studio/backend/tests/test_install_role.py -v`.
- [ ] **Step 3: Implement** the module (atomic write via temp file + `os.replace`, `chmod 0o600`) and the two routes with the same auth dependency `routes/mesh.py` uses.
- [ ] **Step 4: Pass and commit**

```bash
git add studio/backend/utils/install_role.py studio/backend/routes/executor.py studio/backend/main.py studio/backend/tests/test_install_role.py
git commit -m "feat(executor): install role store and API"
```

---

### Task 2: Node identity keypair

**Files:**
- Create: `studio/backend/core/executor/identity.py`
- Modify: `studio/backend/routes/executor.py` (add `GET /identity`)
- Test: `studio/backend/tests/test_executor_identity.py`

**Interfaces:**
- Produces: `node_identity() -> NodeIdentity` where `NodeIdentity` has `install_id: str`, `public_key_b64: str`, and `sign(data: bytes) -> bytes`; private key at `<studio_root>/share/executor/node_key.pem` (`0600`), generated on first use with Ed25519, never rotated automatically.
- Produces: `GET /api/executor/identity -> {"install_id": str, "public_key": str, "role": str}`; no private material.

- [ ] **Step 1: Write the failing tests**

```python
def test_identity_is_created_once_and_stable(tmp_studio_root): ...
def test_identity_public_key_verifies_its_signature(tmp_studio_root): ...
def test_identity_file_is_private(tmp_studio_root): ...
def test_identity_route_never_returns_the_private_key(client): ...  # assert "PRIVATE" not in body
```

- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement** with `cryptography.hazmat.primitives.asymmetric.ed25519`; read the install id from `studio_root()/share/studio_install_id` (raise a clear error if missing).
- [ ] **Step 4: Pass and commit** — `git commit -m "feat(executor): node identity keypair"`.

---

### Task 3: Pairing codes and grant store

**Files:**
- Create: `studio/backend/core/executor/grants_db.py`
- Test: `studio/backend/tests/test_executor_grants_db.py`

**Interfaces:**
- Produces: SQLite at `<studio_root>/share/executor/executor.db` (dir `0700`, db `0600`), tables:
  `pairing_codes(code_hash TEXT PRIMARY KEY, created_at INTEGER, expires_at INTEGER, used_at INTEGER)`,
  `paired_nodes(node_install_id TEXT PRIMARY KEY, public_key TEXT, display_name TEXT, paired_at INTEGER, revoked_at INTEGER)`,
  `paired_hubs(hub_install_id TEXT PRIMARY KEY, public_key TEXT, base_url TEXT, paired_at INTEGER, revoked_at INTEGER)`.
- Produces: `issue_pairing_code(now_ms: int, ttl_ms: int = 600_000) -> str` (returns the raw code, stores only `sha256`),
  `redeem_pairing_code(code: str, now_ms: int) -> bool` (atomic single use),
  `record_paired_node(...) -> None`, `list_paired_nodes() -> list[...]`, `revoke_paired_node(install_id) -> bool`,
  `record_paired_hub(...)`, `list_paired_hubs()`, `revoke_paired_hub(...)`.

- [ ] **Step 1: Write the failing tests**

```python
def test_code_is_single_use(tmp_executor_home): ...
def test_code_expires(now): ...
def test_code_is_stored_hashed(tmp_executor_home): ...   # raw code absent from the db bytes
def test_revoke_is_idempotent_and_visible(tmp_executor_home): ...
def test_paired_nodes_and_hubs_are_separate(tmp_executor_home): ...
```

- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement** with the same connection helpers used by `mesh/nodes_db.py` (read that module first), one transaction per mutation, and `hashlib.sha256`.
- [ ] **Step 4: Pass and commit** — `git commit -m "feat(executor): pairing codes and grant store"`.

---

### Task 4: Pair, list and revoke routes

**Files:**
- Create: `studio/backend/core/executor/hub_verify.py`
- Modify: `studio/backend/routes/executor.py`
- Test: `studio/backend/tests/test_executor_routes.py`, `studio/backend/tests/test_hub_verify.py`

**Interfaces:**
- Produces: `verify_hub(base_url: str, timeout_s: float = 8.0) -> HubIdentity` in `hub_verify.py` — GETs `<base>/api/health`, requires `status == "healthy"`, `service == "Unsloth UI Backend"`, a 64-hex `studio_root_id`, and refuses redirects; mirrors `verifyStudioHub` on the frontend.
- Produces (hub side):
  `POST /api/executor/pairing-codes -> {"code": str, "expiresAt": int}` (owner only),
  `POST /api/executor/pair` body `{"code", "install_id", "public_key", "display_name"}` -> `{"hubInstallId", "hubPublicKey"}` — **unauthenticated**, because the node has no session yet; the one-time code is the credential. Invalid/expired/used code → 400 generic; a malformed key or install id → 422.
  `GET /api/executor/nodes -> [...]`, `DELETE /api/executor/nodes/{install_id} -> {"revoked": bool}`.
- Produces (node side):
  `POST /api/executor/grants` body `{"baseUrl", "code"}` -> the recorded grant. The local backend verifies the hub with `verify_hub`, sends its identity to the hub's `/pair`, and records `paired_hubs`. Unreachable or unverifiable hub → 502; refused code → 400.
  `GET /api/executor/grants -> [...]`, `DELETE /api/executor/grants/{hub_install_id} -> {"revoked": bool}` (owner only).

- [ ] **Step 1: Write the failing tests**

```python
def test_hub_verify_rejects_the_wrong_service(client): ...
def test_hub_verify_rejects_a_missing_root_id(client): ...
def test_pair_rejects_a_used_code(client): ...
def test_pair_rejects_an_expired_code(client): ...
def test_pair_is_unauthenticated_but_needs_a_valid_code(client): ...
def test_grants_post_refuses_an_unverified_hub(client): ...
def test_grants_post_records_the_hub_and_returns_no_private_key(client): ...
def test_revoked_node_is_listed_as_revoked(client): ...
def test_non_owner_cannot_issue_a_code(client_with_viewer): ...
```

- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement**, validating the public key (base64 of 32 bytes) and the install id (64 hex, the same regex as `main.py:412`). Router auth is **per route**, not router-wide: every route except `/pair` takes `Depends(get_current_subject)`, and code issuing plus node/grant listing also require the owner account. The pairing response must never include private material. Use `httpx`/`urllib` with `follow_redirects=False` and the project's existing HTTP client convention.
- [ ] **Step 4: Pass and run the neighbours** (`test_mesh_routes.py`, `test_route_prefix_guard.py`) and commit — `git commit -m "feat(executor): pair, list and revoke"`.

---

### Task 5: "This machine" settings panel

**Files:**
- Create: `studio/frontend/src/features/settings/components/executor-machine-panel.tsx`
- Modify: `studio/frontend/src/features/settings/tabs/remote-lan-tab.tsx` (mount beside `ConnectionProfilesPanel`)
- Test: `studio/frontend/tests/executor-machine-panel.test.ts`

**Interfaces:**
- Consumes: `/api/executor/role`, `/api/executor/identity`, `/api/executor/pairing-codes`, `/api/executor/nodes`, `/api/executor/grants`; `verifyStudioHub` for a quick pre-check, though the backend re-verifies.
- Produces: `ExecutorMachinePanel()` — role selector; main view issues a code and lists paired nodes with revoke; node view accepts hub URL + code and lists grants with revoke.
- **Local mode only.** When the active target is remote, this machine's UI is the hub's, so the panel cannot reach the local backend: render a short "switch to Local mode on this machine to pair it" state instead of the controls. This is a real constraint, not a missing feature.

- [ ] **Step 1: Write the failing tests** — role renders and changes; main view shows a code and a node list; node view refuses an unverified URL; revoke calls the right endpoint and updates the list.
- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement** following `connection-profiles-panel.tsx`: a plain controller object with injected fetch/persistence, a thin component, and no data fetching inside render.
- [ ] **Step 4: Pass and commit** — `git commit -m "feat(executor): this machine settings panel"`.

---

### Task 6: Record it

**Files:**
- Modify: `docs/superpowers/verification/2026-11-26-desktop-remote-pairing.md`
- Modify: this plan (tick boxes)

- [ ] **Step 1: Record what was built, the endpoints, the storage paths and permissions, and what is deliberately absent** (no execution, no channel, revocation from the other side not yet propagated).
- [ ] **Step 2: Commit** — `git commit -m "docs: record node identity and grants"`.

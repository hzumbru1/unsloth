# Live Chat Watch Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make a chat opened on two devices update in about a second instead of up to twelve, by pushing revision changes over one server stream instead of polling every four seconds per client.

**Architecture:** The backend already keeps a per-thread and global revision counter (`chat_history_revisions`, bumped by SQLite triggers). This plan adds an authenticated SSE endpoint that watches those counters and emits a frame when one changes, and replaces the frontend's 4-second interval with a subscription that falls back to the interval when the stream fails or closes. It is deliberately a latency and load fix, not yet the full event log: message content still comes from the existing fetch, and a client that attaches to a live run keeps using the run's own replay stream.

**Tech Stack:** Python 3.12 / FastAPI / SQLite (`studio/backend`), TypeScript + React (`studio/frontend`), Node's built-in test runner with `--experimental-strip-types`.

**Spec:** `docs/superpowers/specs/2026-11-28-remote-executor-design.md` (sections "Chat as an event stream" and "Continuity").

## Global Constraints

- New files are AGPL-3.0-only with the same SPDX header as neighbouring files; the combined tree stays AGPL-3.0-only.
- Do not change the existing revision semantics: `chat_history_revisions` stays a change counter, not a content version.
- The existing 4-second poll must keep working as the fallback; do not delete `REMOTE_HISTORY_POLL_MS`.
- Own-write suppression must survive: a client must not refetch because of its own write (see `subscribeOwnChatHistoryWrites` in `chat-api.ts`).
- No new dependency. Use the existing `readSseJsonEvents` helper and FastAPI `StreamingResponse`.
- Frontend tests run with `node --experimental-strip-types --test <file>`; backend tests with the project venv's `pytest`.

## Review Focus

- A hidden or backgrounded tab must not hold a busy stream: the watch pauses when the document is hidden, like the poll does today.
- A reconnect must resume from the last revision seen, or it will either miss a change or refetch on every reconnect.
- An unauthenticated or cross-account request must not be able to watch another account's thread.
- A thread the client cannot see (deleted, other account) must not leak through the global scope.
- Two clients watching one thread must both receive the change, not just the writer.

---

### Task 1: Revision watch stream (backend)

**Files:**
- Create: `studio/backend/routes/chat_watch.py`
- Modify: `studio/backend/main.py` (register router, near `chat_history_router` at ~2267)
- Test: `studio/backend/tests/test_chat_watch.py`

**Interfaces:**
- Consumes: `get_chat_history_revisions(thread_ids: list[str]) -> tuple[int, dict[str, int]]` from `storage/studio_db.py:2810`.
- Produces: route `GET /api/chat/watch?threadId=<id>&threadId=<id>&after=<int>` returning `text/event-stream`, and
  `chat_watch_frames(thread_ids, after, *, read_revisions, poll_ms=500, keepalive_ms=15000) -> AsyncGenerator[str, None]`
  yielding frames of the shape `data: {"global": <int>, "threads": {"<id>": <int>}, "after": <int>}`.
  `after` is the writer's new cursor.

- [ ] **Step 1: Write the failing test**

```python
def test_watch_emits_a_frame_when_a_thread_revision_changes(tmp_path):
    # seed a thread and one message in a temp studio.db, then:
    frames = collect_frames(chat_watch_frames([thread_id], after=start_rev), stop_after=1)
    # write a second message, then read one frame
    assert frame["threads"][thread_id] > start_rev
    assert frame["after"] == frame["global"]
```

Use an async collector that runs the generator with `asyncio.wait_for` and cancels after the first frame.

- [ ] **Step 2: Run it, expect failure**

`pytest studio/backend/tests/test_chat_watch.py -k watch_emits -v` → ImportError/NameError.

- [ ] **Step 3: Implement the generator and route**

`chat_watch_frames` reads revisions through an injected `read_revisions` callable, sleeps `poll_ms` between reads, and yields a frame only when the values differ from the last emitted ones. Annotate the module with the SPDX header used by `routes/chat_history.py`. The route validates `after >= 0`, caps `threadId` at 50 (reuse `_REVISION_THREADS_MAX`), requires the same auth dependency as the revision route, and returns `StreamingResponse(..., media_type="text/event-stream")` with `Cache-Control: no-cache` and `X-Accel-Buffering: no`.

- [ ] **Step 4: Pass**

`pytest studio/backend/tests/test_chat_watch.py -v` → PASS.

- [ ] **Step 5: Commit**

```bash
git add studio/backend/routes/chat_watch.py studio/backend/main.py studio/backend/tests/test_chat_watch.py
git commit -m "feat(chat): stream thread revision changes"
```

---

### Task 2: Watch stream limits, auth and keepalive

**Files:**
- Modify: `studio/backend/routes/chat_watch.py`
- Test: `studio/backend/tests/test_chat_watch.py`

**Interfaces:**
- Produces: the same route; adds `event: keepalive` frames (comment lines) every `keepalive_ms`, a 401 for no session, and a 422 for more than 50 thread ids.

- [ ] **Step 1: Write the failing tests**

```python
def test_watch_rejects_unauthenticated(client): ...
def test_watch_rejects_more_than_50_thread_ids(client): ...
def test_watch_emits_keepalive_without_changes(monkeypatch): ...
```

- [ ] **Step 2: Run them, expect failure**

`pytest studio/backend/tests/test_chat_watch.py -k "unauthenticated or 50 or keepalive" -v` → FAIL.

- [ ] **Step 3: Implement**

Reuse `auth` dependency from `chat_history.py`; validate count with `_REVISION_THREADS_MAX`; yield `": keepalive\n\n"` on the keepalive interval.

- [ ] **Step 4: Pass and commit**

`pytest studio/backend/tests/test_chat_watch.py -v` → PASS.

```bash
git add studio/backend/routes/chat_watch.py studio/backend/tests/test_chat_watch.py
git commit -m "feat(chat): auth, limits and keepalive for the watch stream"
```

---

### Task 3: Two watchers, one write (backend)

**Files:**
- Test: `studio/backend/tests/test_chat_watch.py`

**Interfaces:**
- Consumes: `chat_watch_frames` from Task 1.

- [ ] **Step 1: Write the failing test**

```python
async def test_two_watchers_both_see_one_write():
    # two generators on the same thread, one write, both yield a frame with the new revision
```

- [ ] **Step 2: Run it, expect failure if the generator caches state globally**

`pytest studio/backend/tests/test_chat_watch.py -k two_watchers -v`.

- [ ] **Step 3: Fix if needed**

Each generator call must keep its own last-seen state; no module-level memo.

- [ ] **Step 4: Pass and commit**

```bash
git add studio/backend/tests/test_chat_watch.py studio/backend/routes/chat_watch.py
git commit -m "test(chat): two watchers receive one revision change"
```

---

### Task 4: Frontend watcher client

**Files:**
- Create: `studio/frontend/src/features/chat/api/chat-watch-api.ts`
- Test: `studio/frontend/tests/chat-watch-api.test.ts`

**Interfaces:**
- Consumes: `readSseJsonEvents<T>(body, stallMs?)` from `@/lib/sse-json-events`, `apiUrl` and `authFetch`.
- Produces:
  `export type ChatRevisionFrame = { global: number; threads: Record<string, number>; after: number };`
  `export async function watchChatRevisions(opts: { threadIds: string[]; after: number; signal: AbortSignal; onFrame: (frame: ChatRevisionFrame) => void }): Promise<void>`

- [ ] **Step 1: Write the failing test**

```ts
test("watchChatRevisions forwards each frame and stops on abort", async () => {
  // stub global fetch to return a ReadableStream of two SSE frames, then close
  // assert onFrame called twice with the parsed objects, and that the request URL
  // contains every threadId and after=7, and that an AbortSignal ends the loop
});
```

- [ ] **Step 2: Run it, expect failure**

`node --experimental-strip-types --test tests/chat-watch-api.test.ts` → module not found.

- [ ] **Step 3: Implement**

Build the URL with `apiUrl("/api/chat/watch")`, one `threadId` param per id, `after`; call `authFetch` with `accept: text/event-stream` and the caller's `signal`; iterate `readSseJsonEvents<ChatRevisionFrame>(response.body!)` and call `onFrame`.

- [ ] **Step 4: Pass and commit**

```bash
git add studio/frontend/src/features/chat/api/chat-watch-api.ts studio/frontend/tests/chat-watch-api.test.ts
git commit -m "feat(chat): watch thread revisions over SSE"
```

---

### Task 5: Replace the poll with the watch (open thread and sidebar)

**Files:**
- Modify: `studio/frontend/src/features/chat/utils/remote-history-watch.ts`
- Modify: `studio/frontend/src/features/chat/utils/remote-history-sync.ts`
- Test: `studio/frontend/tests/remote-history-watch.test.ts` (extend the existing suite)

**Interfaces:**
- Consumes: `watchChatRevisions` from Task 4; existing `createRemoteHistorySync` callbacks.
- Produces: `watchRemoteHistory` subscribes first and starts the existing interval only after the stream ends or errors; on each frame it calls the same `onGlobalChanged`/`onThreadChanged` paths the poll uses, and records `frame.after` as the next cursor.

- [ ] **Step 1: Write the failing test**

```ts
test("a watch frame dispatches the same change as a poll tick", ...);
test("a failed stream falls back to the 4s interval", ...);
test("own writes do not dispatch a refetch", ...);
```

- [ ] **Step 2: Run them, expect failure**

`node --experimental-strip-types --test tests/remote-history-watch.test.ts`.

- [ ] **Step 3: Implement**

Keep `REMOTE_HISTORY_POLL_MS` and the interval as fallback; do not change `remote-history-sync.ts` semantics beyond accepting an initial cursor.

- [ ] **Step 4: Pass**

Run the file, then the focused set:
`node --experimental-strip-types --test tests/remote-history-watch.test.ts tests/remote-history-sync.test.ts tests/remote-pairing-lifecycle.test.ts` → PASS.

- [ ] **Step 5: Commit**

```bash
git add studio/frontend/src/features/chat/utils/remote-history-watch.ts studio/frontend/src/features/chat/utils/remote-history-sync.ts studio/frontend/tests/remote-history-watch.test.ts
git commit -m "feat(chat): push revision changes instead of polling"
```

---

### Task 6: Hidden-tab pause and reconnect cursor

**Files:**
- Modify: `studio/frontend/src/features/chat/utils/remote-history-watch.ts`
- Test: `studio/frontend/tests/remote-history-watch.test.ts`

**Interfaces:**
- Produces: the watch aborts on `document.visibilityState === "hidden"` and resubscribes with the last `after` on visible.

- [ ] **Step 1: Write the failing tests**

```ts
test("a hidden document stops the stream", ...);
test("becoming visible resubscribes from the last revision", ...);
```

- [ ] **Step 2: Implement, pass, commit**

```bash
git commit -m "fix(chat): pause the watch while the tab is hidden"
```

---

### Task 7: Record the change

**Files:**
- Modify: `docs/superpowers/verification/2026-11-26-desktop-remote-pairing.md`
- Modify: `docs/superpowers/plans/2026-11-28-live-chat-watch.md` (tick boxes)

- [ ] **Step 1: Note the new endpoint, the fallback behaviour, and the measured latency** (state the polling interval the tests prove, not a guess).
- [ ] **Step 2: Commit**

```bash
git commit -m "docs: record the live chat watch"
```

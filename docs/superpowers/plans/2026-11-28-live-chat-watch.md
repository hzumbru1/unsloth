# Live Chat Watch Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Make a chat open on two devices update in about a second instead of up to twelve, by pushing revision changes over one authenticated server stream instead of polling every four seconds per client.

**Architecture:** The backend already keeps a per-thread and global change counter (`chat_history_revisions`, bumped by SQLite triggers) and exposes it at `GET /api/chat/revision` as `{revision, threads}`. This plan adds a **POST** SSE endpoint that watches the same counters and emits a frame when they move, and changes the frontend's existing scheduler so an incoming frame runs the *existing* `sync.poll()` instead of the stream re-implementing any sync logic. The 4-second interval stays as the fallback. Honest load note: the client stops issuing one request per four seconds, but the server now reads the counter about once a second per open watcher, so DB reads rise while requests and latency fall. A shared server-side poller fanned out to subscribers is the follow-up if that shows up in measurements. This is not yet the full event log: content still comes from the existing fetch, and a client attached to a live run keeps using the run's own replay stream.

**Tech Stack:** Python 3.12 / FastAPI / SQLite (`studio/backend`), TypeScript + React (`studio/frontend`), Node's built-in test runner with `--experimental-strip-types`.

**Spec:** `docs/superpowers/specs/2026-11-28-remote-executor-design.md` (sections "Chat as an event stream" and "Continuity").

## Verified interfaces (checked against the indexed tree, 2026-11-29)

- `GET /api/chat/revision` â†’ `chat_history_revision(thread_id: list[str] = Query(alias="threadId"), current_subject: str = Depends(get_current_subject))` at `studio/backend/routes/chat_history.py:954-965`; returns `ChatHistoryRevisionResponse { revision: int; threads: dict[str, int] }` (`:948-950`); more than `_REVISION_THREADS_MAX = 50` ids raises **400** (`:945`, `:959-963`).
- `get_chat_history_revisions(thread_ids) -> tuple[int, dict[str, int]]` at `storage/studio_db.py:2810-2826`.
- SSE pattern to copy: `chat_generation_events` at `routes/chat_generation_runs.py:497-579` â€” it captures `current_account()` before returning the response and wraps blocking reads in `run_as(account, ...)` when `installation_has_managed_accounts()`, because `run_in_executor` does not copy context vars.
- Frontend revision type: `RemoteHistoryRevision { revision: number; threads: Record<string, number> }` at `utils/remote-history-sync.ts:6-9`.
- `getChatHistoryRevision(threadIds, signal?)` at `api/chat-api.ts:1169-1182` returns `null` on 404/405 (older server), and is the feature-detection pattern to follow.
- `watchRemoteHistory` at `utils/remote-history-watch.ts:67-86`; `start()` (`:38-64`) sets `timer = setInterval(poll, REMOTE_HISTORY_POLL_MS)`, subscribes `subscribeOwnChatHistoryWrites(current.noteOwnWrite)`, and handles `visibilitychange`.
- `createRemoteHistorySync` at `utils/remote-history-sync.ts:60-226` owns own-write suppression (`ownWrites`, `advance`, `threadSteps`, `synced`), stale-snapshot handling, and single-flight `poll()`. **Do not rewrite it.**
- Existing test file: `studio/frontend/tests/remote-history-sync.test.ts`. There is no `remote-history-watch.test.ts`.

## Global Constraints

- New files are AGPL-3.0-only with the same SPDX header as neighbouring files; the combined tree stays AGPL-3.0-only.
- The revision counter stays a change counter, not a content version. Do not add content to it.
- `createRemoteHistorySync` keeps its semantics. The stream drives it; it does not re-implement it.
- `REMOTE_HISTORY_POLL_MS` and the interval stay as the fallback. A 404/405 from the watch endpoint means an older server: fall back silently, as `getChatHistoryRevision` already does.
- Own-write suppression must survive: a client must not refetch because of its own write.
- First-party event streams are **POST**, not GET: Quick Tunnels buffer a GET stream and deliver no
  first byte until it closes (`tests/test_quick_tunnel_streaming_routes.py`). The watch endpoint
  must follow `chat_generation_events`.
- No new dependency. Use FastAPI `StreamingResponse` and the existing `readSseJsonEvents`.
- Frontend tests: `node --experimental-strip-types --test <file>`; backend: the project venv's `pytest`.

## Review Focus

- Account context inside the stream: a managed-account install must read the right database, and `run_in_executor` does not carry context vars.
- Two watchers on one thread must both see one write; the generator must keep per-call state.
- A hidden tab must not hold a busy stream, and must resume from the last revision, not refetch blindly on reconnect.
- A stream that dies mid-frame must fall back to the interval without clearing the sync engine's own-write state.
- More than 50 watched threads must fail the same way the revision route does (400), not silently truncate.

---

### Task 1: Watch stream (backend)

**Files:**
- Create: `studio/backend/routes/chat_watch.py`
- Modify: `studio/backend/main.py` (register the router next to `chat_history_router`, ~`:2267`)
- Test: `studio/backend/tests/test_chat_watch.py`

**Interfaces:**
- Consumes: `get_chat_history_revisions(thread_ids: list[str]) -> tuple[int, dict[str, int]]`; `_REVISION_THREADS_MAX` from `routes/chat_history.py`; `get_current_subject`; `current_account`, `run_as`, `installation_has_managed_accounts` as used by `chat_generation_events`.
- Produces: `POST /api/chat/watch?threadId=<id>&after=<int>` â†’ `text/event-stream`, frame
  `data: {"revision": <int>, "threads": {"<id>": <int>}}`, and
  `chat_watch_frames(thread_ids, after, *, read_revisions, poll_ms=750, keepalive_ms=15000)`.

- [x] **Step 1: Write the failing test**

```python
def test_watch_emits_a_frame_after_a_write(tmp_path):
    # seed a thread + first message, capture its revision
    # start chat_watch_frames([thread], after=rev, read_revisions=real_read, poll_ms=50)
    # write a second message, then take the first frame
    assert frame["threads"][thread_id] > rev
    assert frame["revision"] == max(frame["threads"].values(), default=frame["revision"])
```

- [x] **Step 2: Run it, expect failure**

`pytest studio/backend/tests/test_chat_watch.py -k watch_emits -v` â†’ import error.

- [x] **Step 3: Implement**

Generator: loop, read revisions, yield only on change, sleep `poll_ms`, yield `": keep-alive\n\n"` on the keepalive interval. Route: validate `after >= 0`, raise `HTTPException(400, f"At most {_REVISION_THREADS_MAX} thread ids per request")` above the limit, capture `account = current_account()` before the response, and inside the stream read through `run_as(account, ...)` when `installation_has_managed_accounts()`. Return `StreamingResponse(..., media_type="text/event-stream")` with `Cache-Control: no-cache` and `X-Accel-Buffering: no`.

- [x] **Step 4: Pass and commit**

```bash
git add studio/backend/routes/chat_watch.py studio/backend/main.py studio/backend/tests/test_chat_watch.py
git commit -m "feat(chat): stream revision changes"
```

---

### Task 2: Tunnel-safe verb, limits, auth, keepalive (absorbs the Task 1 review)

**Files:**
- Modify: `studio/backend/routes/chat_watch.py`
- Modify: `studio/backend/tests/test_chat_watch.py`

**Interfaces:** `POST /api/chat/watch` (GET is removed: Quick Tunnels buffer GET SSE until close); 401 without a session; 400 above 50 ids; keepalive frames with no changes; an explicit snapshot frame when `revision < after`; injectable `keepalive_ms` for tests.

**Why the verb changes:** `tests/test_quick_tunnel_streaming_routes.py` records that a GET stream through a Quick Tunnel delivers no first byte until it closes, and every first-party stream in this repo is POST for that reason (`chat_generation_events`, `research_runs`, `rag`, `export`, `training`). A GET watch would silently do nothing on the remote path this feature exists for.

- [x] **Step 1: Write the failing tests**

```python
def test_watch_is_post_only(client): ...          # GET returns 405; POST with a finite stub streams
def test_watch_rejects_unauthenticated(client): ...  # POST, no session â†’ 401 before the body starts
def test_watch_rejects_more_than_50_thread_ids(client): ...  # POST â†’ 400, same body shape as /api/chat/revision
def test_watch_emits_a_baseline_when_after_is_ahead(): ...  # revision < after â†’ one snapshot frame, then silence
async def test_watch_keeps_alive_without_changes(): ...  # generator with keepalive_ms=20 starts with ":"
```

For route-level tests that must observe a stream, pass a short finite iterator through a dependency override (or `client.stream(...)` and close after the first frame); `client.get("/api/chat/watch")` would block forever on the real generator. 401 and 400 raise before the response starts and are safe.

- [x] **Step 2: Run, expect failure** â€” the verb test fails immediately; the keepalive test needs the injected interval to exist.

- [x] **Step 3: Implement**
  - Change the decorator to `@router.post("/watch")`; do not register GET.
  - Add `keepalive_ms` as a route parameter with a default, forwarded to the generator, so tests can shorten it without sleeping 15 s.
  - In the generator, when the first read shows `revision < after`, emit one snapshot frame and continue from there (a client resuming a cursor from a reset or re-installed database must not stall).
  - Keep the 400 body identical to `chat_history_revision`.

- [x] **Step 4: Pass and commit**

```bash
pytest studio/backend/tests/test_chat_watch.py -v
git add studio/backend/routes/chat_watch.py studio/backend/tests/test_chat_watch.py
git commit -m "fix(chat): POST-only watch stream, baseline cursor and keepalive tests"
```

- [x] **Step 5: Extend the frame tests** (same task, same commit style)
  - an unchanged start emits nothing;
  - the poll after an emitted frame emits no second data frame;
  - `after=0` baselines existing history;
  - the counter assertion is `revision >= max(threads.values())`, not equality.

```bash
git commit -m "test(chat): pin one frame per change and the cursor cases"
```

---

### Task 3: Two watchers, baseline-then-write, and Task 2 cleanup

**Files:** `studio/backend/tests/test_chat_watch.py`, plus a small cleanup in `studio/backend/routes/chat_watch.py`

Absorbs the Task 2 review:

1. **The missing case (Important).** `test_watch_baseline_then_a_later_write_emits_again`: scripted reads `(50, â€¦)`, `(50, â€¦)`, `(60, â€¦)` with `after=100`; assert frames are exactly `50` then `60` and that only three reads happened. Do **not** use the quiet-window helper â€” cancelling the `anext` closes the generator.
2. **Two watchers.** Two generators over the same ids, one scripted write, both yield the new revision. This is the regression guard against module-level cursor state.
3. **keepalive validation.** `POST keepalive_ms=0` and `-5` â†’ 422, with the generator stub never called.
4. **End-to-end wiring.** One route test with the real generator: `POST ?after=<seeded revision + 1>` yields exactly one frame and the client closes.
5. **Cleanup.** Delete the unused `_take_first` helper. Either delete the `first_read`/`baseline` locals as dead (the general `revision != after` rule already covers the case) or keep them with a test that fails without them; prefer deleting.

- [x] **Step 1: Write the tests above, expect the baseline-then-write and keepalive cases to fail or be absent.**
- [x] **Step 2: Implement the cleanup if the tests allow it.**
- [x] **Step 3: Run the file and the neighbouring guards.**
- [x] **Step 4: Commit**

```bash
git commit -m "test(chat): baseline-then-write, two watchers and keepalive limits"
```

---

### Task 4: Frontend stream client

**Files:**
- Create: `studio/frontend/src/features/chat/api/chat-watch-api.ts`
- Test: `studio/frontend/tests/live-chat-watch.test.ts`

**Interfaces:**
- Consumes: `readSseJsonEvents<T>` (`@/lib/sse-json-events`), `apiUrl`, `authFetch`, `RemoteHistoryRevision`.
- Produces:
  `export type ChatWatchResult = "closed" | "unsupported";`
  `export async function watchChatRevisions(opts: { threadIds: string[]; after: number; signal: AbortSignal; onFrame: (frame: RemoteHistoryRevision) => void }): Promise<ChatWatchResult>`

- [x] **Step 1: Write the failing test**

```ts
test("forwards each frame and reports unsupported on 404", async () => { ... });
test("stops when the signal aborts", async () => { ... });
```

- [x] **Step 2: Run, expect failure** â€” `node --experimental-strip-types --test tests/live-chat-watch.test.ts`.
- [x] **Step 3: Implement** â€” `POST` `/api/chat/watch` with one `threadId` per id and `after`; `authFetch` with `method: "POST"`, `accept: text/event-stream` and an empty JSON body; 404/405 â†’ `"unsupported"`; iterate frames; return `"closed"` when the body ends.
- [x] **Step 4: Pass and commit** â€” `git commit -m "feat(chat): watch revision changes over SSE"`.

---

### Task 5: Drive the existing poll from the stream

**Files:**
- Modify: `studio/frontend/src/features/chat/utils/remote-history-watch.ts`
- Test: `studio/frontend/tests/remote-history-sync.test.ts` (extend) and `studio/frontend/tests/live-chat-watch.test.ts`

**Interfaces:**
- Consumes: `watchChatRevisions` (Task 4) and the module's existing `sync`, `start()`, `detach`.
- Produces: `start(sync)` opens the watch for the current thread ids and calls `sync.poll()` on each frame; on `"closed"`/error it keeps the interval; on `"unsupported"` it stops trying. `detach()` aborts the stream.

- [x] **Step 1: Write the failing tests** â€” a frame causes exactly one `poll()`; a closed stream leaves the interval running; an unsupported endpoint stops retrying.
- [x] **Step 2: Run, expect failure.**
- [x] **Step 3: Implement.** Keep `sync.noteOwnWrite` wiring and `sync.poll` untouched; the stream is a trigger, not a replacement. Rebuild the watch subscription when the watched thread ids change (the engine recomputes ids per poll, so pass a getter and resubscribe on change).
  - **Cursor rule:** adopt `frame.revision` verbatim, even when it is *lower* than the previous cursor (a reset database emits one snapshot below the client's cursor, then idles). Never `max(previous, frame.revision)` â€” that would re-send an ahead cursor on every reconnect. Always use the global `revision`, never a per-thread value.
  - **Cap:** at most 50 ids per request; the server returns 400 above that, which is not "unsupported". Truncate deterministically and keep the sidebar's empty set as the global watch.
  - **Liveness:** the server sends no data on an unchanged chat and only a keepalive comment after 15 s, and `readSseJsonEvents` drops comment frames. Pass a stall timeout comfortably above 15 s (45 s) so a silently dead socket becomes `"closed"` and the interval takes over, rather than hanging or flapping on a healthy idle stream.
  - **Seeding:** attach with the last known revision when there is one, so an unchanged attach stays silent; start at `0`, never `-1`.
  - **Two-line hardening in `chat-watch-api.ts`:** cancel the response body on any non-ok status (not only 404/405), and guard `iterator.return()` with `.catch(() => undefined)` so a rejection there cannot mask the result.
- [x] **Step 4: Pass** â€” run `tests/remote-history-sync.test.ts`, `tests/live-chat-watch.test.ts`, `tests/sidebar-server-paging.test.ts`, `tests/sidebar-row-pages-races.test.ts`.
- [x] **Step 5: Commit** â€” `git commit -m "feat(chat): trigger sync on pushed revisions"`.

---

### Task 6: Visibility, reconnect, and the Task 5 state defects

**Files:**
- Modify: `studio/frontend/src/features/chat/utils/remote-history-watch.ts`
- Modify: `studio/frontend/src/features/chat/api/chat-watch-api.ts` (two hardening lines)
- Test: `studio/frontend/tests/live-chat-watch.test.ts`

Absorbs the Task 5 review:

1. **Stall abort leaves "attached" state (Important).** The 45 s timer aborts the stream, and both settle handlers bail on `!alive()` before clearing the stall and the controller, so `controller` stays non-null and the stall handle is never cleared. Clear both outside that early return (a generation-checked `finally`), and route every stop through one function that clears the stall, nulls the controller, and bumps the generation.
2. **Hidden tabs keep the stream (Important).** `poll()` calls `ensureWatch()` before `sync.poll()`'s visibility guard, so a hidden tab keeps its SSE open and `start()` can open one while hidden. On `visibilitychange` to hidden: stop the watch (and clear the stall). On visible: reattach with `watchCursor`.
3. **Tell apart why a stream ended.** "closed" from a network error and "closed" from an abort we caused look identical. The single teardown bumps a generation; a settle whose generation is stale is ignored, and only a non-intentional settle schedules a retry. (No separate reason flag: the generation counter is the mechanism, and a flag that is never read is worse than none.)
4. **Backoff.** Start 15 s, double to 60 s, reset on a received frame; clear it in `detach`; never arm it when `watchUnsupported` is set; never reopen synchronously from the settle handler.
5. **Two hardening lines in `chat-watch-api.ts`:** cancel the body on any non-ok status, and `await iterator.return?.(undefined).catch(() => undefined)`.
6. **Close the Task 5 test gaps** (each was mutation-verified as invisible): a frame arriving after `detach()` must not poll; an interval tick with a live stream must not add an attach; `clearStall` runs on detach and close; `armStall` runs per frame; the own-write subscription receives `sync.noteOwnWrite`; hide â†’ signal aborted, stall cleared, no reconnect scheduled; visible â†’ resubscribe with `after` equal to the last frame revision.

- [x] **Step 1: Write the failing tests above** (the hidden case needs `visibilityState = "hidden"`).
- [x] **Step 2: Implement 1â€“5, keeping one poll per frame and the single-flight property.**
- [x] **Step 3: Pass** â€” `tests/live-chat-watch.test.ts`, `tests/remote-history-sync.test.ts`, `tests/sidebar-server-paging.test.ts`, `tests/sidebar-row-pages-races.test.ts`, plus typecheck.
- [x] **Step 4: Commit** â€” `git commit -m "fix(chat): pause the watch while hidden and resume from the cursor"`.

---

### Task 7: Record it

**Files:**
- Modify: `docs/superpowers/verification/2026-11-26-desktop-remote-pairing.md`
- Modify: this plan (tick boxes)

- [x] **Step 1: Note the endpoint, its POST verb and why, the fallback, the design latency (750 ms poll plus one fetch, marked unmeasured), and the per-watcher read rate.** State 750 ms (the code's interval), and say GET is "not served" rather than "405": with the frontend mounted the SPA catch-all answers 404. Name the shared-poller follow-up if the read rate matters.
- [x] **Step 2: Commit** â€” `git commit -m "docs: record the live chat watch"`.

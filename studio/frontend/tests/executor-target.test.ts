// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

// Per-chat executor target: the controller is plain and injected, so the
// network never runs in these tests.

import assert from "node:assert/strict";
import test from "node:test";

import {
  createExecutorTargetController,
  executorTargetBlockedError,
  executorTargetLabel,
  executorTargetReason,
  lastSeenLabel,
  type ExecutorTargetNode,
} from "../src/features/chat/executor-target.ts";

const NOW = 1_700_000_000_000;
const NODE_ID = "a".repeat(64);
const OTHER_NODE_ID = "b".repeat(64);

function node(overrides: Partial<ExecutorTargetNode> = {}): ExecutorTargetNode {
  return {
    node_install_id: NODE_ID,
    display_name: "office-desktop",
    paired_at: NOW - 3_600_000,
    revoked_at: null,
    capabilities: { os: "linux", shell: "bash", tools: [] },
    version: "1",
    last_seen: NOW,
    executor_enabled: true,
    ...overrides,
  };
}

type Call = { method: string; path: string; body: unknown };

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function fakeFetch(
  routes: Record<string, Response | ((call: Call) => Response)>,
  calls: Call[],
) {
  return async (input: string, init?: RequestInit): Promise<Response> => {
    const call: Call = {
      method: init?.method ?? "GET",
      path: input,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    };
    calls.push(call);
    const route = routes[`${call.method} ${call.path}`];
    if (typeof route === "function") return route(call);
    if (route) return route;
    return jsonResponse(404, { detail: "not found" });
  };
}

test("loading a thread shows its stored target and the hub's nodes", async () => {
  const calls: Call[] = [];
  const controller = createExecutorTargetController({
    fetch: fakeFetch(
      {
        "GET /api/executor/nodes": jsonResponse(200, [node()]),
        "GET /api/chat/threads/thread-1": jsonResponse(200, {
          id: "thread-1",
          executor: NODE_ID,
        }),
      },
      calls,
    ),
    now: () => NOW,
  });

  await controller.load("thread-1");

  const state = controller.getState();
  assert.equal(state.threadId, "thread-1");
  assert.equal(state.executor, NODE_ID);
  assert.equal(state.nodes.length, 1);
  assert.equal(state.error, null);
  assert.equal(executorTargetLabel(state.executor, state.nodes), "office-desktop");
});

test("a thread with no target is plain chat", async () => {
  const calls: Call[] = [];
  const controller = createExecutorTargetController({
    fetch: fakeFetch(
      {
        "GET /api/executor/nodes": jsonResponse(200, [node()]),
        "GET /api/chat/threads/thread-1": jsonResponse(200, {
          id: "thread-1",
          executor: null,
        }),
      },
      calls,
    ),
    now: () => NOW,
  });

  await controller.load("thread-1");

  const state = controller.getState();
  assert.equal(state.executor, null);
  assert.equal(executorTargetLabel(state.executor, state.nodes), "Plain chat");
  assert.equal(executorTargetBlockedError(state.executor, state.nodes, NOW), null);
});

test("switching targets PATCHes the thread and keeps the new target", async () => {
  const calls: Call[] = [];
  const controller = createExecutorTargetController({
    fetch: fakeFetch(
      {
        "GET /api/executor/nodes": jsonResponse(200, [
          node(),
          node({ node_install_id: OTHER_NODE_ID, display_name: "home-desktop" }),
        ]),
        "GET /api/chat/threads/thread-1": jsonResponse(200, {
          id: "thread-1",
          executor: null,
        }),
        "PATCH /api/chat/threads/thread-1": (call) =>
          jsonResponse(200, {
            id: "thread-1",
            executor: (call.body as { executor?: string | null } | null)
              ?.executor,
          }),
      },
      calls,
    ),
    now: () => NOW,
  });

  await controller.load("thread-1");
  await controller.setExecutor(OTHER_NODE_ID);

  assert.equal(controller.getState().executor, OTHER_NODE_ID);
  assert.equal(controller.getState().error, null);
  const patch = calls.find((call) => call.method === "PATCH");
  assert.deepEqual(patch?.body, { executor: OTHER_NODE_ID });
});

test("a rejected switch keeps the previous target and shows the reason", async () => {
  const calls: Call[] = [];
  const controller = createExecutorTargetController({
    fetch: fakeFetch(
      {
        "GET /api/executor/nodes": jsonResponse(200, [node()]),
        "GET /api/chat/threads/thread-1": jsonResponse(200, {
          id: "thread-1",
          executor: null,
        }),
        "PATCH /api/chat/threads/thread-1": jsonResponse(409, {
          detail: "Executor target is unavailable: disabled",
        }),
      },
      calls,
    ),
    now: () => NOW,
  });

  await controller.load("thread-1");
  await controller.setExecutor(NODE_ID);

  assert.equal(controller.getState().executor, null);
  assert.equal(
    controller.getState().error,
    "Executor target is unavailable: disabled",
  );
});

test("a new unsaved chat has no target and the picker stays disabled", async () => {
  const calls: Call[] = [];
  const controller = createExecutorTargetController({
    fetch: fakeFetch({}, calls),
    now: () => NOW,
  });

  await controller.load(null);

  assert.equal(controller.getState().threadId, null);
  assert.equal(controller.getState().executor, null);
  assert.equal(calls.length, 0);
});

test("target usability follows the registry: revoked, disabled, stale, unknown", () => {
  assert.equal(executorTargetReason(node(), NOW), null);
  assert.equal(
    executorTargetReason(node({ revoked_at: NOW }), NOW),
    "revoked",
  );
  assert.equal(
    executorTargetReason(node({ executor_enabled: false }), NOW),
    "disabled",
  );
  assert.equal(
    executorTargetReason(node({ last_seen: NOW - 3_600_001 }), NOW),
    "stale",
  );
  assert.equal(executorTargetReason(node({ last_seen: null }), NOW), "stale");
  assert.equal(executorTargetReason(undefined, NOW), "unknown");
});

test("a stored target that went stale blocks with a visible reason", () => {
  const stale = node({ last_seen: NOW - 7_200_000 });
  const error = executorTargetBlockedError(NODE_ID, [stale], NOW);
  assert.match(error ?? "", /office-desktop is unavailable \(not seen recently\)/);
  assert.match(error ?? "", /will not run anywhere else/);
});

test("a revoked stored target blocks, a plain chat never does", () => {
  const revoked = node({ revoked_at: NOW });
  assert.match(
    executorTargetBlockedError(NODE_ID, [revoked], NOW) ?? "",
    /grant revoked/,
  );
  assert.equal(executorTargetBlockedError(null, [revoked], NOW), null);
});

test("last-seen ages read in minutes, hours, and days", () => {
  assert.equal(lastSeenLabel(NOW - 30_000, NOW), "seen just now");
  assert.equal(lastSeenLabel(NOW - 5 * 60_000, NOW), "seen 5m ago");
  assert.equal(lastSeenLabel(NOW - 3 * 3_600_000, NOW), "seen 3h ago");
  assert.equal(lastSeenLabel(NOW - 3 * 86_400_000, NOW), "seen 3d ago");
  assert.equal(lastSeenLabel(null, NOW), null);
});

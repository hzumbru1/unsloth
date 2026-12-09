// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

// The latest screen frame of a chat's executor node: the controller is
// plain and injected, so the network never runs in these tests.

import assert from "node:assert/strict";
import test from "node:test";

import {
  createExecutorFrameController,
  formatFrameCaption,
  frameDataUrl,
  type ExecutorFrame,
} from "../src/features/chat/executor-frame.ts";

const NODE_ID = "a".repeat(64);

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
      body: init?.body ? JSON.parse(String(init.body)) : null,
    };
    calls.push(call);
    const route = routes[`${call.method} ${call.path}`];
    if (typeof route === "function") return route(call);
    if (route) return route;
    return jsonResponse(404, { detail: "not found" });
  };
}

function frameResponse(
  overrides: Partial<Record<string, unknown>> = {},
): Record<string, unknown> {
  return {
    request_id: "req-1",
    node_install_id: NODE_ID,
    chat_id: "chat-1",
    data: "aGVsbG8=",
    mime_type: "image/jpeg",
    width: 1008,
    height: 616,
    display: 1,
    captured_at_ms: 1_800_000_000_000,
    ...overrides,
  };
}

test("load shows the chat's latest frame", async () => {
  const calls: Call[] = [];
  const controller = createExecutorFrameController({
    fetch: fakeFetch(
      {
        "GET /api/executor/frames?chat_id=chat-1": jsonResponse(
          200,
          frameResponse(),
        ),
      },
      calls,
    ),
  });
  await controller.load("chat-1");
  const state = controller.getState();
  assert.equal(state.frame?.width, 1008);
  assert.equal(state.frame?.height, 616);
  assert.equal(state.frame?.requestId, "req-1");
  assert.equal(state.error, null);
  assert.equal(state.loading, false);
});

test("load with no frame yet is not an error", async () => {
  const calls: Call[] = [];
  const controller = createExecutorFrameController({
    fetch: fakeFetch(
      {
        "GET /api/executor/frames?chat_id=chat-1": jsonResponse(404, {
          detail: "This chat has no screen frame yet.",
        }),
      },
      calls,
    ),
  });
  await controller.load("chat-1");
  const state = controller.getState();
  assert.equal(state.frame, null);
  assert.equal(state.error, null);
});

test("load rejects a frame without pixels", async () => {
  const calls: Call[] = [];
  const controller = createExecutorFrameController({
    fetch: fakeFetch(
      {
        "GET /api/executor/frames?chat_id=chat-1": jsonResponse(
          200,
          frameResponse({ data: "" }),
        ),
      },
      calls,
    ),
  });
  await controller.load("chat-1");
  assert.equal(controller.getState().frame, null);
});

test("load failure is shown, and a retry can succeed", async () => {
  const calls: Call[] = [];
  let attempts = 0;
  const controller = createExecutorFrameController({
    fetch: fakeFetch(
      {
        "GET /api/executor/frames?chat_id=chat-1": () => {
          attempts += 1;
          return attempts === 1
            ? jsonResponse(500, { detail: "boom" })
            : jsonResponse(200, frameResponse());
        },
      },
      calls,
    ),
  });
  await controller.load("chat-1");
  assert.equal(controller.getState().error, "Could not load the node's screen.");
  await controller.refresh();
  assert.equal(controller.getState().error, null);
  assert.equal(controller.getState().frame?.width, 1008);
});

test("takeScreenshot posts a screenshot request, then refreshes", async () => {
  const calls: Call[] = [];
  const controller = createExecutorFrameController({
    fetch: fakeFetch(
      {
        [`POST /api/executor/nodes/${NODE_ID}/tool-request`]: (call) => {
          const body = call.body as Record<string, unknown>;
          assert.equal(body.tool, "screenshot");
          assert.equal(body.chat_id, "chat-1");
          assert.deepEqual(body.args, { action: "screenshot" });
          assert.equal(body.deadline_ms, 1_800_000_030_000);
          return jsonResponse(200, { status: "ok" });
        },
        "GET /api/executor/frames?chat_id=chat-1": jsonResponse(
          200,
          frameResponse(),
        ),
      },
      calls,
    ),
    now: () => 1_800_000_000_000,
  });
  await controller.load("chat-1");
  const ok = await controller.takeScreenshot({
    nodeId: NODE_ID,
    chatId: "chat-1",
  });
  assert.equal(ok, true);
  assert.equal(controller.getState().frame?.requestId, "req-1");
  assert.equal(controller.getState().takingScreenshot, false);
  assert.equal(controller.getState().error, null);
});

test("takeScreenshot failure names the refusal", async () => {
  const calls: Call[] = [];
  const controller = createExecutorFrameController({
    fetch: fakeFetch(
      {
        [`POST /api/executor/nodes/${NODE_ID}/tool-request`]: jsonResponse(
          409,
          { detail: "Executor node is already running 2 command(s) (limit 2)." },
        ),
      },
      calls,
    ),
  });
  const ok = await controller.takeScreenshot({
    nodeId: NODE_ID,
    chatId: "chat-1",
  });
  assert.equal(ok, false);
  assert.equal(
    controller.getState().error,
    "Executor node is already running 2 command(s) (limit 2).",
  );
});

test("frame helpers build the image source and caption", () => {
  const frame: ExecutorFrame = {
    requestId: "req-1",
    nodeInstallId: NODE_ID,
    width: 1008,
    height: 616,
    display: 1,
    capturedAtMs: 1_800_000_000_000,
    data: "aGVsbG8=",
  };
  assert.equal(frameDataUrl(frame), "data:image/jpeg;base64,aGVsbG8=");
  assert.match(formatFrameCaption(frame), /^1008×616 · display 1 · /);
});

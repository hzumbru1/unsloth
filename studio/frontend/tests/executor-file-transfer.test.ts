// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

// File transfers to a chat's executor node: the controller is plain and
// injected, so the network never runs in these tests.

import assert from "node:assert/strict";
import test from "node:test";

import {
  createExecutorFileTransferController,
  formatTransferBytes,
  transferPercent,
  transferReasonFromDetail,
} from "../src/features/chat/executor-file-transfer.ts";

const NODE_ID = "a".repeat(64);

type Call = { method: string; path: string; body: unknown };

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function fakeFetch(
  routes: Record<string, Response | ((call: Call) => Response | Promise<Response>)>,
  calls: Call[],
) {
  return async (input: string, init?: RequestInit): Promise<Response> => {
    const call: Call = {
      method: init?.method ?? "GET",
      path: input,
      body: undefined,
    };
    if (init?.body instanceof FormData) {
      const fields: Record<string, unknown> = {};
      for (const [key, value] of init.body.entries()) {
        fields[key] = value instanceof File ? `file:${value.name}` : value;
      }
      call.body = fields;
    } else if (typeof init?.body === "string") {
      try {
        call.body = JSON.parse(init.body);
      } catch {
        call.body = init.body;
      }
    }
    calls.push(call);
    const route = routes[`${call.method} ${call.path}`];
    if (typeof route === "function") return route(call);
    if (route) return route;
    return jsonResponse(404, { detail: "not found" });
  };
}

function statusResponse(status: string, transferred: number, total: number) {
  return jsonResponse(200, {
    transfer_id: "t-1",
    status,
    transferred_bytes: transferred,
    total_size: total,
    sha256: "ab".repeat(32),
  });
}

test("formatting: bytes and percent", () => {
  assert.equal(formatTransferBytes(null), "—");
  assert.equal(formatTransferBytes(512), "512 B");
  assert.equal(formatTransferBytes(25 * 1024), "25.0 KB");
  assert.equal(formatTransferBytes(10_500_000), "10.0 MB");
  assert.equal(formatTransferBytes(2 * 1024 * 1024 * 1024), "2.0 GB");
  assert.equal(transferPercent(0, 100), 0);
  assert.equal(transferPercent(50, 100), 50);
  assert.equal(transferPercent(150, 100), 100);
  assert.equal(transferPercent(10, null), null);
  assert.equal(
    transferReasonFromDetail("The transfer was refused (tier_denied): nope."),
    "tier_denied",
  );
  assert.equal(transferReasonFromDetail("plain failure"), null);
});

test("an upload completes and the progress row sees the terminal state", async () => {
  const calls: Call[] = [];
  const file = new File(["hello world"], "report.txt", { type: "text/plain" });
  const controller = createExecutorFileTransferController({
    fetch: fakeFetch(
      {
        "POST /api/executor/nodes/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/files/upload":
          jsonResponse(200, {
            transfer_id: "t-1",
            status: "completed",
            direction: "upload",
            path: "report.txt",
            size: 11,
            sha256: "ab".repeat(32),
          }),
        "GET /api/executor/transfers/t-1": statusResponse("completed", 11, 11),
      },
      calls,
    ),
    delay: () => Promise.resolve(),
    mintTransferId: () => "t-1",
  });

  const result = await controller.upload({
    nodeId: NODE_ID,
    chatId: "chat-1",
    file,
    path: "report.txt",
  });
  assert.equal(result.status, "completed");
  assert.equal(result.size, 11);
  const state = controller.getState();
  assert.equal(state.status, "completed");
  assert.equal(state.path, "report.txt");
  assert.equal(state.fileName, "report.txt");
  assert.equal(state.transferredBytes, 11);
  assert.equal(state.totalBytes, 11);
  const post = calls.find((call) => call.method === "POST");
  assert.ok(post);
  assert.deepEqual(post?.body, {
    chat_id: "chat-1",
    path: "report.txt",
    transfer_id: "t-1",
    approved: "false",
    file: "file:report.txt",
  });
});

test("an upload refusal names its reason in the state", async () => {
  const calls: Call[] = [];
  const file = new File(["hello"], "report.txt", { type: "text/plain" });
  const controller = createExecutorFileTransferController({
    fetch: fakeFetch(
      {
        "POST /api/executor/nodes/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/files/upload":
          jsonResponse(409, {
            detail:
              "The transfer was refused (tier_denied): Tier 'Restricted' does not allow writes.",
          }),
      },
      calls,
    ),
    delay: () => Promise.resolve(),
    mintTransferId: () => "t-1",
  });

  await assert.rejects(
    controller.upload({
      nodeId: NODE_ID,
      chatId: "chat-1",
      file,
      path: "report.txt",
    }),
    /tier_denied/,
  );
  const state = controller.getState();
  assert.equal(state.status, "failed");
  assert.equal(state.reason, "tier_denied");
  assert.match(state.error ?? "", /Restricted/);
});

test("a download returns the bytes and the filename", async () => {
  const calls: Call[] = [];
  const body = new Blob(["hello world"], { type: "application/octet-stream" });
  const controller = createExecutorFileTransferController({
    fetch: fakeFetch(
      {
        "POST /api/executor/nodes/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/files/download":
          new Response(body, {
            status: 200,
            headers: {
              "Content-Disposition": 'attachment; filename="report.txt"',
              "X-Transfer-Sha256": "ab".repeat(32),
            },
          }),
        "GET /api/executor/transfers/t-1": statusResponse("completed", 11, 11),
      },
      calls,
    ),
    delay: () => Promise.resolve(),
    mintTransferId: () => "t-1",
  });

  const result = await controller.download({
    nodeId: NODE_ID,
    chatId: "chat-1",
    path: "report.txt",
  });
  assert.equal(result.filename, "report.txt");
  assert.equal(await result.blob.text(), "hello world");
  assert.equal(result.sha256, "ab".repeat(32));
  assert.equal(controller.getState().status, "completed");
  const post = calls.find((call) => call.method === "POST");
  assert.deepEqual(post?.body, {
    chat_id: "chat-1",
    path: "report.txt",
    transfer_id: "t-1",
    approved: false,
  });
});

test("cancelling reports the transfer as cancelled, not failed", async () => {
  const calls: Call[] = [];
  let resolveUpload: (response: Response) => void = () => {};
  const uploadPromise = new Promise<Response>((resolve) => {
    resolveUpload = resolve;
  });
  const file = new File(["hello"], "report.txt", { type: "text/plain" });
  const controller = createExecutorFileTransferController({
    fetch: fakeFetch(
      {
        "POST /api/executor/nodes/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/files/upload":
          () => uploadPromise,
        "POST /api/executor/transfers/t-1/cancel": jsonResponse(200, {
          cancelled: true,
        }),
        "GET /api/executor/transfers/t-1": statusResponse("active", 0, 5),
      },
      calls,
    ),
    // A real delay: an immediate one would spin the poll loop on
    // microtasks and starve the timer that resolves the upload below.
    delay: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    mintTransferId: () => "t-1",
  });

  const pending = controller.upload({
    nodeId: NODE_ID,
    chatId: "chat-1",
    file,
    path: "report.txt",
  });
  // Let the upload start and the poll loop run once.
  await new Promise((resolve) => setTimeout(resolve, 10));
  assert.equal(controller.getState().status, "active");
  assert.equal(await controller.cancel(), true);
  resolveUpload(
    jsonResponse(409, { detail: "The transfer was cancelled." }),
  );
  await assert.rejects(pending, /cancelled/);
  assert.equal(controller.getState().status, "cancelled");
  assert.equal(controller.getState().reason, "cancelled");
});

test("cancelling with no active transfer does nothing", async () => {
  const controller = createExecutorFileTransferController({
    fetch: fakeFetch({}, []),
    delay: () => Promise.resolve(),
  });
  assert.equal(await controller.cancel(), false);
  assert.equal(controller.getState().status, "idle");
});

test("an empty path is refused before any fetch", async () => {
  const calls: Call[] = [];
  const file = new File(["hello"], "report.txt", { type: "text/plain" });
  const controller = createExecutorFileTransferController({
    fetch: fakeFetch({}, calls),
    delay: () => Promise.resolve(),
  });
  await assert.rejects(
    controller.upload({ nodeId: NODE_ID, chatId: "chat-1", file, path: "  " }),
    /needs a file path/,
  );
  await assert.rejects(
    controller.download({ nodeId: NODE_ID, chatId: "chat-1", path: "" }),
    /needs a file path/,
  );
  assert.equal(calls.length, 0);
});

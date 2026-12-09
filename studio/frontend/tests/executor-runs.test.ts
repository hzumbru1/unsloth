// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

// Durable executor runs for a chat: the controller is plain and injected,
// so the network never runs in these tests.

import assert from "node:assert/strict";
import test from "node:test";

import {
  createExecutorRunsController,
  formatRunOutcome,
  formatRunSandbox,
  isRunTerminal,
  midRunSwitchNote,
  runStatusLabel,
  type ExecutorRun,
} from "../src/features/chat/executor-runs.ts";

const NODE_ID = "a".repeat(64);

type Call = { method: string; path: string };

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
    const call: Call = { method: init?.method ?? "GET", path: input };
    calls.push(call);
    const route = routes[`${call.method} ${call.path}`];
    if (typeof route === "function") return route(call);
    if (route) return route;
    return jsonResponse(404, { detail: "not found" });
  };
}

function runResponse(overrides: Partial<Record<string, unknown>> = {}): Record<string, unknown> {
  return {
    request_id: "req-1",
    chat_id: "chat-1",
    node_install_id: NODE_ID,
    tool: "terminal",
    command: "echo hi",
    working_folder: "/work",
    approved: false,
    status: "completed",
    reason: null,
    output: "hi\n",
    output_chars: 3,
    output_preview: false,
    exit_code: 0,
    duration_ms: 5,
    truncated: false,
    created_at: 1000,
    updated_at: 1000,
    completed_at: 1000,
    ...overrides,
  };
}

function executorRun(overrides: Partial<ExecutorRun> = {}): ExecutorRun {
  return {
    requestId: "req-1",
    chatId: "chat-1",
    nodeInstallId: NODE_ID,
    tool: "terminal",
    command: "echo hi",
    workingFolder: "/work",
    approved: false,
    status: "completed",
    reason: null,
    output: "hi\n",
    outputChars: 3,
    outputPreview: false,
    exitCode: 0,
    durationMs: 5,
    truncated: false,
    sandboxLevel: "high",
    sandboxBackend: "bubblewrap",
    osIsolated: true,
    createdAt: 1000,
    updatedAt: 1000,
    completedAt: 1000,
    ...overrides,
  };
}

function listResponse(runs: Record<string, unknown>[]): Response {
  return jsonResponse(200, { runs, count: runs.length });
}

const RUNS_PATH = "/api/executor/runs?chat_id=chat-1&limit=20";

async function tick(times = 5): Promise<void> {
  for (let i = 0; i < times; i++) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

test("labels and outcomes", () => {
  assert.equal(runStatusLabel("running"), "Running…");
  assert.equal(runStatusLabel("completed"), "Completed");
  assert.equal(runStatusLabel("failed"), "Failed");
  assert.equal(runStatusLabel("cancelled"), "Cancelled");
  assert.equal(runStatusLabel("rejected"), "Refused");
  assert.equal(runStatusLabel("interrupted"), "Interrupted");
  assert.equal(isRunTerminal("running"), false);
  assert.equal(isRunTerminal("completed"), true);
  assert.equal(isRunTerminal("interrupted"), true);
  const completed = executorRun({ status: "completed", exitCode: 0 });
  const failed = executorRun({
    status: "failed",
    reason: "channel_closed",
    exitCode: null,
  });
  const interrupted = executorRun({
    status: "interrupted",
    reason: "hub_restart",
    exitCode: null,
  });
  assert.equal(formatRunOutcome(completed), "Completed — exit 0");
  assert.equal(formatRunOutcome(failed), "Failed (channel_closed)");
  assert.equal(
    formatRunOutcome(interrupted),
    "Interrupted (hub_restart)",
  );
});

test("the sandbox line names the level and whether confinement was active", () => {
  const sandboxed = executorRun({
    sandboxLevel: "high",
    sandboxBackend: "bubblewrap",
    osIsolated: true,
  });
  assert.equal(formatRunSandbox(sandboxed), "Sandbox high (bubblewrap)");
  const unisolated = executorRun({
    sandboxLevel: "low",
    sandboxBackend: null,
    osIsolated: false,
  });
  assert.equal(formatRunSandbox(unisolated), "Sandbox low — not OS-isolated");
  // A run recorded before sandbox fields existed says nothing at all.
  const legacy = executorRun({
    sandboxLevel: null,
    sandboxBackend: null,
    osIsolated: null,
  });
  assert.equal(formatRunSandbox(legacy), null);
  // A level without a confinement verdict still names the level.
  const pending = executorRun({
    sandboxLevel: "high",
    sandboxBackend: null,
    osIsolated: null,
  });
  assert.equal(formatRunSandbox(pending), "Sandbox high");
});

test("load parses the run's sandbox fields from the hub record", async () => {
  const calls: Call[] = [];
  const controller = createExecutorRunsController({
    fetch: fakeFetch(
      {
        [`GET ${RUNS_PATH}`]: listResponse([
          runResponse({
            sandbox_level: "high",
            sandbox_backend: "bubblewrap",
            os_isolated: true,
          }),
          runResponse({
            request_id: "req-2",
            sandbox_level: "low",
            sandbox_backend: null,
            os_isolated: false,
          }),
        ]),
      },
      calls,
    ),
  });
  await controller.load("chat-1");
  const [first, second] = controller.getState().runs;
  assert.equal(first?.sandboxLevel, "high");
  assert.equal(first?.sandboxBackend, "bubblewrap");
  assert.equal(first?.osIsolated, true);
  assert.equal(formatRunSandbox(first!), "Sandbox high (bubblewrap)");
  assert.equal(second?.sandboxLevel, "low");
  assert.equal(second?.osIsolated, false);
  assert.equal(formatRunSandbox(second!), "Sandbox low — not OS-isolated");
});

test("mid-run switch note shows only while a run is going", () => {
  assert.equal(midRunSwitchNote([]), null);
  assert.equal(
    midRunSwitchNote([executorRun({ status: "completed" })]),
    null,
  );
  assert.equal(
    midRunSwitchNote([executorRun({ status: "running" })]),
    "Changing the target now applies to the next run — a run already going stays on its node.",
  );
  assert.equal(
    midRunSwitchNote([
      executorRun({ status: "completed" }),
      executorRun({ requestId: "req-2", status: "running" }),
    ]),
    "Changing the target now applies to the next run — a run already going stays on its node.",
  );
});

test("load replays the chat's runs, newest first", async () => {
  const calls: Call[] = [];
  const fetch = fakeFetch(
    {
      [`GET ${RUNS_PATH}`]: listResponse([
        runResponse({ request_id: "req-2", command: "sleep 30", status: "running", output: "", output_chars: 0, exit_code: null }),
        runResponse({ request_id: "req-1", command: "echo hi" }),
      ]),
    },
    calls,
  );
  const controller = createExecutorRunsController({
    fetch,
    // Never resolves: this test only checks the first load, and the
    // poll loop must not keep the process alive afterwards.
    delay: () => new Promise<void>(() => {}),
  });
  await controller.load("chat-1");
  const state = controller.getState();
  assert.equal(state.loading, false);
  assert.equal(state.error, null);
  assert.deepEqual(
    state.runs.map((run) => run.requestId),
    ["req-2", "req-1"],
  );
  assert.equal(state.runs[0].status, "running");
  assert.equal(state.runs[1].command, "echo hi");
  assert.equal(state.runs[1].exitCode, 0);
  controller.stop();
});

test("load with no chat clears the state", async () => {
  const calls: Call[] = [];
  const fetch = fakeFetch(
    { [`GET ${RUNS_PATH}`]: listResponse([runResponse()]) },
    calls,
  );
  const controller = createExecutorRunsController({ fetch });
  await controller.load("chat-1");
  assert.equal(controller.getState().runs.length, 1);
  await controller.load(null);
  assert.deepEqual(controller.getState().runs, []);
  assert.equal(controller.getState().chatId, null);
});

test("load failure reports an error and keeps no runs", async () => {
  const calls: Call[] = [];
  const fetch = fakeFetch(
    { [`GET ${RUNS_PATH}`]: jsonResponse(500, { detail: "boom" }) },
    calls,
  );
  const controller = createExecutorRunsController({ fetch });
  await controller.load("chat-1");
  const state = controller.getState();
  assert.equal(state.runs.length, 0);
  assert.equal(state.error, "Could not load the chat's runs.");
});

test("polling reattaches to a running run without duplicating output", async () => {
  const calls: Call[] = [];
  let current: Response = listResponse([
    runResponse({
      request_id: "req-1",
      status: "running",
      output: "line1\n",
      output_chars: 6,
      exit_code: null,
      completed_at: null,
    }),
  ]);
  const fetchWithCurrent = async (
    input: string,
    init?: RequestInit,
  ): Promise<Response> => {
    calls.push({ method: init?.method ?? "GET", path: input });
    return current;
  };
  // A holder, not a let: TypeScript's control-flow analysis narrows a
  // let assigned only inside a closure to its initializer (null) at the
  // use site, while a property assignment is not narrowed that way.
  const delayGate: { resolve: (() => void) | null } = { resolve: null };
  let delayCalls = 0;
  const delay = () => {
    delayCalls++;
    return new Promise<void>((resolve) => {
      delayGate.resolve = resolve;
    });
  };
  const controller = createExecutorRunsController({
    fetch: fetchWithCurrent,
    delay,
  });
  await controller.load("chat-1");
  assert.equal(controller.getState().runs[0].status, "running");
  assert.equal(controller.getState().runs[0].output, "line1\n");
  assert.equal(delayCalls, 1);
  // The run finishes on the node: the next poll replays the record's
  // output as it stands now — replaced, not appended to the old text.
  current = listResponse([
    runResponse({
      request_id: "req-1",
      status: "completed",
      output: "line1\nline2\n",
      output_chars: 12,
      exit_code: 0,
    }),
  ]);
  delayGate.resolve?.();
  await tick();
  const state = controller.getState();
  assert.equal(state.runs[0].status, "completed");
  assert.equal(state.runs[0].output, "line1\nline2\n");
  assert.equal(state.runs[0].outputChars, 12);
  // Terminal: the poll loop stops, so no further delay is scheduled.
  await tick();
  assert.equal(delayCalls, 1);
  assert.equal(
    calls.filter((call) => call.path === RUNS_PATH).length,
    2,
  );
});

test("a failed poll never clears the runs", async () => {
  let calls = 0;
  const fetch = async (): Promise<Response> => {
    calls++;
    if (calls === 1) {
      return listResponse([
        runResponse({
          status: "running",
          output: "partial\n",
          output_chars: 8,
          exit_code: null,
          completed_at: null,
        }),
      ]);
    }
    return jsonResponse(500, { detail: "boom" });
  };
  let resolveDelay: { current: (() => void) | null } = { current: null };
  const delay = () =>
    new Promise<void>((resolve) => {
      resolveDelay.current = resolve;
    });
  const controller = createExecutorRunsController({ fetch, delay });
  await controller.load("chat-1");
  assert.equal(controller.getState().runs[0].output, "partial\n");
  resolveDelay.current?.();
  await tick();
  // The poll failed, but the recorded output stays until the next poll.
  assert.equal(controller.getState().runs[0].output, "partial\n");
  assert.equal(controller.getState().runs[0].status, "running");
  controller.stop();
});

test("loading another chat retires the old poll", async () => {
  const calls: Call[] = [];
  const fetch = fakeFetch(
    {
      [`GET ${RUNS_PATH}`]: listResponse([
        runResponse({
          status: "running",
          output: "",
          output_chars: 0,
          exit_code: null,
          completed_at: null,
        }),
      ]),
      ["GET /api/executor/runs?chat_id=chat-2&limit=20"]: listResponse([
        runResponse({ request_id: "req-9", chat_id: "chat-2" }),
      ]),
    },
    calls,
  );
  const delayGate: { resolve: (() => void) | null } = { resolve: null };
  const delay = () =>
    new Promise<void>((resolve) => {
      delayGate.resolve = resolve;
    });
  const controller = createExecutorRunsController({ fetch, delay });
  await controller.load("chat-1");
  assert.equal(controller.getState().runs[0].status, "running");
  await controller.load("chat-2");
  assert.equal(controller.getState().chatId, "chat-2");
  assert.deepEqual(
    controller.getState().runs.map((run) => run.requestId),
    ["req-9"],
  );
  // The old poll loop was retired: resolving its delay fetches nothing.
  delayGate.resolve?.();
  await tick();
  assert.equal(
    calls.filter((call) => call.path === RUNS_PATH).length,
    1,
  );
});

test("refresh re-reads the current chat", async () => {
  const calls: Call[] = [];
  let current: Response = listResponse([runResponse({ status: "running", exit_code: null, completed_at: null })]);
  const fetch = async (input: string): Promise<Response> => {
    calls.push({ method: "GET", path: input });
    return current;
  };
  // Never resolves on its own: the background poll must not spin while
  // this test drives refresh() itself.
  const delay = () => new Promise<void>(() => {});
  const controller = createExecutorRunsController({ fetch, delay });
  await controller.load("chat-1");
  current = listResponse([runResponse({ status: "completed", exit_code: 0 })]);
  await controller.refresh();
  assert.equal(controller.getState().runs[0].status, "completed");
  controller.stop();
});

test("malformed rows are dropped, not fatal", async () => {
  const calls: Call[] = [];
  const fetch = fakeFetch(
    {
      [`GET ${RUNS_PATH}`]: listResponse([
        runResponse(),
        { request_id: "req-bad", status: "weird" },
        { status: "completed" },
      ]),
    },
    calls,
  );
  const controller = createExecutorRunsController({ fetch });
  await controller.load("chat-1");
  assert.deepEqual(
    controller.getState().runs.map((run) => run.requestId),
    ["req-1"],
  );
});

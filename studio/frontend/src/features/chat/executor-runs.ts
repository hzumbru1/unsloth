// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

/**
 * Durable executor runs for a chat: the hub-side record of every terminal
 * run dispatched to the chat's executor node. This module is the plain
 * controller (no React), so tests drive it with an injected fetch and the
 * network never runs there.
 *
 * A run is created when the dispatch goes out, appended to as output
 * streams in, and closed with its outcome (completed with an exit code,
 * failed with a named reason, cancelled, refused, or interrupted when the
 * hub went down mid-run). The record is what reopening the chat
 * reattaches to: the controller loads the chat's runs and replays the
 * output recorded so far, then polls while any run is still active, so
 * the row keeps streaming without a second dispatch — reattach replays,
 * it never re-runs the command and never duplicates output.
 */

export type ExecutorRunStatus =
  | "running"
  | "completed"
  | "failed"
  | "cancelled"
  | "rejected"
  | "interrupted";

export interface ExecutorRun {
  requestId: string;
  chatId: string | null;
  nodeInstallId: string | null;
  tool: string | null;
  command: string | null;
  workingFolder: string | null;
  approved: boolean;
  status: ExecutorRunStatus;
  reason: string | null;
  /** The streamed output recorded so far; a preview on the list endpoint. */
  output: string;
  /** The full stored output length; larger than output.length on a preview. */
  outputChars: number;
  outputPreview: boolean;
  exitCode: number | null;
  durationMs: number | null;
  truncated: boolean;
  /** The sandbox level this run was confined at, when recorded. */
  sandboxLevel: string | null;
  /** The OS sandbox backend that confined this run, when recorded. */
  sandboxBackend: string | null;
  /** Whether the run actually executed inside the OS sandbox. */
  osIsolated: boolean | null;
  createdAt: number | null;
  updatedAt: number | null;
  completedAt: number | null;
}

export interface ExecutorRunsState {
  chatId: string | null;
  runs: ExecutorRun[];
  loading: boolean;
  /** The last load failure, shown verbatim. */
  error: string | null;
}

export interface ExecutorRunsControllerDeps {
  /** Injected so tests and embedders never touch the network. */
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  /** How long to wait between polls; injected so tests run fast. */
  delay?: (ms: number) => Promise<void>;
}

export interface ExecutorRunsController {
  getState: () => ExecutorRunsState;
  subscribe: (listener: () => void) => () => void;
  load: (chatId: string | null) => Promise<void>;
  refresh: () => Promise<void>;
  stop: () => void;
}

/** The hub polls this often while a run is in flight. */
export const EXECUTOR_RUNS_POLL_MS = 1000;

export function emptyExecutorRunsState(): ExecutorRunsState {
  return { chatId: null, runs: [], loading: false, error: null };
}

export function isRunTerminal(status: ExecutorRunStatus): boolean {
  return status !== "running";
}

/** Short label for a run's status, as shown in the chat's run row. */
export function runStatusLabel(status: ExecutorRunStatus): string {
  switch (status) {
    case "running":
      return "Running…";
    case "completed":
      return "Completed";
    case "failed":
      return "Failed";
    case "cancelled":
      return "Cancelled";
    case "rejected":
      return "Refused";
    case "interrupted":
      return "Interrupted";
  }
}

/** The outcome line for a finished run: exit code, or the named reason. */
export function formatRunOutcome(run: ExecutorRun): string {
  if (run.status === "completed") {
    return run.exitCode === null
      ? "Completed"
      : `Completed — exit ${run.exitCode}`;
  }
  if (run.status === "running") return "Running…";
  const reason = run.reason ? ` (${run.reason})` : "";
  return `${runStatusLabel(run.status)}${reason}`;
}

/**
 * The sandbox line for a run: its level and whether OS confinement was
 * actually active. Null when the run predates sandbox recording, or the
 * run never reached the node. A run that ran without confinement says so
 * plainly — it never reads as sandboxed.
 */
export function formatRunSandbox(run: ExecutorRun): string | null {
  if (run.sandboxLevel === null && run.osIsolated === null) return null;
  if (run.sandboxLevel === null) {
    return run.osIsolated ? "Sandboxed" : "Not OS-sandboxed";
  }
  if (run.osIsolated === true) {
    const backend = run.sandboxBackend ? ` (${run.sandboxBackend})` : "";
    return `Sandbox ${run.sandboxLevel}${backend}`;
  }
  if (run.osIsolated === false) {
    return `Sandbox ${run.sandboxLevel} — not OS-isolated`;
  }
  return `Sandbox ${run.sandboxLevel}`;
}

/**
 * The note shown while a run is in flight: a target change now applies to
 * the next run, never to the one already going — the running run keeps its
 * pinned node to completion. Null when no run is running.
 */
export function midRunSwitchNote(runs: ExecutorRun[]): string | null {
  if (!runs.some((run) => run.status === "running")) return null;
  return "Changing the target now applies to the next run — a run already going stays on its node.";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asRun(value: unknown): ExecutorRun | null {
  if (!isRecord(value)) return null;
  const status = value.status;
  if (
    status !== "running" &&
    status !== "completed" &&
    status !== "failed" &&
    status !== "cancelled" &&
    status !== "rejected" &&
    status !== "interrupted"
  ) {
    return null;
  }
  if (typeof value.request_id !== "string" || !value.request_id) return null;
  return {
    requestId: value.request_id,
    chatId: typeof value.chat_id === "string" ? value.chat_id : null,
    nodeInstallId:
      typeof value.node_install_id === "string" ? value.node_install_id : null,
    tool: typeof value.tool === "string" ? value.tool : null,
    command: typeof value.command === "string" ? value.command : null,
    workingFolder:
      typeof value.working_folder === "string" ? value.working_folder : null,
    approved: value.approved === true,
    status,
    reason: typeof value.reason === "string" ? value.reason : null,
    output: typeof value.output === "string" ? value.output : "",
    outputChars:
      typeof value.output_chars === "number" ? value.output_chars : 0,
    outputPreview: value.output_preview === true,
    exitCode: typeof value.exit_code === "number" ? value.exit_code : null,
    durationMs:
      typeof value.duration_ms === "number" ? value.duration_ms : null,
    truncated: value.truncated === true,
    sandboxLevel:
      typeof value.sandbox_level === "string" ? value.sandbox_level : null,
    sandboxBackend:
      typeof value.sandbox_backend === "string" ? value.sandbox_backend : null,
    osIsolated:
      typeof value.os_isolated === "boolean" ? value.os_isolated : null,
    createdAt: typeof value.created_at === "number" ? value.created_at : null,
    updatedAt: typeof value.updated_at === "number" ? value.updated_at : null,
    completedAt:
      typeof value.completed_at === "number" ? value.completed_at : null,
  };
}

export function createExecutorRunsController(
  deps: ExecutorRunsControllerDeps,
): ExecutorRunsController {
  const delay =
    deps.delay ??
    ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));
  let state = emptyExecutorRunsState();
  const listeners = new Set<() => void>();
  // The chat whose runs are being polled, or null when polling stopped.
  // load() for another chat retires the old poll loop by changing this.
  let pollingChatId: string | null = null;

  function setState(next: ExecutorRunsState): void {
    state = next;
    for (const listener of [...listeners]) listener();
  }

  function patch(partial: Partial<ExecutorRunsState>): void {
    setState({ ...state, ...partial });
  }

  async function fetchRuns(chatId: string): Promise<ExecutorRun[] | null> {
    try {
      const response = await deps.fetch(
        `/api/executor/runs?chat_id=${encodeURIComponent(chatId)}&limit=20`,
      );
      if (!response.ok) return null;
      const body = (await response.json()) as unknown;
      if (!isRecord(body) || !Array.isArray(body.runs)) return null;
      const runs: ExecutorRun[] = [];
      for (const entry of body.runs) {
        const run = asRun(entry);
        if (run !== null) runs.push(run);
      }
      return runs;
    } catch {
      // A failed poll never fails the row; the next poll retries.
      return null;
    }
  }

  async function pollWhileRunning(chatId: string): Promise<void> {
    while (
      pollingChatId === chatId &&
      state.chatId === chatId &&
      state.runs.some((run) => run.status === "running")
    ) {
      await delay(EXECUTOR_RUNS_POLL_MS);
      if (pollingChatId !== chatId || state.chatId !== chatId) return;
      const runs = await fetchRuns(chatId);
      if (runs !== null) patch({ runs, error: null });
    }
  }

  async function load(chatId: string | null): Promise<void> {
    pollingChatId = chatId;
    if (chatId === null) {
      setState({ ...emptyExecutorRunsState(), chatId: null });
      return;
    }
    // A new chat retires the old poll loop and clears the old chat's
    // runs, so a stale row never shows under the new thread.
    patch({ chatId, runs: [], loading: true, error: null });
    const runs = await fetchRuns(chatId);
    if (pollingChatId !== chatId) return;
    if (runs === null) {
      patch({ loading: false, error: "Could not load the chat's runs." });
      return;
    }
    patch({ runs, loading: false, error: null });
    if (runs.some((run) => run.status === "running")) {
      void pollWhileRunning(chatId);
    }
  }

  async function refresh(): Promise<void> {
    if (state.chatId === null) return;
    const runs = await fetchRuns(state.chatId);
    if (runs !== null) patch({ runs, error: null });
  }

  function stop(): void {
    pollingChatId = null;
  }

  return {
    getState: () => ({
      ...state,
      runs: state.runs.map((run) => ({ ...run })),
    }),
    subscribe: (listener: () => void) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    load,
    refresh,
    stop,
  };
}

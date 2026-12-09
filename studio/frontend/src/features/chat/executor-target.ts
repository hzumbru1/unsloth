// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

import { useSyncExternalStore } from "react";

/**
 * Per-chat executor target: which paired machine a chat's execution runs on,
 * or null for plain chat. This module is the plain controller (no React), so
 * tests drive it with an injected fetch and the network never runs there.
 *
 * The hub is the source of truth for both halves: its paired-node registry
 * (capabilities, last_seen, executor switch) and the thread's stored
 * executor. The picker never falls back — when the chosen node is
 * unreachable, revoked, disabled, or stale, the error is shown and the
 * chat stays on its current target.
 */

/** A paired node as the hub's registry reports it, plus its target state. */
export interface ExecutorTargetNode {
  node_install_id: string;
  display_name: string;
  paired_at: number;
  revoked_at: number | null;
  capabilities: Record<string, unknown> | null;
  version: string | null;
  last_seen: number | null;
  executor_enabled: boolean;
}

export type ExecutorTargetReason =
  | "unknown"
  | "revoked"
  | "disabled"
  | "stale";

export interface ExecutorTargetState {
  /** Null while no thread is loaded (a new, unsaved chat has no target yet). */
  threadId: string | null;
  /** The thread's stored target; null is plain chat. */
  executor: string | null;
  nodes: ExecutorTargetNode[];
  loading: boolean;
  /** The last load or switch failure, shown verbatim and blocking. */
  error: string | null;
}

export interface ExecutorTargetControllerDeps {
  /** Injected so tests and embedders never touch the network. */
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  /** Now in ms; injected so staleness is testable without the clock. */
  now?: () => number;
}

export interface ExecutorTargetController {
  getState: () => ExecutorTargetState;
  subscribe: (listener: () => void) => () => void;
  load: (threadId: string | null) => Promise<void>;
  setExecutor: (executor: string | null) => Promise<void>;
  refreshStatus: () => Promise<void>;
}

/** Mirrors the backend's STALE_AFTER_MS: a node unseen for over an hour is unusable. */
export const EXECUTOR_TARGET_STALE_AFTER_MS = 3_600_000;

export const EXECUTOR_TARGET_PLAIN_CHAT_LABEL = "Plain chat";

export function emptyExecutorTargetState(): ExecutorTargetState {
  return {
    threadId: null,
    executor: null,
    nodes: [],
    loading: false,
    error: null,
  };
}

function copyState(state: ExecutorTargetState): ExecutorTargetState {
  return {
    threadId: state.threadId,
    executor: state.executor,
    nodes: state.nodes.map((node) => ({ ...node })),
    loading: state.loading,
    error: state.error,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isExecutorTargetNode(value: unknown): value is ExecutorTargetNode {
  if (!isRecord(value)) return false;
  return (
    typeof value.node_install_id === "string" &&
    typeof value.display_name === "string" &&
    typeof value.paired_at === "number" &&
    (value.revoked_at === null || typeof value.revoked_at === "number") &&
    (value.capabilities === null || isRecord(value.capabilities)) &&
    (value.version === null || typeof value.version === "string") &&
    (value.last_seen === null || typeof value.last_seen === "number") &&
    typeof value.executor_enabled === "boolean"
  );
}

async function readJson<T>(response: Response): Promise<T> {
  return (await response.json()) as T;
}

async function readErrorDetail(response: Response): Promise<string | null> {
  try {
    const body = (await response.json()) as unknown;
    if (isRecord(body) && typeof body.detail === "string" && body.detail) {
      return body.detail;
    }
  } catch {
    // A non-JSON error body carries no usable detail; fall through.
  }
  return null;
}

/** Why a node cannot be used right now, or null when it can. */
export function executorTargetReason(
  node: ExecutorTargetNode | undefined,
  nowMs: number,
): ExecutorTargetReason | null {
  if (node === undefined) return "unknown";
  if (node.revoked_at !== null) return "revoked";
  if (!node.executor_enabled) return "disabled";
  if (node.last_seen === null || nowMs - node.last_seen > EXECUTOR_TARGET_STALE_AFTER_MS) {
    return "stale";
  }
  return null;
}

export function isExecutorTargetUsable(
  node: ExecutorTargetNode | undefined,
  nowMs: number,
): boolean {
  return executorTargetReason(node, nowMs) === null;
}

const REASON_LABELS: Record<ExecutorTargetReason, string> = {
  unknown: "unknown node",
  revoked: "grant revoked",
  disabled: "executor switched off",
  stale: "not seen recently",
};

/** Short human label for a node's last-seen age, or null when never seen. */
export function lastSeenLabel(lastSeen: number | null, nowMs: number): string | null {
  if (lastSeen === null) return null;
  const ageMs = Math.max(0, nowMs - lastSeen);
  if (ageMs < 60_000) return "seen just now";
  const minutes = Math.floor(ageMs / 60_000);
  if (minutes < 60) return `seen ${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `seen ${hours}h ago`;
  return `seen ${Math.floor(hours / 24)}d ago`;
}

/** The transcript label for a chat's target: the node name, or "Plain chat". */
export function executorTargetLabel(
  executor: string | null,
  nodes: readonly ExecutorTargetNode[],
): string {
  if (executor === null) return EXECUTOR_TARGET_PLAIN_CHAT_LABEL;
  const node = nodes.find((candidate) => candidate.node_install_id === executor);
  if (node === undefined) return `Executor ${executor.slice(0, 12)}…`;
  return node.display_name || `Executor ${executor.slice(0, 12)}…`;
}

/**
 * The blocking error for a stored target that can no longer be used. Null
 * when the current target is fine (or plain chat). The message names the
 * reason and states the rule: nothing runs elsewhere instead.
 */
export function executorTargetBlockedError(
  executor: string | null,
  nodes: readonly ExecutorTargetNode[],
  nowMs: number,
): string | null {
  if (executor === null) return null;
  const node = nodes.find((candidate) => candidate.node_install_id === executor);
  const reason = executorTargetReason(node, nowMs);
  if (reason === null) return null;
  const name =
    node === undefined ? `Executor ${executor.slice(0, 12)}…` : node.display_name;
  return (
    `${name} is unavailable (${REASON_LABELS[reason]}). ` +
    "This chat will not run anywhere else until you pick a working target or switch back to plain chat."
  );
}

/**
 * The current chat's executor target, shared outside React: the send path
 * and the composer read it from here, and the target bar publishes it.
 * The value is the thread's stored target (or null for plain chat); the
 * label is the display name the bar resolved for it. Publishing is
 * idempotent: the bar calls it on every state change, and only a real
 * change notifies subscribers. The thread id is carried so a reader can
 * tell a stale publication (from the previous thread) from the current
 * one and fall back to the stored thread record instead.
 */
export interface CurrentExecutorTarget {
  threadId: string | null;
  executor: string | null;
  label: string | null;
}

let currentExecutorTarget: CurrentExecutorTarget = {
  threadId: null,
  executor: null,
  label: null,
};
const currentExecutorTargetListeners = new Set<() => void>();

export function getCurrentExecutorTarget(): CurrentExecutorTarget {
  return { ...currentExecutorTarget };
}

export function publishExecutorTarget(
  threadId: string | null,
  executor: string | null,
  label: string | null,
): void {
  if (
    currentExecutorTarget.threadId === threadId &&
    currentExecutorTarget.executor === executor &&
    currentExecutorTarget.label === label
  ) {
    return;
  }
  currentExecutorTarget = { threadId, executor, label };
  for (const listener of [...currentExecutorTargetListeners]) listener();
}

export function subscribeExecutorTarget(listener: () => void): () => void {
  currentExecutorTargetListeners.add(listener);
  return () => {
    currentExecutorTargetListeners.delete(listener);
  };
}

/** React view of the published target, for the composer and the notice. */
export function useRemoteExecutorTarget(): CurrentExecutorTarget {
  return useSyncExternalStore(
    subscribeExecutorTarget,
    getCurrentExecutorTarget,
    getCurrentExecutorTarget,
  );
}

export function createExecutorTargetController(
  deps: ExecutorTargetControllerDeps,
): ExecutorTargetController {
  const now = deps.now ?? (() => Date.now());
  let state = emptyExecutorTargetState();
  const listeners = new Set<() => void>();

  function setState(next: ExecutorTargetState): void {
    state = next;
    for (const listener of [...listeners]) listener();
  }

  function patch(partial: Partial<ExecutorTargetState>): void {
    setState({ ...copyState(state), ...partial });
  }

  async function load(threadId: string | null): Promise<void> {
    if (threadId === null) {
      setState({ ...emptyExecutorTargetState(), threadId: null });
      return;
    }
    patch({ threadId, loading: true, error: null });
    try {
      const [nodesResponse, threadResponse] = await Promise.all([
        deps.fetch("/api/executor/nodes"),
        deps.fetch(`/api/chat/threads/${encodeURIComponent(threadId)}`),
      ]);
      if (!nodesResponse.ok) {
        throw new Error(`Loading paired machines failed (${nodesResponse.status}).`);
      }
      if (!threadResponse.ok) {
        throw new Error(`Loading this chat failed (${threadResponse.status}).`);
      }
      const nodes = await readJson<unknown>(nodesResponse);
      const thread = await readJson<{ executor?: string | null }>(threadResponse);
      if (!Array.isArray(nodes) || !nodes.every(isExecutorTargetNode)) {
        throw new Error("The hub returned paired machines in an unknown shape.");
      }
      patch({
        executor: thread.executor ?? null,
        nodes,
        loading: false,
        error: null,
      });
    } catch (error) {
      patch({
        loading: false,
        error: error instanceof Error ? error.message : "Loading the executor target failed.",
      });
    }
  }

  async function setExecutor(executor: string | null): Promise<void> {
    const threadId = state.threadId;
    if (threadId === null) return;
    const previous = state.executor;
    patch({ loading: true, error: null });
    try {
      const response = await deps.fetch(
        `/api/chat/threads/${encodeURIComponent(threadId)}`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ executor }),
        },
      );
      if (!response.ok) {
        const detail = await readErrorDetail(response);
        throw new Error(
          detail ?? `Changing the executor target failed (${response.status}).`,
        );
      }
      const thread = await readJson<{ executor?: string | null }>(response);
      patch({ executor: thread.executor ?? null, loading: false, error: null });
    } catch (error) {
      // The switch did not happen: stay on the previous target and show why.
      patch({
        executor: previous,
        loading: false,
        error: error instanceof Error ? error.message : "Changing the executor target failed.",
      });
    }
  }

  async function refreshStatus(): Promise<void> {
    // Best effort: a failed refresh never blocks the local change or the load.
    try {
      await deps.fetch("/api/executor/status/refresh", { method: "POST" });
    } catch {
      // A status push is advisory; the registry's last_seen is what matters.
    }
  }

  return {
    getState: () => copyState(state),
    subscribe: (listener: () => void) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    load,
    setExecutor,
    refreshStatus,
  };
}

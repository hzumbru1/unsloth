// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

import { useEffect, useMemo, useState, useSyncExternalStore } from "react";

import { authFetch } from "@/features/auth";
import type { ReactElement } from "react";
import {
  createExecutorTargetController,
  executorTargetBlockedError,
  executorTargetLabel,
  executorTargetReason,
  lastSeenLabel,
  publishExecutorTarget,
  type ExecutorTargetController,
  type ExecutorTargetState,
} from "./executor-target";
import { useRemotePlainChat } from "./remote-plain-chat";

/**
 * Composer target picker + transcript label. Shown only while the active
 * target is a remote hub: in local mode the chat runs on this computer and
 * there is no target to pick. A new, unsaved chat has no stored target yet,
 * so the picker stays disabled until the first message saves it.
 */
export function ExecutorTargetBar({
  threadId,
  controller: injectedController,
}: {
  threadId: string | null;
  controller?: ExecutorTargetController;
}): ReactElement | null {
  const remotePlainChat = useRemotePlainChat();
  const [controller] = useState<ExecutorTargetController>(
    () =>
      injectedController ??
      createExecutorTargetController({
        fetch: (input, init) => authFetch(input, init),
      }),
  );
  const state = useSyncExternalStore(
    controller.subscribe,
    controller.getState,
    controller.getState,
  );

  useEffect(() => {
    if (!remotePlainChat) return;
    void controller.load(threadId);
  }, [controller, remotePlainChat, threadId]);

  useEffect(() => {
    if (!remotePlainChat) return;
    // Tell this machine's hub-side record we are here; best effort, never blocking.
    void controller.refreshStatus();
  }, [controller, remotePlainChat]);

  // Publish the thread's target for the send path and the composer: the
  // bar is the one place that knows the stored target and its label.
  useEffect(() => {
    if (!remotePlainChat) return;
    publishExecutorTarget(
      state.threadId,
      state.executor,
      state.executor === null
        ? null
        : executorTargetLabel(state.executor, state.nodes),
    );
  }, [remotePlainChat, state.executor, state.nodes, state.threadId]);

  if (!remotePlainChat) return null;
  return (
    <ExecutorTargetBarView
      state={state}
      threadId={threadId}
      onSelect={(executor) => void controller.setExecutor(executor)}
    />
  );
}

export function ExecutorTargetBarView({
  state,
  threadId,
  onSelect,
}: {
  state: ExecutorTargetState;
  threadId: string | null;
  onSelect: (executor: string | null) => void;
}): ReactElement {
  const nowMs = useMemo(() => Date.now(), [state.nodes, state.executor]);
  const blockedError = executorTargetBlockedError(state.executor, state.nodes, nowMs);
  const label = executorTargetLabel(state.executor, state.nodes);
  const disabled = threadId === null || state.loading;

  return (
    <div
      data-executor-target-bar="true"
      className="mx-1 mb-2 flex flex-col gap-1 rounded-lg border border-zinc-500/30 bg-zinc-500/5 px-3 py-2 text-xs"
    >
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <label
          htmlFor="executor-target-picker"
          className="font-medium text-zinc-700 dark:text-zinc-300"
        >
          Runs on:
        </label>
        <select
          id="executor-target-picker"
          data-executor-target-picker="true"
          className="min-w-0 rounded-md border border-zinc-500/30 bg-transparent px-2 py-1 text-xs text-zinc-800 dark:text-zinc-200 disabled:opacity-50"
          value={state.executor ?? ""}
          disabled={disabled}
          title={
            threadId === null
              ? "Send the first message to save this chat, then pick a target."
              : undefined
          }
          onChange={(event) => {
            const value = event.currentTarget.value;
            onSelect(value === "" ? null : value);
          }}
        >
          <option value="">Plain chat</option>
          {state.nodes.map((node) => {
            const reason = executorTargetReason(node, nowMs);
            const seen = lastSeenLabel(node.last_seen, nowMs);
            const suffix = reason !== null ? ` — ${reason}` : seen ? ` — ${seen}` : "";
            return (
              <option
                key={node.node_install_id}
                value={node.node_install_id}
                disabled={reason !== null}
              >
                {node.display_name}
                {suffix}
              </option>
            );
          })}
        </select>
        <span className="text-zinc-500 dark:text-zinc-400" data-executor-target-label="true">
          {label}
        </span>
      </div>
      {state.error ? (
        <p role="alert" className="text-red-700 dark:text-red-300">
          {state.error}
        </p>
      ) : null}
      {blockedError ? (
        <p role="alert" className="text-red-700 dark:text-red-300">
          {blockedError}
        </p>
      ) : null}
    </div>
  );
}

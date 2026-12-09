// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

import { useEffect, useState, useSyncExternalStore } from "react";

import { authFetch } from "@/features/auth";
import type { ReactElement } from "react";
import {
  createExecutorRunsController,
  formatRunOutcome,
  formatRunSandbox,
  midRunSwitchNote,
  runStatusLabel,
  type ExecutorRun,
  type ExecutorRunsController,
  type ExecutorRunsState,
} from "./executor-runs";
import { useRemoteExecutorTarget } from "./executor-target";
import { useRemotePlainChat } from "./remote-plain-chat";

/**
 * Durable executor runs for this chat, as a row under the target bar.
 * Shown only while the chat runs on a remote hub, and only when the chat
 * has runs: reopening the chat replays each run's recorded output and
 * outcome, and a run still going keeps streaming into its row. Reattach
 * replays from the hub's record — it never re-runs the command.
 *
 * A run that finished while nobody was watching reads here with its
 * outcome (exit code, or the named reason: timeout, channel_closed,
 * hub_restart, ...); a run interrupted by a hub restart is marked
 * interrupted, never left running and never silently re-executed.
 */
export function ExecutorRuns({
  threadId,
  controller: injectedController,
}: {
  threadId: string | null;
  controller?: ExecutorRunsController;
}): ReactElement | null {
  const remotePlainChat = useRemotePlainChat();
  const target = useRemoteExecutorTarget();
  const [controller] = useState<ExecutorRunsController>(
    () =>
      injectedController ??
      createExecutorRunsController({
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
    return () => controller.stop();
  }, [controller, remotePlainChat, threadId]);

  if (!remotePlainChat) return null;
  if (state.runs.length === 0 && !state.loading && !state.error) return null;
  return (
    <ExecutorRunsView
      state={state}
      labelForNode={(nodeId) =>
        nodeId !== null && nodeId === target.executor && target.label !== null
          ? target.label
          : nodeId === null
            ? "the node"
            : `node ${nodeId.slice(0, 12)}…`
      }
    />
  );
}

export function ExecutorRunsView({
  state,
  labelForNode,
}: {
  state: ExecutorRunsState;
  labelForNode: (nodeInstallId: string | null) => string;
}): ReactElement {
  const switchNote = midRunSwitchNote(state.runs);
  return (
    <div
      data-executor-runs="true"
      className="mx-1 mb-2 flex flex-col gap-2 rounded-lg border border-zinc-500/30 bg-zinc-500/5 px-3 py-2 text-xs"
    >
      <div className="font-medium text-zinc-700 dark:text-zinc-300">
        Runs on the node:
      </div>
      {switchNote ? (
        <span className="text-zinc-500 dark:text-zinc-400">{switchNote}</span>
      ) : null}
      {state.loading && state.runs.length === 0 ? (
        <span className="text-zinc-500 dark:text-zinc-400">Loading runs…</span>
      ) : null}
      {state.error ? (
        <p role="alert" className="text-red-700 dark:text-red-300">
          {state.error}
        </p>
      ) : null}
      {state.runs.map((run) => (
        <ExecutorRunRow
          key={run.requestId}
          run={run}
          nodeLabel={labelForNode(run.nodeInstallId)}
        />
      ))}
    </div>
  );
}

function ExecutorRunRow({
  run,
  nodeLabel,
}: {
  run: ExecutorRun;
  nodeLabel: string;
}): ReactElement {
  const outcome = formatRunOutcome(run);
  const sandbox = formatRunSandbox(run);
  const showPreviewNote = run.outputPreview && run.outputChars > run.output.length;
  return (
    <div
      data-executor-run="true"
      data-executor-run-status={run.status}
      role="status"
      className="flex flex-col gap-1 border-t border-zinc-500/20 pt-2"
    >
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="font-medium text-zinc-700 dark:text-zinc-300">
          {runStatusLabel(run.status)}
        </span>
        <span className="text-zinc-500 dark:text-zinc-400">
          {outcome}
          {run.durationMs !== null ? ` · ${run.durationMs} ms` : ""}
          {` · on ${nodeLabel}`}
          {sandbox ? ` · ${sandbox}` : ""}
        </span>
      </div>
      {run.command ? (
        <code className="break-words text-zinc-800 dark:text-zinc-200">
          {run.tool === "terminal" ? `$ ${run.command}` : run.command}
        </code>
      ) : null}
      {run.output ? (
        <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-md bg-zinc-500/10 px-2 py-1 text-zinc-800 dark:text-zinc-200">
          {run.output}
          {run.truncated ? "\n… (output truncated)" : ""}
        </pre>
      ) : null}
      {showPreviewNote ? (
        <span className="text-zinc-500 dark:text-zinc-400">
          Preview — first {run.output.length.toLocaleString()} of{" "}
          {run.outputChars.toLocaleString()} chars; the full output is in the
          transcript.
        </span>
      ) : null}
      {run.status === "interrupted" ? (
        <span className="text-zinc-500 dark:text-zinc-400">
          The hub went down while this run was in flight; the node stopped
          it when the channel dropped. It was not re-run.
        </span>
      ) : null}
    </div>
  );
}

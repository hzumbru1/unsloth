// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

import { useEffect, useState, useSyncExternalStore } from "react";

import { authFetch } from "@/features/auth";
import type { ReactElement } from "react";
import {
  createExecutorFrameController,
  formatFrameCaption,
  frameDataUrl,
  type ExecutorFrameController,
} from "./executor-frame";
import { useRemoteExecutorTarget } from "./executor-target";
import { useRemotePlainChat } from "./remote-plain-chat";

/**
 * The latest screen frame of the chat's executor node, as a row under the
 * target bar. Shown only while the chat runs on a remote node: in plain
 * chat there is no node screen to show, and in local mode the screen is
 * this computer's own.
 *
 * Frames are transient — the hub keeps one per chat in memory, so a hub
 * restart clears the picture until the next screenshot — and the picture
 * itself never reaches the audit log or a run record. The Screenshot
 * button asks the node for a fresh frame through the same tool-request
 * seam the model uses; a busy node refuses it visibly instead of
 * queueing, and a restricted node takes one only with an approval.
 */
export function ExecutorFrame({
  threadId,
  controller: injectedController,
}: {
  threadId: string | null;
  controller?: ExecutorFrameController;
}): ReactElement | null {
  const remotePlainChat = useRemotePlainChat();
  const target = useRemoteExecutorTarget();
  const [controller] = useState<ExecutorFrameController>(
    () =>
      injectedController ??
      createExecutorFrameController({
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

  if (!remotePlainChat || target.executor === null) return null;
  const nodeId = target.executor;
  const nodeLabel = target.label ?? "the node";
  const frame = state.frame;

  async function takeScreenshot(): Promise<void> {
    if (threadId === null || state.takingScreenshot) return;
    await controller.takeScreenshot({ nodeId, chatId: threadId });
  }

  return (
    <div
      data-executor-frame="true"
      className="mx-1 mb-2 flex flex-col gap-2 rounded-lg border border-zinc-500/30 bg-zinc-500/5 px-3 py-2 text-xs"
    >
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="font-medium text-zinc-700 dark:text-zinc-300">
          Screen on {nodeLabel}:
        </span>
        <button
          type="button"
          disabled={state.takingScreenshot || threadId === null}
          onClick={() => void takeScreenshot()}
          className="rounded-md border border-zinc-500/40 px-2 py-0.5 text-zinc-700 hover:bg-zinc-500/10 disabled:opacity-50 dark:text-zinc-300"
        >
          {state.takingScreenshot ? "Taking screenshot…" : "Take screenshot"}
        </button>
        <button
          type="button"
          disabled={state.loading || threadId === null}
          onClick={() => void controller.refresh()}
          className="rounded-md border border-zinc-500/40 px-2 py-0.5 text-zinc-700 hover:bg-zinc-500/10 disabled:opacity-50 dark:text-zinc-300"
        >
          Refresh
        </button>
      </div>
      {state.loading && frame === null ? (
        <span className="text-zinc-500 dark:text-zinc-400">
          Loading the screen…
        </span>
      ) : null}
      {state.error ? (
        <p role="alert" className="text-red-700 dark:text-red-300">
          {state.error}
        </p>
      ) : null}
      {frame !== null ? (
        <figure className="flex flex-col gap-1">
          <img
            src={frameDataUrl(frame)}
            alt={`The screen of ${nodeLabel}`}
            className="max-h-96 w-full rounded-md border border-zinc-500/30 object-contain bg-zinc-500/5"
          />
          <figcaption className="text-zinc-500 dark:text-zinc-400">
            {formatFrameCaption(frame)}
          </figcaption>
        </figure>
      ) : !state.loading && !state.error ? (
        <span className="text-zinc-500 dark:text-zinc-400">
          No screenshot yet — take one, or ask the chat to look at the
          screen.
        </span>
      ) : null}
    </div>
  );
}

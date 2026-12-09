// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

import { useRef, useState, useSyncExternalStore } from "react";

import { authFetch } from "@/features/auth";
import type { ReactElement } from "react";
import {
  createExecutorFileTransferController,
  formatTransferBytes,
  transferPercent,
  type ExecutorFileTransferController,
  type ExecutorFileTransferState,
} from "./executor-file-transfer";
import { useRemoteExecutorTarget } from "./executor-target";
import { useRemotePlainChat } from "./remote-plain-chat";

/**
 * Send a file to the chat's executor node, or fetch one back, with a
 * visible progress row in the chat. Shown only while the chat runs on a
 * remote node: in plain chat there is nowhere to send a file to, and in
 * local mode the files are already here.
 *
 * An upload keeps the node's partial file when it fails or is cancelled,
 * so sending again resumes instead of restarting; a failed transfer
 * names its reason (tier_denied, node_busy, transfer_too_large, ...).
 */
export function ExecutorFileTransfer({
  threadId,
  controller: injectedController,
}: {
  threadId: string | null;
  controller?: ExecutorFileTransferController;
}): ReactElement | null {
  const remotePlainChat = useRemotePlainChat();
  const target = useRemoteExecutorTarget();
  const [controller] = useState<ExecutorFileTransferController>(
    () =>
      injectedController ??
      createExecutorFileTransferController({
        fetch: (input, init) => authFetch(input, init),
      }),
  );
  const state = useSyncExternalStore(
    controller.subscribe,
    controller.getState,
    controller.getState,
  );
  const [uploadPath, setUploadPath] = useState("");
  const [downloadPath, setDownloadPath] = useState("");
  const [busy, setBusy] = useState(false);
  const fileRef = useRef<HTMLInputElement | null>(null);

  if (!remotePlainChat || target.executor === null) return null;
  const nodeId = target.executor;
  const nodeLabel = target.label ?? "the node";
  const active = state.status === "active";

  async function sendFile() {
    const file = fileRef.current?.files?.[0];
    if (!file || threadId === null || busy) return;
    const path = uploadPath.trim() || file.name;
    setBusy(true);
    try {
      await controller.upload({
        nodeId,
        chatId: threadId,
        file,
        path,
      });
    } catch {
      // The controller already recorded the failure in its state.
    } finally {
      setBusy(false);
    }
  }

  async function fetchFile() {
    const path = downloadPath.trim();
    if (!path || threadId === null || busy) return;
    setBusy(true);
    try {
      const result = await controller.download({
        nodeId,
        chatId: threadId,
        path,
      });
      // The bytes arrive as a blob; hand them to the browser as a download.
      const url = URL.createObjectURL(result.blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = result.filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch {
      // The controller already recorded the failure in its state.
    } finally {
      setBusy(false);
    }
  }

  return (
    <ExecutorFileTransferView
      state={state}
      nodeLabel={nodeLabel}
      busy={busy}
      uploadPath={uploadPath}
      downloadPath={downloadPath}
      onUploadPathChange={setUploadPath}
      onDownloadPathChange={setDownloadPath}
      onFilePicked={(file) => {
        if (file && !uploadPath.trim()) setUploadPath(file.name);
      }}
      onSend={() => void sendFile()}
      onFetch={() => void fetchFile()}
      onCancel={() => void controller.cancel()}
      fileRef={fileRef}
    />
  );
}

export function ExecutorFileTransferView({
  state,
  nodeLabel,
  busy,
  uploadPath,
  downloadPath,
  onUploadPathChange,
  onDownloadPathChange,
  onFilePicked,
  onSend,
  onFetch,
  onCancel,
  fileRef,
}: {
  state: ExecutorFileTransferState;
  nodeLabel: string;
  busy: boolean;
  uploadPath: string;
  downloadPath: string;
  onUploadPathChange: (value: string) => void;
  onDownloadPathChange: (value: string) => void;
  onFilePicked: (file: File | null) => void;
  onSend: () => void;
  onFetch: () => void;
  onCancel: () => void;
  fileRef: React.RefObject<HTMLInputElement | null>;
}): ReactElement {
  const percent = transferPercent(state.transferredBytes, state.totalBytes);
  const showProgress = state.status !== "idle";
  return (
    <div
      data-executor-file-transfer="true"
      className="mx-1 mb-2 flex flex-col gap-2 rounded-lg border border-zinc-500/30 bg-zinc-500/5 px-3 py-2 text-xs"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-zinc-700 dark:text-zinc-300">
          Files on {nodeLabel}:
        </span>
        <input
          ref={fileRef}
          type="file"
          aria-label="Choose a file to send to the node"
          className="min-w-0 max-w-55 text-xs text-zinc-800 dark:text-zinc-200"
          disabled={busy}
          onChange={(event) => onFilePicked(event.currentTarget.files?.[0] ?? null)}
        />
        <input
          type="text"
          value={uploadPath}
          onChange={(event) => onUploadPathChange(event.currentTarget.value)}
          placeholder="path on the node"
          aria-label="Path on the node for the uploaded file"
          className="min-w-0 flex-1 rounded-md border border-zinc-500/30 bg-transparent px-2 py-1 text-xs text-zinc-800 dark:text-zinc-200"
          disabled={busy}
        />
        <button
          type="button"
          onClick={onSend}
          disabled={busy}
          className="rounded-md border border-zinc-500/30 px-2 py-1 text-xs text-zinc-800 disabled:opacity-50 dark:text-zinc-200"
        >
          Send to node
        </button>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-zinc-700 dark:text-zinc-300">Fetch:</span>
        <input
          type="text"
          value={downloadPath}
          onChange={(event) => onDownloadPathChange(event.currentTarget.value)}
          placeholder="path on the node"
          aria-label="Path on the node to fetch"
          className="min-w-0 flex-1 rounded-md border border-zinc-500/30 bg-transparent px-2 py-1 text-xs text-zinc-800 dark:text-zinc-200"
          disabled={busy}
        />
        <button
          type="button"
          onClick={onFetch}
          disabled={busy || !downloadPath.trim()}
          className="rounded-md border border-zinc-500/30 px-2 py-1 text-xs text-zinc-800 disabled:opacity-50 dark:text-zinc-200"
        >
          Fetch from node
        </button>
      </div>
      {showProgress ? (
        <div
          data-executor-transfer-progress="true"
          role="status"
          className="flex flex-wrap items-center gap-x-2 gap-y-1 border-t border-zinc-500/20 pt-2"
        >
          <span aria-hidden="true">
            {state.direction === "upload" ? "↑" : "↓"}
          </span>
          <span className="font-medium text-zinc-700 dark:text-zinc-300">
            {state.direction === "upload" ? "Sending" : "Fetching"} {state.path}
          </span>
          {state.status === "active" ? (
            <>
              <span className="text-zinc-500 dark:text-zinc-400">
                {percent !== null ? `${percent}%` : "…"} (
                {formatTransferBytes(state.transferredBytes)}
                {state.totalBytes !== null
                  ? ` / ${formatTransferBytes(state.totalBytes)}`
                  : ""}
                )
              </span>
              <button
                type="button"
                onClick={onCancel}
                className="rounded-md border border-zinc-500/30 px-2 py-0.5 text-xs text-zinc-800 dark:text-zinc-200"
              >
                Cancel
              </button>
            </>
          ) : null}
          {state.status === "completed" ? (
            <span className="text-zinc-500 dark:text-zinc-400">
              Done — {formatTransferBytes(state.totalBytes)}
              {state.sha256 ? ` · sha256 ${state.sha256.slice(0, 12)}…` : ""}
            </span>
          ) : null}
          {state.status === "failed" ? (
            <span role="alert" className="text-red-700 dark:text-red-300">
              Failed{state.reason ? ` (${state.reason})` : ""}
              {state.error ? `: ${state.error}` : ""}
            </span>
          ) : null}
          {state.status === "cancelled" ? (
            <span className="text-zinc-500 dark:text-zinc-400">
              Cancelled — send again to resume from where it stopped.
            </span>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

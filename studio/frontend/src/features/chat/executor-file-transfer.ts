// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

/**
 * File transfers between the hub and a chat's executor node: send a local
 * file to the node's working folder, or fetch one back. This module is the
 * plain controller (no React), so tests drive it with an injected fetch
 * and the network never runs there.
 *
 * The hub moves the file in chunks over the node's channel with a content
 * hash per chunk and for the whole file; the node puts it in place only
 * when the whole-file hash matches, and keeps a partial file so a retry
 * resumes instead of restarting. The controller starts the transfer with
 * a minted id, polls the hub's live status while the request is in
 * flight, and reports the terminal state — the progress row in the chat
 * reads this state. The audit log on the hub (and the node) is the
 * durable record; this status is the live view.
 */

export type ExecutorFileTransferDirection = "upload" | "download";

export type ExecutorFileTransferStatus =
  | "idle"
  | "active"
  | "completed"
  | "failed"
  | "cancelled";

export interface ExecutorFileTransferState {
  direction: ExecutorFileTransferDirection;
  /** The path on the node, relative to the chat's working folder. */
  path: string;
  /** The local file picked for an upload, or null for a download. */
  fileName: string | null;
  fileSize: number | null;
  transferId: string | null;
  status: ExecutorFileTransferStatus;
  transferredBytes: number;
  totalBytes: number | null;
  sha256: string | null;
  /** The named failure reason (tier_denied, node_busy, ...), or null. */
  reason: string | null;
  /** The last load or transfer failure, shown verbatim. */
  error: string | null;
}

export interface ExecutorFileTransferControllerDeps {
  /** Injected so tests and embedders never touch the network. */
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  /** How long to wait between status polls; injected so tests run fast. */
  delay?: (ms: number) => Promise<void>;
  /** Minted transfer ids; injected so tests can pin them. */
  mintTransferId?: () => string;
}

export interface ExecutorFileTransferResult {
  transferId: string;
  status: string;
  direction: ExecutorFileTransferDirection;
  path: string;
  size: number | null;
  sha256: string | null;
}

export interface ExecutorFileDownloadResult {
  transferId: string;
  filename: string;
  blob: Blob;
  size: number | null;
  sha256: string | null;
}

export interface ExecutorFileTransferController {
  getState: () => ExecutorFileTransferState;
  subscribe: (listener: () => void) => () => void;
  upload: (input: {
    nodeId: string;
    chatId: string;
    file: File;
    path: string;
    approved?: boolean;
  }) => Promise<ExecutorFileTransferResult>;
  download: (input: {
    nodeId: string;
    chatId: string;
    path: string;
    approved?: boolean;
  }) => Promise<ExecutorFileDownloadResult>;
  cancel: () => Promise<boolean>;
}

/** The hub polls this often while a transfer is in flight. */
export const EXECUTOR_TRANSFER_POLL_MS = 500;

/** A transfer id is a token the hub accepts: letters, digits, dash, underscore. */
const TRANSFER_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export function emptyExecutorFileTransferState(): ExecutorFileTransferState {
  return {
    direction: "upload",
    path: "",
    fileName: null,
    fileSize: null,
    transferId: null,
    status: "idle",
    transferredBytes: 0,
    totalBytes: null,
    sha256: null,
    reason: null,
    error: null,
  };
}

/** Short human size: 512 B, 25.0 KB, 10.5 MB, 1.2 GB. */
export function formatTransferBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return "—";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(1)} ${units[unit]}`;
}

/** Whole percent moved, or null when the total is unknown. */
export function transferPercent(
  transferredBytes: number,
  totalBytes: number | null,
): number | null {
  if (totalBytes === null || totalBytes <= 0) return null;
  return Math.min(100, Math.floor((transferredBytes / totalBytes) * 100));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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

/** The named reason in a "The transfer failed (reason): detail" message,
 * or "cancelled" for the bare cancellation message the cancel path returns. */
export function transferReasonFromDetail(detail: string | null): string | null {
  if (!detail) return null;
  const match = /\(([^)]+)\)/.exec(detail);
  if (match) return match[1];
  if (/cancelled/i.test(detail)) return "cancelled";
  return null;
}

function defaultMintTransferId(): string {
  try {
    const uuid = globalThis.crypto?.randomUUID?.();
    if (typeof uuid === "string" && uuid) {
      return uuid.replaceAll("-", "").slice(0, 32);
    }
  } catch {
    // A missing crypto falls through to the timestamp id below.
  }
  return `transfer-${Date.now().toString(36)}-${Math.floor(Math.random() * 1e6).toString(36)}`;
}

export function createExecutorFileTransferController(
  deps: ExecutorFileTransferControllerDeps,
): ExecutorFileTransferController {
  const delay = deps.delay ?? ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));
  const mintTransferId = deps.mintTransferId ?? defaultMintTransferId;
  let state = emptyExecutorFileTransferState();
  const listeners = new Set<() => void>();
  // The transfer the controller is currently driving, if any: the poll
  // loop and the cancel button both key on it.
  let activeTransferId: string | null = null;

  function setState(next: ExecutorFileTransferState): void {
    state = next;
    for (const listener of [...listeners]) listener();
  }

  function patch(partial: Partial<ExecutorFileTransferState>): void {
    setState({ ...state, ...partial });
  }

  async function refreshStatus(transferId: string): Promise<void> {
    try {
      const response = await deps.fetch(
        `/api/executor/transfers/${encodeURIComponent(transferId)}`,
      );
      if (!response.ok) return;
      const body = (await response.json()) as unknown;
      if (!isRecord(body)) return;
      const status = body.status;
      if (
        status !== "active" &&
        status !== "completed" &&
        status !== "failed" &&
        status !== "cancelled"
      ) {
        return;
      }
      patch({
        status,
        transferredBytes:
          typeof body.transferred_bytes === "number" ? body.transferred_bytes : state.transferredBytes,
        totalBytes:
          typeof body.total_size === "number" ? body.total_size : state.totalBytes,
        sha256: typeof body.sha256 === "string" ? body.sha256 : state.sha256,
        reason: typeof body.reason === "string" ? body.reason : state.reason,
      });
    } catch {
      // A failed poll never fails the transfer; the next poll retries.
    }
  }

  async function pollWhileActive(transferId: string): Promise<void> {
    while (activeTransferId === transferId && state.status === "active") {
      await delay(EXECUTOR_TRANSFER_POLL_MS);
      if (activeTransferId !== transferId || state.status !== "active") return;
      await refreshStatus(transferId);
    }
  }

  function filenameFromContentDisposition(header: string | null): string | null {
    if (!header) return null;
    const match = /filename="([^"]+)"/.exec(header) || /filename=([^;]+)/.exec(header);
    return match ? match[1].trim() : null;
  }

  async function upload(input: {
    nodeId: string;
    chatId: string;
    file: File;
    path: string;
    approved?: boolean;
  }): Promise<ExecutorFileTransferResult> {
    const transferId = mintTransferId();
    if (!TRANSFER_ID_PATTERN.test(transferId)) {
      throw new Error("The transfer id is invalid.");
    }
    const path = input.path.trim();
    if (!path) throw new Error("A transfer needs a file path on the node.");
    activeTransferId = transferId;
    setState({
      ...emptyExecutorFileTransferState(),
      direction: "upload",
      path,
      fileName: input.file.name,
      fileSize: input.file.size,
      transferId,
      status: "active",
      totalBytes: input.file.size,
    });
    const form = new FormData();
    form.append("chat_id", input.chatId);
    form.append("path", path);
    form.append("transfer_id", transferId);
    form.append("approved", input.approved === true ? "true" : "false");
    form.append("file", input.file);
    const poll = pollWhileActive(transferId);
    try {
      const response = await deps.fetch(
        `/api/executor/nodes/${encodeURIComponent(input.nodeId)}/files/upload`,
        { method: "POST", body: form },
      );
      if (!response.ok) {
        const detail = await readErrorDetail(response);
        const reason = transferReasonFromDetail(detail);
        const message =
          detail ?? `Sending the file failed (${response.status}).`;
        patch({
          status: reason === "cancelled" ? "cancelled" : "failed",
          reason,
          error: message,
        });
        throw new Error(message);
      }
      const body = (await response.json()) as unknown;
      if (!isRecord(body) || body.status !== "completed") {
        throw new Error("The hub answered the upload in an unknown shape.");
      }
      await refreshStatus(transferId);
      patch({
        status: "completed",
        transferredBytes:
          typeof body.size === "number" ? body.size : state.transferredBytes,
        totalBytes: typeof body.size === "number" ? body.size : state.totalBytes,
        sha256: typeof body.sha256 === "string" ? body.sha256 : state.sha256,
      });
      return {
        transferId,
        status: "completed",
        direction: "upload",
        path,
        size: typeof body.size === "number" ? body.size : null,
        sha256: typeof body.sha256 === "string" ? body.sha256 : null,
      };
    } catch (error) {
      // A cancelled transfer reads as cancelled, not failed: the partial
      // stays on the node, so sending again resumes it.
      if (state.status === "active") {
        const message =
          error instanceof Error ? error.message : "Sending the file failed.";
        patch({
          status: "failed",
          reason: transferReasonFromDetail(message),
          error: message,
        });
      }
      throw error;
    } finally {
      if (activeTransferId === transferId) {
        activeTransferId = null;
      }
      await poll;
    }
  }

  async function download(input: {
    nodeId: string;
    chatId: string;
    path: string;
    approved?: boolean;
  }): Promise<ExecutorFileDownloadResult> {
    const transferId = mintTransferId();
    if (!TRANSFER_ID_PATTERN.test(transferId)) {
      throw new Error("The transfer id is invalid.");
    }
    const path = input.path.trim();
    if (!path) throw new Error("A transfer needs a file path on the node.");
    activeTransferId = transferId;
    setState({
      ...emptyExecutorFileTransferState(),
      direction: "download",
      path,
      transferId,
      status: "active",
    });
    const poll = pollWhileActive(transferId);
    try {
      const response = await deps.fetch(
        `/api/executor/nodes/${encodeURIComponent(input.nodeId)}/files/download`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chat_id: input.chatId,
            path,
            transfer_id: transferId,
            approved: input.approved === true,
          }),
        },
      );
      if (!response.ok) {
        const detail = await readErrorDetail(response);
        const reason = transferReasonFromDetail(detail);
        const message =
          detail ?? `Fetching the file failed (${response.status}).`;
        patch({
          status: reason === "cancelled" ? "cancelled" : "failed",
          reason,
          error: message,
        });
        throw new Error(message);
      }
      const blob = await response.blob();
      const sha256 = response.headers.get("x-transfer-sha256") || null;
      const filename =
        filenameFromContentDisposition(
          response.headers.get("content-disposition"),
        ) ?? path.split("/").pop() ?? path;
      await refreshStatus(transferId);
      patch({
        status: "completed",
        transferredBytes: blob.size,
        totalBytes: blob.size,
        sha256,
      });
      return {
        transferId,
        filename,
        blob,
        size: blob.size,
        sha256,
      };
    } catch (error) {
      if (state.status === "active") {
        const message =
          error instanceof Error ? error.message : "Fetching the file failed.";
        patch({
          status: "failed",
          reason: transferReasonFromDetail(message),
          error: message,
        });
      }
      throw error;
    } finally {
      if (activeTransferId === transferId) {
        activeTransferId = null;
      }
      await poll;
    }
  }

  async function cancel(): Promise<boolean> {
    if (activeTransferId === null) return false;
    const transferId = activeTransferId;
    try {
      const response = await deps.fetch(
        `/api/executor/transfers/${encodeURIComponent(transferId)}/cancel`,
        { method: "POST" },
      );
      if (!response.ok) return false;
      const body = (await response.json()) as unknown;
      return isRecord(body) && body.cancelled === true;
    } catch {
      return false;
    }
  }

  return {
    getState: () => ({ ...state }),
    subscribe: (listener: () => void) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    upload,
    download,
    cancel,
  };
}

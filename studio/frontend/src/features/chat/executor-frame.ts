// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

/**
 * The latest screen frame of a chat's executor node: the hub keeps one
 * frame per chat in memory only — a hub restart drops it, and a chat with
 * no screenshot yet has none. This module is the plain controller (no
 * React), so tests drive it with an injected fetch and the network never
 * runs there.
 *
 * Frames are transient by design: the picture itself never reaches the
 * audit log or a run record, and this endpoint is the only place it can
 * be read back. The controller loads the chat's frame, and can ask the
 * node for a fresh one through the same tool-request seam the model
 * uses — a screenshot request holds a run slot like a terminal run, so
 * a busy node refuses it visibly instead of queueing.
 */

export interface ExecutorFrame {
  requestId: string;
  nodeInstallId: string;
  width: number;
  height: number;
  display: number;
  capturedAtMs: number;
  /** Base64 JPEG, as the node captured it. */
  data: string;
}

export interface ExecutorFrameState {
  chatId: string | null;
  frame: ExecutorFrame | null;
  loading: boolean;
  takingScreenshot: boolean;
  /** The last load or screenshot failure, shown verbatim. */
  error: string | null;
}

export interface ExecutorFrameControllerDeps {
  /** Injected so tests and embedders never touch the network. */
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  /** Injected so tests can pin the screenshot deadline. */
  now?: () => number;
}

export interface ExecutorFrameController {
  getState: () => ExecutorFrameState;
  subscribe: (listener: () => void) => () => void;
  load: (chatId: string | null) => Promise<void>;
  refresh: () => Promise<void>;
  takeScreenshot: (input: {
    nodeId: string;
    chatId: string;
  }) => Promise<boolean>;
  stop: () => void;
}

export function emptyExecutorFrameState(): ExecutorFrameState {
  return {
    chatId: null,
    frame: null,
    loading: false,
    takingScreenshot: false,
    error: null,
  };
}

/** A frame as an image source for an <img>. */
export function frameDataUrl(frame: ExecutorFrame): string {
  return `data:image/jpeg;base64,${frame.data}`;
}

/** "1008×616 · display 1 · 09:42:11" — dimensions, display, capture time. */
export function formatFrameCaption(frame: ExecutorFrame): string {
  const time = new Date(frame.capturedAtMs).toLocaleTimeString();
  return `${frame.width}×${frame.height} · display ${frame.display} · ${time}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asFrame(value: unknown): ExecutorFrame | null {
  if (!isRecord(value)) return null;
  if (
    typeof value.request_id !== "string" ||
    !value.request_id ||
    typeof value.data !== "string" ||
    !value.data
  ) {
    return null;
  }
  if (
    typeof value.width !== "number" ||
    value.width <= 0 ||
    typeof value.height !== "number" ||
    value.height <= 0
  ) {
    return null;
  }
  return {
    requestId: value.request_id,
    nodeInstallId:
      typeof value.node_install_id === "string" ? value.node_install_id : "",
    width: value.width,
    height: value.height,
    display: typeof value.display === "number" ? value.display : 0,
    capturedAtMs:
      typeof value.captured_at_ms === "number" ? value.captured_at_ms : 0,
    data: value.data,
  };
}

async function readError(response: Response): Promise<string> {
  try {
    const body = (await response.json()) as unknown;
    if (isRecord(body) && typeof body.detail === "string" && body.detail) {
      return body.detail;
    }
  } catch {
    // A non-JSON error still gets a message below.
  }
  return `Request failed (${response.status}).`;
}

export function createExecutorFrameController(
  deps: ExecutorFrameControllerDeps,
): ExecutorFrameController {
  const now = deps.now ?? (() => Date.now());
  let state = emptyExecutorFrameState();
  const listeners = new Set<() => void>();
  let loadingChatId: string | null = null;

  function setState(next: ExecutorFrameState): void {
    state = next;
    for (const listener of [...listeners]) listener();
  }

  function patch(partial: Partial<ExecutorFrameState>): void {
    setState({ ...state, ...partial });
  }

  type FetchResult =
    | { status: "ok"; frame: ExecutorFrame | null }
    | { status: "error" };

  async function fetchFrame(chatId: string): Promise<FetchResult> {
    try {
      const response = await deps.fetch(
        `/api/executor/frames?chat_id=${encodeURIComponent(chatId)}`,
      );
      if (response.status === 404) return { status: "ok", frame: null };
      if (!response.ok) return { status: "error" };
      const body = (await response.json()) as unknown;
      return { status: "ok", frame: asFrame(body) };
    } catch {
      // A failed load never fails the row; the next load retries.
      return { status: "error" };
    }
  }

  async function load(chatId: string | null): Promise<void> {
    loadingChatId = chatId;
    if (chatId === null) {
      setState({ ...emptyExecutorFrameState(), chatId: null });
      return;
    }
    patch({ chatId, loading: true, error: null });
    const result = await fetchFrame(chatId);
    if (loadingChatId !== chatId) return;
    if (result.status === "error") {
      patch({ loading: false, error: "Could not load the node's screen." });
      return;
    }
    patch({ frame: result.frame, loading: false, error: null });
  }

  async function refresh(): Promise<void> {
    if (state.chatId === null) return;
    const result = await fetchFrame(state.chatId);
    if (result.status === "ok") patch({ frame: result.frame, error: null });
  }

  async function takeScreenshot(input: {
    nodeId: string;
    chatId: string;
  }): Promise<boolean> {
    patch({ takingScreenshot: true, error: null });
    try {
      const response = await deps.fetch(
        `/api/executor/nodes/${encodeURIComponent(input.nodeId)}/tool-request`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chat_id: input.chatId,
            tool: "screenshot",
            args: { action: "screenshot" },
            deadline_ms: now() + 30_000,
          }),
        },
      );
      if (!response.ok) {
        patch({
          takingScreenshot: false,
          error: await readError(response),
        });
        return false;
      }
      patch({ takingScreenshot: false });
      await refresh();
      return true;
    } catch {
      patch({
        takingScreenshot: false,
        error: "Could not ask the node for a screenshot.",
      });
      return false;
    }
  }

  function stop(): void {
    loadingChatId = null;
  }

  return {
    getState: () => ({
      ...state,
      frame: state.frame === null ? null : { ...state.frame },
    }),
    subscribe: (listener: () => void) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    load,
    refresh,
    takeScreenshot,
    stop,
  };
}

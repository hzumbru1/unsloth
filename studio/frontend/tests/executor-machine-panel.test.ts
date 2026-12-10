// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

// "This machine" settings panel: role, hub-side pairing codes and node grants.
// The controller is plain and injected, so the network never runs in these tests.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import * as React from "react";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import * as jsxRuntime from "react/jsx-runtime";

import { loadWithStubs } from "./helpers/module-stubs.ts";
import { formatTransferBytes } from "../src/features/chat/executor-file-transfer.ts";

type ApiTarget =
  | { kind: "local"; port: number }
  | { kind: "remote"; profileId: string; baseUrl: string };

type Role = "main" | "node";

type PairedNode = {
  node_install_id: string;
  display_name: string;
  paired_at: number;
  revoked_at: number | null;
  tier?: string | null;
  max_concurrent_runs?: number;
  max_runs_per_chat?: number;
  chat_requests_per_minute?: number;
  capabilities?: Record<string, unknown> | null;
};

type PairedHub = {
  hub_install_id: string;
  base_url: string;
  paired_at: number;
  revoked_at: number | null;
  tier?: string | null;
};

type AuditEntry = {
  id: number;
  ts_ms: number;
  event: string;
  node_install_id: string | null;
  chat_id: string | null;
  request_id: string | null;
  actor: string | null;
  outcome: string | null;
  reason: string | null;
  detail: string | null;
};

type State = {
  role: Role | null;
  installIdPrefix: string | null;
  pairingCode: { code: string; expiresAt: number } | null;
  nodes: PairedNode[];
  grants: PairedHub[];
  nodeLimit: number | null;
  folders: {
    allowedRoots: string[];
    defaultFolder: string;
    configured: boolean;
  } | null;
  sandboxLevel: string | null;
  sandbox: {
    backend: string;
    available: boolean;
    reason: string;
    level: string;
    effective_level: string;
  } | null;
  audit: AuditEntry[] | null;
  auditNodeFilter: string | null;
};

type Deps = {
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  getTarget: () => ApiTarget;
};

type Controller = {
  getState: () => State;
  load: () => Promise<void>;
  setRole: (role: Role) => Promise<void>;
  generatePairingCode: () => Promise<void>;
  revokeNode: (installId: string) => Promise<void>;
  pairWithHub: (input: { baseUrl: string; code: string }) => Promise<void>;
  revokeGrant: (hubInstallId: string) => Promise<void>;
  setGrantTier: (hubInstallId: string, tier: string) => Promise<void>;
  setNodeLimit: (maxConcurrentRuns: number) => Promise<void>;
  setSandboxLevel: (level: string) => Promise<void>;
  setNodeFolders: (allowedRoots: string[], defaultFolder: string) => Promise<void>;
  loadAudit: (nodeInstallId?: string | null) => Promise<void>;
};

type PanelModule = {
  ExecutorMachinePanel: (props?: { controller?: Controller }) => unknown;
  ExecutorMachinePanelView: (props: Record<string, unknown>) => unknown;
  createExecutorMachineController: (initial: State, deps: Deps) => Controller;
  emptyExecutorMachineState: () => State;
  LOCAL_MODE_NOTICE: string;
};

type LoadedPanel = PanelModule & {
  /** Unsubscribe callbacks captured by the fake useSyncExternalStore. */
  subscriptions: (() => void)[];
  listeners: Set<() => void>;
  unsubscribeCalls: { count: number };
};

type Call = { method: string; path: string; body: unknown };

const PANEL_URL = new URL(
  "../src/features/settings/components/executor-machine-panel.tsx",
  import.meta.url,
);

const LOCAL: ApiTarget = { kind: "local", port: 8888 };
const REMOTE: ApiTarget = {
  kind: "remote",
  profileId: "office",
  baseUrl: "https://studio.example.com",
};

function loadPanel(target: ApiTarget | (() => ApiTarget) = LOCAL): LoadedPanel {
  const readTarget = typeof target === "function" ? target : () => target;
  const subscriptions: (() => void)[] = [];
  const listeners = new Set<() => void>();
  const unsubscribeCalls = { count: 0 };
  const panel = loadWithStubs<PanelModule>(PANEL_URL, {
    react: {
      ...React,
      // Subscribe during render so the test can invoke the same cleanup unmount would.
      useSyncExternalStore: (
        subscribe: (listener: () => void) => () => void,
        getSnapshot: () => unknown,
      ) => {
        subscriptions.push(subscribe(() => undefined));
        return getSnapshot();
      },
    },
    "react/jsx-runtime": jsxRuntime,
    "@/features/auth": {
      authFetch: async () => {
        throw new Error("the default authFetch must not run in these tests");
      },
    },
    "@/lib/api-base": {
      getApiTarget: readTarget,
      subscribeApiTarget: (listener: () => void) => {
        listeners.add(listener);
        return () => {
          unsubscribeCalls.count += 1;
          listeners.delete(listener);
        };
      },
    },
    "@/components/ui/button": {
      Button: (props: Record<string, unknown>) =>
        createElement(
          "button",
          {
            type: "button",
            disabled: props.disabled,
            "aria-pressed": props["aria-pressed"],
            onClick: props.onClick,
          },
          props.children as never,
        ),
    },
    "@/components/ui/input": {
      Input: (props: Record<string, unknown>) =>
        createElement("input", {
          id: props.id,
          type: props.type ?? "text",
          value: props.value as string,
          onChange: props.onChange,
        }),
    },
    "@/components/ui/label": {
      Label: (props: { children?: unknown }) =>
        createElement("span", null, props.children as never),
    },
    "@/features/chat/executor-file-transfer": {
      formatTransferBytes,
    },
  });
  return Object.assign(panel, { subscriptions, listeners, unsubscribeCalls });
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function fakeFetch(handle: (call: Call) => Response) {
  const calls: Call[] = [];
  const fetch = async (path: string, init?: RequestInit): Promise<Response> => {
    const raw = typeof init?.body === "string" ? init.body : undefined;
    const call: Call = {
      method: (init?.method ?? "GET").toUpperCase(),
      path,
      body: raw === undefined ? undefined : JSON.parse(raw),
    };
    calls.push(call);
    return handle(call);
  };
  return { fetch, calls };
}

function installId(seed: string): string {
  return seed.repeat(64).slice(0, 64);
}

function foldersBody(
  allowedRoots = ["/home/tester"],
  defaultFolder = "/home/tester",
  configured = false,
) {
  return {
    allowed_roots: allowedRoots,
    default_folder: defaultFolder,
    configured,
  };
}

function sandboxBody(level = "high", available = true) {
  return {
    sandbox_level: level,
    sandbox: {
      backend: "bubblewrap",
      available,
      reason: available
        ? "the bubblewrap live isolation probe passed"
        : "bubblewrap is not installed",
      level,
      effective_level: level,
    },
  };
}

function controllerFor(module: PanelModule, fetch: Deps["fetch"], target = LOCAL) {
  return module.createExecutorMachineController(module.emptyExecutorMachineState(), {
    fetch,
    getTarget: () => target,
  });
}

function viewProps(panel: PanelModule, overrides: Record<string, unknown> = {}) {
  return {
    state: panel.emptyExecutorMachineState(),
    activeTarget: LOCAL,
    busy: false,
    error: null,
    hubUrl: "",
    code: "",
    nodeLimitDraft: "",
    foldersDraft: [],
    newFolderDraft: "",
    defaultFolderDraft: "",
    foldersConfigured: false,
    onNewFolderChange: () => undefined,
    onAddFolder: () => undefined,
    onRemoveFolder: () => undefined,
    onDefaultFolderChange: () => undefined,
    onSaveFolders: () => undefined,
    onSandboxLevelChange: () => undefined,
    onRoleChange: () => undefined,
    onGenerateCode: () => undefined,
    onRevokeNode: () => undefined,
    onHubUrlChange: () => undefined,
    onCodeChange: () => undefined,
    onPair: () => undefined,
    onRevokeGrant: () => undefined,
    onGrantTierChange: () => undefined,
    onNodeLimitChange: () => undefined,
    onSaveNodeLimit: () => undefined,
    onAuditNodeFilterChange: () => undefined,
    onRefreshAudit: () => undefined,
    ...overrides,
  };
}

test("the role renders from GET and a change is saved with PUT", async () => {
  const panel = loadPanel();
  let stored: Role = "main";
  const wire = fakeFetch((call) => {
    if (call.path === "/api/executor/role" && call.method === "GET") {
      return json({ role: stored });
    }
    if (call.path === "/api/executor/role" && call.method === "PUT") {
      stored = (call.body as { role: Role }).role;
      return json({ role: stored });
    }
    if (call.path === "/api/executor/identity") {
      return json({ install_id: installId("a"), public_key: "public", role: stored });
    }
    if (call.path === "/api/executor/nodes") return json([]);
    if (call.path === "/api/executor/grants") return json([]);
    throw new Error(`unexpected ${call.method} ${call.path}`);
  });
  const controller = controllerFor(panel, wire.fetch);

  await controller.load();
  assert.equal(controller.getState().role, "main");
  assert.equal(controller.getState().installIdPrefix, "a".repeat(12));

  await controller.setRole("node");
  assert.equal(controller.getState().role, "node");
  const put = wire.calls.find((call) => call.method === "PUT");
  assert.deepEqual(put?.body, { role: "node" });
  assert.equal(wire.calls.at(-1)?.path, "/api/executor/grants");

  const html = renderToStaticMarkup(
    createElement(
      panel.ExecutorMachinePanelView as never,
      viewProps(panel, {
        state: controller.getState(),
        hubUrl: "https://studio.example.com",
        code: "",
      }),
    ),
  );
  assert.match(html, /This machine/);
  assert.match(html, /Node/);
  assert.match(html, /Hub URL/);
  assert.match(html, /Pair with hub/);
});

test("the main view issues a code, lists a paired machine, and revokes it", async () => {
  const panel = loadPanel();
  const node: PairedNode = {
    node_install_id: installId("b"),
    display_name: "Workshop laptop",
    paired_at: 1,
    revoked_at: null,
  };
  const wire = fakeFetch((call) => {
    if (call.path === "/api/executor/role") return json({ role: "main" });
    if (call.path === "/api/executor/identity") {
      return json({ install_id: installId("a"), public_key: "public", role: "main" });
    }
    if (call.path === "/api/executor/nodes" && call.method === "GET") return json([node]);
    if (call.path === "/api/executor/pairing-codes" && call.method === "POST") {
      return json({ code: "one-time-code", expiresAt: Date.now() + 600_000 });
    }
    if (
      call.path === `/api/executor/nodes/${node.node_install_id}` &&
      call.method === "DELETE"
    ) {
      return json({ revoked: true });
    }
    throw new Error(`unexpected ${call.method} ${call.path}`);
  });
  const controller = controllerFor(panel, wire.fetch);

  await controller.load();
  await controller.generatePairingCode();
  assert.equal(controller.getState().pairingCode?.code, "one-time-code");
  assert.equal(controller.getState().nodes.length, 1);

  await controller.revokeNode(node.node_install_id);
  assert.notEqual(controller.getState().nodes[0]?.revoked_at, null);
  assert.equal(
    wire.calls.at(-1)?.path,
    `/api/executor/nodes/${node.node_install_id}`,
  );

  const html = renderToStaticMarkup(
    createElement(
      panel.ExecutorMachinePanelView as never,
      viewProps(panel, {
        state: controller.getState(),
        error: null,
      }),
    ),
  );
  assert.match(html, /Generate pairing code/);
  assert.match(html, /one-time-code/);
  assert.match(html, /Expires at/);
  assert.match(html, /Workshop laptop/);
  assert.match(html, new RegExp("b".repeat(12)));
  assert.match(html, /Revoked/);
  assert.doesNotMatch(html, /private/i);
});

test("the node view submits a hub URL and code, then lists and revokes the grant", async () => {
  const panel = loadPanel();
  const grant: PairedHub = {
    hub_install_id: installId("c"),
    base_url: "https://hub.example.com",
    paired_at: 2,
    revoked_at: null,
  };
  const wire = fakeFetch((call) => {
    if (call.path === "/api/executor/role") return json({ role: "node" });
    if (call.path === "/api/executor/identity") {
      return json({ install_id: installId("a"), public_key: "public", role: "node" });
    }
    if (call.path === "/api/executor/grants" && call.method === "GET") return json([]);
    if (call.path === "/api/executor/grants" && call.method === "POST") return json(grant);
    if (call.path === "/api/executor/limits" && call.method === "GET") {
      return json({ max_concurrent_runs: 2 });
    }
    if (call.path === "/api/executor/folders" && call.method === "GET") {
      return json(foldersBody());
    }
    if (call.path === "/api/executor/sandbox" && call.method === "GET") {
      return json(sandboxBody());
    }
    if (
      call.path === `/api/executor/grants/${grant.hub_install_id}` &&
      call.method === "DELETE"
    ) {
      return json({ revoked: true });
    }
    throw new Error(`unexpected ${call.method} ${call.path}`);
  });
  const controller = controllerFor(panel, wire.fetch);

  await controller.load();
  assert.equal(controller.getState().role, "node");
  assert.equal(controller.getState().sandboxLevel, "high");

  await controller.pairWithHub({
    baseUrl: "  https://hub.example.com  ",
    code: "  paired-code  ",
  });
  const post = wire.calls.find((call) => call.method === "POST");
  assert.deepEqual(post?.body, {
    baseUrl: "https://hub.example.com",
    code: "paired-code",
  });
  assert.deepEqual(controller.getState().grants, [grant]);

  await controller.revokeGrant(grant.hub_install_id);
  assert.notEqual(controller.getState().grants[0]?.revoked_at, null);
  assert.equal(
    wire.calls.at(-1)?.path,
    `/api/executor/grants/${grant.hub_install_id}`,
  );

  const html = renderToStaticMarkup(
    createElement(
      panel.ExecutorMachinePanelView as never,
      viewProps(panel, {
        state: controller.getState(),
        hubUrl: "https://hub.example.com",
        code: "",
      }),
    ),
  );
  assert.match(html, /Pairing code/);
  assert.match(html, /Paired hubs/);
  assert.match(html, /https:\/\/hub\.example\.com/);
  assert.match(html, /Revoked/);
});

test("an unverified hub (502) and a refused code (400) show distinct messages", async () => {
  const panel = loadPanel();
  const unreachable = fakeFetch(() =>
    json({ detail: "The hub could not be reached." }, 502),
  );
  const unreachableController = controllerFor(panel, unreachable.fetch);
  await assert.rejects(
    unreachableController.pairWithHub({
      baseUrl: "https://hub.example.com",
      code: "code",
    }),
    /could not be verified or reached/,
  );

  const refused = fakeFetch(() =>
    json({ detail: "The hub refused the pairing code." }, 400),
  );
  const refusedController = controllerFor(panel, refused.fetch);
  await assert.rejects(
    refusedController.pairWithHub({
      baseUrl: "https://hub.example.com",
      code: "code",
    }),
    /refused that pairing code/,
  );

  const html = renderToStaticMarkup(
    createElement(
      panel.ExecutorMachinePanelView as never,
      viewProps(panel, {
        state: { ...panel.emptyExecutorMachineState(), role: "node" },
        error: panel.LOCAL_MODE_NOTICE,
      }),
    ),
  );
  assert.match(html, /role="alert"/);
  assert.match(html, /Switch to Local mode/);
});

test("a remote target shows the local-mode notice and makes no calls", async () => {
  const panel = loadPanel(REMOTE);
  let called = false;
  const wire = fakeFetch(() => {
    called = true;
    return json({});
  });
  const controller = controllerFor(panel, wire.fetch, REMOTE);

  await controller.load();
  assert.equal(called, false);
  assert.deepEqual(wire.calls, []);

  const html = renderToStaticMarkup(
    createElement(
      panel.ExecutorMachinePanelView as never,
      viewProps(panel, {
        activeTarget: REMOTE,
        state: { ...panel.emptyExecutorMachineState(), role: "main" },
      }),
    ),
  );
  assert.match(html, /Switch to Local mode on this machine to pair it/);
  assert.doesNotMatch(html, /Generate pairing code/);
  assert.doesNotMatch(html, /Main machine/);
  assert.doesNotMatch(html, /Pair with hub/);

  const mounted = renderToStaticMarkup(
    createElement(panel.ExecutorMachinePanel as never, { controller }),
  );
  assert.match(mounted, /Switch to Local mode on this machine to pair it/);
  assert.equal(called, false);
});

test("a target flip to remote blocks mutations and shows the local-mode notice", async () => {
  let target: ApiTarget = LOCAL;
  const panel = loadPanel(() => target);
  const wire = fakeFetch((call) => {
    if (call.path === "/api/executor/role" && call.method === "GET") {
      return json({ role: "main" });
    }
    if (call.path === "/api/executor/identity") {
      return json({ install_id: installId("a"), public_key: "public", role: "main" });
    }
    if (call.path === "/api/executor/nodes" && call.method === "GET") return json([]);
    throw new Error(`unexpected ${call.method} ${call.path}`);
  });
  const controller = panel.createExecutorMachineController(
    panel.emptyExecutorMachineState(),
    { fetch: wire.fetch, getTarget: () => target },
  );

  await controller.load();
  assert.equal(controller.getState().role, "main");
  const callsAfterLoad = wire.calls.length;

  target = REMOTE;
  await controller.setRole("node");
  await controller.generatePairingCode();
  await controller.revokeNode(installId("b"));
  await controller.pairWithHub({ baseUrl: "https://hub.example.com", code: "code" });
  await controller.revokeGrant(installId("c"));

  assert.equal(wire.calls.length, callsAfterLoad);
  assert.equal(controller.getState().role, "main");
  assert.equal(controller.getState().pairingCode, null);

  const html = renderToStaticMarkup(
    createElement(panel.ExecutorMachinePanel as never, { controller }),
  );
  assert.match(html, /Switch to Local mode on this machine to pair it/);
  assert.doesNotMatch(html, /Generate pairing code/);
  assert.doesNotMatch(html, /Pair with hub/);
  assert.equal(wire.calls.length, callsAfterLoad);
});

test("the panel unsubscribes from target changes on unmount", () => {
  const panel = loadPanel();
  const wire = fakeFetch(() => json({}));
  const controller = controllerFor(panel, wire.fetch);

  const html = renderToStaticMarkup(
    createElement(panel.ExecutorMachinePanel as never, { controller }),
  );
  assert.match(html, /This machine/);
  assert.equal(panel.listeners.size, 1);
  assert.equal(panel.subscriptions.length, 1);

  panel.subscriptions[0]?.();
  assert.equal(panel.unsubscribeCalls.count, 1);
  assert.equal(panel.listeners.size, 0);
});

test("the node view changes a grant's tier and limit, and the main view shows a node's tier", async () => {
  const panel = loadPanel();
  const node: PairedNode = {
    node_install_id: installId("b"),
    display_name: "Workshop laptop",
    paired_at: 1,
    revoked_at: null,
    tier: "restricted",
    max_concurrent_runs: 1,
    capabilities: {
      sandbox: {
        backend: "bubblewrap",
        available: true,
        reason: "the bubblewrap live isolation probe passed",
        level: "high",
        effective_level: "high",
      },
    },
  };
  const grant: PairedHub = {
    hub_install_id: installId("c"),
    base_url: "https://hub.example.com",
    paired_at: 2,
    revoked_at: null,
    tier: "approve",
  };
  let storedTier = "approve";
  let storedLimit = 2;
  let storedSandbox = "high";
  const wire = fakeFetch((call) => {
    if (call.path === "/api/executor/role") return json({ role: "node" });
    if (call.path === "/api/executor/identity") {
      return json({ install_id: installId("a"), public_key: "public", role: "node" });
    }
    if (call.path === "/api/executor/grants" && call.method === "GET") {
      return json([{ ...grant, tier: storedTier }]);
    }
    if (call.path === "/api/executor/limits" && call.method === "GET") {
      return json({ max_concurrent_runs: storedLimit });
    }
    if (call.path === "/api/executor/folders" && call.method === "GET") {
      return json(foldersBody());
    }
    if (call.path === "/api/executor/sandbox" && call.method === "GET") {
      return json(sandboxBody(storedSandbox));
    }
    if (
      call.path === `/api/executor/grants/${grant.hub_install_id}/tier` &&
      call.method === "PUT"
    ) {
      storedTier = (call.body as { tier: string }).tier;
      return json({ hub_install_id: grant.hub_install_id, tier: storedTier });
    }
    if (call.path === "/api/executor/limits" && call.method === "PUT") {
      storedLimit = (call.body as { max_concurrent_runs: number }).max_concurrent_runs;
      return json({ max_concurrent_runs: storedLimit });
    }
    if (call.path === "/api/executor/sandbox" && call.method === "PUT") {
      storedSandbox = (call.body as { sandbox_level: string }).sandbox_level;
      return json(sandboxBody(storedSandbox));
    }
    throw new Error(`unexpected ${call.method} ${call.path}`);
  });
  const controller = controllerFor(panel, wire.fetch);

  await controller.load();
  assert.equal(controller.getState().grants[0]?.tier, "approve");
  assert.equal(controller.getState().nodeLimit, 2);
  assert.equal(controller.getState().sandboxLevel, "high");

  await controller.setGrantTier(grant.hub_install_id, "restricted");
  assert.equal(controller.getState().grants[0]?.tier, "restricted");
  const tierPut = wire.calls.find((call) => call.path.endsWith("/tier"));
  assert.deepEqual(tierPut?.body, { tier: "restricted" });

  await controller.setNodeLimit(1);
  assert.equal(controller.getState().nodeLimit, 1);
  const limitPut = wire.calls.find(
    (call) => call.path === "/api/executor/limits" && call.method === "PUT",
  );
  assert.deepEqual(limitPut?.body, { max_concurrent_runs: 1 });
  await assert.rejects(controller.setNodeLimit(0), /between 1 and 8/);
  await assert.rejects(controller.setNodeLimit(9), /between 1 and 8/);

  await controller.setSandboxLevel("low");
  assert.equal(controller.getState().sandboxLevel, "low");
  const sandboxPut = wire.calls.find(
    (call) => call.path === "/api/executor/sandbox" && call.method === "PUT",
  );
  assert.deepEqual(sandboxPut?.body, { sandbox_level: "low" });
  await assert.rejects(controller.setSandboxLevel("sideways"), /Unknown sandbox level/);

  const nodeHtml = renderToStaticMarkup(
    createElement(
      panel.ExecutorMachinePanelView as never,
      viewProps(panel, {
        state: controller.getState(),
        nodeLimitDraft: "1",
      }),
    ),
  );
  assert.match(nodeHtml, /Permission tier for https:\/\/hub\.example\.com/);
  assert.match(nodeHtml, /Restricted/);
  assert.match(nodeHtml, /Concurrent runs on this machine/);
  assert.match(nodeHtml, /Sandbox for remote runs/);
  assert.match(nodeHtml, /bubblewrap/);

  const mainHtml = renderToStaticMarkup(
    createElement(
      panel.ExecutorMachinePanelView as never,
      viewProps(panel, {
        state: { ...panel.emptyExecutorMachineState(), role: "main", nodes: [node] },
      }),
    ),
  );
  assert.match(mainHtml, /Workshop laptop/);
  assert.match(mainHtml, /Tier: Restricted/);
  assert.match(mainHtml, /At most 1 concurrent run/);
  assert.match(mainHtml, /Sandbox: bubblewrap · high/);
});

test("the main view names a node whose sandbox is unavailable, and stays silent for one that never advertised", () => {
  const panel = loadPanel();
  const nodes: PairedNode[] = [
    {
      node_install_id: installId("b"),
      display_name: "Old laptop",
      paired_at: 1,
      revoked_at: null,
      capabilities: {
        sandbox: {
          backend: "none",
          available: false,
          reason: "bubblewrap is not installed",
          level: "high",
          effective_level: "high",
        },
      },
    },
    {
      node_install_id: installId("c"),
      display_name: "Quiet laptop",
      paired_at: 2,
      revoked_at: null,
    },
  ];
  const html = renderToStaticMarkup(
    createElement(
      panel.ExecutorMachinePanelView as never,
      viewProps(panel, {
        state: { ...panel.emptyExecutorMachineState(), role: "main", nodes },
      }),
    ),
  );
  assert.match(html, /Old laptop/);
  assert.match(html, /Sandbox unavailable: bubblewrap is not installed/);
  assert.match(html, /Quiet laptop/);
  // The quiet node advertised no sandbox, so no sandbox text follows it.
  assert.doesNotMatch(html, /Quiet laptop[\s\S]{0,400}Sandbox/);
});

test("the Remote and LAN tab mounts the executor machine panel", () => {
  const tab = readFileSync(
    new URL("../src/features/settings/tabs/remote-lan-tab.tsx", import.meta.url),
    "utf8",
  );
  assert.match(tab, /import \{ ExecutorMachinePanel \}/);
  assert.match(tab, /<ConnectionProfilesPanel\s*\/>[\s\S]{0,120}<ExecutorMachinePanel\s*\/>/);
});

test("load fetches the audit log and loadAudit filters it by machine", async () => {
  const panel = loadPanel();
  const node: PairedNode = {
    node_install_id: installId("b"),
    display_name: "Workshop laptop",
    paired_at: 1,
    revoked_at: null,
    max_concurrent_runs: 2,
    max_runs_per_chat: 1,
  };
  const entries: AuditEntry[] = [
    {
      id: 2,
      ts_ms: 1_800_000_000_200,
      event: "completed",
      node_install_id: installId("b"),
      chat_id: "chat-1",
      request_id: "req-1",
      actor: "owner",
      outcome: "completed",
      reason: null,
      detail: "Exit code 0. Duration 5 ms.",
    },
    {
      id: 1,
      ts_ms: 1_800_000_000_100,
      event: "tool_request",
      node_install_id: installId("b"),
      chat_id: "chat-1",
      request_id: "req-1",
      actor: "owner",
      outcome: "refused",
      reason: "tier_denied",
      detail: "Tier 'Restricted' does not allow network access.",
    },
  ];
  const wire = fakeFetch((call) => {
    if (call.path === "/api/executor/role") return json({ role: "main" });
    if (call.path === "/api/executor/identity") {
      return json({ install_id: installId("a"), public_key: "public", role: "main" });
    }
    if (call.path === "/api/executor/nodes") return json([node]);
    if (call.path.startsWith("/api/executor/audit")) {
      const filtered = call.path.includes(`node_install_id=${node.node_install_id}`)
        ? entries
        : entries;
      return json({ entries: filtered, count: filtered.length });
    }
    throw new Error(`unexpected ${call.method} ${call.path}`);
  });
  const controller = controllerFor(panel, wire.fetch);

  await controller.load();
  assert.equal(controller.getState().audit?.length, 2);
  assert.equal(controller.getState().audit?.[0]?.event, "completed");
  assert.equal(controller.getState().auditNodeFilter, null);

  await controller.loadAudit(node.node_install_id);
  assert.equal(controller.getState().auditNodeFilter, node.node_install_id);
  assert.ok(
    wire.calls.some((call) =>
      call.path.includes(`node_install_id=${node.node_install_id}`),
    ),
  );

  await controller.loadAudit(null);
  assert.equal(controller.getState().auditNodeFilter, null);
});

test("a failed audit read leaves the panel standing", async () => {
  const panel = loadPanel();
  const wire = fakeFetch((call) => {
    if (call.path === "/api/executor/role") return json({ role: "main" });
    if (call.path === "/api/executor/identity") {
      return json({ install_id: installId("a"), public_key: "public", role: "main" });
    }
    if (call.path === "/api/executor/nodes") return json([]);
    if (call.path.startsWith("/api/executor/audit")) {
      return json({ error: "nope" }, 500);
    }
    throw new Error(`unexpected ${call.method} ${call.path}`);
  });
  const controller = controllerFor(panel, wire.fetch);

  await controller.load();
  assert.equal(controller.getState().role, "main");
  assert.equal(controller.getState().audit, null);
});

test("the audit log renders events with outcome, reason and detail", () => {
  const panel = loadPanel();
  const state = {
    ...panel.emptyExecutorMachineState(),
    role: "main" as const,
    nodes: [
      {
        node_install_id: installId("b"),
        display_name: "Workshop laptop",
        paired_at: 1,
        revoked_at: null,
        max_concurrent_runs: 2,
        max_runs_per_chat: 1,
      },
    ],
    audit: [
      {
        id: 1,
        ts_ms: 1_800_000_000_100,
        event: "tool_request",
        node_install_id: installId("b"),
        chat_id: "chat-1",
        request_id: "req-1",
        actor: "owner",
        outcome: "refused",
        reason: "tier_denied",
        detail: "Tier 'Restricted' does not allow network access.",
      },
    ] as AuditEntry[],
  };
  const html = renderToStaticMarkup(
    createElement(
      panel.ExecutorMachinePanelView as never,
      viewProps(panel, { state }),
    ),
  );
  assert.match(html, /Audit log/);
  assert.match(html, /tool_request/);
  assert.match(html, /refused/);
  assert.match(html, /tier_denied/);
  assert.match(html, /does not allow network access/);
  assert.match(html, /At most 1 per chat/);
  assert.match(html, /Filter the audit log by machine/);
});

test("an empty audit log says so instead of rendering rows", () => {
  const panel = loadPanel();
  const state = {
    ...panel.emptyExecutorMachineState(),
    role: "main" as const,
    audit: [] as AuditEntry[],
  };
  const html = renderToStaticMarkup(
    createElement(
      panel.ExecutorMachinePanelView as never,
      viewProps(panel, { state }),
    ),
  );
  assert.match(html, /Audit log/);
  assert.match(html, /No executor events recorded yet/);
});

test("the node view loads the working folders and saves a change with PUT", async () => {
  const panel = loadPanel();
  let stored = foldersBody(["/home/tester/work"], "/home/tester/work", true);
  const wire = fakeFetch((call) => {
    if (call.path === "/api/executor/role") return json({ role: "node" });
    if (call.path === "/api/executor/identity") {
      return json({ install_id: installId("a"), public_key: "public", role: "node" });
    }
    if (call.path === "/api/executor/grants" && call.method === "GET") return json([]);
    if (call.path === "/api/executor/limits" && call.method === "GET") {
      return json({ max_concurrent_runs: 2 });
    }
    if (call.path === "/api/executor/folders" && call.method === "GET") {
      return json(stored);
    }
    if (call.path === "/api/executor/folders" && call.method === "PUT") {
      const body = call.body as { allowed_roots: string[]; default_folder: string };
      stored = foldersBody(body.allowed_roots, body.default_folder, true);
      return json(stored);
    }
    if (call.path === "/api/executor/sandbox" && call.method === "GET") {
      return json(sandboxBody());
    }
    throw new Error(`unexpected ${call.method} ${call.path}`);
  });
  const controller = controllerFor(panel, wire.fetch);

  await controller.load();
  assert.deepEqual(controller.getState().folders, {
    allowedRoots: ["/home/tester/work"],
    defaultFolder: "/home/tester/work",
    configured: true,
  });

  await controller.setNodeFolders(
    ["/home/tester/work", " /home/tester/other "],
    "/home/tester/other",
  );
  assert.deepEqual(controller.getState().folders, {
    allowedRoots: ["/home/tester/work", "/home/tester/other"],
    defaultFolder: "/home/tester/other",
    configured: true,
  });
  const put = wire.calls.find(
    (call) => call.path === "/api/executor/folders" && call.method === "PUT",
  );
  assert.deepEqual(put?.body, {
    allowed_roots: ["/home/tester/work", "/home/tester/other"],
    default_folder: "/home/tester/other",
  });

  await assert.rejects(controller.setNodeFolders([], "/home/tester"), /at least one/);
  await assert.rejects(
    controller.setNodeFolders(["/home/tester"], "  "),
    /Name the default folder/,
  );

  const html = renderToStaticMarkup(
    createElement(
      panel.ExecutorMachinePanelView as never,
      viewProps(panel, {
        state: controller.getState(),
        foldersDraft: ["/home/tester/work", "/home/tester/other"],
        defaultFolderDraft: "/home/tester/other",
        foldersConfigured: true,
      }),
    ),
  );
  assert.match(html, /Working folders/);
  assert.match(html, /\/home\/tester\/work/);
  assert.match(html, /Save folders/);
  assert.doesNotMatch(html, /home folder \(default\)/);
});

test("a refused folders save surfaces the backend's reason", async () => {
  const panel = loadPanel();
  const wire = fakeFetch((call) => {
    if (call.path === "/api/executor/folders" && call.method === "PUT") {
      return json(
        {
          detail:
            "Default folder /elsewhere is outside the allowed folders; it must sit inside one of them.",
        },
        400,
      );
    }
    throw new Error(`unexpected ${call.method} ${call.path}`);
  });
  const controller = controllerFor(panel, wire.fetch);

  await assert.rejects(
    controller.setNodeFolders(["/home/tester/work"], "/elsewhere"),
    /outside the allowed folders/,
  );
  assert.equal(controller.getState().folders, null);
});

test("the node view names the home-folder default when nothing is configured", () => {
  const panel = loadPanel();
  const state = {
    ...panel.emptyExecutorMachineState(),
    role: "node" as const,
    folders: {
      allowedRoots: ["/home/tester"],
      defaultFolder: "/home/tester",
      configured: false,
    },
  };
  const html = renderToStaticMarkup(
    createElement(
      panel.ExecutorMachinePanelView as never,
      viewProps(panel, {
        state,
        foldersDraft: ["/home/tester"],
        defaultFolderDraft: "/home/tester",
        foldersConfigured: false,
      }),
    ),
  );
  assert.match(html, /Working folders/);
  assert.match(html, /home folder \(default\)/);
  assert.match(html, /\/home\/tester/);
});

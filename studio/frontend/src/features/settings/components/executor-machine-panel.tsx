// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { authFetch } from "@/features/auth";
import { formatTransferBytes } from "@/features/chat/executor-file-transfer";
import { getApiTarget, subscribeApiTarget } from "@/lib/api-base";
import type { ApiTarget } from "@/lib/api-target";
import { useCallback, useEffect, useState, useSyncExternalStore } from "react";

export type ExecutorRole = "main" | "node";

export type ExecutorTier = "restricted" | "approve" | "full";

export const EXECUTOR_TIERS: readonly {
  value: ExecutorTier;
  label: string;
  description: string;
}[] = [
  {
    value: "restricted",
    label: "Restricted",
    description:
      "Reads and commands inside the working folder only. No network, no installs, no privilege escalation, nothing destructive; each write asks first.",
  },
  {
    value: "approve",
    label: "Approve for me",
    description:
      "Runs routine commands. Installs, privilege escalation and destructive commands ask first.",
  },
  {
    value: "full",
    label: "Full access",
    description:
      "Runs everything without asking, except destructive commands, which always ask first.",
  },
];

/** The label for a stored tier; unknown or missing tiers read as the default. */
export function executorTierLabel(tier: string | null | undefined): string {
  const found = EXECUTOR_TIERS.find((candidate) => candidate.value === tier);
  return found ? found.label : "Approve for me";
}

export function isExecutorTier(value: unknown): value is ExecutorTier {
  return (
    value === "restricted" || value === "approve" || value === "full"
  );
}

export type ExecutorSandboxLevel = "high" | "low" | "off";

export const EXECUTOR_SANDBOX_LEVELS: {
  value: ExecutorSandboxLevel;
  label: string;
}[] = [
  { value: "high", label: "High — OS sandbox required" },
  { value: "low", label: "Low — policy jail only" },
  { value: "off", label: "Off — no confinement (full tier only)" },
];

export function isExecutorSandboxLevel(
  value: unknown,
): value is ExecutorSandboxLevel {
  return value === "high" || value === "low" || value === "off";
}

/** The label for a stored sandbox level; unknown or missing levels read as the default. */
export function executorSandboxLevelLabel(
  level: string | null | undefined,
): string {
  const found = EXECUTOR_SANDBOX_LEVELS.find(
    (candidate) => candidate.value === level,
  );
  return found ? found.label : "High — OS sandbox required";
}

/** What a node advertised about its OS sandbox, when it sent a valid one. */
export interface ExecutorSandboxCapability {
  backend: string;
  available: boolean;
  reason: string;
  level: string;
  effective_level: string;
}

function asSandboxCapability(value: unknown): ExecutorSandboxCapability | null {
  if (typeof value !== "object" || value === null) return null;
  const record = value as Record<string, unknown>;
  if (
    typeof record.backend !== "string" ||
    typeof record.available !== "boolean" ||
    typeof record.reason !== "string" ||
    typeof record.level !== "string" ||
    typeof record.effective_level !== "string"
  ) {
    return null;
  }
  return {
    backend: record.backend,
    available: record.available,
    reason: record.reason,
    level: record.level,
    effective_level: record.effective_level,
  };
}

/**
 * One line for a node's advertised sandbox, or null when it never
 * advertised one. An unavailable backend at level high means the node
 * refuses terminal runs rather than running them unsandboxed.
 */
export function executorSandboxLabel(capability: unknown): string | null {
  const sandbox = asSandboxCapability(capability);
  if (sandbox === null) return null;
  if (!sandbox.available) {
    return `Sandbox unavailable: ${sandbox.reason}`;
  }
  return `Sandbox: ${sandbox.backend} · ${sandbox.effective_level}`;
}

export interface ExecutorNode {
  node_install_id: string;
  display_name: string;
  paired_at: number;
  revoked_at: number | null;
  /** The tier the node advertises for its grant; the node's own ceiling. */
  tier?: string | null;
  /** The node's advertised capabilities, including its OS sandbox. */
  capabilities?: Record<string, unknown> | null;
  /** The hub's ceiling on simultaneous runs dispatched to this node. */
  max_concurrent_runs?: number;
  /** How many runs one chat may hold on this node at once. */
  max_runs_per_chat?: number;
  /** How many tool requests one chat may dispatch to this node per minute. */
  chat_requests_per_minute?: number;
  /** The hub's cap on a single file moved to or from this node, in bytes. */
  max_transfer_bytes?: number;
}

/** One row of the hub's (or this node's) executor audit log. */
export interface ExecutorAuditEntry {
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
}

export interface ExecutorGrant {
  hub_install_id: string;
  base_url: string;
  paired_at: number;
  revoked_at: number | null;
  /** The tier this node enforces for this hub's grant. */
  tier?: string | null;
}

export interface ExecutorPairingCode {
  code: string;
  expiresAt: number;
}

/** This node's allowed working folders, as the backend reports them. */
export interface ExecutorNodeFolders {
  allowedRoots: string[];
  defaultFolder: string;
  /** False when nothing is stored and the home-folder default applies. */
  configured: boolean;
}

function asNodeFolders(value: unknown): ExecutorNodeFolders | null {
  if (typeof value !== "object" || value === null) return null;
  const body = value as Record<string, unknown>;
  if (
    !Array.isArray(body.allowed_roots) ||
    !body.allowed_roots.every((root) => typeof root === "string")
  ) {
    return null;
  }
  if (typeof body.default_folder !== "string") return null;
  if (typeof body.configured !== "boolean") return null;
  return {
    allowedRoots: [...(body.allowed_roots as string[])],
    defaultFolder: body.default_folder,
    configured: body.configured,
  };
}

export interface ExecutorMachineState {
  role: ExecutorRole | null;
  installIdPrefix: string | null;
  pairingCode: ExecutorPairingCode | null;
  nodes: ExecutorNode[];
  grants: ExecutorGrant[];
  /** This node's own ceiling on simultaneous terminal runs, when known. */
  nodeLimit: number | null;
  /** This node's allowed working folders, when known. */
  folders: ExecutorNodeFolders | null;
  /** This node's OS-sandbox level for remote runs, when known. */
  sandboxLevel: ExecutorSandboxLevel | null;
  /** What this node's OS sandbox probe says it can actually do, when known. */
  sandbox: ExecutorSandboxCapability | null;
  /** The audit log, newest first; null until it has loaded. */
  audit: ExecutorAuditEntry[] | null;
  /** The node the audit list is filtered to, or null for all machines. */
  auditNodeFilter: string | null;
}

export interface ExecutorMachineControllerDeps {
  /** Injected so tests and embedders never touch the network. */
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  /** The active API target; a remote target cannot reach this machine's backend. */
  getTarget: () => ApiTarget;
}

export interface ExecutorMachineController {
  getState: () => ExecutorMachineState;
  load: () => Promise<void>;
  setRole: (role: ExecutorRole) => Promise<void>;
  generatePairingCode: () => Promise<void>;
  revokeNode: (installId: string) => Promise<void>;
  pairWithHub: (input: { baseUrl: string; code: string }) => Promise<void>;
  revokeGrant: (hubInstallId: string) => Promise<void>;
  /** Change the tier this node enforces for one hub's grant. */
  setGrantTier: (hubInstallId: string, tier: ExecutorTier) => Promise<void>;
  /** Change this node's own ceiling on simultaneous terminal runs. */
  setNodeLimit: (maxConcurrentRuns: number) => Promise<void>;
  /** Change this node's OS-sandbox level for remote runs. */
  setSandboxLevel: (level: ExecutorSandboxLevel) => Promise<void>;
  /** Change this node's allowed working folders and default folder. */
  setNodeFolders: (allowedRoots: string[], defaultFolder: string) => Promise<void>;
  /** Load the audit log, optionally for one node only. */
  loadAudit: (nodeInstallId?: string | null) => Promise<void>;
}

export const LOCAL_MODE_NOTICE =
  "Switch to Local mode on this machine to pair it. This panel can only reach the backend of the machine it runs on.";

export const HUB_UNREACHABLE_MESSAGE =
  "The hub could not be verified or reached. Check the address and that the hub is running.";

export const CODE_REFUSED_MESSAGE =
  "The hub refused that pairing code. It may have expired or already have been used.";

const INSTALL_ID_PREFIX_LENGTH = 12;

export function emptyExecutorMachineState(): ExecutorMachineState {
  return {
    role: null,
    installIdPrefix: null,
    pairingCode: null,
    nodes: [],
    grants: [],
    nodeLimit: null,
    folders: null,
    sandboxLevel: null,
    sandbox: null,
    audit: null,
    auditNodeFilter: null,
  };
}

function copyState(state: ExecutorMachineState): ExecutorMachineState {
  return {
    role: state.role,
    installIdPrefix: state.installIdPrefix,
    pairingCode: state.pairingCode ? { ...state.pairingCode } : null,
    nodes: state.nodes.map((node) => ({ ...node })),
    grants: state.grants.map((grant) => ({ ...grant })),
    nodeLimit: state.nodeLimit,
    folders:
      state.folders === null
        ? null
        : { ...state.folders, allowedRoots: [...state.folders.allowedRoots] },
    sandboxLevel: state.sandboxLevel,
    sandbox: state.sandbox === null ? null : { ...state.sandbox },
    audit: state.audit === null ? null : state.audit.map((entry) => ({ ...entry })),
    auditNodeFilter: state.auditNodeFilter,
  };
}

function isExecutorRole(value: unknown): value is ExecutorRole {
  return value === "main" || value === "node";
}

function requireExecutorRole(value: unknown): ExecutorRole {
  if (!isExecutorRole(value)) throw new Error("The backend returned an unknown role.");
  return value;
}

function trimRequired(value: string, message: string): string {
  const trimmed = value.trim();
  if (!trimmed) throw new Error(message);
  return trimmed;
}

async function readJson<T>(response: Response): Promise<T> {
  return (await response.json()) as T;
}

function actionFailure(action: string, status: number): Error {
  return new Error(`${action} failed (${status}).`);
}

function pairingFailure(status: number): Error {
  if (status === 400) return new Error(CODE_REFUSED_MESSAGE);
  if (status === 502) return new Error(HUB_UNREACHABLE_MESSAGE);
  return actionFailure("Pairing", status);
}

function upsertGrant(
  grants: readonly ExecutorGrant[],
  grant: ExecutorGrant,
): ExecutorGrant[] {
  const existing = grants.findIndex(
    (candidate) => candidate.hub_install_id === grant.hub_install_id,
  );
  if (existing < 0) return [...grants, grant];
  return grants.map((candidate, index) =>
    index === existing ? { ...candidate, ...grant } : candidate,
  );
}

/** All executor-machine reads and mutations live here; the component only renders. */
export function createExecutorMachineController(
  initial: ExecutorMachineState,
  deps: ExecutorMachineControllerDeps,
): ExecutorMachineController {
  let state = copyState(initial);

  const getState = (): ExecutorMachineState => copyState(state);

  // The target can change after load(); a remote target serves another machine.
  function targetIsRemote(): boolean {
    return deps.getTarget().kind === "remote";
  }

  async function refreshNodes(): Promise<void> {
    const response = await deps.fetch("/api/executor/nodes");
    if (!response.ok) throw actionFailure("Loading paired machines", response.status);
    state = { ...state, nodes: await readJson<ExecutorNode[]>(response) };
  }

  async function refreshGrants(): Promise<void> {
    const response = await deps.fetch("/api/executor/grants");
    if (!response.ok) throw actionFailure("Loading paired hubs", response.status);
    state = { ...state, grants: await readJson<ExecutorGrant[]>(response) };
  }

  async function refreshNodeLimit(): Promise<void> {
    const response = await deps.fetch("/api/executor/limits");
    if (!response.ok) throw actionFailure("Loading the run limit", response.status);
    const { max_concurrent_runs } = await readJson<{
      max_concurrent_runs: number;
    }>(response);
    state = { ...state, nodeLimit: max_concurrent_runs };
  }

  async function refreshFolders(): Promise<void> {
    const response = await deps.fetch("/api/executor/folders");
    if (!response.ok) throw actionFailure("Loading the working folders", response.status);
    const folders = asNodeFolders(await readJson<unknown>(response));
    if (folders === null) throw new Error("The backend returned unknown working folders.");
    state = { ...state, folders };
  }

  async function refreshSandbox(): Promise<void> {
    const response = await deps.fetch("/api/executor/sandbox");
    if (!response.ok) throw actionFailure("Loading the sandbox level", response.status);
    const body = await readJson<{
      sandbox_level: string;
      sandbox: ExecutorSandboxCapability;
    }>(response);
    if (!isExecutorSandboxLevel(body.sandbox_level)) {
      throw new Error("The backend returned an unknown sandbox level.");
    }
    const sandbox = asSandboxCapability(body.sandbox);
    if (sandbox === null) throw new Error("The backend returned an unknown sandbox.");
    state = { ...state, sandboxLevel: body.sandbox_level, sandbox };
  }

  async function refreshAudit(nodeInstallId?: string | null): Promise<void> {
    // The log is informative: a hub that cannot serve it must not hide
    // the rest of the panel, so a failed read leaves the previous list.
    try {
      const query = nodeInstallId
        ? `?node_install_id=${encodeURIComponent(nodeInstallId)}&limit=50`
        : "?limit=50";
      const response = await deps.fetch(`/api/executor/audit${query}`);
      if (!response.ok) return;
      const { entries } = await readJson<{ entries: ExecutorAuditEntry[] }>(response);
      if (!Array.isArray(entries)) return;
      state = {
        ...state,
        audit: entries,
        auditNodeFilter: nodeInstallId ?? null,
      };
    } catch {
      // A missing log is an empty section, not a failed panel.
    }
  }

  async function load(): Promise<void> {
    // A remote target serves another machine's UI; never ask it about this machine.
    if (targetIsRemote()) return;

    const roleResponse = await deps.fetch("/api/executor/role");
    if (!roleResponse.ok) throw actionFailure("Loading the machine role", roleResponse.status);
    const role = requireExecutorRole((await readJson<{ role: string }>(roleResponse)).role);

    let installIdPrefix: string | null = null;
    try {
      const identityResponse = await deps.fetch("/api/executor/identity");
      if (identityResponse.ok) {
        const identity = await readJson<{ install_id: string }>(identityResponse);
        installIdPrefix = identity.install_id.slice(0, INSTALL_ID_PREFIX_LENGTH);
      }
    } catch {
      // The identity is informative only; a missing install id must not hide the role.
    }

    state = { ...state, role, installIdPrefix };
    if (role === "main") await refreshNodes();
    else {
      await refreshGrants();
      await refreshNodeLimit();
      await refreshFolders();
      await refreshSandbox();
    }
    await refreshAudit();
  }

  async function setRole(role: ExecutorRole): Promise<void> {
    if (targetIsRemote()) return;
    const response = await deps.fetch("/api/executor/role", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ role }),
    });
    if (!response.ok) throw actionFailure("Saving the machine role", response.status);
    const saved = requireExecutorRole((await readJson<{ role: string }>(response)).role);
    state = {
      ...state,
      role: saved,
      // A code is only meaningful for the main view and is never kept in the background.
      pairingCode: saved === "main" ? state.pairingCode : null,
    };
    if (saved === "main") await refreshNodes();
    else await refreshGrants();
  }

  async function generatePairingCode(): Promise<void> {
    if (targetIsRemote()) return;
    const response = await deps.fetch("/api/executor/pairing-codes", { method: "POST" });
    if (!response.ok) throw actionFailure("Issuing a pairing code", response.status);
    const pairingCode = await readJson<ExecutorPairingCode>(response);
    state = { ...state, pairingCode };
  }

  async function revokeNode(installId: string): Promise<void> {
    if (targetIsRemote()) return;
    const response = await deps.fetch(
      `/api/executor/nodes/${encodeURIComponent(installId)}`,
      { method: "DELETE" },
    );
    if (!response.ok) throw actionFailure("Revoking the machine", response.status);
    const { revoked } = await readJson<{ revoked: boolean }>(response);
    if (!revoked) return;
    state = {
      ...state,
      nodes: state.nodes.map((node) =>
        node.node_install_id === installId ? { ...node, revoked_at: Date.now() } : node,
      ),
    };
  }

  async function pairWithHub(input: { baseUrl: string; code: string }): Promise<void> {
    if (targetIsRemote()) return;
    const baseUrl = trimRequired(input.baseUrl, "Enter the hub URL.");
    const code = trimRequired(input.code, "Paste the pairing code from the hub.");
    const response = await deps.fetch("/api/executor/grants", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ baseUrl, code }),
    });
    if (!response.ok) throw pairingFailure(response.status);
    const grant = await readJson<ExecutorGrant>(response);
    state = { ...state, grants: upsertGrant(state.grants, grant) };
  }

  async function revokeGrant(hubInstallId: string): Promise<void> {
    if (targetIsRemote()) return;
    const response = await deps.fetch(
      `/api/executor/grants/${encodeURIComponent(hubInstallId)}`,
      { method: "DELETE" },
    );
    if (!response.ok) throw actionFailure("Revoking the hub", response.status);
    const { revoked } = await readJson<{ revoked: boolean }>(response);
    if (!revoked) return;
    state = {
      ...state,
      grants: state.grants.map((grant) =>
        grant.hub_install_id === hubInstallId ? { ...grant, revoked_at: Date.now() } : grant,
      ),
    };
  }

  async function setGrantTier(
    hubInstallId: string,
    tier: ExecutorTier,
  ): Promise<void> {
    if (targetIsRemote()) return;
    if (!isExecutorTier(tier)) throw new Error("Unknown permission tier.");
    const response = await deps.fetch(
      `/api/executor/grants/${encodeURIComponent(hubInstallId)}/tier`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tier }),
      },
    );
    if (!response.ok) throw actionFailure("Saving the permission tier", response.status);
    const saved = await readJson<{ tier: string }>(response);
    if (!isExecutorTier(saved.tier)) throw new Error("The backend returned an unknown tier.");
    state = {
      ...state,
      grants: state.grants.map((grant) =>
        grant.hub_install_id === hubInstallId ? { ...grant, tier: saved.tier } : grant,
      ),
    };
  }

  async function setNodeLimit(maxConcurrentRuns: number): Promise<void> {
    if (targetIsRemote()) return;
    if (!Number.isInteger(maxConcurrentRuns) || maxConcurrentRuns < 1 || maxConcurrentRuns > 8) {
      throw new Error("The run limit must be a whole number between 1 and 8.");
    }
    const response = await deps.fetch("/api/executor/limits", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ max_concurrent_runs: maxConcurrentRuns }),
    });
    if (!response.ok) throw actionFailure("Saving the run limit", response.status);
    const saved = await readJson<{ max_concurrent_runs: number }>(response);
    state = { ...state, nodeLimit: saved.max_concurrent_runs };
  }

  async function setNodeFolders(
    allowedRoots: string[],
    defaultFolder: string,
  ): Promise<void> {
    if (targetIsRemote()) return;
    const roots = allowedRoots
      .map((root) => root.trim())
      .filter((root) => root.length > 0);
    if (roots.length === 0) throw new Error("Name at least one allowed folder.");
    const trimmedDefault = defaultFolder.trim();
    if (!trimmedDefault) throw new Error("Name the default folder.");
    const response = await deps.fetch("/api/executor/folders", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ allowed_roots: roots, default_folder: trimmedDefault }),
    });
    if (!response.ok) {
      // The backend names the refused folder; surface its reason in the
      // panel instead of a bare status.
      let detail: string | null = null;
      try {
        const body = (await response.json()) as { detail?: unknown };
        if (typeof body.detail === "string" && body.detail) detail = body.detail;
      } catch {
        // A non-JSON error body falls back to the status message below.
      }
      if (detail !== null) throw new Error(detail);
      throw actionFailure("Saving the working folders", response.status);
    }
    const folders = asNodeFolders(await readJson<unknown>(response));
    if (folders === null) throw new Error("The backend returned unknown working folders.");
    state = { ...state, folders };
  }

  async function setSandboxLevel(level: ExecutorSandboxLevel): Promise<void> {
    if (targetIsRemote()) return;
    if (!isExecutorSandboxLevel(level)) throw new Error("Unknown sandbox level.");
    const response = await deps.fetch("/api/executor/sandbox", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sandbox_level: level }),
    });
    if (!response.ok) throw actionFailure("Saving the sandbox level", response.status);
    const saved = await readJson<{
      sandbox_level: string;
      sandbox: ExecutorSandboxCapability;
    }>(response);
    if (!isExecutorSandboxLevel(saved.sandbox_level)) {
      throw new Error("The backend returned an unknown sandbox level.");
    }
    const sandbox = asSandboxCapability(saved.sandbox);
    if (sandbox === null) throw new Error("The backend returned an unknown sandbox.");
    state = { ...state, sandboxLevel: saved.sandbox_level, sandbox };
  }

  return {
    getState,
    load,
    setRole,
    generatePairingCode,
    revokeNode,
    pairWithHub,
    revokeGrant,
    setGrantTier,
    setNodeLimit,
    setSandboxLevel,
    setNodeFolders,
    loadAudit: (nodeInstallId?: string | null) => refreshAudit(nodeInstallId),
  };
}

export function defaultExecutorMachineDeps(): ExecutorMachineControllerDeps {
  return {
    fetch: (input, init) => authFetch(input, init),
    getTarget: () => getApiTarget(),
  };
}

function installIdLabel(installId: string): string {
  return installId.slice(0, INSTALL_ID_PREFIX_LENGTH);
}

function expiryLabel(expiresAt: number): string {
  return new Date(expiresAt).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
  });
}

interface ExecutorMachinePanelViewProps {
  state: ExecutorMachineState;
  activeTarget: ApiTarget;
  busy: boolean;
  error: string | null;
  hubUrl: string;
  code: string;
  nodeLimitDraft: string;
  foldersDraft: string[];
  newFolderDraft: string;
  defaultFolderDraft: string;
  foldersConfigured: boolean;
  onNewFolderChange: (value: string) => void;
  onAddFolder: () => void;
  onRemoveFolder: (index: number) => void;
  onDefaultFolderChange: (value: string) => void;
  onSaveFolders: () => void;
  onRoleChange: (role: ExecutorRole) => void;
  onGenerateCode: () => void;
  onRevokeNode: (installId: string) => void;
  onHubUrlChange: (value: string) => void;
  onCodeChange: (value: string) => void;
  onPair: () => void;
  onRevokeGrant: (hubInstallId: string) => void;
  onGrantTierChange: (hubInstallId: string, tier: ExecutorTier) => void;
  onNodeLimitChange: (value: string) => void;
  onSaveNodeLimit: () => void;
  onSandboxLevelChange: (level: ExecutorSandboxLevel) => void;
  onAuditNodeFilterChange: (nodeInstallId: string | null) => void;
  onRefreshAudit: () => void;
}

export function ExecutorMachinePanelView({
  state,
  activeTarget,
  busy,
  error,
  hubUrl,
  code,
  nodeLimitDraft,
  foldersDraft,
  newFolderDraft,
  defaultFolderDraft,
  foldersConfigured,
  onNewFolderChange,
  onAddFolder,
  onRemoveFolder,
  onDefaultFolderChange,
  onSaveFolders,
  onRoleChange,
  onGenerateCode,
  onRevokeNode,
  onHubUrlChange,
  onCodeChange,
  onPair,
  onRevokeGrant,
  onGrantTierChange,
  onNodeLimitChange,
  onSaveNodeLimit,
  onSandboxLevelChange,
  onAuditNodeFilterChange,
  onRefreshAudit,
}: ExecutorMachinePanelViewProps) {
  return (
    <section className="flex flex-col gap-3 py-3" data-settings-section="executor-machine">
      <div className="flex flex-col gap-1">
        <h2 className="text-sm font-medium text-foreground">This machine</h2>
        <p className="text-xs text-muted-foreground leading-snug">
          A main machine issues a one-time code. A node redeems that code to let the main
          machine use its work. Pairing only records the grant; nothing runs yet.
        </p>
      </div>

      {activeTarget.kind === "remote" ? (
        <p className="text-xs text-muted-foreground" role="status">
          {LOCAL_MODE_NOTICE}
        </p>
      ) : (
        <>
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-muted px-3 py-2">
            <div className="flex min-w-0 flex-col">
              <span className="text-xs text-muted-foreground">Role</span>
              <span className="text-sm font-medium text-foreground">
                {state.role === null
                  ? "Loading…"
                  : state.role === "main"
                    ? "Main machine"
                    : "Node"}
              </span>
            </div>
            <div className="flex items-center gap-2" role="group" aria-label="Machine role">
              <Button
                variant={state.role === "main" ? "dark" : "muted"}
                size="sm"
                aria-pressed={state.role === "main"}
                disabled={busy || state.role === null}
                onClick={() => onRoleChange("main")}
              >
                Main machine
              </Button>
              <Button
                variant={state.role === "node" ? "dark" : "muted"}
                size="sm"
                aria-pressed={state.role === "node"}
                disabled={busy || state.role === null}
                onClick={() => onRoleChange("node")}
              >
                Node
              </Button>
            </div>
          </div>

          {state.installIdPrefix ? (
            <p className="text-xs text-muted-foreground">
              Install ID <code className="font-mono">{state.installIdPrefix}…</code>
            </p>
          ) : null}

          {error ? (
            <p className="text-xs text-destructive" role="alert">
              {error}
            </p>
          ) : null}

          {state.role === null ? (
            <p className="text-xs text-muted-foreground">Loading this machine…</p>
          ) : state.role === "main" ? (
            <>
              <div className="flex flex-col gap-2 rounded-lg border border-border/60 px-3 py-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 flex-col">
                    <span className="text-sm font-medium text-foreground">Pairing code</span>
                    <span className="text-xs text-muted-foreground">
                      Single use, expires in ten minutes, and shown only once.
                    </span>
                  </div>
                  <Button variant="dark" size="sm" onClick={onGenerateCode} disabled={busy}>
                    Generate pairing code
                  </Button>
                </div>
                {state.pairingCode ? (
                  <div className="flex flex-wrap items-baseline gap-2" role="status">
                    <code
                      className="rounded bg-background px-2 py-1 font-mono text-sm text-foreground"
                      data-testid="pairing-code"
                    >
                      {state.pairingCode.code}
                    </code>
                    <span className="text-xs text-muted-foreground">
                      Expires at {expiryLabel(state.pairingCode.expiresAt)}
                    </span>
                  </div>
                ) : null}
              </div>

              <div className="flex flex-col gap-2">
                <h3 className="text-sm font-medium text-foreground">Paired machines</h3>
                {state.nodes.length > 0 ? (
                  <ul className="flex flex-col gap-2">
                    {state.nodes.map((node) => (
                      <li
                        key={node.node_install_id}
                        className="flex flex-wrap items-center gap-2 rounded-lg border border-border/60 px-3 py-2"
                      >
                        <div className="flex min-w-0 flex-1 flex-col">
                          <span className="truncate text-sm font-medium text-foreground">
                            {node.display_name}
                          </span>
                          <span className="truncate font-mono text-xs text-muted-foreground">
                            {installIdLabel(node.node_install_id)}
                          </span>
                          <span className="text-xs text-muted-foreground">
                            Tier: {executorTierLabel(node.tier)}
                            {typeof node.max_concurrent_runs === "number"
                              ? ` · At most ${node.max_concurrent_runs} concurrent run${node.max_concurrent_runs === 1 ? "" : "s"}`
                              : ""}
                            {typeof node.max_runs_per_chat === "number"
                              ? ` · At most ${node.max_runs_per_chat} per chat`
                              : ""}
                            {typeof node.max_transfer_bytes === "number"
                              ? ` · Files up to ${formatTransferBytes(node.max_transfer_bytes)}`
                              : ""}
                            {executorSandboxLabel(node.capabilities?.sandbox)
                              ? ` · ${executorSandboxLabel(node.capabilities?.sandbox)}`
                              : ""}
                          </span>
                        </div>
                        {node.revoked_at !== null ? (
                          <span className="text-xs text-muted-foreground">Revoked</span>
                        ) : (
                          <Button
                            variant="muted"
                            size="sm"
                            onClick={() => onRevokeNode(node.node_install_id)}
                            disabled={busy}
                          >
                            Revoke
                          </Button>
                        )}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-muted-foreground">
                    No machines paired yet. Generate a code and enter it on the node.
                  </p>
                )}
              </div>
            </>
          ) : (
            <>
              <div className="flex flex-col gap-2">
                <div className="flex flex-col gap-1">
                  <Label htmlFor="executor-hub-url">Hub URL</Label>
                  <Input
                    id="executor-hub-url"
                    type="url"
                    value={hubUrl}
                    onChange={(event) => onHubUrlChange(event.target.value)}
                    placeholder="https://studio.example.com"
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <Label htmlFor="executor-pairing-code-input">Pairing code</Label>
                  <Input
                    id="executor-pairing-code-input"
                    value={code}
                    onChange={(event) => onCodeChange(event.target.value)}
                    placeholder="Paste the code from the main machine"
                  />
                </div>
                <div>
                  <Button variant="dark" size="sm" onClick={onPair} disabled={busy}>
                    Pair with hub
                  </Button>
                </div>
              </div>

              <div className="flex flex-col gap-2">
                <div className="flex flex-col gap-1">
                  <Label htmlFor="executor-node-limit">Concurrent runs on this machine</Label>
                  <div className="flex items-center gap-2">
                    <Input
                      id="executor-node-limit"
                      type="number"
                      min={1}
                      max={8}
                      value={nodeLimitDraft}
                      onChange={(event) => onNodeLimitChange(event.target.value)}
                    />
                    <Button variant="muted" size="sm" onClick={onSaveNodeLimit} disabled={busy}>
                      Save limit
                    </Button>
                  </div>
                  <span className="text-xs text-muted-foreground">
                    At most this many terminal runs at once on this machine. A further
                    request waits with a visible error instead of queueing.
                  </span>
                </div>
              </div>

              <div className="flex flex-col gap-2">
                <div className="flex flex-col gap-1">
                  <Label htmlFor="executor-sandbox-level">Sandbox for remote runs</Label>
                  <select
                    id="executor-sandbox-level"
                    aria-label="Sandbox level for remote runs on this machine"
                    value={state.sandboxLevel ?? "high"}
                    disabled={busy}
                    onChange={(event) => {
                      const level = event.target.value;
                      if (isExecutorSandboxLevel(level)) onSandboxLevelChange(level);
                    }}
                  >
                    {EXECUTOR_SANDBOX_LEVELS.map((level) => (
                      <option key={level.value} value={level.value}>
                        {level.label}
                      </option>
                    ))}
                  </select>
                  <span className="text-xs text-muted-foreground">
                    {state.sandbox
                      ? state.sandbox.available
                        ? `OS confinement on this machine: ${state.sandbox.backend} (${state.sandbox.reason}). High refuses a run when the sandbox cannot be entered instead of running it unsandboxed.`
                        : `OS confinement on this machine: unavailable — ${state.sandbox.reason}. High refuses remote terminal runs until a sandbox is available.`
                      : "OS confinement on this machine is still loading."}
                  </span>
                </div>
              </div>

              <div className="flex flex-col gap-2">
                <div className="flex flex-col gap-1">
                  <Label htmlFor="executor-folder-add">Working folders</Label>
                  <span className="text-xs text-muted-foreground">
                    Remote runs on this machine may only work inside these folders.
                    {foldersConfigured
                      ? ""
                      : " Nothing is configured yet, so the home folder (default) is allowed."}
                  </span>
                </div>
                {foldersDraft.length > 0 ? (
                  <ul className="flex flex-col gap-1">
                    {foldersDraft.map((folder, index) => (
                      <li key={`${folder}-${index}`} className="flex items-center gap-2">
                        <code className="min-w-0 flex-1 truncate rounded bg-muted px-2 py-1 font-mono text-xs text-foreground">
                          {folder}
                        </code>
                        <Button
                          variant="muted"
                          size="sm"
                          onClick={() => onRemoveFolder(index)}
                          disabled={busy}
                        >
                          Remove
                        </Button>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-muted-foreground">
                    No folders listed. Add one below, then save.
                  </p>
                )}
                <div className="flex items-center gap-2">
                  <Input
                    id="executor-folder-add"
                    value={newFolderDraft}
                    onChange={(event) => onNewFolderChange(event.target.value)}
                    placeholder="/home/you/projects"
                  />
                  <Button variant="muted" size="sm" onClick={onAddFolder} disabled={busy}>
                    Add folder
                  </Button>
                </div>
                <div className="flex flex-col gap-1">
                  <Label htmlFor="executor-default-folder">Default folder</Label>
                  <Input
                    id="executor-default-folder"
                    value={defaultFolderDraft}
                    onChange={(event) => onDefaultFolderChange(event.target.value)}
                    placeholder="/home/you/projects"
                  />
                  <span className="text-xs text-muted-foreground">
                    A run that does not name a folder starts here. It must sit inside
                    one of the allowed folders.
                  </span>
                </div>
                <div>
                  <Button variant="dark" size="sm" onClick={onSaveFolders} disabled={busy}>
                    Save folders
                  </Button>
                </div>
              </div>

              <div className="flex flex-col gap-2">
                <h3 className="text-sm font-medium text-foreground">Paired hubs</h3>
                {state.grants.length > 0 ? (
                  <ul className="flex flex-col gap-2">
                    {state.grants.map((grant) => (
                      <li
                        key={grant.hub_install_id}
                        className="flex flex-wrap items-center gap-2 rounded-lg border border-border/60 px-3 py-2"
                      >
                        <div className="flex min-w-0 flex-1 flex-col">
                          <span className="truncate text-sm font-medium text-foreground">
                            {grant.base_url}
                          </span>
                          <span className="truncate font-mono text-xs text-muted-foreground">
                            {installIdLabel(grant.hub_install_id)}
                          </span>
                        </div>
                        {grant.revoked_at !== null ? (
                          <span className="text-xs text-muted-foreground">Revoked</span>
                        ) : (
                          <>
                            <label className="flex flex-col gap-1 text-xs text-muted-foreground">
                              Permission tier
                              <select
                                aria-label={`Permission tier for ${grant.base_url}`}
                                value={isExecutorTier(grant.tier) ? grant.tier : "approve"}
                                disabled={busy}
                                onChange={(event) => {
                                  const tier = event.target.value;
                                  if (isExecutorTier(tier)) onGrantTierChange(grant.hub_install_id, tier);
                                }}
                              >
                                {EXECUTOR_TIERS.map((tier) => (
                                  <option key={tier.value} value={tier.value}>
                                    {tier.label}
                                  </option>
                                ))}
                              </select>
                            </label>
                            <Button
                              variant="muted"
                              size="sm"
                              onClick={() => onRevokeGrant(grant.hub_install_id)}
                              disabled={busy}
                            >
                              Revoke
                            </Button>
                          </>
                        )}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-muted-foreground">
                    No hubs paired yet. Enter the hub URL and the code it generated.
                  </p>
                )}
              </div>
            </>
          )}

          {state.audit !== null ? (
            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-medium text-foreground">Audit log</h3>
                <Button variant="muted" size="sm" onClick={onRefreshAudit} disabled={busy}>
                  Refresh
                </Button>
              </div>
              {state.nodes.length > 0 ? (
                <label className="flex flex-col gap-1 text-xs text-muted-foreground">
                  Machine
                  <select
                    aria-label="Filter the audit log by machine"
                    value={state.auditNodeFilter ?? ""}
                    disabled={busy}
                    onChange={(event) =>
                      onAuditNodeFilterChange(event.target.value || null)
                    }
                  >
                    <option value="">All machines</option>
                    {state.nodes.map((node) => (
                      <option key={node.node_install_id} value={node.node_install_id}>
                        {node.display_name}
                      </option>
                    ))}
                  </select>
                </label>
              ) : null}
              {state.audit.length > 0 ? (
                <ul className="flex flex-col gap-2">
                  {state.audit.map((entry) => (
                    <li
                      key={entry.id}
                      className="flex flex-col gap-0.5 rounded-lg border border-border/60 px-3 py-2"
                    >
                      <span className="text-sm font-medium text-foreground">
                        {entry.event}
                        {entry.outcome ? ` · ${entry.outcome}` : ""}
                        {entry.reason ? ` (${entry.reason})` : ""}
                      </span>
                      <span className="text-xs text-muted-foreground">
                        {new Date(entry.ts_ms).toLocaleString()}
                        {entry.node_install_id
                          ? ` · ${installIdLabel(entry.node_install_id)}…`
                          : ""}
                        {entry.chat_id ? ` · chat ${entry.chat_id}` : ""}
                      </span>
                      {entry.detail ? (
                        <span className="text-xs text-muted-foreground">{entry.detail}</span>
                      ) : null}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-muted-foreground">
                  No executor events recorded yet.
                </p>
              )}
            </div>
          ) : null}
        </>
      )}
    </section>
  );
}

export function ExecutorMachinePanel({
  controller,
}: {
  controller?: ExecutorMachineController;
} = {}) {
  const [active] = useState<ExecutorMachineController>(
    () => controller ?? createExecutorMachineController(emptyExecutorMachineState(), defaultExecutorMachineDeps()),
  );
  const [state, setState] = useState<ExecutorMachineState>(() => active.getState());
  const activeTarget = useSyncExternalStore(
    subscribeApiTarget,
    getApiTarget,
    getApiTarget,
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [hubUrl, setHubUrl] = useState("");
  const [code, setCode] = useState("");
  const [nodeLimitDraft, setNodeLimitDraft] = useState("");
  const [foldersDraft, setFoldersDraft] = useState<string[]>([]);
  const [newFolderDraft, setNewFolderDraft] = useState("");
  const [defaultFolderDraft, setDefaultFolderDraft] = useState("");

  const syncDrafts = useCallback((next: ExecutorMachineState) => {
    setNodeLimitDraft(next.nodeLimit === null ? "" : String(next.nodeLimit));
    setFoldersDraft(next.folders ? [...next.folders.allowedRoots] : []);
    setDefaultFolderDraft(next.folders ? next.folders.defaultFolder : "");
  }, []);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      setBusy(true);
      try {
        await active.load();
        if (!cancelled) {
          const loaded = active.getState();
          setState(loaded);
          syncDrafts(loaded);
        }
      } catch (cause) {
        if (!cancelled) {
          setError(cause instanceof Error ? cause.message : String(cause));
        }
      } finally {
        if (!cancelled) setBusy(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [active, syncDrafts]);

  const run = useCallback(
    (action: () => unknown | Promise<unknown>) => {
      void (async () => {
        setBusy(true);
        setError(null);
        try {
          await action();
          const next = active.getState();
          setState(next);
          syncDrafts(next);
        } catch (cause) {
          setError(cause instanceof Error ? cause.message : String(cause));
        } finally {
          setBusy(false);
        }
      })();
    },
    [active, syncDrafts],
  );

  return (
    <ExecutorMachinePanelView
      state={state}
      activeTarget={activeTarget}
      busy={busy}
      error={error}
      hubUrl={hubUrl}
      code={code}
      nodeLimitDraft={nodeLimitDraft}
      foldersDraft={foldersDraft}
      newFolderDraft={newFolderDraft}
      defaultFolderDraft={defaultFolderDraft}
      foldersConfigured={state.folders?.configured ?? false}
      onNewFolderChange={setNewFolderDraft}
      onAddFolder={() => {
        const value = newFolderDraft.trim();
        if (!value) return;
        setFoldersDraft((current) =>
          current.includes(value) ? current : [...current, value],
        );
        setNewFolderDraft("");
      }}
      onRemoveFolder={(index) =>
        setFoldersDraft((current) => current.filter((_, i) => i !== index))
      }
      onDefaultFolderChange={setDefaultFolderDraft}
      onSaveFolders={() =>
        run(() => active.setNodeFolders(foldersDraft, defaultFolderDraft))
      }
      onRoleChange={(role) => run(() => active.setRole(role))}
      onGenerateCode={() => run(() => active.generatePairingCode())}
      onRevokeNode={(installId) => run(() => active.revokeNode(installId))}
      onHubUrlChange={setHubUrl}
      onCodeChange={setCode}
      onPair={() =>
        run(async () => {
          await active.pairWithHub({ baseUrl: hubUrl, code });
          setHubUrl("");
          setCode("");
        })
      }
      onRevokeGrant={(hubInstallId) => run(() => active.revokeGrant(hubInstallId))}
      onGrantTierChange={(hubInstallId, tier) =>
        run(() => active.setGrantTier(hubInstallId, tier))
      }
      onNodeLimitChange={setNodeLimitDraft}
      onSaveNodeLimit={() =>
        run(() => active.setNodeLimit(Number.parseInt(nodeLimitDraft, 10)))
      }
      onSandboxLevelChange={(level) => run(() => active.setSandboxLevel(level))}
      onAuditNodeFilterChange={(nodeInstallId) =>
        run(() => active.loadAudit(nodeInstallId))
      }
      onRefreshAudit={() => run(() => active.loadAudit(active.getState().auditNodeFilter))}
    />
  );
}

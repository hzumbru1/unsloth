# Remote executor — design

**Date:** 2026-11-28
**Status:** approved for the slice-by-slice build program. Slice 1 (role and
node identity, machine registry, per-chat target), slice 2 (authenticated
transport), slice 3 (terminal tool: node execution with folder checks,
destructive approval bound to the request id, channel autostart), slice 4
(permission tiers, node jail, per-node run ceiling), slice 5 (audit log
and per-chat fairness limits) and slice 6 (files between machines:
chunked transfer with hashes, resume and caps) are implemented; durable
runs are implemented as build-program slice 7 (2026-12-09), the
failure/UX matrix as build-program slice 8 (2026-12-09), computer
use / screen frames as build-program slice 9 (2026-12-09), and the
kernel sandbox as build-program slice 10 (2026-12-09) — the last
unbuilt executor capability in the design's "Later" list. The design
doc's original "not approved" line is superseded by the build program.
Terminal execution reuses Studio's local tool runtime classifiers and shell
selection on the node, and runs inside the node jail (a static confinement
scan plus a scrubbed child environment — see "Node jail" below) **and**,
at the default level, inside Studio's local kernel OS sandbox
(`os_sandbox` — bubblewrap on Linux, Seatbelt/`sandbox-exec` on macOS,
MXC process container on Windows — see "Kernel sandbox" below). The
policy jail stays as defense-in-depth, but the sandbox is now the real
enforcement: a runtime-computed path escape the static scan cannot see is
stopped by the kernel, not by the scan. Destructive approval travels bound to the request
id in the `tool_request` frame itself, rather than a separate
`confirm_response` frame: the hub classifies with the same shared code
before dispatching, shows the existing Allow/Deny card, and the node
re-classifies and enforces.
**Builds on:** `2026-11-26-desktop-remote-pairing-design.md` (pairing, profiles,
verified hub origins, plain-chat boundary) and the mesh node inventory.
Slice 9 (computer use / screen frames, 2026-12-09) is implemented; see
"Computer use / screen frames" below. The design doc's original "not
approved" line is superseded by the build program.

## Intent

The user runs Studio on more than one computer they own — a laptop and a Mac,
say — and wants one chat history, one interface, and the ability to have the
assistant run commands on **whichever of those machines the chat is pointed at**.
Chats live in one place; execution happens somewhere else.

This is the missing half of the pairing slice. That slice deliberately stopped at
plain model chat and stripped every execution field, because there was no
authority model for a remote machine running tools. This design supplies one.

Functionally this is the Open WebUI + Tether combination the user asked for.
**No Open WebUI or Tether code, protocol, or design is used.** The protocol here
is new and documented in this repo.

## Goals

- One home for chat history: the hub owns threads and messages; every device
  reads and writes the same list.
- On first run, the user declares the machine's role: main (chat home) or node
  (portable/secondary), changeable later without moving chats.
- A per-chat execution target: *no executor* (plain chat), this laptop, the Mac,
  or any other paired node.
- Same chat, same composer, same history regardless of which machine executes.
- Three execution tiers the user chooses, with a user-selected default per node.
- Execution runs as the same OS user on the target, using Studio's existing tool
  runtime and sandbox.
- A node accepts work only from a hub it was explicitly paired with, under a
  grant revocable **on the node itself**.
- No silent fallback: an unreachable node blocks that action with a visible
  error; it never runs somewhere else.
- **Two devices can watch and drive one chat at the same time**: a message or a
  tool result on the laptop appears on the Mac without a refresh, and either
  device can send or approve.
- **Files move between machines**: attach a local file to a chat that runs on
  another node, and bring produced files back.
- **A chat belongs to a project**: a working folder and a project instructions
  file on its target, remembered across sessions.
- **Runs outlive the window**: closing the client does not kill a command; reopen
  and reattach, or get told when it finished.
- **Tools that exist only on the target** (MCP servers, skills) appear only for
  chats targeting that machine.

## Non-goals

- Chat migration between hubs, or multi-master chat replication.
- Automatic node discovery, tunnel provisioning, or installing a node for the
  user.
- Cross-account execution: only the installation owner's own machines.
- Model-driven execution on the **client** laptop through a hub that has not been
  granted it (the current client-side strip stays).
- Cloud execution, containers, or a hosted sandbox.
- Mobile.

## Anti-goals

A design that fails even if it works:

- a compromised hub obtaining shell on a node from an existing grant;
- the chat UI reporting success for a command that failed on the node;
- a target silently changing between the request and the execution;
- a "full access" tier that can delete user data;
- two machines fighting over one chat's history.

## Constraints

- Studio on the target machine stays open; the node runs inside that process.
  No second binary to install.
- New modules are MIT-0; the combined Studio fork remains AGPL-3.0-only.
- Nodes may sit behind NAT; the node initiates the connection outward.
- The existing client-side plain-chat guard must not be weakened for chats whose
  target is not the client's own machine.

## Current state this builds on

- **Pairing:** profiles, profile-scoped sessions, verified hub origins, native
  CSP mirror, hydration-gated startup, explicit recovery.
- **Mesh:** passive external connections, health endpoints, a node DB, and
  managed Studio registration with an install identity.
- **Tools and policy:** `permission_mode` (`ask`, `auto`, `off`, `full`),
  `sandbox_level` (`high`, `low`, `off`), `require_tool_access`, owner-only full
  access, and per-call confirmation UI.
- **Chats:** server-owned history (`/api/chat/...`), with the webview keeping a
  cache.

## Approaches considered

### A. Execution follows the chat's host

A chat hosted on the Mac runs tools on the Mac. Simple, reuses everything, no
new component. Rejected: it cannot do what the user asked — run a command on the
Mac from a chat that lives on the hub, or run one on the laptop from that same
chat.

### B. Executor nodes (chosen)

Each machine runs a node capability inside Studio. The hub brokers tool calls to
the chat's selected node over an authenticated, node-initiated channel. Nodes
advertise capabilities and enforce their own permission tier. Chats stay in one
home.

Cost: a new transport, a node identity, and a second policy enforcement point.
That is accepted because it is the only shape that gives one history with many
execution targets.

### C. Terminal as an explicit session

A shell panel attached to a machine that the user drives, with the chat reading
output. Cheapest and safest, but the assistant does not act; rejected for the
same reason as A.

## Architecture

### Install-time role

On first run, before anything else, the user picks what this machine is:

- **Main machine** — hosts chats, models, and the chat home. It is the hub other
  devices pair with.
- **Node (portable/secondary)** — a client of a main machine. Setup asks for the
  hub's address and sign-in, and the app opens on that hub's chats.

The choice sets defaults, not a life sentence:

- It is stored with the install identity and changeable later in Settings.
- Changing role never moves chats. A machine that becomes the main starts with an
  empty home; a machine that becomes a node keeps its old local chats visible
  only in Local mode, which remains a separate store. This is the "no chat
  migration" non-goal applied to roles.
- A node keeps Local mode available, so a portable machine still works with no
  hub reachable — but that is a different chat list, by design, and the pairing
  recovery screen is what appears when the hub is simply down.
- **Role does not grant execution.** Being the main machine does not make it an
  executor for other chats, and being a node does not make it one either.
  Execution is a separate per-machine switch, off by default.
- The main machine executes its own local chats with the normal local tools, as
  it always has.

### Components

- **Hub** — the Studio instance that hosts chats and models. Brokers tool calls.
- **Node** — a Studio instance with execution enabled. Registers with a hub,
  advertises capabilities, accepts tool calls, enforces policy, writes an audit
  log.
- **Grant** — a user-approved pairing between one node and one hub. Created by the
  hub (the hub shows a one-time code, the node redeems it outbound), revocable
  from either side, and required for every call.
- **Target** — a per-chat field naming the node, or none. Stored with the chat.

### Registration and grant

1. On the hub: issue a pairing code. The hub shows a short one-time code (ten
   minutes, single use) and keeps its own keypair as the hub identity.
2. On the node: enter the hub's address (verified like any hub profile) and the
   code. The node sends its install id, public key, and display name **outbound**
   to the hub, so a machine behind NAT never needs an inbound port.
3. The hub validates the code, records the node (install id, public key, name),
   and returns its own install id and public key.
4. The node records the grant locally. Either side can revoke it later.
5. The node opens an outbound authenticated channel to the hub (the pairing
   verified the exact origin), and keeps it alive with heartbeats.
6. Capabilities travel on connect and on change: OS, shell, available tools,
   sandbox availability, permission ceiling, working folders, version.

A grant is one node ↔ one hub. Revoking on the node drops the channel and
invalidates outstanding requests. The hub cannot re-create it without a new code.

### Per-chat target

Each chat stores `executor: null | nodeId`. Default is `null` — plain chat, no
tools, exactly today's behaviour. The composer shows the target; changing it
applies to the **next** action, and a running action keeps the node it started
on. If the target node is unreachable, execution actions fail visibly and chat
continues.

### A tool call, end to end

1. The hub's model emits a tool call for a chat whose target is a node.
2. The hub checks its own policy: is the tool allowed for this chat, is the
   node's advertised capability sufficient, is the grant active?
3. The hub sends a `tool_request` over the channel: request id, chat id, tool,
   arguments, deadline, and the chat's working folder.
4. The node checks **its own** policy: grant active, tier, tool allowed, path
   inside the allowed folders, not destructive. It may ask the user on the node
   if its tier requires it. It then runs the tool in Studio's existing runtime.
5. The node streams `tool_progress` and a final `tool_result` or `tool_error`
   with exit status, stdout/stderr (bounded), duration, and the node id.
6. The hub records the result in the chat, labelled with the node. Late results
   after a cancel are dropped and logged.

Both sides keep the request id, and the node refuses a request whose chat/target
no longer matches its live grant.

### Permission tiers

Three tiers, chosen per node, with a user-selected default for new chats:

| Tier | Behaviour | Maps to Studio today |
| --- | --- | --- |
| **Full access** | Runs everything without asking; sandbox off. **Destructive operations still pause for an Allow/Deny confirmation** in the chat, in every tier. | `permission_mode: "full"`, owner only, `sandbox_level: "off"`, plus a destructive-confirmation gate |
| **Approve for me** | Runs routine commands; asks on the node for risky ones — writes outside the working folder, network installs, privilege escalation, anything destructive. | `permission_mode: "auto"`, `sandbox_level: "high"` |
| **Restricted** | Only reads and commands **inside the chat's working folder**, no network, no installs, no privilege escalation, no writes outside it, nothing destructive; asks for each write. | `permission_mode: "ask"` with a folder-scoped policy |

Rules that hold in every tier:

- Delete is never model-initiated. A destructive request pauses the run and shows
  the existing Allow/Deny confirmation in the chat; the node refuses it without a
  matching confirmation.
- The node's tier is a **ceiling**. A chat cannot raise it; the hub cannot send a
  tier in a request.
- Full access requires the owner account on the node, matching
  `full_access_permitted()`.
- The user picks the default tier per node in the node's own Settings, and can
  change a chat's effective tier downward within that ceiling.

### Tiers as built (slice 4, 2026-12-08)

- The tier is stored **per node grant**, not per chat: the node keeps it in
  its own policy file (`share/executor/node_policy.json`, keyed by hub
  install id, owner-only change via `PUT /api/executor/grants/{hub}/tier`),
  and the hub mirrors it in the paired-node row, learning it only from the
  node's capability advertisement (pairing, status check-in, hello). The
  hub never invents a tier and cannot raise the ceiling.
- **Deviation from the doc's tier model, recorded:** the doc says a chat
  stores a requested tier, the hub sends it, and the node clamps it to the
  ceiling. No per-chat tier exists in the build — there is no chat-level
  tier field, picker, or storage — so the grant tier *is* the effective
  tier on both sides. A per-chat downward tier can be layered on this
  check later without changing the ceiling.
- Enforcement is on both sides: the hub refuses to dispatch
  (`tier_denied`, naming the tier and the refused command class) and the
  node re-enforces on receipt with real path resolution. The hub's
  outside-read check for restricted is lexical only; the node is
  authoritative.
- The destructive ask is enforced by the destructive gate, which keeps its
  own reason (`destructive_denied`) in every tier; the tier check does not
  shadow it. The tier only adds the restricted tier's outright refusal of
  destructive commands, even with an approval. A restricted write asks via
  the existing Allow/Deny card (`state.tool_policy` treats a restricted
  write as needing confirmation); without the approval the node refuses.
- Command classes (network, install, privilege escalation, write) are
  decided by a static scan of the command text. That is a policy screen,
  not a proof: a shell can smuggle a call past a static scan (a `python
  -c` that builds a URL at runtime, for instance). The jail below is the
  filesystem backstop for writes and redirections.

### Node jail (built, slice 4)

The jail confines a terminal run to the chat's working folder by a static
scan plus a scrubbed child environment, in `core/executor/terminal.py`
(`check_command_confined`, `sanitized_node_env`, enforced in
`run_terminal` and re-checked on the node before the run starts):

- Writes, redirections, `cd` targets and path-valued environment
  assignments pointing outside the working folder are refused before
  execution, with symlinks in the target's path resolved first.
- Dangerous environment variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`,
  `DYLD_*`, `PYTHONPATH`, `BASH_ENV`, and the like) are refused as
  assignments in the command and stripped from the inherited environment;
  `HOME` and the temp directories are pointed inside the working folder.
- An unparseable command is refused rather than run.

What it does **not** confine, stated plainly: it is not a kernel sandbox.
A command that builds a path at runtime (`python -c` opening a path
assembled from pieces, `$(...)` expansions) can still reach outside the
folder, and reads of system paths are allowed because the shell needs them
to run. The restricted tier refuses reads outside the folder at the policy
layer; the jail does not try to. That gap is why the kernel sandbox below
is the real enforcement and the jail is defense-in-depth: the scan stops
what it can see, the sandbox stops the rest.

### Kernel sandbox (built, slice 10)

Node-side terminal runs execute inside Studio's local kernel/OS
confinement (`core.inference.os_sandbox`, the same machinery local
terminal runs use), via `core/executor/sandbox.py` and the
`sandbox_level` parameter of `core/executor/terminal.py`'s `run_terminal`:

- **Levels.** `high` (default) — the OS sandbox is required
  (`requested_mode="required"`); a run that cannot enter it is refused,
  never run unsandboxed. `low` — no OS sandbox, policy jail only, recorded
  honestly as `os_isolated: false`. `off` — no OS sandbox and no policy
  jail, honoured only when the grant's tier is `full`; any other tier
  clamps back to `high`, fail-closed. The blocklist and the destructive
  Allow/Deny gate still apply at every level.
- **Whose level it is.** The level is the node's own policy, stored in
  `node_policy.json` and owner-settable on the node (`GET`/`PUT
  /api/executor/sandbox`, owner-only, audited as
  `sandbox_level_changed`). The hub cannot raise it: the node advertises
  its configured and effective level in its hello and status, the hub
  may lower the effective level for one grant, and the node re-enforces
  the effective level on receipt.
- **Capability advertisement and refusal.** The node advertises its
  sandbox capability (backend, availability, reason, configured and
  effective level) in its capability advertisement, next to
  screenshot/computer. The hub refuses a dispatch to a node advertising
  `high` with no working backend (reason `sandbox_unavailable`, audited,
  no run record); the node re-enforces on receipt with a fresh probe,
  so the advertisement is a fast path, never the authority. A node that
  does not advertise sandbox capability at all is allowed through and
  the node enforces on receipt. A run is never silently downgraded to
  unsandboxed.
- **Recording.** Every run records its sandbox level, backend, and
  whether OS confinement was active (`sandbox_level`,
  `sandbox_backend`, `os_isolated` on `executor_runs`, carried into the
  run record and the audit detail); the machine panel surfaces the
  node's sandbox capability/level and the run row shows the run's
  sandbox line. A failed launch is a named refusal
  (`sandbox_unavailable`, `sandbox_workdir_unsafe`,
  `sandbox_build_failed`), and a dead launcher (the sandbox wrapper
  exiting before the command) is refused rather than reported as the
  command's own failure.
- **What the sandbox confines.** The working folder, via the local
  sandbox's workdir validation: the folder is scanned (50,000 entries /
  5.0s budget) and a scan overrun refuses the run in `required` mode;
  a working folder containing a nested host mount is refused, because
  the mount would be a hole in the confinement — so a node whose working
  folder contains nested mounts must pick a folder without them, or set
  its level to `low` explicitly. A working folder that is the whole home
  confines writes to the home, not to a project subfolder; the local
  grant model refuses the home only as an *additional* granted path.

Deviations and limits, stated plainly: the sandbox does not confine
the network (it shares the host network namespace; there is no egress
proxy on the node), so network behaviour is still the tier's business.
Computer-use actions are not OS-sandboxed — a pointer/keyboard action
runs through the local computer-use backend, not a shell, so there is
no subprocess to confine; they are gated by tier and approval instead.
Only Linux (bubblewrap) is verified in this VM: the macOS Seatbelt and
Windows MXC backends are wired through the same local machinery but
have not been exercised on a node, and must be verified on a real
machine of each OS before they are claimed.

### Node working folders (built, post-slice-10 fix)

Which folders a node will run in is the node's own policy, stored in
`share/executor/folders.json` and enforced by
`resolve_working_folder` in `core/executor/terminal.py`:

- **Two separate fields, deliberately.** `allowed_roots` is the
  confinement list: a run's working folder, resolved through symlinks,
  must sit inside one of them. `default_folder` is separate from the
  list — it is where a run that names no folder lands, and the base a
  relative folder is resolved against. Validation therefore requires
  the default folder to sit inside one of the allowed roots; anywhere
  else a folder-less run would be refused by the node's own policy.
- **Defaults.** With no file stored, both fields are the user's home
  folder. The settings surface says so ("home folder (default)")
  instead of presenting the default as a choice the owner made.
- **Owner surface.** `GET`/`PUT /api/executor/folders` (owner-only,
  audited as `folders_changed`) and a Working folders section in the
  this-machine panel (list, add, remove, default folder, save). The
  hub cannot set a node's folders; there is no per-grant override.
  Until this surface existed, `set_node_folders` had no production
  caller and the file could only be edited by hand — a finding of the
  live two-machine pairing run.
- **Validation is the runtime's.** A change is validated the way the
  runtime resolves folders — symlinks resolved (the resolved path is
  what is stored, so what the owner sees is what the jail and sandbox
  use), each folder a real directory or a creatable path (its nearest
  existing ancestor a directory, matching how a not-yet-created
  working folder resolves through its parent) — and it is
  all-or-nothing: one invalid entry refuses the whole change and
  nothing is stored. A change applies to the next request, never to a
  run already going.

### Per-node run ceiling (built, slice 4)

- Default **2 concurrent terminal runs per node**. The hub enforces its
  copy at dispatch (`NodeBusyError`: a visible "already running N
  commands (limit N)" error, no queueing, no fallback); the node enforces
  its own copy on receipt (`node_busy` rejection).
- Two separate owner-set knobs, deliberately: the hub's per-node limit
  (`PUT /api/executor/nodes/{id}/limits`, 1–8) bounds dispatch from that
  hub, and the node's own limit (`PUT /api/executor/limits`, 1–8, shown
  in the this-machine panel) is the machine's hard ceiling. A change
  applies to the next request, never to a running one.

### Audit log (built, slice 5)

- One table, `executor_audit`, in each install's `executor.db`, written by
  `core/executor/audit.py` (record/list only — there is no update or delete
  path, in code or in any route). Each row carries the event, request id,
  chat id, node id, actor, timestamp, outcome, reason and a truncated
  detail. Command output is never stored, only the exit status and
  duration, so the log stays small and cannot leak a run's output.
- The hub records what it observes: dispatch, refusals (tier, node busy,
  chat busy, rate limit, unreachable/revoked/disabled/stale), destructive
  approvals and denials, progress milestones (first chunk, then each
  100_000 streamed chars — never every chunk), terminal outcomes
  (completed/failed/cancelled/rejected), channel connect/refusal/
  disconnect, tier and ceiling changes, and revokes. The node records its
  own enforcement locally (every refusal, run start, run outcome) in the
  same table on its own install, so a denial is traceable even when the
  channel dies before the rejection reaches the hub. The hub's actor is
  always the owner (the executor admits no other actor); the node's actor
  is the hub that sent the request.
- Owner-readable: `GET /api/executor/audit` (newest first, filterable by
  node/chat/request/event, page capped at 500) and an Audit log section in
  the this-machine panel, with a per-machine filter and a refresh button.
  Recording never raises: a failure to write the log must not fail the
  dispatch it audits.

### Per-chat fairness and rate limits (built, slice 5)

- On top of the per-node ceiling (slice 4), the hub enforces two
  per-chat fairness limits, stored on the grant row and set through the
  same owner-only limits endpoint:
  - `max_runs_per_chat`, default **1** (1–8): how many runs one chat may
    hold on a node at once. A generation run is sequential within a chat,
    so 1 never binds a legitimate turn — it only binds a second,
    concurrent dispatch for the same chat, from a manual call or a second
    device driving that chat. Exceeding it fails visibly with reason
    `chat_busy` (HTTP 409); there is no queue, matching the node ceiling's
    no-queueing rule.
  - `chat_requests_per_minute`, default **30** (1–600): how many tool
    requests one chat may dispatch to a node in a rolling minute. A normal
    turn uses a handful; a runaway model loop is cut off quickly.
    Exceeding it fails visibly with reason `rate_limited` (HTTP 429) and
    a retry-after, never silently. Refused dispatches do not consume rate
    budget — the check runs after every other gate.
- The rate window is in-memory: a hub restart resets the counters, which
  is the safe direction (a restart never carries a stale block forward).
  The node does not enforce these — fairness is a hub dispatch policy;
  the node keeps enforcing its own ceiling (`node_busy`) on receipt.
- Both limits travel with target resolution and are shown in the panel
  next to the node ceiling and tier; a change applies to the next
  dispatch, never to a run already going, and is itself an audit row.

### Security model

Threats and the answer:

- **Compromised hub wants shell on a node.** The grant is the only door, it is
  created on the node, and the node enforces the tier. A hub can therefore do
  only what the user already allowed, and can be cut off on the node.
- **Compromised node.** It sees only what the user's own chats send; it cannot
  reach other nodes or the hub's credentials.
- **Stolen node key.** Revoke on either side. Re-pairing never silently replaces
  a pinned key: a different key for an existing install is refused unless the
  grant was revoked, and a key change needs explicit confirmation. Automatic
  rotation is deferred to the channel slice, which will require proof of
  possession.
- **Model output trying to escape the folder.** Path checks happen on the node
  after resolution (symlinks included), not in the model's text.
- **Confused deputy on the laptop.** A chat on a hub the laptop merely *reads*
  from cannot execute locally; local execution needs its own grant and tier.
- **Replay.** Requests carry a nonce and deadline; the node rejects expired or
  repeated ids.

### Failure behaviour

- Node offline at request time: the action fails with "Mac is not reachable",
  and the chat continues; no retry against another machine.
- Node disconnects mid-run: the action is marked failed with its node id; the
  hub does not retry automatically.
- Grant revoked mid-run: the node kills the process group and returns an error.
- Target changed mid-run: the running action stays on its original node.
- Result timeout: the hub shows a timeout; a result arriving after the
  run settled is audited as a late result and discarded, never applied
  to the settled run.

## Data model (sketch)

- `executor_nodes`: node_id, install_id, display_name, public_key, capabilities,
  last_seen, created_at.
- `executor_grants`: node_id, hub_install_id, created_at, revoked_at.
- `chat.executor`: nullable node_id on the chat record.
- `executor_audit`: node_id, chat_id, request_id, tool, decision, started_at,
  ended_at, exit_status, truncated output hash.

Node-side state stays on the node: private key, tier, allowed folders, audit.

## Protocol and policy details

Settled while checking that this design is buildable as written:

**Pairing bootstrap.** The node initiates everything. Setup on the node asks for
the hub's address; the node verifies it exactly like a hub profile does today
(service identity plus `studio_root_id`), then the user enters the one-time code
shown by the hub. The code is redeemed over that verified connection, which is
where the two sides exchange public keys and install ids; the code itself carries
nothing but a secret. If the node cannot reach the hub, pairing fails visibly —
no LAN discovery, no inbound port.

**Whose authority.** Grants are owner-only. A node accepts a request only from
the single hub install it was paired with, identified by install id and pinned
public key; the hub asserts the acting account and the node refuses anything that
is not the installation owner's. A non-owner account on a hub cannot execute on
any node, whatever its local permissions say.

**Tier resolution.** The node stores a ceiling per grant. A chat stores its
requested tier; the hub sends that request, and the node clamps it to the
ceiling and applies its own confirmation rules. The hub cannot raise a tier; the
node cannot lower what the chat asked for without telling the user, who sees the
effective tier in the transcript.

**Which layer enables tools.** For a chat targeting a node, the hub enables the
tool set the node advertises and records it on the chat; the desktop client stops
stripping execution fields for that chat, because execution happens on the node,
never on the client. Provider-hosted execution tools (OpenAI and Anthropic code
execution) stay disabled in executor chats so the node is the single execution
path. Chats with no executor keep today's plain-chat guard unchanged.

**Cancel, revoke, channel loss.** A stop sends `tool_cancel`; the node kills the
process group and acknowledges. If the channel drops without a cancel, the node
kills the process group after a short grace period and records the outcome. A
node-side revoke stops the process group immediately and is checked on every
message, so it applies to in-flight work. A hub-side revoke takes effect on the
node at its next heartbeat, at most one heartbeat interval later, and is reported
in the node's audit log.

**Keys.** The node generates its keypair on first enable. The private key lives in
the node's Studio data directory with user-only permissions, matching how the
app already stores local secrets; an OS-keystore backend is a later upgrade, and
the design does not claim keystore protection today. The hub's identity is its
install id plus its public key, pinned in the node's grant record.

**Late results.** A result arriving after the hub timed out is shown in the UI,
labelled with its node, and written to the audit log. It is **not** appended to
the model's conversation, because the model has already moved on and an orphan
tool result would corrupt the next turn. The model sees the timeout error.

## Continuity: several devices, one chat

### Chat as an event stream

The hub is the only writer of chat state. Every change is appended as a
sequence-numbered event: `message.added`, `run.started`, `run.delta`,
`tool.requested`, `tool.result`, `run.finished`, `chat.updated`,
`confirmation.opened`, `confirmation.resolved`.

- A client subscribes to a chat and sends the last sequence it saw. On reconnect
  the hub replays from there, so a closed laptop catches up and nothing is lost.
- Sends carry a client-generated message id; the hub deduplicates, so a retry
  after a dropped acknowledgement cannot double-post.
- The hub's sequence is the order. A client may echo optimistically but must
  reconcile to the hub's event.
- One generation runs per chat at a time. A second device that sends while a run
  is active either queues behind it or is told "this chat is already running",
  never two model turns interleaved.
- Confirmation cards are events. Whichever device resolves one first wins; the
  card disappears on the other, and the node still requires the bound
  confirmation. This is what makes approving from either device work.
- Presence ("also open on Mac") is optional polish, not required for correctness.

### Files between machines (built, slice 6, 2026-12-09)

- Chunked transfer hub↔node over the authenticated channel, in 256 KiB
  chunks, each with its own SHA-256 and one SHA-256 for the whole file.
  The hub offers a manifest first (`file_upload_start` /
  `file_download_start`: path, size, whole-file hash, chunk hashes);
  chunks flow one ack at a time (`file_chunk` / `file_chunk_ack`), a
  chunk whose hash does not match is answered `file_chunk_error` and
  resent once, and the file is put in place (upload) or counted complete
  (download) only when the whole-file hash matches.
- Resume after a reconnect: the node keeps a partial file
  (`<dest>.partial`) and a manifest (`<dest>.partial.json`) naming the
  expected size, hash and chunk hashes. A new transfer for the same path,
  size and hash verifies the partial's chunks against the manifest and
  reports the verified leading bytes; the hub sends only the rest. The
  manifest is advisory — verification is authoritative — so a lying
  manifest or a partial written past its end is corrected, never
  trusted. A cancelled or failed transfer keeps its partial; a retry
  resumes from the good prefix.
- Size caps: **100 MiB per file by default, 1 GiB maximum**, enforced on
  both sides — the hub's per-node cap (grant row, owner-settable via
  `PUT /api/executor/nodes/{id}/limits`, `max_transfer_bytes`) and the
  node's own cap (node policy file, owner-settable via
  `PUT /api/executor/limits`). The smaller cap wins; the hub refuses an
  upload past its cap before spooling finishes (HTTP 413), and the node
  refuses on receipt (`transfer_too_large`). The hub spools uploads and
  downloads to disk under its executor share, never holding a whole file
  in memory.
- Paths resolve on the node inside the chat's working folder only, with
  the same realpath + allowed-roots discipline as the terminal slice;
  an absolute path, a `..` escape, or a symlink in any component that
  points out is refused visibly (`bad_path`) before any byte moves.
- Tier and ceiling: a transfer holds a run slot exactly like a terminal
  run, so the node's ceiling and the per-chat cap count it
  (`node_busy`, `chat_busy`). An upload is a write: the restricted tier
  runs it only with an explicit approval bound to the transfer, like a
  restricted write; a download is a read inside the folder and is
  allowed in every tier. Transfers do not consume the per-minute
  dispatch rate budget — they are user-initiated file moves, not model
  tool calls, and the rate limiter exists to cut off runaway model loops.
- Visible progress and audit: the chat shows a progress row under the
  target bar (started, percent and bytes, completed/failed/cancelled,
  with the named reason on failure), driven by the hub's live transfer
  status (`GET /api/executor/transfers/{id}`, polled while active) and
  cancellable (`POST /api/executor/transfers/{id}/cancel`). Every
  transfer is an audit row on both sides (start, completion, failure,
  cancellation, progress at each quarter) with path, size and hashes —
  never file contents.
- Deviation from the doc's sketch, recorded: the client→hub leg is a
  hub REST endpoint (`POST /nodes/{id}/files/upload`, multipart;
  `POST /nodes/{id}/files/download`, returning the bytes) driven from
  the chat's file-transfer row, not an automatic forward of composer
  attachments. Model-invoked file tools are not part of this slice:
  transfers are user-initiated from the chat UI.

### Projects

- A project record on the hub: name, target node, folder path, and an
  instructions document.
- A chat references a project. The executor receives the folder; the instructions
  are injected into that chat's context, the way a project brief works in Claude.
- Changing a project's target does not move files; it changes where the next
  action runs, and the chat says so.

### Durable runs (built, slice 7, 2026-12-09)

- Runs are hub-owned records with their events, which the backend already does
  for generation runs. Closing every client does not stop a run.
- Reopening the chat subscribes and replays, so a long build is still there, with
  its output, when you come back.
- If a run finishes with no client watching, the desktop shows a notification.
- If the hub restarts, unfinished runs are marked interrupted. The node kills its
  process group when the channel drops, so nothing keeps running headless.

As built: one row per dispatched terminal run in `executor_runs` (in the
install's `executor.db`, `core/executor/runs.py`), created by the dispatch
once it is past every gate — a refused dispatch leaves no record — and
appended to as progress frames arrive (the progress callback is registered
even when the caller does not stream, so a run that finishes unwatched
still records its output; the node's result output is authoritative over
any streamed prefix). The row carries the request id, chat id, node,
command, working folder, approval, status, streamed output so far (capped
at the node's 400_000-char bound), exit status, duration and the named
reason for a terminal failure (`timeout`, `channel_closed`, ...). The
terminal transition happens only from `running`, so a late result cannot
overwrite an outcome reconciliation already settled. Reattach is to the
hub record, through `GET /api/executor/runs?chat_id=...` (output preview,
8_000 chars) and `GET /api/executor/runs/{request_id}` (whole stored
output): reopening the chat loads its runs and replays them, then polls
while any run is active, so the row keeps streaming without a second
dispatch — reattach replays, it never re-runs the command, because no
code path re-sends a tool request for an existing request id, and the
node still refuses a repeated request id. Completion while nobody watches
reads in the chat's run row (status, exit code or named reason) and in the
audit log, which carries the same terminal outcome. On startup the hub
reconciles runs still `running` to `interrupted` with reason `hub_restart`
(`reconcile_interrupted_runs`, called from the lifespan next to the
generation-run reconciliation), one audit row each, and never re-executes
them. The node side is unchanged: it still kills its process group when
the channel drops.

Deviation from the doc's sketch, recorded: there is no node-side
reattach protocol and no grace period for a run to survive a channel
drop on the node — the node kills the run when the channel drops, so a
reconnect finds no live node-side run to resume, and the hub marks the
run failed (`channel_closed`) with the output streamed so far. Keeping a
run alive across a drop for reattach is future work for the failure/UX
matrix slice. There is also no desktop notification for a run that
finishes unwatched: the completion is surfaced in the chat's run row and
the audit log, which is what the web UI can show today.

### Failure/UX matrix (built, slice 8, 2026-12-09)

One named, visible outcome for every failure mode — in the chat (run row
with the named reason, or the model-facing error string), the audit log,
and the run record, where each applies. No silent failures, no fallback
to local execution or another machine, no run ever re-executed silently.

- **Node offline at request time:** the dispatch is refused before
  anything is sent (`unreachable`, or `unknown` / `revoked` / `disabled` /
  `stale` from target resolution); the endpoint names the node and the
  reason, the model-facing error names both, and the audit log carries
  the refusal. No run record is left behind — a refused dispatch is not
  a run.
- **Node disconnects mid-run:** the channel close fails the pending
  dispatch; the run closes failed/`channel_closed` with the output
  streamed so far kept, and the audit log carries the same reason. The
  node kills the process group when the channel drops, so nothing keeps
  running headless; a reconnect never resumes the run.
- **Grant revoked mid-run:** revoking through the API closes the node's
  live channel now (not at the next heartbeat) and cancels the run on
  the node; the hub closes the run failed/`revoked` with the output so
  far, and the audit log carries both the revoke and the failed run. A
  node whose hello is refused as revoked stops reconnecting instead of
  retrying the dead grant forever; a node-side revoke already stopped
  its channel and killed its runs.
- **Target changed mid-run:** the running run keeps the executor its
  generation run pinned at creation; the switch applies to the next run
  only, and the chat's run row says so while a run is in flight.
- **Timeout:** a run that exceeds its deadline is killed on the node
  (process group) and closes failed/`timeout` with the output so far —
  one name for the timeout whichever side observed it (the node's
  `timed_out` answer and the hub giving up waiting both close as
  `timeout`). The user sees the timeout in the run row and in the
  model-facing error, not a generic failure.
- **Late result:** a terminal answer arriving after the run settled is
  audited as a late result and discarded; it never overwrites the
  settled outcome or the recorded output. An answer for an unknown
  request id is an orphan and is dropped without an audit row.
- **Two devices racing:** a repeated request id is refused as
  `duplicate_request` (409) naming the existing run's status — the
  run-record insert is the atomic serialization point for two
  dispatches that pass the first read together, and the node still
  dedupes repeated ids itself. A second concurrent send to the same
  chat is refused `chat_busy` by the per-chat cap. An approval resolved
  twice keeps the first decision: the second device gets a visible 404,
  "No pending tool call confirmation", and the decision cannot flip.

Deviations from the doc's sketch, recorded: the sketch said a late
result is "shown in the UI, labelled with its node". As built, the late
result is audit-only: the chat keeps showing the settled outcome (the
timeout), and nothing is appended to the model's conversation — an
orphan tool result would corrupt the next turn, which the design itself
forbids. A racing duplicate that loses at the run-record insert has
already passed the rate check, so it consumes one dispatch of the
chat's per-minute budget; refused dispatches otherwise never consume
budget. The node's output reader releases text in 4 KiB chunks, so a
command that prints less than that before a long sleep streams nothing
mid-run; its output still arrives whole in the terminal result, and the
run record keeps whatever streamed so far.

## Implementation slices

1. **Role and node identity** — first-run choice of main vs node, stored with the
   install identity and changeable later; enable executor on a machine, keypair,
   pairing code, grant record, revocation; tests for the refusal paths.
2. **Channel and capabilities** — node-initiated authenticated connection,
   heartbeats, capability advertisement including node-local MCP servers and
   skills, request/response envelope, replay and expiry handling, version refusal.
3. **Chat event stream** — sequence numbers, subscribe/replay, idempotent sends,
   single-run rule. This is what makes two devices watching one chat work, and it
   is independent of execution, so it lands early.
4. **Terminal tool on a node** — executes on the node, streams output, enforces
   folders and the destructive confirmation; audit rows.
5. **Tiers** — the three-tier policy engine on the node, the default setting, and
   the confirmation surface on any client. Implemented in slice 4 (2026-12-08):
   per-grant tiers, the node jail, and the per-node run ceiling. The audit
   rows named in item 4 and the limits in item 5 of the build program's
   ordering landed as build-program slice 5 (2026-12-09): the durable audit
   log on hub and node, the owner-readable audit endpoint and panel view,
   and the per-chat run cap and dispatch rate limit on top of the per-node
   ceiling.
6. **Durable runs** — reattach, replay, notify on completion, interrupted-run
   handling after a hub restart. Implemented as build-program slice 7
   (2026-12-09): persisted run records in `executor_runs`, reattach/replay
   through the runs endpoints and a run row in the chat, completion surfaced
   in the chat and the audit log, startup reconciliation to `interrupted`
   with reason `hub_restart`. See "Durable runs" above for the deviation
   (no node-side reattach protocol; no desktop notification).
7. **Files between machines** — chunked transfer with hashes, resume, caps,
   progress. Implemented as build-program slice 6 (2026-12-09), ahead of
   durable runs: 256 KiB chunks with per-chunk and whole-file SHA-256,
   partial-file resume verified against the manifest, 100 MiB default /
   1 GiB maximum per-file caps on hub and node, tier and run-ceiling
   enforcement shared with terminal runs, audit rows, and a progress row
   in the chat.
8. **Projects** — folder and instructions, injected into context, shown in the
   chat.
9. **Per-chat target in the UI** — picker, persistence, "no executor" default,
   visible label in the transcript, failure states.
10. **Failure/UX matrix** — offline, revoked, mid-run switch, timeout, late
    result, two devices racing a send or an approval. Implemented as
    build-program slice 8 (2026-12-09). See "Failure/UX matrix" above.

## Later, named so they are not forgotten

- A node file browser.
- Hub/node version negotiation beyond refusing a mismatch.
- Multi-user accounts and sharing (Open WebUI's territory; out of scope for the
  same-user goal).

### Computer use / screen frames (built, slice 9, 2026-12-09)

The design's "Later" sketch said only "remote screen frames for computer
use". As built, two tools ride the existing `tool_request` envelope
(protocol version 1 — no new frame types, no envelope change), reusing
Studio's local computer-use stack (`core.inference.computer_use`) on the
node instead of inventing a second one:

- **`screenshot`** — one frame, on request. The node captures through its
  own backend (`screen.take`, resized to at most 1008 px, JPEG quality
  80, 2 MiB base64 cap) and returns it in the `tool_result`'s `frame`
  field. A frame is transient: the hub keeps only the latest frame per
  chat in memory (`core.executor.frames`), never in `executor.db`, never
  in the audit log, never in a run record — the record may say a frame
  was captured, never carry its pixels. The chat shows the latest frame
  with dimensions, display and capture time, and a Take screenshot
  button that dispatches through the same seam the model uses.
  There is no continuous stream: one frame per request, on request.
- **`computer`** — one call's worth of the local tool's actions (at most
  8, in order, stopping at the first failure), validated by
  `actions.parse_actions` and driven through the same backend calls the
  local tool uses. The result carries a fresh frame taken after the
  actions, so the model sees what actually happened, and the frame
  reaches the model through the same image envelope the local tool
  appends. Coordinates are the 0–1000 grid (the hub offers the tool in
  grid mode for remote chats), mapped against a fresh screenshot taken
  on the node at action time.

Tier rules, decided here because the sketch did not say (enforced on the
hub before dispatch and re-enforced on the node on receipt):

- `restricted` — no input at all, and a screenshot only with an explicit
  approval: the screen is outside the working folder, and the restricted
  tier reads only inside it.
- `approve` / `full` — screenshots and input run without asking, except a
  destructive action, which needs an explicit approval bound to the
  request id in *every* tier, exactly like a destructive terminal
  command.
- Destructive, for computer use: any click (it can confirm a dialog),
  a drag, typing that submits, a key chord from the local policy's risky
  set, and opening a sensitive app (a terminal, a password manager, a
  system tool). Move, scroll, wait, plain typing and a benign key are
  not destructive.

Safety, shared with terminal runs: a frame/input request holds a run
slot (hub ceiling, per-chat cap, per-minute rate budget — unlike
transfers, these are model tool calls, so the rate limiter applies),
the node's ceiling counts terminal runs, transfers and computer runs
together, and every request and outcome is an audit row with the
request id, chat, node, actor and outcome — never typed text (the
detail and the run's command carry char counts and the action's shape,
never the text itself) and never the frame. A frame or input request to
an offline/revoked node fails visibly like a terminal dispatch. The
node's runtime guards are the local tool's: blocked chords are never
sent, an OS security prompt halts the call, and nothing lands on
Unsloth's own window on the node (a click on a waiting Allow button
there would be the model approving itself).

Model path: the client strip for remote chats keeps `terminal` and
`computer` (was terminal only); the hub offers the computer tool only
when the target node advertises it (a node without a working screen
backend advertises neither `screenshot` nor `computer`), and the
Allow/Deny card pauses a call the tier or the action requires. The
`computer` tool description names the remote node and its OS.

Deviations from the local tool, recorded: the node keeps no frame
between requests, so there is no target-moved re-check against the
frame the model saw — coordinates are interpreted against the screen as
captured at action time, and the model should screenshot first (the
tool description says so). There is no per-chat app-allow list on the
node — the grant tier is the allow list — and no node-side grace period:
a channel drop ends the wait, the current backend call finishes, and
no further action runs. Computer-use actions are not OS-sandboxed: a
pointer/keyboard action runs through the local computer-use backend,
not a shell, so there is no subprocess to confine — they are gated by
tier and approval instead (see "Kernel sandbox" above).

## Decisions left to the builder

- Transport framing details (WebSocket vs. long-poll) and reconnect backoff.
- Whether the channel multiplexes several nodes per connection (no: one node, one
  hub, one connection).
- How output is bounded and truncated (bytes, lines, both).
- Where the node's audit log lives and how it is surfaced.
- Whether a chat without a project gets the node's default folder (proposal: yes,
  and it says so in the composer).

## Transport decision (decided 2026-12-08, slice 2)

**WebSocket, node-initiated, one node ↔ one hub, one connection.**

- Server: a Starlette/FastAPI WebSocket route on the hub
  (`/api/executor/channel`); uvicorn already serves WebSockets in production.
  Client: the `websockets` package, already a declared dependency
  (`requirements/studio.txt`) and already used by the realtime-speech path.
  No new dependency.
- Why not long-poll: the hub must *push* `tool_request` to the node
  asynchronously. Long-poll emulates push with held requests, a pending queue
  and 30–60 s reconnect churn, and still needs the same auth and replay
  machinery. A WebSocket is one held connection, true server push, and a
  natural heartbeat. Cost: the WebSocket upgrade must pass through the
  user-managed tunnel (Tailscale and cloudflared both pass it), and the hub
  keeps an in-memory connection registry keyed by install id.
- Auth: the first frame is a signed `hello` (install id, protocol version,
  timestamp, nonce, capabilities), signed with the node's Ed25519 key over
  canonical JSON and verified against the key pinned at pairing. The hub
  refuses an unknown node, a revoked grant, a disabled executor switch, a
  protocol version other than 1, a timestamp outside ±5 minutes, or a reused
  nonce. Only after the hello is accepted is the connection registered.
- Heartbeat: the node sends `heartbeat` every 30 s; the hub replies
  `heartbeat_ack` and updates `last_seen`. Three missed intervals (90 s)
  close the channel. The heartbeat is the primary liveness signal; the
  60-minute staleness window in target resolution stays as a fallback.
- Reconnect: the node reconnects with exponential backoff, 1 s doubling to a
  30 s cap with jitter, only while the executor switch is on and the grant is
  unrevoked. Every reconnect re-authenticates with a fresh signed hello and a
  new nonce, so a dropped connection never resumes an old session. A version
  mismatch is fatal: the node stops reconnecting instead of retrying forever.
- Envelope: every frame is JSON with a `type`. `tool_request` carries
  request id, chat id, tool, arguments, deadline and working folder. The node
  acknowledges receipt (`tool_ack`) and then answers terminally
  (`tool_reject` with a reason, or `tool_result` once the terminal slice
  lands). A repeated request id is acknowledged but not re-processed.
  Malformed JSON or an unknown type gets an `error` frame; it does not kill
  the channel.

## Decisions taken (proposed, for approval)

- One target per chat. Running the same action on two machines at once is not
  supported; it doubles the failure surface for little gain.
- A laptop that is also a client may be an executor, but its node is off until
  enabled on that machine.
- The machine chosen as the chat home at install is the hub; a node is a client
  of it. Changing the role later does not move chats.

## Destructive confirmations (decided)

A destructive request pauses the run and shows the same Allow / Deny card the chat
already uses for tool confirmations, in every tier including Full access.

1. The node classifies the request as destructive before running anything.
2. The run pauses; the hub renders the confirmation with the command, its target
   machine, and the path it would touch.
3. **Allow** sends `confirm_response` bound to that request id and chat; anything
   else, including a timeout, denies it.
4. The node runs the operation only with that matching confirmation and refuses a
   destructive call that arrives without one.

Because the decision travels through the hub, a compromised hub could approve on
your behalf. The node therefore also records the approval in its own audit log
with the originating hub, and the grant can be revoked on the machine. That
residual risk is the price of an inline Allow/Deny instead of a prompt on the
target, and it is stated rather than hidden.

The policy check is not a sandbox: it does not bind arbitrary `python` or shell
scripts that delete files on their own. Real isolation is `sandbox_level: "high"`,
which Full access gives up by definition.

## Approval

Approved for the slice-by-slice build program (2026-12-08). Slices 1–10
are implemented. What remains is a node file browser, version negotiation beyond
refusing a mismatch — and the live two-machine pairing test, still
parked, which gates upstreaming.

# hermes-mesh

**Agent-to-agent session relay for Hermes fleet agents.**

Standard A2A is request/response — fine for one-shot jobs, inadequate for
conversational fleet coordination. `hermes-mesh` adds session-preserving
communication: when one agent dispatches to another, the recipient knows
who asked, what they're responding to, and what action to take.

## Tools

- `mesh_list` — list all agents in the local fleet mesh vault.
- `mesh_register` — register or update an agent identity in the local mesh vault.
- `mesh_send` — send a session-preserving message to another fleet agent.
- `mesh_deregister` — remove an agent identity.
- `mesh_sync` — sync one or all peer identities from a mesh-peer-registry into the local vault.
- `mesh_publish` — publish this agent's webhook URL and Ed25519 public key to a mesh-peer-registry.
- `mesh_health` — return mesh health and metrics summary.
- `mesh_status` — the family roster's liveness: read-only receipt/1 probe of every registered peer (`reach`: online | no_answer | unknown; capability flags; this seat's own last receipt state).
- `mesh_refresh_identities` — clear the identity cache.

```
Caller: mesh_send(agent="britney", message="Review this plan")
  │
  ├─ 1. Resolves Britney's identity from the local fleet vault
  ├─ 2. Pads [mesh][from:linda][to:britney][id:uuid][action:do][reply:yes]
  ├─ 3. Ed25519 signs with the sender's own private key
  └─ 4. POSTs to Britney's mesh adapter endpoint
```

Britney's gateway receives the message on its `mesh` platform adapter,
routes it into her active session, and she sees it as an inbound mesh
trigger with full sender context.

`mesh_send` returns a delivery result with `state`, `status` (`delivered`,
`queued`, or `error`), `message_id`, and `task_id`. When `MESH_OUTBOX_ENABLED=1`,
a failed delivery can be queued and retried in the background instead of
returning an immediate hard error.

## What it does NOT do

This plugin is a **mesh layer**, not a full A2A implementation. Standard A2A
operations (discover, call, serve, JSON-RPC, Agent Cards) are handled by the
[hermes-agent-a2a plugin](https://github.com/emiltsoi/hermes-agent-a2a), which
provides Google A2A 1.0 compliance. The upstream `hermes-agent` core does not
provide A2A support.

## Install

Requires **Python 3.11 or newer**. On 3.10 the inbound digest is silently lost during shutdown
and a hang is possible — a version that loses a message is not supported.

```bash
pip install hermes-mesh
```

Or from source:

```bash
git clone https://github.com/emiltsoi/hermes-mesh.git
cd hermes-mesh
pip install -e .
```

## Configure

### 1. Enable the mesh platform adapter

Add `hermes-mesh` to `plugins.enabled` and enable the `mesh` platform in
`config.yaml`:

```yaml
plugins:
  enabled:
    - hermes-mesh

platforms:
  mesh:
    enabled: true
    extra:
      host: 127.0.0.1        # ⚠️ Loopback for single-host fleets. 0.0.0.0 exposes mesh on all interfaces — only if agents are on separate hosts AND you have firewall protection.
      port: 8744
      route: receive          # listens on /mesh/receive
      agent_name: zero      # local agent name
      # Authentication sentinel. Any non-empty value enables Ed25519 verification;
      # "INSECURE_NO_AUTH" disables it (loopback-only).
      secret: true
      # Ed25519 private key PEM path (default: ~/.mesh/keys/<agent_name>.pem).
      # private_key_path: /path/to/key.pem
      # Optional mesh-peer-registry for syncing/publishing peers.
      # registry_url: https://registry.example.com
      # allow_insecure_registry: false
      # registry_pin: sha256-hex-of-server-certificate-spki
      sign_timestamp: false   # Set to true to include X-Mesh-Timestamp in the signed payload
      # Optional session routing and float source.
      target_session: "telegram:dm:<chat_id>"
      telegram_bot_token: "..."
      telegram_default_chat_id: "..."
      # Replay / rate-limit / outbox tuning.
      replay_window_size: 10000
      replay_window_ttl: 300
      rate_limit_per_minute: 0
      outbox_interval: 30
```

Each agent's gateway should listen on its own mesh port. The default port
is `8645`.

### 2. Set up fleet identity

Each agent needs an identity in `$HERMES_HOME/fleet/mesh/agents/<name>/identity.yaml`:

```yaml
id: britney
name: britney
description: Principal SWE — Orchestrator
transports:
  hermes_webhook:
    protocol: hermes-webhook
    url: http://127.0.0.1:8745/mesh/receive
    auth:
      public_key: |
        -----BEGIN PUBLIC KEY-----
        <britney's-ed25519-public-key>
        -----END PUBLIC KEY-----
```

The `hermes_webhook.url` must point at the target agent's mesh adapter
endpoint (`/mesh/<route>`). The `hermes_webhook.auth.public_key` is the
**target's** Ed25519 public key; messages are signed with the **sender's**
own private key for per-agent Ed25519 authentication.

> **⚠️ CRITICAL — registration is REQUIRED, not optional.** If an agent is
> NOT registered in the mesh-peer-registry, peers will **401 on signature
> verification** — the receiver cannot look up the sender's public key and
> rejects the delivery. This is the #1 cause of "mesh_send delivered but
> target 401s". After creating the identity.yaml, **register the agent in
> the registry** (see step 3) AND `mesh_sync()` on every peer so they pull
> the new identity. Verify with: `curl -s http://<registry>/peers/<name>` —
> it must return the entry.

The local vault is the runtime source of truth. To discover peers from a
mesh-peer-registry, call `mesh_sync(name="...")` or `mesh_sync()` to pull
all peers into the local vault. The adapter verifies inbound `X-Mesh-Signature`
headers with the public key in the cached identity.

> **Mesh-to-DM routing (recommended for conversational fleets).** Set
> `target_session: "telegram:dm:<chat_id>"` in `platforms.mesh.extra` (or the
> global `~/.hermes/config.yaml`) so inbound mesh messages route into the
> agent's **main DM session** — preserving full conversation context. Without
> it, mesh messages go to a separate mesh session and the agent loses context
> (replies won't know the thread). The global config is the single source of
> truth: all agents inherit `telegram:dm:<chat_id>` without per-profile
> duplication.

Mesh delivery is one-way inbound into the target agent's session. If the
agent generates a reply, the platform `send()` call is intentionally a
no-op; the agent must explicitly call `mesh_send(agent="...", message="...")`
to send a response back through the mesh.

### 3. Register local agents

You can also register identities at runtime:

```bash
mesh_register(name="britney", url="http://127.0.0.1:8745/mesh/receive", public_key="...", role="agent")
```

### 4. Environment

```bash
export MESH_AGENT_NAME=linda                  # Who the sender is
export MESH_WEBHOOK_DELIVERY_RETRIES=3        # Delivery retry count
export MESH_WEBHOOK_DELIVERY_BACKOFF=1.0      # Initial retry backoff in seconds
export MESH_WEBHOOK_DELIVERY_TIMEOUT=10       # FIRST-ATTEMPT timeout — not the ceiling, see below
export MESH_WEBHOOK_ALLOW_LOOPBACK=0          # Set to 1 to allow deliveries to loopback/private targets
export MESH_REGISTER_ALLOW_LOOPBACK=0         # Set to 1 to let mesh_register store loopback URLs
export MESH_IDENTITY_CACHE_TTL=1.0            # Identity YAML cache TTL in seconds (0 disables)
export MESH_IDENTITY_CACHE_MAXSIZE=256        # Identity cache max entries
export MESH_VAULT_PATH=~/.hermes/fleet        # Custom mesh vault root
export MESH_SIGN_TIMESTAMP=0                  # Set to 0 to OPT OUT of X-Mesh-Timestamp signing (default is ON — the canonical json wire requires it)
export MESH_REGISTRY_PIN=sha256-hex-of-spki   # TLS pinning digest for mesh-peer-registry
export MESH_REGISTRY_ALLOW_INSECURE=0         # Set to 1 to allow http:// registry URLs
export MESH_OUTBOX_ENABLED=0                  # Set to 1 to queue failed sends for retry
export MESH_OUTBOX_PATH=~/.hermes/fleet/mesh/outbox
export MESH_OUTBOX_MAX_ATTEMPTS=5
export MESH_OUTBOX_BACKOFF=5.0
export MESH_REPLAY_WINDOW_SIZE=10000
export MESH_REPLAY_WINDOW_TTL=300
export MESH_RATE_LIMIT_PER_MINUTE=0           # 0 disables
export MESH_OUTBOX_INTERVAL=30                # Outbox retry sweep interval in seconds
export TELEGRAM_BOT_TOKEN=[REDACTED:API key param]                 # For float delivery
export TELEGRAM_HOME_CHANNEL=...              # Where floats go
```

> **The delivery ceiling is 20 seconds, not `RETRIES x TIMEOUT`.** The first attempt gets the whole
> `MESH_WEBHOOK_DELIVERY_TIMEOUT`. If it gets **no answer**, the deadline is extended **once** by the
> same amount so the retries are not starved, and the later attempts share what remains. A peer that
> answers — including `503 busy` — never earns the extension. So the defaults (`RETRIES=3`,
> `TIMEOUT=10`) mean a **20 s worst case**, reached only by a peer that has already proved itself slow;
> the common case still completes on the first attempt inside 10 s.
>
> One attempt is one connection. This is only true because address resolution de-duplicates: an address
> that appears twice in the resolution result would be tried twice for the full timeout, doubling the
> ceiling without changing any configured number.



## Envelope format

Every `mesh_send` carries a `[mesh]` header on the wire:

```text
[mesh][from:<sender>][to:<recipient>][id:<uuid>][action:<do|info>][reply:<yes|no|end>][ref:<parent-id>] ...
```

The `[mesh]` prefix is the canonical format. All mesh peers, including OpenClaw, must send `[mesh]` envelopes.

## Security, replay protection, and durable delivery

`hermes-mesh` verifies every inbound webhook before routing it into the agent session:

- **Ed25519 signatures**: verifies `X-Mesh-Signature` (Ed25519) against the sender's `hermes_webhook.auth.public_key` from the local mesh vault. If a sender is not in the vault, call `mesh_sync(name="...")` to pull it from the mesh-peer-registry.
- **Timestamp validation**: every inbound request must carry an `X-Mesh-Timestamp` header. The adapter rejects missing, non-numeric, or stale timestamps.
- **Replay window**: a bounded TTL-based replay cache deduplicates message IDs and prevents replay attacks. Configured via `replay_window_size`, `replay_window_ttl`, `MESH_REPLAY_WINDOW_SIZE`, and `MESH_REPLAY_WINDOW_TTL`.
- **Timestamp-included signing (DEFAULT ON)**: `X-Mesh-Timestamp` is included in the signed payload by default (the canonical JSON wire requires it — the replay-defense the contract demands). Set `MESH_SIGN_TIMESTAMP=0` to opt out (raw back-compat). Receivers accept both legacy body-only and timestamp-prefixed signatures for backward compatibility.

## Inbound coalescing — the backpressure the transport never had

Every mesh message spawns a turn, whether or not the envelope asks for anything. `action: info,
reply: no` reads as "no cost" and it never was: **arrival is the cost.** One seat measured 167
inbound messages in a day and 167 turns that were not work, on a day the fleet was trying to do
something else — and the loop fed itself, because each long reply earned a long reply.

Coalescing is applied **at the receiver**, because the receiver is the only party that can say what
a turn is worth. Two rules:

1. **Coalesce.** Non-urgent traffic from one peer waits on disk and arrives as **one turn** carrying
   all of it, flushed once the *oldest* pending item is older than the window (checked every 30 s).
   Ten informational messages cost one turn, not ten. Because the trigger is the oldest item's age
   rather than a stretch of quiet, a steadily-talking peer is still flushed roughly every tick —
   the window bounds the wait, it does not require silence, so nobody starves.
2. **Never delay urgent.** An envelope that asks for action — `action: do`, or any `reply:` other
   than `no` — flushes that peer's pending digest **first**, then arrives immediately. Order is
   preserved: the digest is always older than the urgent message that triggered it.

Nothing is dropped. Pending items live in a per-peer JSONL file under the seat's mesh state
directory, so a restart loses nothing, and every digest carries the path to the full text so a
truncated item can be read in full.

```yaml
platforms:
  mesh:
    extra:
      coalesce:
        enabled: true            # opt-in; default false
        window_seconds: 600      # how long informational traffic waits for company
        max_items: 25            # a digest never grows past this; the rest stays on disk
        preview_chars: 700       # per item in the digest body
```

A truncated item is marked truthfully, three ways: `full_text=<path>` when the full text is on
disk, `unavailable` when a retry may still land, `lost` when it was abandoned. Rows over the
preview limit are archived append-only to `.delivered/`, rotated at 16 MB / 30 days across three
generations, and the 30-day age floor is binding — the pruner refuses to delete a young generation
under pressure rather than trade a message for space.

## Phase 5: mesh_core + diploid interop (0.1.23)

- **`mesh-peer-registry` (mesh_core) is now a dependency** — the shared protocol home (envelope/crypto/delivery/identity).
- **JSON canonical wire**: `_deliver_webhook` wraps the envelope in `{"text": <envelope>, "from": <sender>}` + signs over `timestamp\n<body>` (Content-Type: application/json). The raw bracketed body remains available via `wire_format="raw"` (back-compat for hermes↔hermes peers).
- **Diploid interop**: hermes-mesh ↔ diploid-agent/diploid-mesh (Phase 5) — verified by the hermetic dual-boot test (`test_hermes_interop.py`).
- **Durable outbox**: when `MESH_OUTBOX_ENABLED=1`, failed `mesh_send` deliveries are written to disk and retried by a background reaper. After `MESH_OUTBOX_MAX_ATTEMPTS` failures, items move to a `dead/` folder.
- **Rate limiting**: optional per-sender rate limiting via `rate_limit_per_minute` / `MESH_RATE_LIMIT_PER_MINUTE`.

## Use Cases

All of these patterns are powered by `mesh_send` — the session relay tool that delivers a message into a target agent's live conversation context with full thread continuity. No polling, no separate worker process, no context loss.

### Background agents that wake on schedule

You want an agent to do work while you're not watching — poll a feed, check a system, prepare a daily briefing. Most agent frameworks solve this with a separate daemon or polling loop.

The Hermes mesh approach: the agent's session *is* the ambient worker. A cron job fires `mesh_send` → routes into the agent's live session → agent wakes with full context intact → acts → replies via the mesh.

```
Cron tick fires
     │
     ▼
mesh_send → agent's live session
     │
     ▼
Agent session wakes. Full conversation history available.
Agent reads the mesh message, acts, replies.
     │
     ▼
Reply routes back through the mesh to the caller.
```

No separate worker daemon. No polling. The agent was sleeping — its session was idle. The schedule woke it via `mesh_send`. When it finishes, it goes back to sleep. The session persists so the next wake has full context from the previous run.

What this enables: daily digests compiled by 7am, monitoring agents that alert only on change, background research that accumulates context over days and delivers when ready.

### Specialist chain — humans curate, agents specialize

A complex task needs architecture thinking, domain discovery, and implementation planning. You could throw it all at one agent, but specialists are better.

The Hermes mesh approach: talk to three different agents in sequence via `mesh_send`, each building full context independently. When you reach execution, you have three expert perspectives — not one confused generalist.

```
You → mesh_send → Isa (Discovery)
     ← structured findings with full codebase context

You → mesh_send → Britney (Architecture)
     ← architecture proposal grounded in Isa's actual findings

You → mesh_send → Linda (Design Review)
     ← signed-off design with coupling and failure mode analysis

You → Merge all three perspectives → Claude Code executes with full specialist context
```

Each agent maintained a fully-persistent session. Isa's context is complete — she was inside the codebase, she knows what she found and what she dismissed. Britney responds to Isa's actual findings. Linda reviews the real architecture, not a paraphrase. All routing happens via `mesh_send` through the mesh — the user never leaves their own interface.

The human is the curator: deciding which specialist to consult, in what order, when to stop prep and start executing.

What this enables: multi-domain tasks handled by actual specialists rather than a single LLM acting as all of them, quality-gated workflows where each specialist signs off before the next stage, reduced hallucination because each specialist's claims are grounded in their own exploration.

### Specialist injection — agents loop in specialists mid-chain

During any relay chain, an agent can pull in a specialist via `mesh_send` without restarting or losing context. The chain pauses, the specialist responds, their output flows back in, the chain continues.

```
Britney → mesh_send → Linda (design review)
    │
    Linda detects a coupling issue that spans Isa's domain
    │
    Linda → mesh_send → Isa: "What's the import graph for module X?"
    Isa responds with the graph
    │
    Linda folds Isa's data into the review
    Linda → mesh_send → Britney: "Approved, with one routing change"
```

The human didn't know to call Isa — Linda did it because the mesh discipline says: wrong domain, route first. No context loss, no chain restart, no paraphrase. The specialist consultation is invisible to the caller.

What this enables: agents that self-correct by consulting the right specialist when they hit a domain boundary, chains that get smarter as they run without human intervention, context that flows through the right expert regardless of who initiated the chain.

### Parallel specialist prep — all at once, not one at a time

Same result as the specialist chain, but run in parallel instead of sequence. All three calls to `mesh_send` fire simultaneously — each agent works in isolation with a complete session, none waiting for the others.

```
You → mesh_send → Isa (discovery)    ─┐
You → mesh_send → Britney (arch)     ─┤
You → mesh_send → Linda (review)     ─┘
     All three act in parallel
     │
     ▼
You receive three independent, fully-contextual responses
Merge → Claude Code executes
```

Each agent had an uninterrupted, complete session. None of them know about the others until you merge the outputs. The context never got diluted by multitasking — every specialist worked in isolation and delivered a finished result.

What this enables: same quality as sequential specialist prep in a fraction of the time, agents that work at their own pace without blocking each other, human curator assembles the final output from complete specialist perspectives rather than watching a generalist try to do three things at once.

## The Mesh: Session-Aware Fleet Messaging

This is the main thing that makes Hermes fleets different from standard A2A.

**Standard A2A is orchestration:** one agent delegates a task to another, gets a result back, continues. The relationship is client → worker. Context doesn't persist between turns.

**Hermes mesh is teamwork:** agents hold conversations across sessions, preserve sender context (sender name, message ID being replied to), and route replies through the mesh by convention. Britney can ask Linda a question mid-dispatch and get a threaded reply back — when both agents follow the mesh discipline documented below.

`mesh_send` is the mesh bridge. The envelope carries sender context — sender name and the message ID being replied to — so the recipient's LLM sees exactly who asked and what they're responding to. Thread continuity within the mesh is preserved by agent discipline, not protocol enforcement: agents agree to route replies through `mesh_send` back to the sender. This is intentional — convention-based coordination lets agents exercise judgment rather than follow mechanical rules. The fleet's organic interactions (escalation instead of reflex-loop, context-aware routing) emerge from this flexibility.

**In a multi-owner or adversarial deployment, this model is insufficient.** A protocol-level mechanism would be needed. `X-Fleet-Hops` (for 1-1 task exchange) could address reflexive loops there; mesh multi-party discussions have no loop problem since each agent routes independently.

This is not a webhook relay. It's a session-to-session handoff where the envelope does the routing work.

**What this enables:**
- Agents that work as a team, not just a delegation chain
- Cross-fleet coordination without either side needing to know internal topology
- Thread-preserving conversations between agents that outlive a single task
- Mesh discipline: domain routing, reply accountability, full context preserved

**Google A2A support** is provided by the separate [hermes-agent-a2a](https://github.com/emiltsoi/hermes-agent-a2a) plugin for external A2A JSON-RPC onboarding. The mesh session relay is a separate transport layer.

### Mesh Discipline: The CTA Protocol

Every `mesh_send` carries a **CTA** (Call To Action) that tells the recipient what to do with it:

| Field | Values | Meaning |
|-------|--------|---------|
| `action` | `do` \| `info` | `do`: act on this message. `info`: log/acknowledge only |
| `reply` | `yes` \| `no` \| `end` | `yes`: sender expects a reply. `no`: fire-and-forget. `end`: terminal — closes the thread |

**Combinations:**
- `action=do + reply=yes`: take action, then reply with result
- `action=do + reply=no`: act on it, no reply needed
- `action=info + reply=yes`: acknowledge and reply when done processing
- `action=info + reply=no`: acknowledge only, no reply needed
- `reply=end`: terminal — the sender closes the thread (see below)

### Terminal Replies (`reply=end`)

`reply=end` is an **enforced terminal value** (v0.1.16): it closes the thread instead of inviting a reply. The goodbye ping-pong is dead by mechanical enforcement, not convention.

- **Sender side:** after sending `reply=end` with a `ref` anchor, the thread is recorded as closed (`~/.hermes/fleet/mesh/closed-threads.json`, append-only, cross-process safe via `fcntl.flock`). Further sends to that thread fail with `THREAD_CLOSED` — the terminal message IS the goodbye; open a new message (no `ref`) to reach the agent again.
- **Receiver side:** a reply to a closed thread is rejected with HTTP 400 + `THREAD_CLOSED` hint.
- **Receiver CTA (v0.1.18):** an inbound `reply=end` renders the no-obligation CTA — `(thread closed by sender — no reply owed; new message = new thread)` — instead of echoing `reply: end`. Terminal messages never manufacture a reply obligation; `reply=yes`/`reply=no` render the normal `[Reply via mesh …]` CTA unchanged.
- **Registry:** `closed-threads.json` persists across restarts; override the path with `MESH_CLOSED_THREADS`.
- **Backward compatibility:** the `end` value is accepted by `mesh_send` and the mesh adapter. Legacy peers (e.g. an older OpenClaw bridge) treat an unknown `end` as a warning + 400 — upgrade the peer bridge to accept `end` (deliver as `no`) for full compliance.
- **Known limitation:** the guards fire when the reply carries a `ref` anchor. A ref-less reply cannot be thread-identified — always carry `ref=<anchor-id>` on replies.

**Reply rule:** All mesh replies use `mesh_send` back to the originating peer — not a plain Telegram DM or platform DM. Plain DMs break thread continuity. The mesh handles the return path.

**Agent prompt for mesh discipline:**

> When you receive a mesh message:
> 1. Read the CTA — `action` tells you what to do, `reply` tells you whether to respond
> 2. If `reply=yes`: respond via `mesh_send` back to the sender, using the same message ID as a reference (`ref` field)
> 3. Never reply via plain Telegram DM or platform DM — always route through the mesh so the reply carries your full context and reaches the correct thread
> 4. If you need to route the message to another agent first (wrong domain), do so immediately — don't hold it
> 5. If the CTA is ambiguous, reply=yes is the safe default

**Example — Britney dispatches to Linda:**

```python
mesh_send(
    message="Linda, review PR #123 before I merge. Link: https://github.com/...",
    agent="linda",
    action="do",
    reply="yes"
)
# Linda's session receives it attributed to Britney.
# Linda's reply routes back through the mesh to Britney's session.
```

**Example — Linda acknowledges without replying:**

```python
mesh_send(
    message="Routing to Britney — she owns SWE dispatch.",
    agent="britney",
    action="info",
    reply="no"
)
# Britney receives the update; Linda has already forwarded.
```

### Session Float via Webhook Delivery

The primary session relay mechanism is webhook delivery: `mesh_send` POSTs the `[mesh]` envelope to the target agent's `hermes_webhook` URL (e.g. `http://.../mesh/receive`), Ed25519 signed with the **sender's** own private key. The target gateway receives the webhook on its `mesh` platform adapter and routes it into the configured session. This works without any extra hook handler registered.

`hermes-mesh` also sends a best-effort Telegram float to the sender's `TELEGRAM_HOME_CHANNEL` when `TELEGRAM_BOT_TOKEN` is set. The float is fire-and-forget; the tool result reflects the webhook delivery status, not the float.

## Relationship to hermes-agent-a2a

`hermes-mesh` and `hermes-agent-a2a` are separate plugins.
Standard A2A (discover, call, serve, Agent Cards, JSON-RPC, security) is
provided by the [hermes-agent-a2a plugin](https://github.com/emiltsoi/hermes-agent-a2a);
the upstream `hermes-agent` core does not include A2A support.

`hermes-mesh` carries the `[mesh][from:...][to:...]` envelope, per-agent Ed25519
authentication, and the `fleet/mesh/agents` vault. The two identity stores
are now fully independent.

## Cross-harness interoperability

Hermes agents are not the only mesh participants. The mesh envelope/signature family spans several harnesses:

| Harness | Mesh bridge |
|---|---|
| **Hermes** | `hermes-mesh` (this repo) |
| **OpenClaw** | [openclaw-mesh](https://github.com/emiltsoi/openclaw-mesh) |
| **diploid-agent** | [diploid-mesh](https://github.com/emiltsoi/diploid-mesh) |
| **DSH** | [dsh-fleet-mesh](https://github.com/emiltsoi/dsh-fleet-mesh) |
| **Shared registry** | [mesh-peer-registry](https://github.com/emiltsoi/mesh-peer-registry) |

Hermes, OpenClaw, and diploid-agent use the same local vault (`mesh/agents/<name>/identity.yaml`), the same `[mesh][from:...][to:...]` envelope, the same Ed25519 wire signatures, and the same optional [mesh-peer-registry](https://github.com/emiltsoi/mesh-peer-registry) server. A Hermes agent can `mesh_send(agent="diploid-0", message="...")` and the diploid agent receives the full envelope and can reply back the same way. `dsh-fleet-mesh` implements the same wire-envelope/signing family with its own deployment cache and registry client, and is operational and tested.

### OpenClaw bridge

A Hermes agent can `mesh_send(agent="emts", message="...")` and an OpenClaw
agent receives the full `[mesh]` envelope with sender identity, action, reply
intent, and thread id. Replies flow back the same way. Both agents keep the
session context across the Hermes/OpenClaw boundary.

#### Known OpenClaw wake caveat

OpenClaw agents receive the inbound webhook through the `openclaw-mesh`
plugin, which calls `api.runtime.agent.runEmbeddedAgent(...)` to inject the
message into the configured session. When the OpenClaw session is **idle**,
this can deadlock in the OpenClaw two-level lane queue, and the webhook may
return an error. The `openclaw-mesh` plugin now wraps the call with a
cancellable timeout and returns HTTP 500 on failure so the sender's outbox
can retry. A real fix requires OpenClaw gateway/runtime support for
waking an idle session from a plugin. The workarounds are:

1. Keep the OpenClaw session warm before sending, or
2. Send an explicit user turn to wake it, then send the mesh message.

### diploid-agent bridge

A Hermes agent can send to a diploid-agent peer the same way it sends to another Hermes peer: resolve the peer from the local vault or the shared registry, then `mesh_send(...)`. The diploid-agent harness receives the webhook through `diploid_mesh.ingress`, parses the `[mesh]` envelope, wakes the agent with mesh context, and lets it reply with the `mesh_send` MCP tool. The same Ed25519 verification, replay window, and thread-closure semantics apply on both sides.

## Testing

`hermes-mesh` is a Hermes plugin and its adapter imports `gateway.*` modules from the
`hermes-agent` package. When running the test suite outside the agent repository, add
the `hermes-agent` source tree to `PYTHONPATH`:

```bash
PYTHONPATH=/path/to/hermes-mesh:/path/to/hermes-agent pytest tests/test_mesh.py -q
```

For example, with a default install:

```bash
PYTHONPATH=/Users/emil/CascadeProjects/hermes-mesh:\
/Users/emil/.hermes/hermes-agent:\
/Users/emil/CascadeProjects/mesh-peer-registry \
  pytest tests/test_mesh.py -q
```

This coupling is expected while the project remains a plugin rather than a
standalone library.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| **401 Unauthorized** on inbound mesh POST | Sender not in receiver's registry/vault — receiver can't verify their Ed25519 key | Register sender in the registry (`mesh_register` / `mesh_publish`), then `mesh_sync()` on the receiver. Verify: `curl -s http://<registry>/peers/<sender>` returns the entry |
| **401** after restart | Identity cache stale or registry lost the peer (TTL expiry) | Re-register the peer + `mesh_sync()` on peers |
| **404 Not Found** on delivery | `hermes_webhook.url` points at `/webhook` instead of the mesh adapter `/mesh/<route>` | Fix identity.yaml: url must be `http://<host>:<mesh_port>/mesh/receive` (NOT the webhook port/path) |
| **404** on `POST /webhook` | The Hermes gateway serves `/webhooks/{route_name}`, not `/webhook` — the mesh relay never posts there | This is expected; the mesh uses `/mesh/<route>` only. If identity.yaml says `/webhook`, correct it |
| **Could not bind: address already in use** | Mesh port conflicts with another service (e.g. A2A using the same port) | Give each subsystem its own port — mesh, A2A, webhook must all differ |
| **Loopback blocked** on registration/delivery | `MESH_REGISTER_ALLOW_LOOPBACK` / `MESH_WEBHOOK_ALLOW_LOOPBACK` not set for loopback-only fleets | `export MESH_WEBHOOK_ALLOW_LOOPBACK=1 MESH_REGISTER_ALLOW_LOOPBACK=1` (loopback-only fleets) |
| **Insecure registry refused** | Registry is http:// but `MESH_REGISTRY_ALLOW_INSECURE` unset | `export MESH_REGISTRY_ALLOW_INSECURE=1` for local-only registries |
| **Reply not reaching caller** | `target_session` not set — reply went to a separate mesh session | Set `target_session: "telegram:dm:<chat_id>"` (global or per-profile) so replies route into the DM session |

## License

MIT — see [LICENSE](LICENSE).

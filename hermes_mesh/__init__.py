"""Hermes Mesh — session-aware fleet relay plugin.

Registers tools: mesh_list, mesh_register, mesh_send, mesh_deregister, mesh_sync, mesh_publish.
Does NOT re-implement standard A2A — delegates to the upstream
Hermes A2A platform adapter for discover/call/serve.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

__all__ = ["register"]

#: The three fields a provisioned ``BUILD`` carries. Nothing else is read.
_BUILD_FIELDS = ("sha", "describe", "installed_at")


def read_build_stamp() -> dict:
    """What this package was installed from, read from ``BUILD`` beside this file.

    **Returns exactly ``{"present": False}`` when the file is absent — never a
    placeholder sha.** A fabricated value is worse than a missing one: it turns
    "I don't know" into a confident wrong answer, which is the whole reason this
    wave exists.

    **Read on every call, never cached.** ``BUILD`` is a file the deploy step
    rewrites; caching the first answer would make the process report what it read
    at boot rather than what is installed now, and a stamp that cannot be re-asked
    is a stamp that cannot be trusted twice.

    ``__file__`` is resolved at CALL time from the module global, not captured at
    import time, so a test can point this at a fixture directory.
    """
    stamp = Path(__file__).parent / "BUILD"
    try:
        if not stamp.is_file():
            return {"present": False}
        text = stamp.read_text(encoding="utf-8")
    except OSError:
        return {"present": False}

    fields = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key in _BUILD_FIELDS:
            fields[key] = value.strip()

    # No sha means we do not know what this is. Say so rather than guess.
    sha = fields.get("sha", "")
    if not sha:
        return {"present": False}

    return {
        "present": True,
        "sha": sha,
        "describe": fields.get("describe", ""),
        "installed_at": fields.get("installed_at", ""),
    }


def _mesh_health_with_build(args=None, **kwargs) -> dict:
    """``mesh_health`` plus what this process is running.

    Wrapped here rather than edited into the handler because the wave's declared
    modified set is ``hermes_mesh/__init__.py`` alone — a change to
    ``session_relay.py`` would fail the content assertion in the spec's §3.
    """
    from .session_relay import handle_mesh_health

    result = handle_mesh_health(args, **kwargs)
    if isinstance(result, dict):
        result = dict(result)
        result["build"] = read_build_stamp()
    return result



def validate_config(config) -> bool:
    """Require a mesh auth sentinel (or INSECURE_NO_AUTH for loopback testing)."""
    if config is None or not hasattr(config, "extra"):
        logger.error("Hermes Mesh: missing platform config")
        return False
    secret = config.extra.get("secret", "")
    if not secret:
        logger.error(
            "Hermes Mesh: platforms.mesh.extra.secret is required as an auth-enable sentinel; "
            "use INSECURE_NO_AUTH only on loopback for local testing"
        )
        return False
    # receipt/1 §A8: the predecessor-block window has a floor. Logs and returns
    # False — the convention here is never to raise out of validate_config.
    try:
        from .receipts import predecessor_block_max_age_s

        predecessor_block_max_age_s(config.extra)
    except ValueError as exc:
        logger.error("Hermes Mesh: %s", exc)
        return False
    except Exception:  # noqa: BLE001 — a bad extra must not kill validation
        pass
    return True


def _json_dump_handler(handler):
    """Wrap a handler that returns a dict so the tool registry sees a JSON string."""
    def wrapper(*args, **kwargs):
        result = handler(*args, **kwargs)
        if isinstance(result, dict):
            return json.dumps(result)
        return result
    return wrapper


def _mesh_adapter_factory(cfg):
    """Lazily import MeshAdapter only when the platform is instantiated."""
    from .adapter import MeshAdapter

    return MeshAdapter(cfg)


def check_mesh_requirements() -> bool:
    """Check if mesh adapter dependencies are available, fail-closed."""
    try:
        from .adapter import check_mesh_requirements as _check

        return _check()
    except Exception:
        return False


def register(ctx) -> None:
    """Register the mesh tools and platform adapter with Hermes."""
    from .session_relay import (
        handle_mesh_deregister,
        handle_mesh_health,
        handle_mesh_list,
        handle_mesh_publish,
        handle_mesh_receipt,
        handle_mesh_refresh_identities,
        handle_mesh_register,
        handle_mesh_send,
        handle_mesh_sessions,
        handle_mesh_status,
        handle_mesh_sync,
    )

    ctx.register_tool(
        name="mesh_list",
        toolset="mesh",
        schema={
            "name": "mesh_list",
            "description": "List all agents registered in the fleet mesh vault.",
            "parameters": {
                "type": "object",
                "properties": {},
            },
        },
        handler=_json_dump_handler(handle_mesh_list),
    )

    ctx.register_tool(
        name="mesh_register",
        toolset="mesh",
        schema={
            "name": "mesh_register",
            "description": (
                "Register or update an agent identity in the local mesh cache. "
                "Requires name and url. If public_key is omitted, an Ed25519 "
                "keypair is generated automatically."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Agent name (defaults to MESH_AGENT_NAME env var)",
                    },
                    "url": {
                        "type": "string",
                        "description": "Hermes webhook URL for this agent",
                    },
                    "public_key": {
                        "type": "string",
                        "description": "Optional Ed25519 public key PEM. If omitted, one is generated.",
                    },
                    "role": {
                        "type": "string",
                        "description": "Role description",
                        "default": "agent",
                    },
                    "description": {
                        "type": "string",
                        "description": "Human-readable agent description",
                        "default": "",
                    },
                    "overwrite": {
                        "type": "boolean",
                        "description": "Overwrite existing identity",
                        "default": False,
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": "Validate the request without writing",
                        "default": False,
                    },
                    "bulk": {
                        "type": "array",
                        "description": "Bulk register multiple agents at once",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string", "description": "Agent name"},
                                "url": {"type": "string", "description": "Hermes webhook URL"},
                                "public_key": {"type": "string", "description": "Optional Ed25519 public key PEM"},
                                "role": {"type": "string", "description": "Role"},
                                "description": {"type": "string", "description": "Description"},
                            },
                            "required": ["name", "url"],
                        },
                    },
                },
                "required": ["url"],
            },
        },
        handler=_json_dump_handler(handle_mesh_register),
    )

    ctx.register_tool(
        name="mesh_health",
        toolset="mesh",
        schema={
            "name": "mesh_health",
            "description": (
                "Return mesh health and metrics summary, including the "
                "delivery-receipt write-failure count (status is 'degraded' "
                "while it is nonzero). action='clear-receipt-failures' clears it."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "description": "Optional: 'clear-receipt-failures' clears the durable receipt failure marker and the in-process counter.",
                    },
                },
            },
        },
        handler=_json_dump_handler(_mesh_health_with_build),
    )

    ctx.register_tool(
        name="mesh_status",
        toolset="mesh",
        schema={
            "name": "mesh_status",
            "description": (
                "The FAMILY roster's liveness (read-only probe; no message sent). "
                "For every registered peer: reach = online (receipt/1 endpoint answered) | "
                "no_answer (timeout/refused) | unknown (no receipt path or probe failed), "
                "capability flags (protocol, standing), and this seat's own last receipt "
                "state toward that peer (my_last_state / my_last_age_s — per-ASKER, not a "
                "global busy light; never compare across peers). mesh_health = THIS seat's "
                "counters; mesh_status = the FAMILY roster's liveness."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "names": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional subset of agent names to report (default: the whole roster)",
                    },
                },
            },
        },
        handler=_json_dump_handler(handle_mesh_status),
    )

    ctx.register_tool(
        name="mesh_sessions",
        toolset="mesh",
        schema={
            "name": "mesh_sessions",
            "description": (
                "Peek at a peer's doors (sessions/1) — the roster of session "
                "names a door-owning peer requires a send to name. Read-only: "
                "asks the peer's receipt/1 `latest` answer and sends nothing — "
                "no message, no delivery, no receipt row. Returns {agent, "
                "answer, doors, doorless}: answer = state|absent|unknown; "
                "doors = the roster (name/use_when/default); doorless = true "
                "when a present answer carries no doors, false on a roster, "
                "null when the answer is unknown/unreachable. Call this to "
                "choose a door before composing."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "agent": {
                        "type": "string",
                        "description": "Name of the mesh peer to ask",
                    },
                },
                "required": ["agent"],
            },
        },
        handler=_json_dump_handler(handle_mesh_sessions),
    )

    ctx.register_tool(
        name="mesh_receipt",
        toolset="mesh",
        schema={
            "name": "mesh_receipt",
            "description": (
                "Ask a peer for its delivery receipt on a message this seat "
                "sent (receipt/1). Returns answer=state|absent|unknown; with "
                "no message_id, asks for the peer's latest row from you."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "agent": {
                        "type": "string",
                        "description": "Name of the mesh peer to ask",
                    },
                    "message_id": {
                        "type": "string",
                        "description": "Optional message id to ask about; omitted = the peer's latest receipt from this seat",
                    },
                },
                "required": ["agent"],
            },
        },
        handler=_json_dump_handler(handle_mesh_receipt),
    )

    ctx.register_tool(
        name="mesh_refresh_identities",
        toolset="mesh",
        schema={
            "name": "mesh_refresh_identities",
            "description": (
                "Clear the identity cache and force the next lookup to read from disk."
            ),
            "parameters": {
                "type": "object",
                "properties": {},
            },
        },
        handler=_json_dump_handler(handle_mesh_refresh_identities),
    )

    ctx.register_tool(
        name="mesh_deregister",
        toolset="mesh",
        schema={
            "name": "mesh_deregister",
            "description": (
                "Deregister an agent from the fleet mesh vault or registry. "
                "Requires name."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Agent name (defaults to MESH_AGENT_NAME env var)",
                    },
                },
                "required": [],
            },
        },
        handler=_json_dump_handler(handle_mesh_deregister),
    )

    ctx.register_tool(
        name="mesh_send",
        toolset="mesh",
        schema={
            "name": "mesh_send",
            "description": (
                "Send a one-way message through a target Hermes gateway into "
                "its configured platform session context. Auto-pads "
                "[mesh][from:<self>][to:<agent>][id:<uuid>][action:<action>]"
                "[reply:<reply>] header. Returns delivery status. "
                "A door-owning peer requires a door name: an unnamed send "
                "answers door_required and an unknown name unknown_door — "
                "nothing_sent: true, the doors roster and ready "
                "session=\"<name>\" calls echoed — before any other pre-send "
                "refusal. session=\"main\" always names the default room; "
                "mesh_sessions(agent) peeks at the roster without sending."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "message": {
                        "type": "string",
                        "description": "The message body to send (header is auto-padded)",
                    },
                    "agent": {
                        "type": "string",
                        "description": "Name of the target Hermes mesh peer (e.g. daji, yoyo)",
                    },
                    "action": {
                        "type": "string",
                        "enum": ["do", "info"],
                        "description": (
                            "REQUIRED. Semantics: info = log/acknowledge, no work "
                            "needed — use unless you need work done. do = recipient "
                            "should take action. Prefer info; reserve do for real work."
                        ),
                    },
                    "reply": {
                        "type": "string",
                        "enum": ["yes", "no", "end"],
                        "description": (
                            "REQUIRED. Semantics: no = fire-and-forget, no response "
                            "needed — use unless you need a response. yes = sender "
                            "expects a reply. end = terminal reply, closes the thread; "
                            "replies referencing its task_id are rejected THREAD_CLOSED. "
                            "Prefer no; reserve yes for genuine questions and end for closure."
                        ),
                    },
                    "ref": {
                        "type": "string",
                        "description": "Optional message ID being replied to (for threading)",
                    },
                    "thread": {
                        "type": "string",
                        "description": (
                            "Optional lease/thread ID being acted on — the id shown as "
                            "[thread:<id>] or '· thread=<id>'. On reply=end this releases "
                            "that lease. Distinct from ref, which names the message being "
                            "answered."
                        ),
                    },
                    "task_id": {
                        "type": "string",
                        "description": "Optional task ID override (auto-generated if omitted)",
                    },
                    "session": {
                        "type": "string",
                        "description": "Optional target session name (session-selector 0.1.8). Routes to the receiver's mapped platform session; absent = the receiver's default (target_session). sessions/1: on a door-owning peer this is REQUIRED — name one of its doors or \"main\" (the default room); unnamed answers door_required, an unknown name unknown_door (peek first with mesh_sessions).",
                    },
                    "from_session": {
                        "type": "string",
                        "description": "Optional originating session name (session-selector 0.1.8). The reply copies this as its session — use when replying to a message that carried [from_session:...].",
                    },
                    "override_pending": {
                        "type": "string",
                        "description": (
                            "Optional recorded override of an unanswered reply=yes to this peer "
                            "(WO-20261215-2). Non-empty reason string — appended to the pending-reply "
                            "ledger and clears that peer's pending entries; empty/whitespace is NOT "
                            "an override. The pending marker otherwise only warns — never refuses a send."
                        ),
                    },
                    "about": {
                        "type": "string",
                        "description": (
                            "Optional only-when-advertised object reference, <path>@<sha256> "
                            "(mesh-standing, standing/1 §A2): repo-root-relative path, 64 lowercase "
                            "hex sha256 of the exact bytes read. Emitted on the envelope only when the "
                            "peer's latest receipt answer carries standing=standing/1; otherwise omitted."
                        ),
                    },
                    "claim": {
                        "type": "string",
                        "description": (
                            "Optional claim pointer, C-<16 lowercase hex> — a claim id in "
                            "fleet/registers/claims.jsonl (standing/1 §A3). Emitted only when the "
                            "peer advertises standing/1."
                        ),
                    },
                    "finding": {
                        "type": "string",
                        "description": (
                            "Optional, literal \"1\" only — marks this message a finding-class report "
                            "(standing/1 §A4). Counts against the exchange budget of 2 per "
                            "(unordered pair, about path) — the key says \"pair\" when no about. At "
                            "the third the send is refused finding_budget_exhausted before delivery; "
                            "file a WO row about the path, then resend with finding_budget_reset=<WO id>."
                        ),
                    },
                    "finding_budget_reset": {
                        "type": "string",
                        "description": (
                            "Optional WO id (WO-YYYYMMDD-N) — records the §A4.3 reset of this send's "
                            "budget key (the path's about, or the pair key with no about) and zeroes "
                            "its count; the send then proceeds. Non-empty string; recorded as given."
                        ),
                    },
                },
                "required": ["message", "agent", "action", "reply"],
            },
        },
        handler=_json_dump_handler(handle_mesh_send),
    )

    ctx.register_tool(
        name="mesh_sync",
        toolset="mesh",
        schema={
            "name": "mesh_sync",
            "description": (
                "Sync one or all peer identities from the mesh-peer-registry to the local cache. "
                "If name is omitted, all peers are synced."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Optional agent name to sync",
                    },
                    "registry_url": {
                        "type": "string",
                        "description": "Optional registry URL override",
                    },
                },
            },
        },
        handler=_json_dump_handler(handle_mesh_sync),
    )

    ctx.register_tool(
        name="mesh_publish",
        toolset="mesh",
        schema={
            "name": "mesh_publish",
            "description": "Publish the local agent's identity to the mesh-peer-registry.",
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Agent name (defaults to MESH_AGENT_NAME env var)",
                    },
                    "url": {
                        "type": "string",
                        "description": "Hermes webhook URL for this agent",
                    },
                    "role": {
                        "type": "string",
                        "description": "Role description",
                        "default": "agent",
                    },
                    "description": {
                        "type": "string",
                        "description": "Human-readable agent description",
                        "default": "",
                    },
                    "ttl": {
                        "type": "integer",
                        "description": "Optional TTL in seconds for registry entries",
                    },
                    "registry_url": {
                        "type": "string",
                        "description": "Optional registry URL override",
                    },
                },
                "required": ["url"],
            },
        },
        handler=_json_dump_handler(handle_mesh_publish),
    )
    logger.info("Hermes Mesh: registered mesh tools")

    ctx.register_platform(
        name="mesh",
        label="Hermes Mesh",
        adapter_factory=_mesh_adapter_factory,
        check_fn=check_mesh_requirements,
        validate_config=validate_config,
        emoji="🕸️",
    )
    logger.info("Hermes Mesh: registered mesh platform adapter")

"""Mesh platform adapter — receive Ed25519-signed Mesh messages.

Delivery contract when coalescing is enabled (coalesce.enabled): AT-LEAST-ONCE, never
at-most-once. The digest is enqueued before its pending rows are taken, so a full inbox leaves
the mail on disk, and a failed take() after a successful enqueue re-delivers the batch on the
next flush. Duplicates are visible to the receiver; losses are silent — that asymmetry decides
every ordering question in this file. Teardown restores an undelivered batch by consulting the loop
task's own cancel count (`Task.cancelling`), which is a 3.11 API: on 3.10 the fallback reads 0, so an
absorbed cancel leaves the already-taken digest UNRESTORED and, if the sentinel could not be queued,
the loop blocks at get() forever. requires-python is therefore >=3.11 by correctness, not conservatism.

Runs an aiohttp HTTP server that receives one-way mesh pings from other
Hermes fleet agents, validates Ed25519 signatures, parses the mesh
metadata envelope, and routes the message into the configured platform
session (e.g. the local agent's Telegram DM).
"""
import asyncio
import functools
import json
import logging
import math
import os
import re
import errno
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

try:
    import yaml
except Exception:  # pragma: no cover - PyYAML is a hard dependency of Hermes
    yaml = None  # type: ignore[assignment]

try:
    from aiohttp import web

    AIOHTTP_AVAILABLE = True
except ImportError:
    AIOHTTP_AVAILABLE = False
    web = None  # type: ignore[assignment]

from . import float as _float
from . import outbox as _outbox
from . import threads as _threads
from .coalesce import ARCHIVE_RETRY_MAX, Coalescer, _urgent
from .identity import get_raw_agent_identity
from .common import MESH_DSN_HEADER, MESH_DSN_VALUE
from .session_relay import _dsn_enabled, _send_delivery_error, _validate_agent_name
from .network import is_loopback_bind_host
from gateway.config import Platform, PlatformConfig
from gateway.platforms.base import (
    BasePlatformAdapter,
    MessageEvent,
    MessageType,
    SendResult,
    coerce_plaintext_gateway_command,
)
from gateway.session import build_session_key

from .common import (
    record_metric,
    transport as _transport,
    transport_auth_value as _transport_auth_value,
    validate_envelope_token,
)

logger = logging.getLogger(__name__)


# Default bind host is loopback-only. Set ``host: 0.0.0.0`` or ``host: ::``
# in config.yaml explicitly to bind externally.
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8645

def _envelope_regex() -> re.Pattern:
    """Return the mesh envelope regex, with optional version field.

    action/reply groups are OPTIONAL in the pattern (tolerant receive —
    missing fields default to info/no in ``_parse_envelope``); the sender
    side requires them explicitly (mesh-economy required-envelope rule).
    0.1.8 session-selector: [session] + [from_session] are optional tokens
    after [id] (canonical order per the session-selector spec).
    """
    return re.compile(
        r'^\s*\[mesh\](?:\[v:([^\]]+)\])?\[from:([^\]]+)\]\[to:([^\]]+)\]\[id:([^\]]+)\]'
        r'(?:\[session:([^\]]+)\])?'
        r'(?:\[from_session:([^\]]+)\])?'
        r'(?:\[action:([^\]]+)\])?(?:\[reply:([^\]]+)\])?'
        r'(?:\[ref:([^\]]+)\])?\s*'
    )


_MESH_ENVELOPE_RE = _envelope_regex()


def check_mesh_requirements() -> bool:
    """Check if mesh adapter dependencies are available."""
    if not AIOHTTP_AVAILABLE:
        return False
    try:
        import gateway.config
        import gateway.platforms.base
        return True
    except Exception:
        return False


@functools.lru_cache(maxsize=1)
def _global_mesh_target_session() -> Optional[str]:
    """Return target_session from the global ~/.hermes/config.yaml, if any.

    Profile configs can override ``platforms.mesh.extra`` entirely, which
    drops the global ``target_session``. Falling back to the global value
    lets the mesh adapter still route into the configured platform session
    (e.g. ``telegram:dm:<id>``) without requiring the user to duplicate it
    in every profile.
    """
    if yaml is None:
        return None
    try:
        global_cfg = Path.home() / ".hermes" / "config.yaml"
        if not global_cfg.exists():
            return None
        data = yaml.safe_load(global_cfg.read_text(encoding="utf-8")) or {}
        return (
            data.get("platforms", {})
            .get("mesh", {})
            .get("extra", {})
            .get("target_session")
        )
    except Exception:
        return None


def _core_binds_platform_itself() -> bool:
    """True on the 2026-10+ core, which owns platform provenance end to end.

    Two upstream rules arrived together on that core:

      * native events carry no metadata at all — ``gateway/session_envelope._native_metadata``
        returns None (→ ``invalid_params / metadata``) for anything non-whatsapp;
      * an event's source platform must be the adapter's OWN platform — ``_owning_profile`` +
        ``_transport_owner`` resolve provenance by platform, and a plugin platform has no
        ``{PLATFORM}_ALLOWED_USERS``, so a routed platform stamp is admitted only to be denied
        ``permission_denied / user_not_authorized``.

    On that core this plugin emits no metadata and never stamps a routed platform; the target chat
    id still rides on chat_id/chat_type, so the turn lands in a mesh-keyed session. On the older
    core both behaviours are preserved exactly as they were.

    NOTE: the presence of `_platform` on ``build_source`` is NOT a usable discriminator — that
    keyword is added by this fleet's own carry (ce03089252), not by upstream, so it exists on the
    carried build of either generation.
    """
    try:
        from gateway.session_envelope import _native_metadata  # noqa: F401

        return True
    except Exception:
        return False


_CORE_BINDS_PLATFORM = _core_binds_platform_itself()


def _core_binds_routed_platform() -> bool:
    """True only on a core carrying the routed-platform binding."""
    try:
        from gateway.session_ingress_context import ROUTED_PLATFORM_BINDING
        return ROUTED_PLATFORM_BINDING is True
    except Exception:
        return False


_ROUTED_BINDING = _core_binds_routed_platform()


def _declared_routed_platforms() -> frozenset:
    """Platforms this adapter may deliver events stamped as (read by the core carry).

    Deliberately defensive. The sibling probe ``_core_binds_routed_platform()`` degrades to False on
    any surprise, but a bare class-level ``Platform("telegram")`` would take the plugin down **at
    import** on a core whose Platform rejects the call form — turning a degraded route into a dead
    gateway, which is the one failure direction worse than refusing. Prefer the enum attribute, fall
    back to the call form, and declare nothing rather than raise.
    """
    try:
        return frozenset({Platform.TELEGRAM})
    except Exception:
        try:
            return frozenset({Platform("telegram")})
        except Exception:
            return frozenset()


class MeshAdapter(BasePlatformAdapter):
    """Receive Ed25519-signed Mesh messages into a configured platform session."""

    # Mesh deliveries are event-triggered; never prompt for session restoration.
    interactive_resume: bool = False

    # Ed25519 signature verification at intake acts as an allowlist: only peers
    # whose public key we share can reach this adapter. Tell GatewayRunner that
    # this adapter enforces its own access policy so env allowlists do not
    # double-deny authenticated mesh senders.
    enforces_own_access_policy: bool = True

    # Routed-platform declaration (fleet carry): this adapter may hand in events
    # stamped as the listed platforms; a core without ROUTED_PLATFORM_BINDING
    # refuses the stamp with the same not_found an undeclared stamp gets, so the
    # declaration is inert where the binding does not exist. ``Platform(...)``
    # call form — the member is identical to ``Platform.TELEGRAM`` on a real
    # core, and only the call form resolves on the stub Platform used by this
    # plugin's own test harness (it declares no telegram member).
    delivers_as_platforms = _declared_routed_platforms()

    @property
    def authorization_is_upstream(self) -> bool:
        """Mesh owns the authorization decision for its own turns.

        From 2026-10 (upstream #139199) a native event either carries a relay seal or is checked
        against the platform allowlist. A plugin platform has no ``MESH_ALLOWED_USERS``, so without
        this declaration every mesh turn is refused ``permission_denied / user_not_authorized``.
        The declaration is honest: the Ed25519 signature verified against a vault-registered public
        key at intake IS the authorization. Older cores do not know the attribute and ignore it.
        """
        return True

    def __init__(self, config: PlatformConfig):
        super().__init__(config, Platform("mesh"))
        self._background_tasks = getattr(self, "_background_tasks", set())
        _cfg_host = config.extra.get("host", DEFAULT_HOST)
        self._host: Optional[str] = _cfg_host or None
        self._port: int = int(config.extra.get("port", DEFAULT_PORT))
        self._route: str = config.extra.get("route", "receive")
        # `secret` is an auth-enable sentinel, not the actual private key. The
        # actual per-sender public key is looked up from the fleet vault.
        # Any non-empty value enables Ed25519; "INSECURE_NO_AUTH" disables it.
        self._auth_sentinel: str = str(config.extra.get("secret", ""))
        self._target_session: Optional[str] = config.extra.get("target_session")
        if not self._target_session:
            self._target_session = _global_mesh_target_session()
        # Session map (0.1.8 session-selector): session name -> platform
        # session key (e.g. "review" -> "telegram:dm:7945905361"). Absent
        # session in an envelope falls back to target_session (unchanged).
        self._session_map: dict[str, str] = dict(
            config.extra.get("session_map") or {}
        )
        self._agent_name: str = str(
            config.extra.get("agent_name")
            or os.getenv("MESH_AGENT_NAME", "hermes-agent")
        ).strip().lower()
        # GatewayRunner uses this to decide whether the adapter's intake gating
        # is an allowlist (trustworthy) rather than open/pairing.
        self._dm_policy: str = "allowlist"
        self._runner = None
        # Make float credentials available from platforms.mesh.extra.
        _float.configure(config.extra)
        self._envelope_re = _envelope_regex()
        # Replay and rate-limiting configuration.
        self._replay_window_size = int(
            config.extra.get("replay_window_size")
            or os.getenv("MESH_REPLAY_WINDOW_SIZE", "10000")
        )
        self._replay_window_ttl = float(
            config.extra.get("replay_window_ttl")
            or os.getenv("MESH_REPLAY_WINDOW_TTL", "300")
        )
        self._rate_limit_per_minute = int(
            config.extra.get("rate_limit_per_minute")
            or os.getenv("MESH_RATE_LIMIT_PER_MINUTE", "0")
        )
        self._outbox_interval = float(
            config.extra.get("outbox_interval")
            or os.getenv("MESH_OUTBOX_INTERVAL", "30")
        )
        self._outbox_reaper: Optional[asyncio.Task] = None
        # Ordered dict of message id -> insertion timestamp. Evict by TTL and cap
        # instead of nuking the whole set (which would let an attacker replay
        # previously-seen messages after a full cap eviction).
        self._seen_message_ids: Dict[str, float] = {}
        self._sender_rate_buckets: Dict[str, tuple[int, float]] = {}
        self._dsn_rate_buckets: Dict[str, tuple[int, float]] = {}
        self._mesh_inbox: "asyncio.Queue[Optional[MessageEvent]]" = asyncio.Queue(maxsize=256)
        # Inbound coalescing (opt-in): informational mesh waits on disk and arrives as ONE turn;
        # anything that asks for action is never delayed and flushes its peer's digest first.
        # The default root is per-agent: every gateway runs as the same user, so a shared
        # ~/.hermes/mesh-pending keyed only by peer name would let a second seat read and flush
        # the first seat's queues. An explicit coalesce.dir still wins, verbatim.
        _coal = config.extra.get("coalesce") or {}
        self._coalesce_enabled = bool(_coal.get("enabled", False))
        self._coalesce = (
            Coalescer(
                root=_coal.get("dir")
                or os.path.join(
                    os.path.expanduser("~"), ".hermes", "mesh-pending", self._agent_name
                ),
                window_seconds=float(_coal.get("window_seconds", 600)),
                max_items=int(_coal.get("max_items", 25)),
                preview_chars=int(_coal.get("preview_chars", 700)),
            )
            if self._coalesce_enabled
            else None
        )
        self._mesh_processor: Optional[asyncio.Task] = None
        self._coalesce_flusher: Optional[asyncio.Task] = None
        # Peers whose digest was delivered while the archive copy failed: peer ->
        # {"n": the rows that digest covered, "attempts": copy retries made}. The
        # next flush for such a peer retries the COPY and the take, never the mail
        # — a full disk must not burn a turn per peer per tick — up to
        # ARCHIVE_RETRY_MAX times; past the bound it delivers ONE digest marked
        # full_text=lost and takes the rows, because an unbounded retry is silent
        # starvation: no digest ever again while the pending file grows on the
        # failing disk. Deliberately in memory: a restart resets attempts,
        # granting one fresh chance instead of leaving a peer permanently wedged.
        self._archive_degraded: dict[str, dict] = {}
        # Set by disconnect() before anything is cancelled, cleared by connect(): no producer
        # may mint a digest while the adapter is closing (the urgent path outlives the flusher).
        self._closing: bool = False

    async def connect(self, *, is_reconnect: bool = False) -> bool:
        # A reconnect reopens the flush path that disconnect() closed.
        self._closing = False
        if not AIOHTTP_AVAILABLE:
            logger.error("[mesh] aiohttp is not installed")
            return False

        if not self._auth_sentinel:
            raise ValueError(
                "[mesh] auth sentinel is required. Set platforms.mesh.extra.secret "
                "to any non-empty value to enable Ed25519, or 'INSECURE_NO_AUTH' "
                "for local loopback-only testing."
            )

        if self._auth_sentinel == "INSECURE_NO_AUTH" and not is_loopback_bind_host(self._host):
            raise ValueError(
                f"[mesh] INSECURE_NO_AUTH is only allowed on loopback interfaces, "
                f"not '{self._host}'."
            )

        app = web.Application(client_max_size=1024 * 1024)
        app.router.add_post(f"/mesh/{self._route}", self._handle_mesh)

        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(
            self._runner,
            self._host,
            self._port,
            reuse_address=False if sys.platform == "darwin" else None,
        )
        try:
            await site.start()
        except OSError as exc:
            if exc.errno not in {
                errno.EADDRINUSE, errno.EADDRNOTAVAIL, errno.EACCES, errno.EPERM
            }:
                raise
            await self._runner.cleanup()
            self._runner = None
            logger.error(
                "[mesh] Could not bind %s:%d: %s",
                self._host or "all IPv4+IPv6 interfaces",
                self._port,
                exc,
            )
            return False

        self._mark_connected()
        self._mesh_processor = asyncio.create_task(self._mesh_processor_loop())
        self._outbox_reaper = asyncio.create_task(self._outbox_reaper_loop())
        # A reconnect must not stack flushers: cancel a leftover before creating its replacement.
        await self._cancel_coalesce_flusher()
        self._coalesce_flusher = (
            asyncio.create_task(self._coalesce_flush_loop())
            if self._coalesce is not None
            else None
        )
        logger.info(
            "[mesh] Listening on %s:%d — agent '%s'",
            self._host or "* (all interfaces, IPv4+IPv6)",
            self._port,
            self._agent_name,
        )
        return True

    async def disconnect(self) -> None:
        # FIRST, before the inbox sentinel or any cancellation: closing is a state, not just a
        # task being gone. A digest flushed while the processor is draining lands behind the
        # None and is consumed only on a later reconnect -- and its items were already taken
        # from disk. Cancelling the flusher alone is not enough, because aiohttp keeps serving
        # requests until the runner is cleaned up and the urgent path can still reach
        # _flush_coalesced; the flag makes every producer refuse during shutdown.
        self._closing = True
        await self._cancel_coalesce_flusher()
        if self._mesh_processor:
            try:
                self._mesh_inbox.put_nowait(None)
            except asyncio.QueueFull:
                pass
            try:
                # Allow the processor to drain the inbox (including any
                # in-flight per-message task) before cancelling it.
                await asyncio.wait_for(self._mesh_processor, timeout=30)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                self._mesh_processor.cancel()
                try:
                    await self._mesh_processor
                except asyncio.CancelledError:
                    pass
            self._mesh_processor = None
        # A digest still queued when the processor exits is the one loss this feature must
        # never have: take() already deleted its pending rows, so its batch goes back on disk
        # where the next boot's flush finds it. Ordinary queued events are in-memory mail the
        # sender retries after a 503 — a discarded digest has no retry path at all.
        if self._coalesce is not None:
            stranded = []
            while True:
                try:
                    queued = self._mesh_inbox.get_nowait()
                except asyncio.QueueEmpty:
                    break
                self._mesh_inbox.task_done()
                batch = getattr(queued, "_coalesced_batch", None)
                if batch is not None:
                    stranded.append(batch)
            # restore() PREPENDS each batch, so the drained order must be replayed backwards
            # or a peer's stranded digests come back newest-first.
            restored = 0
            for peer, taken in reversed(stranded):
                try:
                    self._coalesce.restore(peer, taken)
                    # Restoring PREPENDS rows, so "the first n pending rows were
                    # already delivered" is no longer true — forget the degraded
                    # marker or a later flush would take() restored rows without
                    # ever delivering them.
                    self._archive_degraded.pop(peer, None)
                    restored += 1
                except OSError as exc:
                    logger.warning(
                        "[mesh] coalesce: could not restore stranded digest for %s (%s)",
                        peer, exc,
                    )
            if restored:
                logger.info(
                    "[mesh] restored %d stranded digest(s) to disk on disconnect", restored
                )
        if self._outbox_reaper:
            self._outbox_reaper.cancel()
            try:
                await self._outbox_reaper
            except asyncio.CancelledError:
                pass
            self._outbox_reaper = None
        await self.cancel_background_tasks()
        if self._runner:
            await self._runner.cleanup()
            self._runner = None
        self._mark_disconnected()
        logger.info("[mesh] Disconnected")

    async def _cancel_coalesce_flusher(self) -> None:
        """Stop the digest flush loop. Idempotent: safe on disconnect and before reconnect."""
        if self._coalesce_flusher:
            self._coalesce_flusher.cancel()
            try:
                await self._coalesce_flusher
            except asyncio.CancelledError:
                pass
            self._coalesce_flusher = None

    async def _handle_mesh(self, request: "web.Request") -> "web.Response":
        body = await request.read()

        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            return web.json_response({"status": "invalid json"}, status=400)

        if not isinstance(payload, dict):
            logger.warning("[mesh] JSON body is not an object")
            return web.json_response({"status": "invalid json"}, status=400)

        text = str(payload.get("text", ""))
        from_field = payload.get("from")

        msg_ts, err = self._validate_timestamp(request)
        if err:
            return err

        if self._auth_sentinel == "INSECURE_NO_AUTH":
            pass
        elif request.headers.get("X-Mesh-Signature"):
            if not from_field:
                logger.warning("[mesh] Missing 'from' field in payload")
                return web.json_response({"status": "unauthorized"}, status=401)
            from_field, err = await self._verify_ed25519(request, body, from_field)
            if err:
                return err
        else:
            logger.warning("[mesh] Missing signature header")
            return web.json_response({"status": "unauthorized"}, status=401)

        parsed, err = self._parse_envelope(text)
        if err:
            return err

        sender = parsed["sender"]
        recipient = parsed["recipient"]
        msg_id = parsed["msg_id"]
        action = parsed["action"]
        reply = parsed["reply"]
        ref = parsed["ref"]
        body_text = parsed["body_text"]

        rate_err = self._check_rate_limit(sender)
        if rate_err:
            record_metric("receive", "rate_limited")
            self._send_receive_dsn(request, text, sender, msg_id, "rate-limited")
            return rate_err

        if from_field and sender != from_field:
            logger.warning(
                "[mesh] Envelope sender '%s' does not match body 'from' field '%s'",
                sender,
                from_field,
            )
            record_metric("receive", "unauthorized")
            self._send_receive_dsn(request, text, from_field or sender, msg_id, "unauthorized")
            return web.json_response({"status": "unauthorized"}, status=401)

        if recipient != self._agent_name:
            logger.warning(
                "[mesh] Envelope recipient '%s' does not match local agent '%s'",
                recipient,
                self._agent_name,
            )
            record_metric("receive", "unauthorized")
            self._send_receive_dsn(request, text, sender, msg_id, "not-found")
            return web.json_response({"status": "not found"}, status=404)

        # F1/F2: DSN-check -> THREAD_CLOSED guard -> dedup record. A DSN is a
        # notification, not a reply; its ref is correlation, not reply intent --
        # so DSN-shaped messages skip the THREAD_CLOSED guard. Guard wins over
        # dedup: a retried msg_id that references a closed thread is rejected
        # before any dedup record can turn the retry into a 200 duplicate.
        is_dsn = self._is_dsn_request(request, text)

        # FR-4: reject inbound replies referencing a closed thread (backstop for
        # non-hermes-mesh peers that lack the outbound guard).
        #
        # …but a TERMINATOR must never be refused. The sender writes its close to the shared
        # registry the moment it sends reply:end, so its own terminating message then arrives
        # referencing a thread that is already closed — and the backstop ate it. Linda's reply
        # was refused six times this way at 18:39 and reached me as a DSN instead of an answer:
        # a thread that cannot be closed over the wire can only be closed by expiry.
        is_terminator = parsed.get("reply") == "end"
        if ref is not None and not is_dsn and not is_terminator and _threads.is_closed(ref):
            logger.warning(
                "[mesh] Rejected reply to closed thread %s from %s", ref, sender
            )
            return web.json_response(
                {
                    "error": f"THREAD_CLOSED: thread closed by terminal message {ref}",
                    "hint": f"open a new message (no ref) to reach {recipient}",
                },
                status=400,
            )

        # Replay protection: drop exact duplicate message ids (AC-1.2). The
        # seen-record is written AFTER the enqueue succeeds (B3): a busy
        # (QueueFull) message must not be marked seen, or the sender's retry
        # would dedup to 200 and a terminal message would never deliver.
        if msg_id in self._seen_message_ids:
            logger.info("[mesh] Duplicate message_id %s dropped", msg_id)
            record_metric("receive", "duplicate")
            return web.json_response({"status": "duplicate"}, status=200)

        # FR-2 AC-2.2: recipient gateway records the terminal anchor on receive.
        # Registry write is best-effort bookkeeping (F9): a failure here must
        # never 500 an inbound webhook — log and continue delivering normally.
        if reply == "end":
            try:
                _threads.record(msg_id, closed_by=sender)
            except (OSError, ValueError) as exc:
                logger.warning(
                    "[mesh] failed to record terminal anchor %s (closed_by=%s): %s",
                    msg_id, sender, exc,
                )

        event, err = self._build_event(
            payload, sender, recipient, msg_id, action, reply, ref, body_text,
            session=parsed.get("session"),
            from_session=parsed.get("from_session"),
        )
        if err:
            self._send_receive_dsn(request, text, sender, msg_id, "internal-error")
            return err

        logger.info(
            "[mesh] received from=%s to=%s action=%s reply=%s id=%s",
            sender,
            recipient,
            action,
            reply,
            msg_id,
        )

        # Closing is a state, not a dead task: aiohttp keeps serving requests until the runner
        # is cleaned up, so a message accepted after the inbox sentinel exists only in memory
        # and dies with the process. Refuse instead of storing or enqueueing — a 503 puts the
        # message back on the sender's retry path where a retry can actually redeliver it.
        if self._closing:
            logger.warning(
                "[mesh] rejecting %s from %s — adapter is shutting down", msg_id, sender
            )
            return web.json_response(
                {"status": "shutting down", "delivery_id": msg_id},
                status=503,
            )

        # Coalescing happens BEFORE the inbox: informational traffic is stored, not turned.
        if self._coalesce is not None and not _urgent(action, reply):
            try:
                held = self._coalesce.add(
                    sender,
                    {
                        "id": msg_id,
                        "action": action,
                        "reply": reply,
                        "body": body_text,
                        "session": parsed.get("session"),
                        "from_session": parsed.get("from_session"),
                        "received_at": time.time(),
                    },
                )
                self._seen_message_ids[msg_id] = time.time()
                self._expire_seen_messages()
                record_metric("receive", "coalesced")
                logger.info(
                    "[mesh] coalesced from=%s id=%s pending=%d (one turn once the oldest item is %.0fs old — the window bounds the wait, which is what prevents starvation)",
                    sender, msg_id, held, self._coalesce.window_seconds,
                )
                return web.json_response(
                    {"status": "accepted", "delivery_id": msg_id, "coalesced": True, "pending": held},
                    status=202,
                )
            except OSError as exc:
                # Never lose a message to a full disk: fall through and deliver it normally.
                logger.warning("[mesh] coalesce store failed (%s); delivering %s directly", exc, msg_id)

        # An urgent envelope flushes its peer's digest first, so the older material lands first.
        # The flush is best-effort bookkeeping: a fault in the pending file must never reject the
        # urgent message that triggered it — a persistent fault would otherwise 500 EVERY urgent
        # message from that peer.
        if self._coalesce is not None and _urgent(action, reply):
            try:
                self._flush_coalesced(sender)
            except Exception as exc:
                logger.warning(
                    "[mesh] coalesce flush failed for %s (%s); delivering %s normally",
                    sender, exc, msg_id,
                )

        try:
            self._mesh_inbox.put_nowait(event)
        except asyncio.QueueFull:
            logger.warning("[mesh] Inbox full; rejecting message %s", msg_id)
            self._send_receive_dsn(request, text, sender, msg_id, "busy")
            return web.json_response(
                {"status": "busy", "delivery_id": msg_id},
                status=503,
            )

        # B3: mark seen only after the message was actually enqueued (success
        # path above). The check->enqueue->record sequence is synchronous, so
        # no interleaving risk.
        self._seen_message_ids[msg_id] = time.time()
        self._expire_seen_messages()
        record_metric("receive", "total")
        return web.json_response(
            {"status": "accepted", "delivery_id": msg_id},
            status=202,
        )

    def _validate_timestamp(
        self, request: "web.Request"
    ) -> tuple[Optional[float], Optional["web.Response"]]:
        """Validate X-Mesh-Timestamp and reject messages outside the replay window."""
        timestamp_str = request.headers.get("X-Mesh-Timestamp", "")
        try:
            msg_ts = float(timestamp_str)
        except (TypeError, ValueError):
            logger.warning("[mesh] Missing or invalid X-Mesh-Timestamp header")
            return None, web.json_response({"status": "unauthorized"}, status=401)
        if not math.isfinite(msg_ts):
            logger.warning("[mesh] X-Mesh-Timestamp is NaN or infinite")
            return None, web.json_response({"status": "unauthorized"}, status=401)
        now = time.time()
        if abs(now - msg_ts) > self._replay_window_ttl:
            logger.warning("[mesh] X-Mesh-Timestamp outside replay window")
            return None, web.json_response({"status": "unauthorized"}, status=401)
        return msg_ts, None

    def _expire_seen_messages(self) -> None:
        """Evict message ids older than the TTL and enforce the cap."""
        now = time.time()
        ttl = self._replay_window_ttl
        cap = self._replay_window_size
        expired = [mid for mid, ts in self._seen_message_ids.items() if now - ts > ttl]
        for mid in expired:
            del self._seen_message_ids[mid]
        while len(self._seen_message_ids) > cap:
            self._seen_message_ids.pop(next(iter(self._seen_message_ids)))

    def _check_rate_limit(self, sender: str) -> Optional["web.Response"]:
        """Return a 429 response if the sender exceeded the per-minute limit."""
        if self._rate_limit_per_minute <= 0:
            return None
        if not sender:
            return None
        now = time.time()
        bucket = self._sender_rate_buckets.get(sender)
        if bucket is None or now - bucket[1] > 60:
            self._sender_rate_buckets[sender] = (1, now)
            return None
        count, window_start = bucket
        count += 1
        self._sender_rate_buckets[sender] = (count, window_start)
        if count > self._rate_limit_per_minute:
            logger.warning("[mesh] rate limit exceeded for sender '%s'", sender)
            return web.json_response({"status": "rate limited"}, status=429)
        return None

    def _is_dsn_request(self, request: "web.Request", text: str) -> bool:
        """Return True if the request is itself a DSN; DSNs don't cause DSNs.

        The X-Mesh-DSN header is the CANONICAL signal (B2): we own both ends of
        the transport and always set it on DSNs. The former body-substring
        fallback ([mesh-dsn]) was dropped — it was client-controlled and let a
        reply that merely MENTIONS the marker skip the THREAD_CLOSED guard.
        Known limitation: a DSN relayed through a peer that strips custom
        headers is no longer recognized as a DSN (openclaw-mesh keeps headers).
        """
        return request.headers.get(MESH_DSN_HEADER) == MESH_DSN_VALUE

    def _send_receive_dsn(
        self,
        request: "web.Request",
        text: str,
        sender: str,
        msg_id: str,
        reason: str,
    ) -> None:
        """Best-effort DSN back to the sender after a receive-side failure."""
        if not _dsn_enabled():
            return
        if self._is_dsn_request(request, text):
            return
        if not sender or not msg_id:
            return
        _send_delivery_error(
            self._agent_name,
            sender,
            msg_id,
            reason,
            sender,
            self._agent_name,
        )

    async def _verify_ed25519(
        self, request: "web.Request", body: bytes, from_field: Any
    ) -> tuple[Optional[str], Optional["web.Response"]]:
        """Verify the sender's Ed25519 signature using the local cache."""
        if not from_field or not isinstance(from_field, str):
            logger.warning("[mesh] Missing sender 'from' field")
            return None, web.json_response({"status": "unauthorized"}, status=401)

        try:
            from_field = _validate_agent_name(from_field)
        except ValueError as exc:
            logger.warning("[mesh] Invalid sender name: %s", exc)
            return None, web.json_response({"status": "unauthorized"}, status=401)

        from . import auth

        sender_info = get_raw_agent_identity(from_field)
        if not sender_info:
            logger.warning("[mesh] Unknown sender '%s'", from_field)
            return None, web.json_response({"status": "unauthorized"}, status=401)

        public_key = _transport_auth_value(
            _transport(sender_info, "hermes_webhook"), "public_key"
        )
        if not public_key:
            logger.warning("[mesh] Sender '%s' has no public_key in cache", from_field)
            return None, web.json_response({"status": "unauthorized"}, status=401)

        signature_b64 = request.headers.get("X-Mesh-Signature", "")
        timestamp = request.headers.get("X-Mesh-Timestamp", "")
        signed_body = f"{timestamp}\n".encode() + body if timestamp else body

        def _verify(data: bytes) -> bool:
            return auth.verify_ed25519(public_key, data, signature_b64)

        try:
            ok = await asyncio.to_thread(_verify, signed_body)
        except Exception as exc:
            logger.warning("[mesh] Ed25519 verification error: %s", exc)
            return None, web.json_response({"status": "unauthorized"}, status=401)

        if ok:
            return from_field, None

        # Fallback: verify without timestamp for compatibility with senders that don't include it.
        try:
            ok = await asyncio.to_thread(_verify, body)
        except Exception as exc:
            logger.warning("[mesh] Ed25519 verification error: %s", exc)
            return None, web.json_response({"status": "unauthorized"}, status=401)

        if ok:
            return from_field, None

        logger.warning("[mesh] Ed25519 verification failed for sender '%s'", from_field)
        return None, web.json_response({"status": "unauthorized"}, status=401)

    def _parse_envelope(self, text: str) -> tuple[Optional[dict], Optional["web.Response"]]:
        """Parse and validate the bracketed [mesh] envelope header."""
        m = self._envelope_re.match(text)
        if not m:
            return None, web.json_response({"status": "bad request"}, status=400)

        _version, sender, recipient, msg_id, session, from_session, action, reply, ref = m.groups()

        try:
            sender = _validate_agent_name(sender)
        except ValueError as exc:
            logger.warning("[mesh] Invalid envelope sender: %s", exc)
            return None, web.json_response({"status": "bad request"}, status=400)
        try:
            recipient = _validate_agent_name(recipient)
        except ValueError as exc:
            logger.warning("[mesh] Invalid envelope recipient: %s", exc)
            return None, web.json_response({"status": "bad request"}, status=400)
        # Session tokens (0.1.8 session-selector): validate against the same
        # envelope-token alphabet; absent = None (default session routing).
        try:
            if session:
                session = validate_envelope_token(session)
            if from_session:
                from_session = validate_envelope_token(from_session)
        except ValueError as exc:
            logger.warning("[mesh] Invalid envelope session token: %s", exc)
            return None, web.json_response({"status": "bad request"}, status=400)
        # Tolerant receive (mesh-economy): missing action/reply default to
        # the conservative values (info = no work, no = no reply expected).
        if action is None:
            action = "info"
        if reply is None:
            reply = "no"
        if action not in {"do", "info"}:
            logger.warning("[mesh] Invalid envelope action: %s", action)
            return None, web.json_response({"status": "bad request"}, status=400)
        if reply not in {"yes", "no", "end"}:
            logger.warning("[mesh] Invalid envelope reply: %s", reply)
            return None, web.json_response({"status": "bad request"}, status=400)

        try:
            msg_id = validate_envelope_token(msg_id)
        except ValueError as exc:
            logger.warning("[mesh] Invalid envelope message id: %s", exc)
            return None, web.json_response({"status": "bad request"}, status=400)

        if ref:
            try:
                ref = validate_envelope_token(ref)
            except ValueError as exc:
                logger.warning("[mesh] Invalid envelope ref: %s", exc)
                return None, web.json_response({"status": "bad request"}, status=400)
        else:
            ref = None

        body_text = text[m.end():].lstrip()
        return {
            "sender": sender,
            "recipient": recipient,
            "msg_id": msg_id,
            "action": action,
            "reply": reply,
            "ref": ref,
            "session": session,
            "from_session": from_session,
            "body_text": body_text,
        }, None

    @staticmethod
    def _format_display_text(
        sender: str,
        body_text: str,
        action: str,
        reply: str,
        msg_ids: list,
        ref: Optional[str] = None,
    ) -> str:
        """Render the inbound header the wife actually sees.

        The thread id is surfaced here on purpose: a wife can only name the thread she is
        answering if she was shown its id. With merged deliveries this carries N ids, one per
        message, and the wife names which thread she answers — the transport never guesses.
        """
        cta = ""
        if action and reply:
            if reply == "end":
                cta = " (thread closed by sender — no reply owed; new message = new thread)"
            else:
                cta = f" [Reply via mesh to {sender} — action: {action}, reply: {reply}]"
                # The id is copy-ready NEXT TO the CTA, never inside it: three upstream tests
                # guard the bracket byte-for-byte and they are right to — anything matching
                # the CTA exactly must keep working.
                if len(msg_ids) == 1 and msg_ids[0]:
                    cta += f" · thread={msg_ids[0]}"
        thread_tags = "".join(f" [thread:{i}]" for i in msg_ids if i)
        reply_to_tag = f" [re:{ref}]" if ref else ""
        return f"⬡ [Mesh from:{sender}]{thread_tags}{reply_to_tag} {body_text}{cta}"

    def _build_event(
        self,
        payload: dict,
        sender: str,
        recipient: str,
        msg_id: str,
        action: str,
        reply: str,
        ref: Optional[str],
        body_text: str,
        session: Optional[str] = None,
        from_session: Optional[str] = None,
    ) -> tuple[Optional["MessageEvent"], Optional["web.Response"]]:
        """Build a MessageEvent with the correct platform source and metadata."""
        display_text = self._format_display_text(
            sender, body_text, action, reply, [msg_id] if msg_id else [], ref
        )

        # Session-selector routing (0.1.8): a [session:<name>] token overrides
        # the target_session when the name maps in the local session_map.
        # Absent session / unmapped name -> target_session (the default,
        # backward-compatible).
        effective_target: Optional[str] = self._target_session
        if session:
            mapped = self._session_map.get(session)
            if mapped:
                effective_target = mapped
                logger.info(
                    "[mesh] session_map: [session:%s] -> %s (from %s)",
                    session, mapped, sender,
                )
            else:
                logger.info(
                    "[mesh] session_map: [session:%s] not mapped — falling back to target_session",
                    session,
                )

        if effective_target:
            parts = effective_target.split(":", 2)
            target_platform_str = parts[0]
            if len(parts) == 3:
                target_chat_type = parts[1]
                target_chat_id = parts[2]
            elif len(parts) == 2:
                target_chat_type = "dm"
                target_chat_id = parts[1]
            else:
                target_chat_type = "dm"
                target_chat_id = parts[0]

            if target_chat_type == "dm":
                user_id = target_chat_id
                user_id_alt = f"mesh:{sender}"
            else:
                user_id = f"mesh:{sender}"
                user_id_alt = None

            source_kwargs: Dict[str, Any] = dict(
                chat_id=target_chat_id,
                chat_name=f"mesh/{sender}",
                chat_type=target_chat_type,
                user_id=user_id,
                user_id_alt=user_id_alt,
                user_name=sender,
            )
            # Old core, or new core carrying the routed-platform binding: stamp the routed
            # platform so the turn joins that platform's session. New core without the carry:
            # provenance and authorization resolve by the adapter's own platform, so a stamp
            # here would be admitted and then denied — the turn must stay mesh-keyed, with the
            # target chat id riding on chat_id/chat_type.
            if not _CORE_BINDS_PLATFORM or _ROUTED_BINDING:
                source_kwargs["_platform"] = Platform(target_platform_str)
            source = self.build_source(**source_kwargs)
        else:
            source = self.build_source(
                chat_id=f"mesh:{sender}:{msg_id}",
                chat_name=f"mesh/{sender}",
                chat_type="mesh",
                user_id=f"mesh:{sender}",
                user_name=sender,
            )

        event = MessageEvent(
            text=display_text,
            message_type=MessageType.TEXT,
            source=source,
            raw_message=payload,
            message_id=msg_id,
        )
        # Metadata: the old core ignores it, but from 2026-10 upstream's native admission REFUSES any
        # non-empty metadata on a non-WhatsApp platform (invalid_params / metadata — see
        # gateway/session_envelope._native_metadata). Nothing reads these keys downstream, but they
        # are part of this plugin's own tested contract, so they are emitted only where the core
        # tolerates them rather than deleted outright.
        if not _CORE_BINDS_PLATFORM:
            event.metadata["mesh"] = {
                "sender": sender,
                "recipient": recipient,
                "action": action,
                "reply": reply,
                "ref": ref,
                "message_id": msg_id,
                "session": session,
                "from_session": from_session,
            }
        return event, None


    async def _mesh_processor_loop(self) -> None:
        """Serialize mesh deliveries so each message gets its own gateway turn.

        Without this, rapid consecutive mesh posts are queued as follow-ups
        inside a single ``GatewayRunner._handle_message`` invocation. The
        conversation loop then reuses the same ``GatewayStreamConsumer`` across
        multiple assistant replies, which causes the gateway to suppress the
        final Telegram send for every reply after the first ("final delivery
        already confirmed").

        Each mesh message is wrapped in its own ``asyncio.Task`` so session
        ownership/cancellation points at the per-message task, not at the
        long-lived processor loop. Cancelling the per-message task (e.g.
        ``busy_input_mode=interrupt`` or ``/stop``) therefore cannot kill the
        processor and drop the rest of the inbox queue.
        """
        while True:
            event = await self._mesh_inbox.get()
            if event is None:
                self._mesh_inbox.task_done()
                break
            _task = asyncio.create_task(self._process_mesh_event(event))
            self._background_tasks.add(_task)
            _task.add_done_callback(self._background_tasks.discard)
            try:
                await _task
            except asyncio.CancelledError:
                # Distinguish "this per-message task was cancelled" from
                # "the processor loop itself is being torn down". Either way the
                # event's turn is aborted — and a digest's items were already
                # taken off disk, so it goes back or it is lost mail.
                self._restore_coalesced_event(event)
                if not _task.cancelled():
                    break
            except Exception:
                logger.exception("[mesh] Failed to process queued message")
            finally:
                self._mesh_inbox.task_done()
            # Cancelling THIS task does not always surface at the await above:
            # _process_mesh_event absorbs its own cancellation, so the await can
            # return cleanly while the loop is being torn down. The only reliable
            # teardown signal is the loop task's own cancel count — without this
            # check the absorbed cancel leaves disconnect() waiting on a live
            # task, and the in-flight digest is consumed but never delivered.
            task = asyncio.current_task()
            if task is not None and getattr(task, "cancelling", lambda: 0)():
                self._restore_coalesced_event(event)
                break

    def _restore_coalesced_event(self, event) -> None:
        """Put a dequeued-but-undelivered digest's items back on disk. Never raises.

        disconnect() only rescues digests still queued in the inbox — an event
        already consumed by the processor has no second chance unless the loop
        itself puts it back. The tag is consumed on use, so the same event can
        never be restored twice.
        """
        if self._coalesce is None:
            return
        batch = getattr(event, "_coalesced_batch", None)
        if batch is None:
            return
        event._coalesced_batch = None
        peer, taken = batch
        try:
            self._coalesce.restore(peer, taken)
            # The put-back rows now lead the pending file: any "first n already
            # delivered" marker would let a later flush take() them without a digest.
            self._archive_degraded.pop(peer, None)
        except OSError as exc:
            logger.warning(
                "[mesh] coalesce: could not restore stranded digest for %s (%s)",
                peer, exc,
            )

    def _flush_coalesced(self, peer: str) -> None:
        """Build one digest turn from a peer's pending items and enqueue it.

        Must stay SYNCHRONOUS. The archive append, rotation and prune form ONE
        uninterrupted block against the event loop; that is what stops two
        flushes for one peer from archiving the same rows with a rotation
        between them. The whole flush — archive copy, digest build, event
        compose, enqueue, take — is that same block, which is what prevents the
        30s loop and the urgent path in _handle_mesh from interleaving a
        pending-file append with an archive rotation or a take(). If this ever
        becomes async, the lock must be per-peer and must wrap
        append+rotate+prune together, never the append alone.
        """
        # Deliver once; retry the COPY, never the MAIL — and only up to
        # ARCHIVE_RETRY_MAX times. A peer recorded below already sent its digest
        # with full_text=unavailable: it owes the archive only the rows that
        # digest covered. getattr like _closing below: probes may use a stub self.
        degraded = getattr(self, "_archive_degraded", {}).get(peer)
        abandoned = False
        limit = None
        if degraded is not None:
            n = degraded["n"]
            degraded["attempts"] += 1
            if degraded["attempts"] <= ARCHIVE_RETRY_MAX:
                try:
                    self._coalesce.archive_batch(peer, limit=n)
                except Exception:
                    return                 # still broken: deliver NOTHING this tick
                self._coalesce.take(peer, n)
                del self._archive_degraded[peer]
                return                     # the mail was delivered on the earlier tick
            # The bound is spent. An UNBOUNDED retry is the silent loss this map
            # exists to prevent — no digest ever again, while the pending file
            # grows on the disk that is already failing. Abandon loudly instead:
            # fall through to the normal compose/enqueue path for exactly the
            # same rows, with the marker pinned to full_text=lost.
            # The abandonment digest is a status update on rows already
            # delivered, not a re-delivery. Suppressing it as a duplicate would
            # leave the reader holding ``unavailable`` forever on text that is
            # now gone. Delivering the same ``n`` and leaving later arrivals for
            # the next normal flush is what makes every row's marker true.
            abandoned = True
            limit = n
        if self._coalesce is None:
            return
        # One guard covers both producers — the 30s flush loop and the urgent path in
        # _handle_mesh: disconnect() can cancel the flusher task but not aiohttp's in-flight
        # requests, and a digest minted during shutdown strands behind the inbox sentinel.
        # getattr rather than self._closing: probes exercise this method on a stub self.
        if getattr(self, "_closing", False):
            return
        # Archive FIRST: copy the rows the digest will truncate, so the marker composed
        # below can tell the truth about whether the full text is reachable. A copy
        # deletes nothing, so the enqueue-before-delete invariant is untouched — the
        # move is of the COPY earlier, not of the delete. An abandoned flush skips
        # this entirely: the retry bound is spent, the copy is no longer owed.
        archive_ok = True
        locator = None
        if not abandoned:
            try:
                locator = self._coalesce.archive_batch(peer)
            except Exception as exc:
                # Durability degradation must never become a delivery outage: the digest
                # still goes out, its truncated items marked full_text=unavailable, and
                # take() is skipped so the pending rows — the only complete copy left —
                # stay on disk for the retry that can archive them.
                archive_ok = False
                record_metric("archive", "write-failed")
                logger.warning(
                    "[mesh] coalesce: archive copy for %s failed (%s); "
                    "digest will mark truncated items full_text=unavailable",
                    peer,
                    exc,
                )
        body, taken = self._coalesce.build_digest(
            peer, archived=archive_ok, limit=limit, abandoned=abandoned, locator=locator
        )
        if not body or not taken:
            if abandoned:
                # The owed rows are already gone from disk; the debt is moot.
                self._archive_degraded.pop(peer, None)
            return
        # The id carries the peer AND a nanosecond stamp: per-peer alone still collides when the same
        # peer is flushed twice inside one second (a 25-item cap plus two urgents), and anything
        # keying on event id would drop all but one -- after take() has run, so the loss is silent.
        safe_peer = "".join(c if c.isalnum() or c in "-_." else "_" for c in peer)
        event, err = self._build_event(
            {}, peer, self._agent_name, f"digest-{time.time_ns()}-{safe_peer}", "info", "no", None, body,
        )
        if err or event is None:
            logger.warning("[mesh] coalesce: could not build digest event for %s", peer)
            return
        # disconnect() must be able to find this batch again: the event carries its peer and
        # items so a digest still queued at shutdown goes back on disk instead of dying in
        # memory. take() has not run yet here — the tag is inert bookkeeping until it has.
        event._coalesced_batch = (peer, taken)
        # ENQUEUE FIRST, then take. If the inbox is full this digest must stay on disk; taking
        # before enqueueing deletes the only copy of messages whose digest was then dropped, which
        # is the one failure this feature must never have. A failed take() after a successful
        # enqueue can duplicate a digest on the next flush -- at-least-once beats at-most-once
        # for a message bus, and duplicates are visible while losses are silent.
        try:
            self._mesh_inbox.put_nowait(event)
        except asyncio.QueueFull:
            logger.warning("[mesh] coalesce: inbox full, digest for %s stays on disk", peer)
            return
        # A failed archive copy leaves the pending rows on disk deliberately: the enqueued
        # digest says the full text is unavailable, and the next flush retries the copy —
        # taking now would delete the only complete copy behind a dead locator.
        if abandoned:
            # The loud loss notice is queued: take exactly the rows this digest
            # covered, close the debt, and count the abandonment.
            self._coalesce.take(peer, len(taken))
            self._archive_degraded.pop(peer, None)
            record_metric("archive", "abandoned")
        elif archive_ok:
            self._coalesce.take(peer, len(taken))
        else:
            # The mail is already on its way; the peer owes only the copy now.
            # Remember how many rows that digest covered so the next flush retries
            # archive_batch+take for exactly that slice instead of minting a second
            # digest every tick — and so a full inbox above never marks undelivered
            # rows as copy-only (this line is unreachable unless put_nowait succeeded).
            # attempts counts the retries; ARCHIVE_RETRY_MAX bounds them.
            self._archive_degraded[peer] = {"n": len(taken), "attempts": 0}
        record_metric("receive", "digest")
        logger.info("[mesh] digest from=%s items=%d -> one turn", peer, len(taken))

    async def _coalesce_flush_loop(self) -> None:
        """Flush peers whose oldest pending item has waited past the window."""
        while True:
            try:
                await asyncio.sleep(30)
                if self._coalesce is None:
                    continue
                for peer in self._coalesce.due():
                    # Per-peer guard: one peer's write fault (read-only file, disk full) must not
                    # stop every peer after it in the scan, every cycle, forever.
                    try:
                        self._flush_coalesced(peer)
                    except Exception:
                        logger.exception("[mesh] coalesce: flush failed for %s", peer)
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("[mesh] coalesce flush loop error")

    async def _outbox_reaper_loop(self) -> None:
        """Periodically retry messages from the on-disk outbox."""
        while True:
            try:
                await asyncio.sleep(self._outbox_interval)
                if _outbox.outbox_enabled():
                    await asyncio.to_thread(
                        _outbox.retry_outbox,
                        extra=self.config.extra,
                    )
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("[mesh] Outbox reaper failed")

    async def _process_mesh_event(self, event: MessageEvent) -> None:
        """Dispatch one mesh message as a fresh gateway turn."""
        coerce_plaintext_gateway_command(event)
        await asyncio.to_thread(self._apply_topic_recovery, event)

        session_key = build_session_key(
            event.source,
            group_sessions_per_user=self.config.extra.get("group_sessions_per_user", True),
            thread_sessions_per_user=self.config.extra.get("thread_sessions_per_user", False),
        )

        # Use the base adapter's session-lifecycle helper. It installs the
        # guard and spawns ``_process_message_background`` as a tracked
        # background task; ``cancel_session_processing`` cancels the child
        # task (not the mesh processor loop) and cleans the guard.
        if not self._start_session_processing(event, session_key):
            logger.warning("[mesh] Failed to start session processing for %s", session_key)
            return

        task = self._session_tasks.get(session_key)
        if task is None:
            return
        try:
            await task
        except asyncio.CancelledError:
            # Expected when a session command or ``busy_input_mode=interrupt``
            # cancels the in-flight turn.
            pass

    async def get_chat_info(self, chat_id: str) -> Dict[str, Any]:
        """Return minimal chat info for mesh sessions."""
        return {
            "name": f"mesh/{chat_id}",
            "type": "dm",
        }

    async def send(
        self,
        chat_id: str,
        content: str,
        reply_to: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> SendResult:
        """Mesh is intentionally one-way inbound.

        The mesh adapter only receives Ed25519-signed messages from peers and
        routes them into the local agent's session. Replies are not sent back
        through the mesh automatically; the local agent must explicitly call
        ``mesh_send`` to respond. We log the response locally and report
        success so the gateway does not treat the no-op as a delivery failure.
        """
        logger.info("[mesh] Response for %s: %s", chat_id, content[:200])
        return SendResult(success=True)

    async def on_processing_complete(self, event: MessageEvent, outcome: Any) -> None:
        """Close isolated mesh sessions; leave real platform sessions open."""
        source_chat_type = getattr(event.source, "chat_type", None)
        if source_chat_type == "dm":
            logger.debug("[mesh] Skipping session close for guest delivery")
            return

        runner = self.gateway_runner
        if runner is None:
            return
        session_db = getattr(runner, "_session_db", None)
        store = getattr(runner, "session_store", None)
        if session_db is None or store is None:
            return

        try:
            key_fn = getattr(runner, "_session_key_for_source", None)
            if key_fn is None:
                return
            session_key = key_fn(event.source)
            session_id = store.get(session_key)
            if session_id is None:
                return
            await session_db.end_session(session_id, reason="mesh_complete")
        except Exception as exc:
            logger.warning("[mesh] Failed to end session: %s", exc)

"""Session relay — the core mesh primitive.

handle_mesh_send routes a message into another fleet agent's
live gateway session with full sender context preserved.

Two-part delivery:
  1. Ed25519-signed webhook POST to target agent's gateway relay
  2. Echo float to sender's Telegram DM for visibility

Auto-pads [mesh][from:<self>][to:<agent>][id:<uuid>][action:<action>][reply:<reply>]
header. Caller passes raw message; tool handles all mesh metadata.
"""
from __future__ import annotations

import difflib
import http.client
import io
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import time
import urllib.error
import uuid
from dataclasses import replace
from typing import Optional
from urllib.parse import urlparse

from mesh_core.delivery import _exception_to_reason
from mesh_core.dsn import (
    _check_dsn_rate_limit,
    _dsn_enabled,
    _dsn_rate_limit,
    make_dsn_envelope,
)

from . import float as _float
from .common import (
    MESH_DSN_HEADER,
    MESH_DSN_VALUE,
    get_metrics_summary,
    mesh_extra,
    record_metric,
    validate_envelope_token,
)
from .identity import get_raw_agent_identity, list_agents, write_agent_identity
from . import outbox
from . import threads
from .network import is_local_target_host

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# SSRF protection (focused subset of old security.py)
# ---------------------------------------------------------------------------

_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK = ipaddress.ip_network("198.18.0.0/15")


def _register_allow_loopback() -> bool:
    """Return True when mesh_register should accept loopback/private URLs.

    By default mesh_register rejects loopback and private-network targets to
    prevent SSRF-registration of malicious locally-routed URLs. Set
    MESH_REGISTER_ALLOW_LOOPBACK=1 to allow local testing and single-machine
    deployments.
    """
    env = os.getenv("MESH_REGISTER_ALLOW_LOOPBACK", "")
    return env.lower() in ("1", "true", "yes")


def _webhook_allow_loopback() -> bool:
    """Return True when mesh_send should deliver to loopback/private URLs.

    By default delivery still rejects private/loopback targets unless the
    stored URL itself is local. Set MESH_WEBHOOK_ALLOW_LOOPBACK=1 (or
    A2A_WEBHOOK_ALLOW_LOOPBACK=1) to override for single-machine deployments.
    """
    env = (
        os.getenv("MESH_WEBHOOK_ALLOW_LOOPBACK")
        or os.getenv("A2A_WEBHOOK_ALLOW_LOOPBACK")
        or ""
    )
    return env.lower() in ("1", "true", "yes")


def _sign_timestamp_enabled() -> bool:
    """Return True when mesh_send should include X-Mesh-Timestamp in the signed payload.

    Default ON (2026-08-29, Phase 5 interop): the timestamp is the replay-defense
    the contract demands — diploid-mesh's ingress ALWAYS verifies over
    timestamp\\n<body>. Default-off was the legacy that created the hermes↔diploid
    400 gap. Env MESH_SIGN_TIMESTAMP=0/false/no explicitly disables (raw
    back-compat path).
    """
    env = os.getenv("MESH_SIGN_TIMESTAMP", "")
    if env:
        return env.lower() in ("1", "true", "yes")
    return True


def _is_ip_blocked(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_loopback: bool) -> bool:
    """Return True when `ip_obj` must be rejected for the given policy.

    CGNAT and benchmark ranges, reserved, multicast, and unspecified addresses
    are always rejected — even in loopback-allowed mode — because Python's
    `is_private` short-circuits on them otherwise.
    """
    if ip_obj in _CGNAT or ip_obj in _BENCHMARK:
        return True
    if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        return True
    if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local:
        return not allow_loopback
    return False


def _resolve_host(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Resolve a hostname and validate all returned addresses.

    ``type``/``proto`` are not optional hygiene. Without them ``getaddrinfo``
    returns one entry per socket *kind*, so every address appears twice -- once
    for SOCK_STREAM and once for SOCK_DGRAM -- and for ``localhost`` that is four
    entries for two addresses::

        getaddrinfo('127.0.0.1')  -> ['127.0.0.1', '127.0.0.1']
        getaddrinfo('localhost')  -> ['127.0.0.1', '127.0.0.1', '::1', '::1']
        getaddrinfo('127.0.0.1', type=SOCK_STREAM, proto=IPPROTO_TCP) -> ['127.0.0.1']

    ``_pinned_request`` gives **each** returned address the full timeout, so a
    duplicate here silently doubles the delivery budget's wall clock and asks a
    timed-out peer twice per attempt. We only ever open TCP stream connections,
    so both are declared and the list is de-duplicated defensively below: the
    budget's arithmetic is only true if this function returns distinct addresses.
    """
    if not host:
        raise ValueError("Empty host")
    try:
        addrinfo = socket.getaddrinfo(
            host, None, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
        )
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve host {host}: {exc}") from exc
    if not addrinfo:
        raise ValueError(f"No addresses for host {host}")

    ip_objs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for _, _, _, _, sockaddr in addrinfo:
        try:
            ip_obj = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            continue
        if ip_obj not in ip_objs:  # order-preserving: first answer wins
            ip_objs.append(ip_obj)
    if not ip_objs:
        raise ValueError(f"No valid IP addresses for host {host}")

    return ip_objs


def _is_local_url(url: str) -> bool:
    """Return True when the URL's host is a known local/loopback/private endpoint."""
    parsed = urlparse(url)
    return is_local_target_host(parsed.hostname or "")


def _resolve_target_url(url: str, allow_loopback: bool = False) -> tuple[str, list[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    """Resolve a target URL once for SSRF protection.

    Returns the cleaned URL and the list of IP addresses that are allowed by
    the given policy.  This separates resolution from connection so the same
    getaddrinfo result can be reused across attempts, closing the DNS-rebinding
    / TOCTOU window.

    Blocks loopback/non-routable addresses by default.
    When allow_loopback=True, permits loopback and local addresses and drops
    non-local reserved/multicast/CGNAT/benchmark addresses from the list.
    """
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"URL must use http/https: {url}")

    parsed = urlparse(url)
    host = parsed.hostname or ""
    ip_objs = _resolve_host(host)
    allowed: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for ip_obj in ip_objs:
        if _is_ip_blocked(ip_obj, allow_loopback=allow_loopback):
            if allow_loopback:
                # In loopback-allowed mode a blocked address is reserved/
                # multicast/CGNAT/benchmark; skip it and try other addresses.
                continue
            if ip_obj.is_loopback:
                scope = "Loopback"
            else:
                scope = "Private/reserved"
            raise ValueError(f"{scope} address blocked: {ip_obj}")
        allowed.append(ip_obj)
    if not allowed:
        raise ValueError(f"No valid IP addresses for host {host}")
    return url, allowed


def _validate_target_url(url: str, allow_loopback: bool = False) -> str:
    """Validate a target URL for SSRF protection."""
    url, _ = _resolve_target_url(url, allow_loopback=allow_loopback)
    return url


def _pinned_request(
    url: str,
    body: bytes,
    headers: dict,
    timeout: float,
    allow_loopback: bool,
    resolved_ip_objs: Optional[list[ipaddress.IPv4Address | ipaddress.IPv6Address]] = None,
) -> bytes:
    """Make a single POST to a resolved IP while preserving SNI/Host.

    This closes the DNS-rebinding/TOCTOU window: the hostname is resolved once,
    all returned IPs are validated, and the connection is opened to one of the
    validated IPs while the TLS certificate is still checked against the original
    hostname. The caller is responsible for deciding whether loopback/private
    targets are expected.

    If the first resolved IP is unreachable, the remaining IPs are tried in
    getaddrinfo order (commonly IPv6 first, then IPv4 fallback).
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"URL must use http/https: {url}")
    host = parsed.hostname or ""
    if not host:
        raise ValueError("Empty host")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    if resolved_ip_objs is None:
        resolved_ip_objs = _resolve_target_url(url, allow_loopback=allow_loopback)[1]
    if not resolved_ip_objs:
        raise ValueError(f"No valid IP addresses for host {host}")

    host_header = host if parsed.port is None else f"{host}:{port}"
    req_headers = dict(headers)
    req_headers.setdefault("Host", host_header)

    last_exc: Optional[Exception] = None
    for ip_obj in resolved_ip_objs:
        if _is_ip_blocked(ip_obj, allow_loopback=allow_loopback):
            if allow_loopback:
                continue
            scope = "Loopback" if ip_obj.is_loopback else "Private/reserved"
            raise ValueError(f"{scope} address blocked: {ip_obj}")

        resolved_ip = str(ip_obj)
        if parsed.scheme == "https":
            if allow_loopback:
                # Local/self-signed testing: disable verification to avoid hostname
                # mismatch errors for 127.0.0.1 / localhost certificates.
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            else:
                context = ssl.create_default_context()
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                resolved_ip, port, timeout=timeout, context=context, server_hostname=host
            )
        else:
            conn = http.client.HTTPConnection(resolved_ip, port, timeout=timeout)

        try:
            conn.request("POST", path, body=body, headers=req_headers)
            resp = conn.getresponse()
            data = resp.read()
            if resp.status >= 400:
                # The body is the proof, and reading it above already drained the
                # response stream: an HTTPError built on ``resp`` hands every
                # downstream reader a body at EOF. That is precisely how a peer's
                # {"status":"duplicate"} -- "I already have it", the strongest
                # available proof of arrival -- became ``unreachable``: the token
                # was read and discarded before anyone could score it.
                if _declares_arrival(data):
                    return data
                raise urllib.error.HTTPError(
                    url, resp.status, resp.reason, resp.headers, io.BytesIO(data)
                )
            return data
        except (OSError, socket.timeout, http.client.HTTPException) as exc:
            last_exc = exc
            continue
        finally:
            conn.close()

    if last_exc is not None:
        raise last_exc
    raise ValueError(f"Could not connect to any resolved IP for {host}")


# ---------------------------------------------------------------------------
# Agent name validation
# ---------------------------------------------------------------------------

_AGENT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]*$", re.IGNORECASE)


def _validate_agent_name(name: str) -> str:
    """Validate agent name against allowlist pattern.

    Returns the lowercased, stripped name.
    Raises ValueError if the name contains path traversal or injection characters.
    """
    name = (name or "").strip()
    if not name:
        raise ValueError("Agent name must not be empty")
    if ".." in name:
        raise ValueError(f"Agent name contains '..': {name!r}")
    if not _AGENT_NAME_RE.match(name):
        raise ValueError(
            f"Invalid agent name: {name!r}. "
            f"Allowed: a-z, 0-9, underscore, dot, hyphen, starting with alphanumeric."
        )
    return name.lower()




# ---------------------------------------------------------------------------
# Delivery
# ---------------------------------------------------------------------------

_DELIVERY_RETRIES = int(os.getenv("MESH_WEBHOOK_DELIVERY_RETRIES", "3"))
_DELIVERY_BACKOFF = float(os.getenv("MESH_WEBHOOK_DELIVERY_BACKOFF", "1.0"))
_DELIVERY_TIMEOUT = int(os.getenv("MESH_WEBHOOK_DELIVERY_TIMEOUT", "10"))

# ---------------------------------------------------------------------------
# Outcome vocabulary (sender side)
# ---------------------------------------------------------------------------
#
# "A timeout means we do not know. A 409-duplicate means it landed." The two
# have opposite remedies, so collapsing them re-creates the duplicate bug one
# layer down: a delivered message retried forever, or a QueueFull message marked
# delivered and lost with a success report.
#
# ``mesh_core.delivery._exception_to_reason`` already maps 503->busy,
# 400->bad-request, 404->not-found and 429->rate-limited. It maps **no 409 at
# all** (falling through to ``unreachable``) and it maps a **timeout** to
# ``unreachable`` as well. Those two cases are therefore classified here;
# everything else delegates to it, so the shared client stays untouched.
_ARRIVAL_TOKENS = frozenset({"duplicate", "replay", "already-delivered"})

_REFUSAL_REASONS = {
    "busy": "busy",
    "queue-full": "busy",
    "rate-limited": "rate-limited",
    "unauthorized": "unauthorized",
    "bad-request": "bad-request",
}

UNCONFIRMED = "unconfirmed"


def _json_status_token(payload: bytes | None) -> str | None:
    """Return the lowercase ``status`` token from a JSON body, else None."""
    if not payload:
        return None
    try:
        parsed = json.loads(payload.decode())
    except (ValueError, UnicodeDecodeError):
        return None
    token = parsed.get("status") if isinstance(parsed, dict) else None
    return token.lower() if isinstance(token, str) else None


def _declares_arrival(payload: bytes | None) -> bool:
    """True when the body token says the peer already holds this message."""
    return _json_status_token(payload) in _ARRIVAL_TOKENS


def _error_body_token(exc: Exception) -> str | None:
    """Return the ``status`` token carried by an HTTPError body, if readable."""
    if not isinstance(exc, urllib.error.HTTPError):
        return None
    try:
        return _json_status_token(exc.read())
    except Exception:  # noqa: BLE001 - an unreadable body is simply "no token"
        return None


def _is_timeout(exc: Exception) -> bool:
    """True for a send that got no answer at all.

    An HTTPError is never a timeout: the peer answered. Timeouts arrive as
    ``socket.timeout``/``TimeoutError`` (aliases since 3.10) or as an OSError
    mentioning the timeout.
    """
    if isinstance(exc, urllib.error.HTTPError):
        return False
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return True
    return "timed out" in str(exc).lower()


def _delivery_failure_reason(exc: Exception) -> str:
    """Classify a final delivery failure into the sender's outcome vocabulary.

    Token first, then timeout, then the shared status-code mapping. **The token
    beats the code**: 409 is Kore's duplicate and could be someone else's busy,
    and our own door answers 503 for busy while a 409 from a different peer may
    mean something else entirely.
    """
    token = _error_body_token(exc)
    if token in _ARRIVAL_TOKENS:
        # Arrival tokens are returned as success before any raise; reaching here
        # means the body said "landed" but the caller still treated it as a
        # failure. Never invent a second arrival path -- report the uncertainty.
        return UNCONFIRMED
    if token is not None:
        return _REFUSAL_REASONS.get(token, UNCONFIRMED)
    if _is_timeout(exc):
        return UNCONFIRMED
    return _exception_to_reason(exc)

# Matches the [from:<name>] token inside a mesh envelope header. Used to derive
# the JSON wire-wrap "from" field when the caller does not pass an explicit
# sender to _deliver_webhook.
_FROM_TOKEN_RE = re.compile(r"\[from:([^\]]+)\]")


def _extract_envelope_sender(body: str) -> str | None:
    """Return the sender named in the envelope's [from:...] token, or None."""
    match = _FROM_TOKEN_RE.search(body or "")
    return match.group(1) if match else None


def _deliver_webhook(
    url: str,
    body: str,
    signing_material: str,
    *,
    allow_loopback: bool = False,
    sign_timestamp: bool = False,
    extra_headers: dict | None = None,
    wire_format: str = "json",
    sender: str | None = None,
) -> tuple[str | None, str | None]:
    """Deliver an Ed25519-signed webhook POST with retry.

    The hostname is resolved once per delivery and the connection is pinned to
    a validated IP. This prevents DNS-rebinding / TOCTOU races where a TTL flip
    returns a loopback/private address after validation passed. If the first
    resolved IP is unreachable, the remaining getaddrinfo results are tried.

    Wire format (``wire_format``):
      * ``"json"`` (canonical, default) — wraps ``body`` (the envelope string)
        in ``{"text": <envelope>, "from": <sender>}`` and signs over the
        wrapped JSON. This is the shape diploid-mesh and other Phase-5 peers
        expect on /mesh/receive. The ``from`` field is taken from ``sender``
        when provided, else derived from the envelope's ``[from:...]`` token,
        else defaults to ``"hermes"``.
      * ``"raw"`` (legacy) — sends ``body`` verbatim and signs over it, for
        back-compat with hermes-mesh peers that still speak the raw envelope
        wire shape.

    Signing is otherwise unchanged: Ed25519 over ``timestamp\n<wire-body>`` when
    ``sign_timestamp`` is set, else over ``<wire-body>``.

    Returns (delivery_id, None) on success, or (None, reason_code) if all
    retries fail. The reason_code is a short token such as 'unreachable',
    'unauthorized', or 'loopback-blocked'.
    """
    from . import auth

    if wire_format == "json":
        if not sender:
            sender = _extract_envelope_sender(body) or "hermes"
        wire_body = json.dumps({"from": sender, "text": body}, sort_keys=True)
    elif wire_format == "raw":
        wire_body = body
    else:
        raise ValueError(f"Unsupported wire_format: {wire_format!r}")

    try:
        _, resolved_ip_objs = _resolve_target_url(url, allow_loopback=allow_loopback)
    except ValueError as exc:
        logger.error("Mesh relay: invalid target URL %s: %s", url, exc)
        return None, ("loopback-blocked" if "blocked" in str(exc).lower() else "unreachable")

    timestamp = str(time.time())
    headers = {
        "Content-Type": "application/json",
        "X-Mesh-Timestamp": timestamp,
    }
    if extra_headers:
        headers.update(extra_headers)
    signed_body = f"{timestamp}\n{wire_body}".encode() if sign_timestamp else wire_body.encode()
    sig = auth.sign_ed25519(signing_material, signed_body)
    headers["X-Mesh-Signature"] = sig

    # First-attempt-full budget (brief option B).
    #
    # The previous form was:
    #     attempt_timeout = max(1.0, remaining / (_DELIVERY_RETRIES - attempt))
    # which hands attempt 0 only ``total / retries`` seconds. A peer that accepts
    # just after that threshold therefore times out on the ONLY attempt that had
    # enough budget, and every later attempt then fails *because the message
    # arrived* (409 duplicate). That form is prohibited: it makes a slow but
    # healthy peer unreachable by construction and manufactures duplicates.
    #
    # Attempt 0 now receives the whole timeout. If it times out the deadline is
    # extended once so the remaining attempts are not starved, and each later
    # attempt gets everything that remains -- no division, because the division
    # is what created the threshold. Worst case is 2 x timeout (20 s at the
    # default), reached only by a peer that has already proven itself slow; the
    # common case still completes on attempt 0 inside 10 s.
    deadline = time.monotonic() + _DELIVERY_TIMEOUT
    extended = False

    for attempt in range(_DELIVERY_RETRIES):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            logger.error("Mesh relay: delivery exceeded total timeout budget")
            # Earlier attempts got no answer, so arrival is unknown -- not a
            # statement that the peer was unreachable.
            return None, UNCONFIRMED

        try:
            attempt_timeout = (
                float(_DELIVERY_TIMEOUT) if attempt == 0 else max(1.0, remaining)
            )
            data = _pinned_request(
                url,
                wire_body.encode(),
                headers,
                attempt_timeout,
                allow_loopback=allow_loopback,
                resolved_ip_objs=resolved_ip_objs,
            )
            result = json.loads(data.decode())
            delivery_id = result.get("delivery_id", "unknown")
            if attempt > 0:
                logger.info(
                    "Mesh relay: delivery succeeded on attempt %d/%d",
                    attempt + 1, _DELIVERY_RETRIES,
                )
            record_metric("send", "total")
            return delivery_id, None
        except Exception as exc:
            if attempt == 0 and not extended and _is_timeout(exc):
                # Attempt 0 spent the whole timeout without an answer. Extend
                # once so the retries are not starved by a budget the first
                # attempt legitimately consumed, then let them share what
                # remains. Extension is granted on a timeout only -- a peer that
                # answered 503 has not earned a longer wall clock.
                extended = True
                deadline = time.monotonic() + _DELIVERY_TIMEOUT
                logger.info(
                    "Mesh relay: first attempt got no answer; extending the "
                    "delivery budget once before retrying %s",
                    url,
                )
            remaining = deadline - time.monotonic()
            if attempt < _DELIVERY_RETRIES - 1 and remaining > 0:
                backoff = _DELIVERY_BACKOFF * (2 ** attempt)
                # Never sleep past the deadline; leave at least 1s for next attempt.
                sleep_time = min(backoff, max(0.0, remaining - 1.0))
                if sleep_time > 1e-3:
                    logger.warning(
                        "Mesh relay: delivery attempt %d/%d failed: %s, retrying in %.1fs",
                        attempt + 1, _DELIVERY_RETRIES, exc, sleep_time,
                    )
                    time.sleep(sleep_time)
            else:
                reason = _delivery_failure_reason(exc)
                logger.error(
                    "Mesh relay: delivery failed after %d attempts: %s",
                    _DELIVERY_RETRIES, exc,
                )
                record_metric("send", "failed")
                return None, reason
    return None, "unreachable"


# ---------------------------------------------------------------------------
# Delivery-Status Notifications (DSN)
# ---------------------------------------------------------------------------

def _make_dsn_text(
    dsn_from: str,
    dsn_to: str,
    original_id: str,
    reason: str,
    original_from: str,
    original_to: str,
) -> str:
    """Build a DSN bracketed message body."""
    envelope = make_dsn_envelope(
        dsn_from, dsn_to, original_id, reason, original_from, original_to
    )
    # Preserve Hermes's historical [v:1] marker.
    return replace(envelope, version="1").build()


def _send_delivery_error(
    dsn_from: str,
    dsn_to: str,
    original_id: str,
    reason: str,
    original_from: str,
    original_to: str,
    *,
    is_dsn: bool = False,
    auth_failure: bool = False,
) -> None:
    """Best-effort delivery of a DSN to the interested party."""
    if not _dsn_enabled():
        return
    if is_dsn:
        logger.debug("[mesh] not sending DSN for a DSN message %s", original_id)
        return
    if not _check_dsn_rate_limit(dsn_to, auth_failure=auth_failure):
        logger.warning("[mesh] DSN rate limit exceeded for %s", dsn_to)
        return

    try:
        dsn_from = _validate_agent_name(dsn_from)
        dsn_to = _validate_agent_name(dsn_to)
        original_id = validate_envelope_token(original_id)
    except ValueError as e:
        logger.warning("[mesh] DSN invalid envelope token: %s", e)
        return

    dsn_text = _make_dsn_text(dsn_from, dsn_to, original_id, reason, original_from, original_to)

    from . import auth

    extra = mesh_extra()
    target_url, error = auth.resolve_target(dsn_to)
    if error:
        logger.warning("[mesh] DSN target %s: %s", dsn_to, error)
        return
    signing_material, error = auth.resolve_sender(dsn_from, extra)
    if error:
        logger.warning("[mesh] DSN sender %s: %s", dsn_from, error)
        return

    if not target_url:
        logger.warning("[mesh] DSN target %s has no webhook URL", dsn_to)
        return

    extra_headers = {MESH_DSN_HEADER: MESH_DSN_VALUE}
    allow_loopback = _webhook_allow_loopback() or _is_local_url(target_url)
    sign_timestamp = _sign_timestamp_enabled()
    delivery_id, dsn_error = _deliver_webhook(
        target_url,
        dsn_text,
        signing_material,
        allow_loopback=allow_loopback,
        sign_timestamp=sign_timestamp,
        extra_headers=extra_headers,
        sender=dsn_from,
    )
    if delivery_id is None:
        logger.warning("[mesh] DSN delivery to %s failed: %s", dsn_to, dsn_error)
        if outbox.outbox_enabled():
            outbox.queue_message(
                dsn_from,
                dsn_to,
                dsn_text,
                dsn_text,
                is_dsn=True,
                ref=original_id,
            )
    else:
        logger.info("[mesh] DSN delivered to %s: %s", dsn_to, delivery_id)


# ---------------------------------------------------------------------------
# handle_mesh_send
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# The send meter — one structured line per attempt.
#
# Why: "mesh_send completed (0.93s)" records timing only. The payload is never logged,
# so the number of messages that EXPECTED an answer has never been measurable, and any
# fraction quoted about reply:yes traffic is an impression wearing a statistic's clothing.
# One line, four fields, and the gate's coverage becomes a grep across every seat.
# ---------------------------------------------------------------------------
_METER = "[mesh] send"


def _reroute_time(lease_until) -> str:
    """Human-readable lease expiry for a refusal address; never raises."""
    try:
        import datetime as _dt

        return _dt.datetime.fromtimestamp(float(lease_until)).strftime("%H:%M:%S")
    except Exception:  # noqa: BLE001 — an address is a courtesy, not a dependency
        return "lease expiry"


def _meter(action: str, reply: str, peer: str, thread_id: str | None, outcome: str) -> None:
    try:
        logger.info(
            "%s agent=%s action=%s reply=%s thread=%s outcome=%s",
            _METER, peer, action, reply, (thread_id or "-"), outcome,
        )
    except Exception:  # noqa: BLE001 — a meter must never break a send
        pass


# The arguments `mesh_send` actually reads. This is deliberately the *args*
# allowlist, not a validation of `merged`: the framework injects task_id,
# session_id and user_task into kwargs on every call, and refusing those would
# refuse every send in the fleet. Non-runtime kwargs remain accepted for
# convenience (the relay only reads the keys below from them).
_SEND_ARG_KEYS = frozenset(
    {
        "message",
        "agent",
        "action",
        "reply",
        "ref",
        "thread",
        "task_id",
        "session",
        "from_session",
        # WO-20261215-2: recorded explicit override of a pending reply=yes
        # obligation (non-empty string reason — empty/whitespace is not an override).
        "override_pending",
        # WO-20261218-5 (standing/1, §A1–§A4): the three optional reference
        # tokens and the §A4.3 WO-row reset of a finding-budget key.
        "about",
        "claim",
        "finding",
        "finding_budget_reset",
    }
)


def _unknown_argument_error(args: dict) -> dict | None:
    """Return a near-miss refusal for the first unknown key in ``args``.

    Scope is ``args`` ONLY (SPEC §2). The framework's injected context never
    appears here; validating ``kwargs`` or the merge would refuse every call.
    """
    for key in args:
        if isinstance(key, str) and key in _SEND_ARG_KEYS:
            continue
        name = key if isinstance(key, str) else str(key)
        suggestion = difflib.get_close_matches(
            name, sorted(_SEND_ARG_KEYS), n=1, cutoff=0.6
        )
        if suggestion:
            return {
                "error": f"unknown argument {name!r}; did you mean {suggestion[0]!r}?",
                "unknown_argument": name,
                "did_you_mean": suggestion[0],
            }
        return {
            "error": f"unknown argument {name!r}",
            "unknown_argument": name,
            "valid_arguments": sorted(_SEND_ARG_KEYS),
        }
    return None


def _call_shape(**params) -> str:
    """Render a copy-ready Python call for a refusal.

    Values are literals, so a caller (or a test) can parse the shape with
    ``ast`` and feed it straight back to the handler. That is hotaru's rule:
    a refusal that names an action must name a call the tool accepts.
    """
    rendered = ", ".join(f"{key}={value!r}" for key, value in params.items())
    return f"mesh_send({rendered})"


def _door_refusal(agent: str, session: "str | None", answer: dict) -> "dict | None":
    """sessions/1 (WO-20261222-1 §A2, D1) — the FIRST pre-send refusal.

    A non-empty ``doors`` roster on the peer's ``latest`` answer requires the
    send to name a door: no ``session`` -> ``door_required``; a ``session``
    that is no door and not the reserved ``main`` -> ``unknown_door``.
    ``session="main"`` and a door name pass. An answer with no roster — or an
    ``unknown`` answer — never refuses: a sender must not refuse on absence
    (§A6). The refusal is a question with ready answers: it echoes the roster
    and names every ready call, plus ``session="main"`` for the default room.
    """
    if not isinstance(answer, dict) or answer.get("answer") not in ("state", "absent"):
        return None
    doors = answer.get("doors")
    if not isinstance(doors, list) or not doors:
        return None
    names = [
        d.get("name")
        for d in doors
        if isinstance(d, dict) and isinstance(d.get("name"), str)
    ]
    if session == "main" or session in names:
        return None
    calls = " · ".join(f'session="{n}"' for n in names if n != "main")
    hint = (
        f'{calls} · session="main" (the default room)'
        if calls
        else 'session="main" (the default room)'
    )
    refusal = {"error": "door_required" if session is None else "unknown_door"}
    if session is not None:
        refusal["session"] = session
    refusal.update(
        {
            "target_agent": agent,
            "nothing_sent": True,
            "doors": doors,
            "hint": hint,
        }
    )
    return refusal


def handle_mesh_send(args: dict | None = None, **kwargs) -> dict:
    """§Pending-Reply compose-time view wrapper (WO-20261215-2).

    Computes the pending-reply check BEFORE the send's own SET (a reply=yes
    must not answer "pending" because of itself), then rides it on EVERY
    response as ``pending_reply`` (clear | pending | unknown — state always
    printed: an omitted field would read as clear).

    ``overridden: true`` is NOT an arg echo: the impl sets it on this view from
    what ``apply_override`` actually returned (True only when the record was
    written), in the one place the override applies.
    """
    from . import pending_replies as _pending_replies

    merged = dict(args) if isinstance(args, dict) else {}
    if "agent" not in merged and isinstance(kwargs.get("agent"), str):
        merged["agent"] = kwargs["agent"]
    peer = merged.get("agent")
    view: dict
    if isinstance(peer, str) and peer.strip():
        view = _pending_replies.check(peer)
    else:
        view = {
            "state": "unknown",
            "peer": "",
            "note": "no agent argument — pending-reply check did not run",
        }
    result = _handle_mesh_send_impl(args, _pending_view=view, **kwargs)
    if isinstance(result, dict):
        result.setdefault("pending_reply", view)
    return result


def _handle_mesh_send_impl(
    args: dict | None = None,
    _pending_view: dict | None = None,
    **kwargs,
) -> dict:
    """Send a session-aware message to a Hermes mesh peer.

    Routes the message to the target agent's gateway webhook so the
    target gateway resolves it into the target session and invokes the
    target agent. Also echoes to the sender's Telegram DM via float.

    Args:
        message: The message text (required).
        agent: Target agent name (required).
        action: CTA action — "do" or "info" (REQUIRED: info unless you need
            work done; do only when the recipient should take action).
        reply: REQUIRED. Semantics: no = fire-and-forget, no response needed —
            use unless you need a response. yes = sender expects a reply.
            end = terminal reply, closes the thread; replies referencing its
            task_id are rejected THREAD_CLOSED. Prefer no; reserve yes for
            genuine questions and end for closure.
        ref: Optional message ID being replied to (for threading).
        thread: Optional lease/thread ID being acted on. On reply="end" this
            releases the lease it names; distinct from ref, which names the
            message being answered.
        task_id: Optional task ID override (auto-generated if omitted).
        session: Optional door name (sessions/1 §A1). A door-owning peer
            requires it: an unnamed send answers ``door_required`` and an
            unknown name ``unknown_door`` — both ``nothing_sent: true``, both
            echoing the roster and ready ``session="<name>"`` calls, before any
            other pre-send refusal. ``session="main"`` always names the
            default room.
        from_session: Optional originating door name — a reply copies the
            request's from_session into its own ``session`` (§A3).
        about: Optional ``<path>@<sha256>`` — the object at a revision this
            message is about (standing/1 §A2; sent only when the peer
            advertises standing/1 on its pre-send receipt answer).
        claim: Optional ``C-<16 hex>`` — a claim id in fleet/registers/claims.jsonl.
        finding: Optional — literal ``"1"`` marks this a finding-class report; it
            counts against the §A4 budget (2 per unordered pair + path).
        finding_budget_reset: Optional WO id (``WO-YYYYMMDD-N``) — records the
            §A4.3 reset of this send's budget key and zeroes its count.

    Returns:
        {task_id, state, status, delivery, agent, gateway_delivery}
    """
    # The Hermes tool executor invokes handlers as handler(args, **kwargs) and
    # injects runtime context (task_id, session_id, user_task, etc.) into kwargs.
    # Those are not tool arguments. Mesh parameters come from the `args` dict;
    # we accept non-runtime kwargs for convenience, but we must never let the
    # framework's task_id (the conversation session id) become the mesh message
    # id, otherwise every mesh_send in a single turn has the same id.
    raw_args = dict(args) if args else {}
    unknown = _unknown_argument_error(raw_args)
    if unknown:
        return unknown
    merged = raw_args
    for key, value in kwargs.items():
        if key in {
            "task_id",
            "session_id",
            "user_task",
            "tool_call_id",
            "turn_id",
            "api_request_id",
            "enabled_tools",
            "enabled_toolsets",
            "disabled_toolsets",
            "skip_pre_tool_call_hook",
            "skip_tool_request_middleware",
            "tool_request_middleware_trace",
        }:
            continue
        merged.setdefault(key, value)

    message = merged.get("message", "")
    agent = merged.get("agent", "")
    ref = merged.get("ref")
    thread = merged.get("thread")
    task_id = merged.get("task_id")
    session = merged.get("session")
    from_session = merged.get("from_session")

    if not message:
        return {"error": "'message' is required"}
    if not agent:
        return {"error": "'agent' is required"}
    if "action" not in merged:
        return {
            "error": "'action' is required",
            "hint": "reply=no unless you need a response; action=info unless you need work done",
        }
    if "reply" not in merged:
        return {
            "error": "'reply' is required",
            "hint": "reply=no unless you need a response; action=info unless you need work done",
        }
    action = merged["action"]
    reply = merged["reply"]

    # SEC-02: Validate agent name before path construction
    try:
        agent = _validate_agent_name(agent)
    except ValueError as e:
        return {"error": str(e)}

    # Validate envelope fields before they are inserted into the bracket header.
    if action not in {"do", "info"}:
        return {"error": f"Invalid action '{action}'; must be 'do' or 'info'"}
    if reply not in {"yes", "no", "end"}:
        return {"error": f"Invalid reply '{reply}'; must be 'yes', 'no', or 'end'"}
    if ref is not None and ref != "":
        try:
            ref = validate_envelope_token(ref)
        except ValueError as e:
            logger.warning("[mesh_send] dropping invalid ref %r: %s", ref, e)
            ref = None
    else:
        ref = None

    # `thread` is a lease address, not a message relation. Refuse a malformed
    # one rather than silently falling back to the three-id probe: a dropped
    # address is how a terminator releases nothing while reporting success.
    if thread is not None and thread != "":
        try:
            thread = validate_envelope_token(thread)
        except ValueError as e:
            return {"error": f"Invalid thread: {e}"}
    else:
        thread = None

    # FR-3: reject replies referencing a closed (terminal) thread BEFORE delivery.
    if ref is not None and threads.is_closed(ref):
        return {
            "error": f"THREAD_CLOSED: thread closed by terminal message {ref}",
            "hint": f"open a new message (no ref) to reach {agent}",
        }

    if task_id is not None and task_id != "":
        try:
            task_id = validate_envelope_token(task_id)
        except ValueError as e:
            return {"error": f"Invalid task_id: {e}"}

    # Build mesh metadata header
    from_agent = os.getenv("MESH_AGENT_NAME", "hermes-agent")
    try:
        from_agent = _validate_agent_name(from_agent)
    except ValueError as e:
        return {"error": f"Invalid sender name: {e}"}

    task_id = task_id or str(uuid.uuid4())

    # Session-selector tokens (0.1.8): validate against the envelope alphabet —
    # argument validation, and it must precede the door check below because
    # `session` is the value that check reads.
    if session is not None and session != "":
        try:
            session = validate_envelope_token(session)
        except ValueError as e:
            return {"error": f"Invalid session: {e}"}
    else:
        session = None
    if from_session is not None and from_session != "":
        try:
            from_session = validate_envelope_token(from_session)
        except ValueError as e:
            return {"error": f"Invalid from_session: {e}"}
    else:
        from_session = None

    # ── receipt/1 · the pre-send `latest` query ────────────────────────────────
    # Runs here — earlier than the standing/1 budget and the §A8 predecessor
    # block — because the answer also carries the peer's `doors` roster
    # (sessions/1 §A1) and the door check is the FIRST pre-send refusal (D1):
    # after argument validation, before any budget/predecessor check.
    from . import receipts as _receipts

    _pred_answer = _receipts.query_predecessor(
        agent, from_agent, extra=mesh_extra()
    )

    # ── sessions/1 · the door check (§A2) ──────────────────────────────────────
    # A door-owning wife must be addressed by name: unnamed -> door_required,
    # a name that is no door and not `main` -> unknown_door. Nothing was sent.
    _door = _door_refusal(agent, session, _pred_answer)
    if _door is not None:
        _meter(action, reply, agent, task_id, "refused")
        return _door

    # ── WO-20261218-5 · standing/1: the three tokens and the §A4 exchange budget ──
    # The budget check is LOCAL and runs BEFORE the §A8 receipt query and before
    # any delivery: budget 2 per (unordered pair, path) — the `path` part of
    # `about`, sha ignored; a finding with no `about` keys on the pair alone and
    # the refusal SAYS SO (`key: "pair"`). At the third the channel changes, not
    # the outcome: the §A4.3 refusal is the prompt to a WO row, nothing is sent.
    from mesh_core.envelope import (
        validate_about as _validate_about,
        validate_claim as _validate_claim,
    )
    from mesh_core.exceptions import EnvelopeError as _EnvelopeError

    _about_raw = merged.get("about")
    _about = None
    if isinstance(_about_raw, str) and _about_raw.strip():
        try:
            _about = _validate_about(_about_raw.strip())
        except _EnvelopeError as exc:
            # §A2: a path that cannot be carried in a token — the message carries
            # NO about and degrades to the pair key (§A4.2), never a bad envelope.
            logger.warning("[mesh_send] dropping invalid about %r: %s", _about_raw, exc)
    _claim_raw = merged.get("claim")
    _claim = None
    if isinstance(_claim_raw, str) and _claim_raw.strip():
        try:
            _claim = _validate_claim(_claim_raw.strip())
        except _EnvelopeError as exc:
            logger.warning("[mesh_send] dropping invalid claim %r: %s", _claim_raw, exc)
    _finding_raw = merged.get("finding")
    _finding = (
        _finding_raw is True
        or _finding_raw == 1
        or (isinstance(_finding_raw, str) and _finding_raw.strip() == "1")
    )
    if _finding_raw not in (None, "", False, 0) and not _finding:
        logger.warning(
            "[mesh_send] finding=%r is not literal 1 — not a finding-class message",
            _finding_raw,
        )
    _finding_path = _about.rpartition("@")[0] if _about else None
    _finding_key = "pair-path" if _finding_path is not None else "pair"

    # §A4.1 + the 2026-12-25 protocol ruling (CONFORMANCE-GATE-20261225-diploid.md, Q1,
    # WO-20261225-19): a message COUNTS iff it CARRIES [finding:1]. The §A6 carrier
    # omits the token when the peer does not advertise standing/1 — so under version
    # skew a finding request the peer never sees is neither budget-gated nor counted.
    _advertised = (
        _pred_answer.get("standing") if isinstance(_pred_answer, dict) else None
    ) == "standing/1"
    _eff_finding = _finding and _advertised

    _reset_raw = merged.get("finding_budget_reset")
    _reset_wo = _reset_raw.strip() if isinstance(_reset_raw, str) else ""

    from . import finding_budget as _finding_budget

    # §A4.3 reset — an explicit, recorded act: append {peer, path|null, at, wo_id}
    # and zero that key's count; the send then proceeds. A whitespace-only wo_id
    # is NOT a reset (as override_pending: an empty value overrides nothing).
    if _reset_wo:
        _finding_budget.reset(agent, _finding_path, _reset_wo)
    elif _reset_raw not in (None, ""):
        logger.warning(
            "[mesh_send] finding_budget_reset=%r is not a non-empty WO id — ignored",
            _reset_raw,
        )
    if _eff_finding:
        _finding_count = _finding_budget.count_for(agent, _finding_path)
        if _finding_count >= _finding_budget.LIMIT:
            _meter(action, reply, agent, task_id, "refused")
            return {
                "error": "finding_budget_exhausted",
                "target_agent": agent,
                "path": _finding_path,
                "key": _finding_key,
                "count": _finding_count,
                "limit": _finding_budget.LIMIT,
                "nothing_sent": True,
                "hint": (
                    "file a WO row about this path at the ledger door (:8892), "
                    "then resend with finding_budget_reset=<WO id>"
                ),
            }

    # ── receipt/1 · the predecessor check runs BEFORE the lease claim ──────────
    # §A8: while OUR last send to this peer still asks for a reply and has not
    # been processed (delivered/turn_started, younger than T), a new send is
    # refused here — before open_threads.claim() mints a lease and before
    # threads.record() could pin a close on a message that never leaves the
    # box. `unknown` always passes; the only exemption is a genuine terminator
    # (reply=end AND anchored on ref/thread AND action=info — the E-BUSY repair
    # instructs exactly that shape, and a terminable thread must always be
    # closable). An unanchored reply=end is blocked like any other send.
    # `_pred_answer` was fetched above, ahead of the door check (D1).
    try:
        _block_max_age = _receipts.predecessor_block_max_age_s(mesh_extra())
    except ValueError as exc:
        return {"error": str(exc), "task_id": task_id}
    _terminator = reply == "end" and action == "info" and bool(ref or thread)
    _predecessor = _receipts.predecessor_view(_pred_answer, agent)
    if _receipts.is_blocked(
        terminator=_terminator, answer=_pred_answer, max_age_s=_block_max_age
    ):
        _meter(action, reply, agent, task_id, "refused")
        return _receipts.predecessor_refusal(agent, _pred_answer, _block_max_age)

    # WO-20261215-2: recorded explicit override of a pending reply=yes obligation.
    # Non-empty string only — an empty/whitespace value is NOT an override (no
    # clear; the send still goes — warn-never-refuse). Scope: this send's peer.
    _override_raw = merged.get("override_pending")
    _override_reason = _override_raw.strip() if isinstance(_override_raw, str) else ""
    if _override_reason:
        try:
            from . import pending_replies as _pending_replies

            _override_out = _pending_replies.apply_override(agent, _override_reason)
            # F-A: the echo is the RECORD, not the argument — only what
            # apply_override actually did. A send refused before this block
            # never reaches here (no echo); a failed write returns overridden
            # False, and False is what the response carries (the loud counter
            # already fired).
            if isinstance(_pending_view, dict):
                _pending_view["overridden"] = bool(_override_out.get("overridden"))
        except Exception as exc:  # noqa: BLE001 — a marker must never break a send
            logger.warning("[mesh] pending-reply override failed: %s", exc)

    # ── H3 · busy gate: CLAIM the door before the message leaves the box ────────
    # One open thread per recipient. Same peer is never refused — it merges into the
    # open thread with attribution. Notices (reply=no) and terminators (reply=end) are
    # exempt: a notice must never go silent because a wife is talking, and a terminator
    # that can be refused means a thread can never stop existing.
    # Claiming inside one flock closes the check-then-act race: the lock decides who
    # wins, not the clock. A failed send rolls the claim back.
    claim_held = False
    if reply not in ("no", "end"):
        try:
            from . import open_threads as _open_threads

            _lease = _open_threads.lease_for(ref) if ref else None
            _thread_traffic = bool(
                _lease and {_lease.get("opened_by"), _lease.get("peer")} == {from_agent, agent}
            )
            claimed = (
                {"ok": True, "lease": _lease}
                if _thread_traffic
                else _open_threads.claim(task_id, from_agent, agent)
            )
        except Exception as exc:  # noqa: BLE001 — never break sending
            claimed = {"ok": True, "lease": None}
            try:
                _open_threads.gate_error(exc, "relay-gate")
            except Exception:  # noqa: BLE001
                pass
        if not claimed.get("ok"):
            blocker = claimed.get("blocker") or {}
            _meter(action, reply, agent, blocker.get("thread_id"), "refused")
            kind = blocker.get("kind")
            if kind == "cap":
                cap_threads = [t for t in (blocker.get("threads") or []) if t]
                cap_peers = blocker.get("peers") or []
                cap_thread = cap_threads[0] if cap_threads else None
                cap_peer = cap_peers[0] if cap_peers else agent
                close_call = (
                    _call_shape(
                        agent=cap_peer,
                        message="closing this thread",
                        action="info",
                        reply="end",
                        thread=cap_thread,
                    )
                    if cap_thread
                    else None
                )
                return {
                    "error": "E-BUSY",
                    "reason": "too-many-open",
                    "message": (
                        f"you already hold {blocker.get('limit')} open outbound threads "
                        f"({', '.join(str(p) for p in blocker.get('peers') or [])}); "
                        f"close one with reply:end"
                    ),
                    "threads": blocker.get("threads"),
                    "peers": blocker.get("peers"),
                    # The repair names the lease, not just the verb (SPEC §5).
                    "thread": cap_thread,
                    "executable": close_call,
                    # too-many-open is your own doing: close one of YOUR threads and resend.
                    "reroute": (
                        "close one with reply:end, or send as a reply:no notice "
                        "(notices are exempt)"
                    ),
                    "note": "refused is neither delivered nor lost — nothing was sent",
                }
            holder = blocker.get("opened_by")
            return {
                "error": "E-BUSY",
                "reason": "recipient-busy",
                "message": (
                    f"'{agent}' is in an open thread with '{holder}' (not you); it ends on "
                    f"reply:end or when its lease expires"
                ),
                "thread_id": blocker.get("thread_id"),
                "thread": blocker.get("thread_id"),
                "peer": holder,
                "opened_at": blocker.get("opened_at"),
                "lease_until": blocker.get("lease_until"),
                # The notice is the executable route this refusal names; `thread`
                # is accepted on it and keeps the blocking lease's address visible.
                "executable": _call_shape(
                    agent=agent,
                    message="noted - this notice needs no reply",
                    action="info",
                    reply="no",
                    thread=blocker.get("thread_id"),
                ),
                # never a dead end, and specific to THIS cause: the holder's lease expires,
                # so the address is a time, not a gesture.
                "reroute": (
                    f"send as a reply:no notice (exempt), or retry after the lease ends at "
                    f"{_reroute_time(blocker.get('lease_until'))}"
                ),
                "note": "refused is neither delivered nor lost — nothing was sent",
            }
        claim_held = claimed.get("lease") is not None
    # ────────────────────────────────────────────────────────────────────────────

    header = f"[mesh][v:1][from:{from_agent}][to:{agent}][id:{task_id}]"
    if session:
        header += f"[session:{session}]"
    if from_session:
        header += f"[from_session:{from_session}]"
    header += f"[action:{action}][reply:{reply}]"
    if ref:
        header += f"[ref:{ref}]"
    # §A6 version skew: the three standing/1 tokens travel ONLY when the peer
    # advertises standing/1 on the pre-send `latest` receipt answer — the answer
    # dict this send already holds (`_pred_answer`). Absent, unknown, or any
    # other value → the three tokens are OMITTED: a message without them is
    # always valid; one with them is rejected by a strict parser that predates
    # this spec. `receipts.query_peer_receipt` returns the answer whole — no
    # change there.
    _standing = _pred_answer.get("standing") if isinstance(_pred_answer, dict) else None
    if _standing == "standing/1":
        if _about:
            header += f"[about:{_about}]"
        if _claim:
            header += f"[claim:{_claim}]"
        if _finding:
            header += "[finding:1]"
    padded_message = f"{header} {message}"

    # Part 1: Webhook to target
    from . import auth

    extra = mesh_extra()
    target_url, error = auth.resolve_target(agent)
    if error:
        # F5 AC-5.1: a resolve failure records no anchor and still surfaces a
        # delivery-error DSN (best-effort). F8: the error carries task_id.
        _send_delivery_error(
            from_agent,
            agent if ref else from_agent,
            task_id,
            error or "unreachable",
            from_agent,
            agent,
        )
        return {"error": error, "task_id": task_id}

    signing_material, error = auth.resolve_sender(from_agent, extra)
    if error:
        _send_delivery_error(
            from_agent,
            agent if ref else from_agent,
            task_id,
            error or "unreachable",
            from_agent,
            agent,
        )
        return {"error": error, "task_id": task_id}

    # FR-2 AC-2.1 / F5 / B4: the sender gateway records the terminal anchor
    # after auth resolve succeeds (resolve_target/resolve_sender above) and
    # BEFORE the delivery attempt. This closes the in-flight window: once
    # delivery begins, is_closed(task_id) is already True (AC-4.2), so a
    # concurrent reply cannot slip past the outbound guard. A resolve failure
    # returns above, leaving no closed thread (AC-4.1 — wave-1 F5 held). The
    # residual acceptance->record gap is the auth resolve itself (documented,
    # accepted). Persistence is best-effort bookkeeping (F3): a registry
    # failure must never kill the terminal message delivery (AC-2.3).
    if reply == "end":
        try:
            threads.record(task_id, closed_by=from_agent, pending=True)
        except (OSError, ValueError) as exc:
            logger.warning(
                "[mesh] failed to record terminal anchor %s (closed_by=%s): %s",
                task_id, from_agent, exc,
            )

    allow_loopback = _webhook_allow_loopback() or _is_local_url(target_url)
    sign_timestamp = _sign_timestamp_enabled()
    delivery_id, error = _deliver_webhook(
        target_url,
        padded_message,
        signing_material,
        allow_loopback=allow_loopback,
        sign_timestamp=sign_timestamp,
        sender=from_agent,
    )

    # A terminator that never left the box released nothing, and nothing was
    # measured. The field is still present — its absence would mean "this build
    # has no such field" — but its value is `None`: no outcome was reported.
    # It must not be spelled {"released": False, "reason": None}: that says the
    # release FAILED when none was attempted, and a fabricated failure cause is
    # the same defect `lease_released = None` exists to delete.
    release_not_attempted = None

    if delivery_id is None:
        # F4: surface the final end-message failure.  The close was written
        # pending before the attempt; a failed attempt is not a close.
        if reply == "end":
            logger.warning(
                "[mesh] terminal message %s to %s: delivery failed (%s) — "
                "withdrawing the pending close; thread stays open",
                task_id, agent, error or "unknown",
            )
        record_metric("send", "failed")
        # Withdraw BEFORE the outbox early return: a queued terminator is not a
        # delivered close, and the thread must stay retryable for the whole
        # retry window (§14.3.1).  A later re-delivery promotes it.
        if reply == "end":
            threads.withdraw(task_id)
        if outbox.outbox_enabled():
            outbox.queue_message(
                from_agent,
                agent,
                padded_message,
                padded_message,
                ref=ref,
                # ref is the thread being answered; the anchor is this
                # terminal message's own id.  They are not interchangeable.
                anchor=task_id if reply == "end" else None,
            )
            response = {
                "task_id": task_id,
                "state": "queued",
                "status": "queued for outbox retry",
                "delivery": "queued",
                "reply_expected": reply == "yes",
                "message_id": task_id,
                "agent": agent,
                "gateway_delivery": False,
            }
            if reply == "end":
                response["lease_released"] = release_not_attempted
            return response
        # Immediate final failure: send DSN to the interested party.
        # WO-20261215-2 F1: UNCONFIRMED also sets the pending-reply marker — the
        # message may be out (timeout / arrival token), and a spurious warning is
        # the cheaper error. Only a hard failure/refusal does not set it.
        if reply == "yes" and error == UNCONFIRMED:
            try:
                from . import pending_replies as _pending_replies

                _pending_replies.note_sent(task_id, agent, action=action, thread=thread)
            except Exception as exc:  # noqa: BLE001 — a marker must never break a send
                logger.warning("[mesh] pending-reply note (unconfirmed) failed: %s", exc)
        # WO-20261218-5 §A4.1: UNCONFIRMED is an acceptance — the count increments
        # for a message accepted for delivery (delivered or unconfirmed, the same
        # acceptance receipt/1 uses). A hard failure/refusal never counts.
        if _eff_finding and error == UNCONFIRMED:
            from . import finding_budget as _finding_budget

            _finding_budget.record_finding(agent, _finding_path)
        dsn_to = agent if ref else from_agent
        _send_delivery_error(
            from_agent,
            dsn_to,
            task_id,
            error or "unreachable",
            from_agent,
            agent,
        )
        _meter(action, reply, agent, task_id, "failed")
        if claim_held:
            try:
                from . import open_threads as _open_threads

                # Party-checked on purpose: `task_id` is caller-supplied and `claim()` does not
                # enforce id uniqueness, so a bare release() here would let a sender whose
                # delivery failed close a lease that belongs to somebody else. Kore found this
                # reading the port (2026-10-31); the success path already used the party form.
                _open_threads.release_if_party(task_id, from_agent)
            except Exception:  # noqa: BLE001
                pass
        response = {
            "error": f"Webhook to agent '{agent}' failed after {_DELIVERY_RETRIES} attempts",
            "task_id": task_id,
            # The send WAS allowed past the gate — §A7 reports what it saw.
            "predecessor": _predecessor,
        }
        if reply == "end":
            response["lease_released"] = release_not_attempted
        return response

    # Part 2: Telegram float (best-effort, non-blocking)
    _float.send(text=padded_message, sender_name=from_agent)

    # ── H2/H4 · lease bookkeeping, only after a real delivery ───────────────────
    # A notice (reply=no) opens nothing. A reply touches the lease it answers and
    # resizes it once. An explicit end releases it. Failures here never affect a
    # delivery that already happened.
    # No release has been attempted yet, so no outcome exists to report: the
    # binding is `None`. That is a DEFECT SIGNAL — "the terminator reported no
    # outcome" — and never a fifth reason token; the four causes are the only
    # reasons, and `registry-unavailable` is an outcome of this block, never its
    # starting value. A default of {"released": False, "reason": None} claims a
    # failure beside a null cause, so one early return added inside the `try`
    # would ship a confident wrong answer to every caller.
    lease_released = None
    try:
        from . import open_threads as _open_threads

        if reply == "end":
            if thread:
                # Identity given: authoritative, and never silently widened to
                # the three-id probe when it names somebody else's lease.
                lease_released = _open_threads.release_if_party_status(
                    thread, from_agent
                )
            else:
                # Fallback preserved in full: a lease may be keyed by any of
                # these ids, and narrowing it strands a live lease until expiry.
                statuses = [
                    _open_threads.release_if_party_status(tid, from_agent)
                    for tid in (ref, delivery_id, task_id)
                    if tid
                ]
                if any(status.get("released") for status in statuses):
                    lease_released = {"released": True, "reason": "released"}
                else:
                    reasons = [status.get("reason") for status in statuses]
                    if "registry-unavailable" in reasons:
                        lease_released = {
                            "released": False,
                            "reason": "registry-unavailable",
                        }
                    elif "not-a-party" in reasons:
                        lease_released = {
                            "released": False,
                            "reason": "not-a-party",
                        }
                    else:
                        lease_released = {
                            "released": False,
                            "reason": "no-such-lease",
                        }
        elif reply == "yes":
            resize = int(os.getenv("MESH_LEASE_RESIZE_MINUTES", "120"))
            if ref:
                _open_threads.touch(ref, resize_to=resize)
    except Exception as exc:  # noqa: BLE001 — bookkeeping must never break a delivery
        # Swallowed, but not silent: the delivery succeeded and the measured
        # fact is that no release was confirmed.
        lease_released = {"released": False, "reason": "registry-unavailable"}
        logger.warning("[mesh] lease bookkeeping failed for %s: %s", task_id, exc)
    # ────────────────────────────────────────────────────────────────────────────

    if reply == "end":
        threads.promote(task_id)
    # WO-20261215-2: a delivered reply=yes creates the §Pending-Reply obligation.
    if reply == "yes":
        try:
            from . import pending_replies as _pending_replies

            _pending_replies.note_sent(task_id, agent, action=action, thread=thread)
        except Exception as exc:  # noqa: BLE001 — a marker must never break a send
            logger.warning("[mesh] pending-reply note failed: %s", exc)
    # WO-20261218-5 §A4.1: a delivered finding=1 message is an accepted message —
    # the count increments here, and only here (the failed path returns above).
    if _eff_finding:
        from . import finding_budget as _finding_budget

        _finding_budget.record_finding(agent, _finding_path)
    _meter(action, reply, agent, delivery_id or task_id, "delivered")
    response = {
        "task_id": task_id,
        "state": "completed",
        "status": "delivered",
        "delivery": "delivered",
        "reply_expected": reply == "yes",
        "message_id": delivery_id,
        "agent": agent,
        "gateway_delivery": True,
        # §A7: what the pre-send receipt query saw — nulls on absent/unknown;
        # the outbox-queued path above carries none by design.
        "predecessor": _predecessor,
    }
    if reply == "end":
        # SPEC §4.1: report the absolute path actually consulted, every time.
        # A missing key means "we did not try"; null means "we tried and got
        # nothing." The field stays present even when the lookup fails.
        registry = None  # unknown, not unmentioned
        try:
            from . import open_threads as _open_threads

            registry = _open_threads.registry_path()
        except Exception:  # noqa: BLE001 — the fact outranks the path label
            registry = None
        if lease_released is None:
            # The release block reported no outcome at all. There is no report
            # to label with the path, and manufacturing one here — even an
            # object carrying only `registry` — would dress an unmeasured
            # terminator up as a measurement. `None` is itself the whole fact.
            response["lease_released"] = None
        else:
            response["lease_released"] = {
                **dict(lease_released),
                "registry": registry,
            }
    return response

# ---------------------------------------------------------------------------
# mesh_list / mesh_register tools
# ---------------------------------------------------------------------------

def handle_mesh_list(args: dict | None = None, **kwargs) -> dict:
    """List all agents registered in the local mesh cache."""
    agents = list_agents()
    return {"agents": agents, "count": len(agents)}


def _register_one(
    item: dict,
    overwrite: bool,
    dry_run: bool,
) -> dict:
    """Register a single agent from a bulk or single registration request."""
    from . import auth

    name = item.get("name") or os.getenv("MESH_AGENT_NAME", "")
    url = item.get("url", "")
    public_key = item.get("public_key", "")
    role = item.get("role") or "agent"
    description = item.get("description", "")

    if not name:
        return {"registered": False, "error": "'name' is required (or set MESH_AGENT_NAME)"}
    try:
        name = _validate_agent_name(name)
    except ValueError as e:
        return {"registered": False, "error": str(e)}

    if not url:
        return {"registered": False, "error": "'url' is required"}
    if not url.startswith(("http://", "https://")):
        return {"registered": False, "error": f"URL must use http/https: {url}"}

    try:
        _validate_target_url(url, allow_loopback=_register_allow_loopback())
    except ValueError as exc:
        return {"registered": False, "error": f"Invalid URL: {exc}"}

    if not public_key:
        # Load the EXISTING local keypair when one exists. Generate only for a
        # brand-new agent — and NEVER over an existing identity: generating here
        # would silently rotate the agent's key and break every peer holding the
        # old one (key-trap guard, kore's catch 2026-10-09).
        existing = auth.existing_public_key(name)
        if existing:
            public_key = existing
        elif get_raw_agent_identity(name):
            return {
                "registered": False,
                "error": (
                    f"Agent '{name}' has an existing mesh identity but no local "
                    "keypair — refusing to generate one (that would silently "
                    "rotate the agent's key). Carry the keypair first, or pass "
                    "public_key explicitly."
                ),
            }
        else:
            public_key, error = auth.get_public_key(name)
            if error:
                return {"registered": False, "error": error}

    if dry_run:
        return {
            "registered": False,
            "dry_run": True,
            "would_register": True,
            "name": name,
        }

    if not overwrite and get_raw_agent_identity(name):
        return {"registered": False, "error": f"Agent '{name}' already exists; set overwrite=True to replace"}

    identity = {
        "id": name,
        "name": name,
        "description": description,
        "role": role,
        "transports": {
            "hermes_webhook": {
                "url": url,
                "auth": {"public_key": public_key},
            },
        },
    }
    try:
        path = write_agent_identity(name, identity)
    except Exception as e:
        return {"registered": False, "error": f"Failed to write identity: {e}"}

    return {"registered": True, "name": name, "path": str(path)}


def handle_mesh_register(args: dict | None = None, **kwargs) -> dict:
    """Register or update an agent identity in the local mesh cache.

    Args:
        name: Agent name (defaults to MESH_AGENT_NAME env var).
        url: Hermes webhook URL for this agent.
        public_key: Optional Ed25519 public key PEM. If omitted, the EXISTING
            local keypair is loaded; a fresh one is generated only for a
            brand-new agent — never over an existing identity.
        role: Optional role description (default "agent").
        description: Optional human-readable description.
        overwrite: Whether to overwrite an existing identity (default False).
        dry_run: Validate and return without writing.
        bulk: Optional list of registration objects to process in one call.
    """
    merged = dict(args) if args else {}
    merged.update(kwargs)

    overwrite = bool(merged.get("overwrite", False))
    dry_run = bool(merged.get("dry_run", False))

    bulk = merged.get("bulk")
    if isinstance(bulk, list) and bulk:
        results = [_register_one({**item}, overwrite, dry_run) for item in bulk]
        ok = all(r.get("registered") or r.get("would_register") for r in results)
        return {"ok": ok, "count": len(results), "results": results}

    return _register_one({**merged}, overwrite, dry_run)


def handle_mesh_health(args: dict | None = None, **kwargs) -> dict:
    """Return mesh health and metrics summary.

    receipt/1: surfaces `receipt_protocol`, `receipt_endpoint`, and the
    write-failure count. `status` degrades while that count is nonzero — a
    receipt write that failed means rows a query cannot positively confirm.
    ``action="clear-receipt-failures"`` clears the durable marker first, then
    the in-memory floor — in-gateway only (a CLI call zeroes no live seat).

    mesh-standing (§A5): ``standing: "standing/1"`` — this seat implements
    Part A (the about/claim/finding tokens + the §A4 exchange budget). The
    finding-budget ledger's write failures surface the same way a marker's do
    (`finding_budget_write_failures`; ``action="clear-finding-budget-failures"``
    clears it).
    """
    merged = dict(args) if args else {}
    merged.update(kwargs)
    from . import receipts as _receipts
    from . import pending_replies as _pending_replies
    from . import finding_budget as _finding_budget
    if merged.get("action") == "clear-receipt-failures":
        result = _receipts.clear_receipt_failures()
        if "error" in result:
            return result
        count, _last_at = _receipts.write_failure_state()
        return {"cleared": True, "receipt_write_failures": count}
    if merged.get("action") == "clear-pending-reply-failures":
        result = _pending_replies.clear_write_failures()
        if "error" in result:
            return result
        pcount, _plast = _pending_replies.write_failure_state()
        return {"cleared": True, "pending_reply_write_failures": pcount}
    if merged.get("action") == "clear-finding-budget-failures":
        result = _finding_budget.clear_write_failures()
        if "error" in result:
            return result
        fbcount, _fblast = _finding_budget.write_failure_state()
        return {"cleared": True, "finding_budget_write_failures": fbcount}
    from . import identity as _identity
    metrics = get_metrics_summary()
    metrics["identity_cache_size"] = len(_identity._IDENTITY_CACHE)
    metrics["outbox_count"] = outbox.outbox_count()
    failures, _last_at = _receipts.write_failure_state()
    pr_failures, _pr_last = _pending_replies.write_failure_state()
    fb_failures, _fb_last = _finding_budget.write_failure_state()
    return {
        "status": (
            "degraded"
            if (failures > 0 or pr_failures > 0 or fb_failures > 0)
            else "healthy"
        ),
        "standing": "standing/1",
        "receipt_protocol": _receipts.PROTOCOL,
        "receipt_endpoint": _receipts.ENDPOINT_PATH,
        "receipt_write_failures": failures,
        "pending_reply_write_failures": pr_failures,
        "finding_budget_write_failures": fb_failures,
        "metrics": metrics,
    }


def handle_mesh_status(args: dict | None = None, **kwargs) -> dict:
    """The family roster's liveness — read-only probe (WO-20261224-12).

    mesh_health is THIS seat's counters; mesh_status is the FAMILY roster.
    See ``hermes_mesh/status.py`` for the contract.
    """
    from . import status as _status

    return _status.build_status(args, **kwargs)


def handle_mesh_receipt(args: dict | None = None, **kwargs) -> dict:
    """Ask a peer for its receipt on a message this seat sent (receipt/1 §A6.3).

    Args:
        agent: the peer to ask (required).
        message_id: the message to ask about; omitted = the peer's `latest`
            row for this seat (the pre-send predecessor shape).
    """
    merged = dict(args) if args else {}
    merged.update(kwargs)
    try:
        agent = _validate_agent_name(str(merged.get("agent") or ""))
    except ValueError as e:
        return {"error": str(e)}
    message_id = merged.get("message_id")
    if message_id is not None:
        message_id = str(message_id)
        if not message_id:
            return {"error": "'message_id' must be a non-empty string"}
    try:
        from_agent = _validate_agent_name(os.getenv("MESH_AGENT_NAME", "hermes-agent"))
    except ValueError as e:
        return {"error": f"Invalid sender name: {e}"}
    from . import auth
    from . import receipts as _receipts
    target_url, error = auth.resolve_target(agent)
    if error:
        return {"answer": "unknown", "target_agent": agent, "error": error}
    signing_material, error = auth.resolve_sender(from_agent, mesh_extra())
    if error:
        return {"answer": "unknown", "target_agent": agent, "error": error}
    return _receipts.query_peer_receipt(
        target_url,
        from_agent,
        signing_material,
        agent,
        message_id=message_id,
        allow_loopback=_webhook_allow_loopback() or _is_local_url(target_url),
    )


def handle_mesh_sessions(args: dict | None = None, **kwargs) -> dict:
    """Peek at a peer's doors without sending (sessions/1 §A4).

    Asks the peer's receipt/1 ``latest`` answer — the same surface a send
    reads — and returns ``{agent, answer, doors, doorless}``: ``answer`` is the
    receipt answer state (``state`` | ``absent`` | ``unknown``); ``doorless``
    is ``True`` when a present answer carries no doors, ``False`` on a roster,
    and ``None`` when the answer is ``unknown`` or unreachable. Sends nothing:
    no message, no delivery, no receipt row.
    """
    merged = dict(args) if args else {}
    merged.update(kwargs)
    try:
        agent = _validate_agent_name(str(merged.get("agent") or ""))
    except ValueError as e:
        return {"error": str(e)}
    try:
        from_agent = _validate_agent_name(os.getenv("MESH_AGENT_NAME", "hermes-agent"))
    except ValueError as e:
        return {"error": f"Invalid sender name: {e}"}
    from . import receipts as _receipts

    answer = _receipts.query_predecessor(agent, from_agent, extra=mesh_extra())
    state = answer.get("answer", "unknown") if isinstance(answer, dict) else "unknown"
    doors = answer.get("doors") if isinstance(answer, dict) else None
    roster = doors if isinstance(doors, list) and doors else []
    result = {"agent": agent, "answer": state}
    if state in ("state", "absent"):
        result["doors"] = roster
        result["doorless"] = not roster
    else:
        result["doors"] = []
        result["doorless"] = None
        err = answer.get("error") if isinstance(answer, dict) else None
        if err:
            result["error"] = err
    return result


def handle_mesh_refresh_identities(args: dict | None = None, **kwargs) -> dict:
    """Clear the identity cache so the next lookup reads from disk or registry.

    Useful after bulk changes to the fleet vault or when an identity was
    edited outside of mesh_register.
    """
    from . import identity as _identity
    _identity.refresh_identities()
    return {"refreshed": True, "cache_size": 0}


def handle_mesh_deregister(args: dict | None = None, **kwargs) -> dict:
    """Deregister an agent from the local mesh cache.

    Args:
        name: Agent name (defaults to MESH_AGENT_NAME env var).
    """
    merged = dict(args) if args else {}
    merged.update(kwargs)

    name = merged.get("name") or os.getenv("MESH_AGENT_NAME", "")
    if not name:
        return {"error": "'name' is required (or set MESH_AGENT_NAME)"}
    try:
        name = _validate_agent_name(name)
    except ValueError as e:
        return {"error": str(e)}

    import shutil
    from .identity import _mesh_agents_root

    agent_dir = _mesh_agents_root() / name
    if not agent_dir.exists():
        return {"deregistered": False, "error": f"Agent '{name}' not found in local cache"}
    try:
        shutil.rmtree(agent_dir)
    except Exception as e:
        return {"deregistered": False, "error": f"Failed to remove identity: {e}"}
    return {"deregistered": True, "name": name, "path": str(agent_dir)}


def handle_mesh_sync(args: dict | None = None, **kwargs) -> dict:
    """Sync one or all peer identities from a mesh-peer-registry to the local cache.

    Args:
        name: Agent name to sync. If omitted, syncs all peers from the registry.
        registry_url: Optional registry URL (defaults to config).
    """
    from . import registry_bridge as _registry_bridge

    merged = dict(args) if args else {}
    merged.update(kwargs)
    extra = dict(mesh_extra(merged.get("extra")))
    if merged.get("registry_url"):
        extra["registry_url"] = merged["registry_url"]

    name = merged.get("name")
    try:
        if name:
            name = _validate_agent_name(name)
    except ValueError as e:
        return {"error": str(e)}

    try:
        if name:
            return _registry_bridge.sync_peer(name, extra)
        # Sync all peers listed in the registry.
        peers = _registry_bridge.list_peers(extra)
        results = []
        for peer in peers:
            try:
                results.append(_registry_bridge.sync_peer(peer.name, extra))
            except Exception as e:
                results.append({"synced": False, "name": getattr(peer, "name", None), "error": str(e)})
        return {"synced": len([r for r in results if r.get("synced")]), "total": len(results), "results": results}
    except Exception as e:
        return {"error": f"Failed to sync from registry: {e}"}


def handle_mesh_publish(args: dict | None = None, **kwargs) -> dict:
    """Publish the local agent's identity to a mesh-peer-registry.

    Args:
        name: Agent name (defaults to MESH_AGENT_NAME env var).
        url: Hermes webhook URL for this agent.
        role: Optional role description (default "agent").
        description: Optional human-readable description.
        ttl: Optional TTL in seconds.
        registry_url: Optional registry URL (defaults to config).
    """
    from . import registry_bridge as _registry_bridge

    merged = dict(args) if args else {}
    merged.update(kwargs)
    extra = dict(mesh_extra(merged.get("extra")))
    if merged.get("registry_url"):
        extra["registry_url"] = merged["registry_url"]

    name = merged.get("name") or os.getenv("MESH_AGENT_NAME", "")
    url = merged.get("url", "")
    role = merged.get("role", "agent")
    description = merged.get("description", "")
    ttl = merged.get("ttl")

    if not name:
        return {"published": False, "error": "'name' is required (or set MESH_AGENT_NAME)"}
    if not url:
        return {"published": False, "error": "'url' is required"}
    try:
        name = _validate_agent_name(name)
    except ValueError as e:
        return {"published": False, "error": str(e)}

    try:
        result = _registry_bridge.publish_peer(name, url, role, description, extra=extra, ttl=ttl)
        return {"published": True, "name": name, "registry": result}
    except Exception as e:
        return {"published": False, "error": f"Failed to publish to registry: {e}"}


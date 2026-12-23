"""mesh_status — the FAMILY roster's liveness (read-only probe).

WO-20261224-12.  ``mesh_health`` is THIS seat's counters; ``mesh_status`` is
the FAMILY roster: for every registered peer, whether its mesh door answers —
plus the capability flags heard from the same answer and this seat's own
last receipt state toward that peer.

Contract (Britney gate, 2026-12-24):

* ``reach`` is an ENUM STRING — ``"online"`` | ``"no_answer"`` | ``"unknown"``
  (never bool|null):
    - ``online``   — the peer's /mesh/receipt answered a signed
      ``{"latest": true}`` query (receipt/1).  The probe sends no message;
      it is the existing pre-send query path.
    - ``no_answer`` — the probe got no answer (timeout / refused /
      unreachable).  An off-host sleeper reads this; a resting state, not
      an alarm.
    - ``unknown``  — we could not ask properly: no receipt path (http-4xx),
      unparseable body, protocol mismatch, signing failure, local error.
* ``error`` — per-peer short tag (timeout | refused | no-route | reset |
  http-404 | unparseable | protocol | bad-answer | signing-failed | dns |
  transport | internal); ``None`` when online.  ``error_detail`` keeps the
  raw text (trimmed) when it differs from the tag.
* capability flags from the same answer: ``protocol`` (``receipt/1``) and
  ``standing`` (``standing/1`` or null).
* ``my_last_state`` / ``my_last_age_s`` / ``my_last_message_id`` — PER-ASKER:
  the latest receipt state for messages THIS seat sent that peer.  Not a
  global busy light; never compare them across peers — they are different
  conversations.
* provenance: ``checked_at`` (when the probe ran), ``ttl_s`` (cache
  lifetime), ``cached`` (true = served from the 45 s in-process cache, so up
  to ttl_s old).
* ``my_last_age_s`` origin: ``checked_at`` minus the receipt answer's ``at``
  row timestamp (the peer's last state-transition row), whole seconds.
* one peer's exception never fails the call — a per-peer try/except turns
  it into ``reach=unknown, error=internal``.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

TTL_S = 45
_MAX_WORKERS = 16

# In-process roster cache: {"expires": epoch, "checked_at": iso, "peers": list}
_CACHE: dict = {"expires": 0.0, "checked_at": None, "peers": None}
_CACHE_LOCK = threading.Lock()


def _fmt_epoch(epoch: float) -> str:
    return datetime.fromtimestamp(epoch).astimezone().isoformat(timespec="seconds")


def _parse_at(value):
    """Epoch seconds for an ISO-8601 ``at`` value, or None."""
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:  # no offset — treat as UTC, never a host-local guess
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _roster() -> list[dict]:
    """The family roster from the identity vault (name / role / platform / url)."""
    from .identity import vault

    out = []
    for ident in vault.list():
        out.append(
            {
                "name": getattr(ident, "name", "") or "",
                "role": getattr(ident, "role", "") or "",
                "platform": getattr(ident, "platform", "") or "",
                "url": getattr(ident, "url", "") or "",
            }
        )
    return out


def _probe_context() -> tuple:
    """(from_agent, signing_material, error) for this seat."""
    from . import auth
    from .common import mesh_extra

    from_agent = os.getenv("MESH_AGENT_NAME", "hermes-agent")
    signing_material, error = auth.resolve_sender(from_agent, mesh_extra())
    return from_agent, signing_material, error


def _probe_peer(url: str, name: str, from_agent: str, signing_material: str, allow_loopback: bool):
    """One signed receipt/1 ``latest`` query — the probe (sends no message)."""
    from . import receipts as _receipts

    return _receipts.query_peer_receipt(
        url,
        from_agent,
        signing_material,
        name,
        message_id=None,
        allow_loopback=allow_loopback,
    )


def _classify_error(err: str) -> tuple:
    """(reach, tag) for a probe error string."""
    s = (err or "").lower()
    if s.startswith("http-"):
        return "unknown", err.strip()[:40]
    if s in ("signing-failed", "unparseable", "protocol", "bad-answer"):
        return "unknown", s
    if "timed out" in s or "timeout" in s:
        return "no_answer", "timeout"
    if "refused" in s:
        return "no_answer", "refused"
    if "no route to host" in s:
        return "no_answer", "no-route"
    if "reset" in s:
        return "no_answer", "reset"
    if (
        "name or service not known" in s
        or "name resolution" in s
        or "nodename nor servname" in s
        or "getaddrinfo" in s
    ):
        return "unknown", "dns"
    return "unknown", "transport"


def _base_record(ident: dict) -> dict:
    return {
        "name": ident.get("name", ""),
        "role": ident.get("role", ""),
        "platform": ident.get("platform", ""),
        "url": ident.get("url", ""),
        "reach": "unknown",
        "error": None,
        "error_detail": None,
        "protocol": None,
        "standing": None,
        "my_last_state": None,
        "my_last_age_s": None,
        "my_last_message_id": None,
        "probe_ms": None,
    }


def _fold(ident: dict, ans: dict, checked_epoch: float) -> dict:
    """One peer's record from its receipt answer (or probe error)."""
    rec = _base_record(ident)
    if not isinstance(ans, dict):
        rec["error"] = "internal"
        return rec
    answer = ans.get("answer")
    if answer in ("state", "absent"):
        rec["reach"] = "online"
        rec["protocol"] = ans.get("protocol") or None
        rec["standing"] = ans.get("standing") or None
        if answer == "state":
            rec["my_last_state"] = ans.get("state")
            rec["my_last_message_id"] = ans.get("message_id")
            at = _parse_at(ans.get("at"))
            if at is not None:
                rec["my_last_age_s"] = max(0, int(checked_epoch - at))
        return rec
    raw = str(ans.get("error") or "unknown")
    reach, tag = _classify_error(raw)
    rec["reach"] = reach
    rec["error"] = tag
    rec["error_detail"] = raw[:200] if raw != tag else None
    return rec


def _build_fresh() -> tuple:
    """Probe the whole roster once. Returns (peers_sorted, checked_at_iso)."""
    checked_epoch = time.time()
    roster = _roster()
    from_agent, signing_material, sign_err = _probe_context()

    if sign_err or not signing_material:
        peers = []
        for ident in roster:
            rec = _base_record(ident)
            rec["error"] = "signing-failed"
            rec["error_detail"] = str(sign_err)[:200] if sign_err else None
            peers.append(rec)
        return sorted(peers, key=lambda p: p["name"]), _fmt_epoch(checked_epoch)

    from .session_relay import _is_local_url, _webhook_allow_loopback

    from_agent_s = str(from_agent or "")

    def _one(ident: dict) -> dict:
        try:
            allow = _webhook_allow_loopback() or _is_local_url(ident.get("url") or "")
            t0 = time.perf_counter()
            ans = _probe_peer(ident.get("url") or "", ident.get("name") or "",
                              from_agent_s, signing_material, allow)
            rec = _fold(ident, ans, checked_epoch)
            rec["probe_ms"] = int(round((time.perf_counter() - t0) * 1000))
            return rec
        except Exception as exc:  # noqa: BLE001 — one peer must never fail the call
            rec = _base_record(ident)
            rec["error"] = "internal"
            rec["error_detail"] = str(exc)[:200]
            return rec

    workers = min(_MAX_WORKERS, max(1, len(roster)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        peers = list(pool.map(_one, roster))
    return sorted(peers, key=lambda p: p["name"]), _fmt_epoch(checked_epoch)


def build_status(args: dict | None = None, **kwargs) -> dict:
    """mesh_status — the family roster's liveness (see module docstring)."""
    merged = dict(args) if args else {}
    merged.update(kwargs)

    wanted = None
    names = merged.get("names")
    if isinstance(names, (list, tuple)) and names:
        wanted = {str(n) for n in names if str(n)}

    with _CACHE_LOCK:
        now = time.time()
        if _CACHE["peers"] is not None and now < _CACHE["expires"]:
            peers = _CACHE["peers"]
            checked_at = _CACHE["checked_at"]
            cached = True
        else:
            peers, checked_at = _build_fresh()
            _CACHE.update(
                {"expires": time.time() + TTL_S, "checked_at": checked_at, "peers": peers}
            )
            cached = False

    if wanted is not None:
        peers = [p for p in peers if p.get("name") in wanted]

    summary = {
        "total": len(peers),
        "online": sum(1 for p in peers if p.get("reach") == "online"),
        "no_answer": sum(1 for p in peers if p.get("reach") == "no_answer"),
        "unknown": sum(1 for p in peers if p.get("reach") == "unknown"),
    }
    return {
        "checked_at": checked_at,
        "ttl_s": TTL_S,
        "cached": cached,
        "summary": summary,
        "peers": peers,
    }

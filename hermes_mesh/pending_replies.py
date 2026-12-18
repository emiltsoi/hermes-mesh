"""Mesh pending-reply markers (WO-20261215-2) — the sender's own record of an
unanswered ``reply=yes``.

§Pending-Reply (mesh-discipline, fleet law, Emil-directed 2026-09-16): after
sending a peer a ``reply=yes`` message, send nothing further to that peer until
their reply arrives. This module is the instrument: one entry per pending
outbound message id, set when a ``reply=yes`` message is delivered (or its
delivery is unconfirmed), cleared when an answer arrives by ref, on
``reply=end``, or by an explicit recorded override.

Three-valued: ``clear`` | ``pending`` | ``unknown``. A failed check prints
``unknown``, never ``clear``. A write failure of the marker is LOUD, never
swallowed. A stale marker costs a warning and never a wedge. No TTL decay.

Storage: ``<profile>/mesh-pending-replies.json`` — MESH_PENDING_REPLIES_FILE
wins — where profile = HERMES_HOME (default ``~/.hermes``), matching
receipts' convention. Durable write-failure marker beside it:
``<profile>/mesh-pending-replies.write-failures.json``. A dedicated ``.lock``
beside the ledger serialises writers (flock); the write is atomic
(tmp + os.replace).
"""

from __future__ import annotations

import fcntl
import json
import logging
import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

STATE_VERSION = 1

_MEM_FAILURES = 0
_MEM_LAST_FAILURE_AT = 0.0

_WRITE_FAILURE_MARKER = ".write-failures.json"


# ---------------------------------------------------------------------------
# paths
# ---------------------------------------------------------------------------

def ledger_path() -> Path:
    """The pending-reply ledger — MESH_PENDING_REPLIES_FILE wins, else
    <profile>/mesh-pending-replies.json."""
    override = os.environ.get("MESH_PENDING_REPLIES_FILE")
    if override:
        return Path(override).expanduser()
    return (
        Path(os.environ.get("HERMES_HOME", "~/.hermes")).expanduser()
        / "mesh-pending-replies.json"
    )


def failure_marker_path() -> Path:
    """<profile>/mesh-pending-replies.write-failures.json (same stem as the ledger)."""
    return ledger_path().with_suffix(_WRITE_FAILURE_MARKER)


def _lock_path(path: Path) -> Path:
    return path.with_name(path.name + ".lock")


@contextmanager
def _lock(path: Path):
    """Exclusive flock on a dedicated lock file beside the ledger."""
    lock_path = _lock_path(path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(lock_path, "a+")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()


# ---------------------------------------------------------------------------
# write-failure accounting (LOUD — a write failure must never be swallowed)
# ---------------------------------------------------------------------------

def _durable_failures() -> tuple:
    try:
        data = json.loads(failure_marker_path().read_text(encoding="utf-8"))
        return int(data.get("count", 0)), float(data.get("last_at", 0.0))
    except Exception:  # noqa: BLE001 — absent/unreadable marker = no durable count
        return 0, 0.0


def write_failure_state() -> tuple:
    """(pending_reply_write_failures, last_failure_at) for mesh_health."""
    dcount, dlast = _durable_failures()
    return max(dcount, _MEM_FAILURES), max(dlast, _MEM_LAST_FAILURE_AT)


def _note_write_failure(where: str) -> None:
    """Bump the in-memory floor, persist it best-effort, and say so loudly."""
    global _MEM_FAILURES, _MEM_LAST_FAILURE_AT
    _MEM_FAILURES += 1
    _MEM_LAST_FAILURE_AT = time.time()
    logger.warning(
        "[mesh] pending-reply marker write FAILED (%s) — the §Pending-Reply "
        "obligation this call was recording is NOT on file",
        where,
    )
    count, last_at = write_failure_state()
    try:
        marker = failure_marker_path()
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(
            json.dumps({"count": count, "last_at": last_at}), encoding="utf-8"
        )
    except OSError:
        pass  # the in-memory floor stands for the life of the process


def clear_write_failures() -> dict:
    """Operator clear — unlink the durable marker FIRST, then zero the floor."""
    global _MEM_FAILURES, _MEM_LAST_FAILURE_AT
    try:
        failure_marker_path().unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        return {"error": f"could not clear durable failure marker: {exc}"}
    _MEM_FAILURES = 0
    _MEM_LAST_FAILURE_AT = 0.0
    return {"cleared": True}


# ---------------------------------------------------------------------------
# state IO
# ---------------------------------------------------------------------------

def _blank_state() -> dict:
    return {"version": STATE_VERSION, "pending": [], "overrides": []}


def _load() -> tuple:
    """Return ``(state, error, missing)``.

    ``(state, None, False)`` clean read; ``(_blank, None, True)`` absent file;
    ``(None, reason, False)`` unreadable/corrupt — the caller must answer
    ``unknown`` (never clear).
    """
    path = ledger_path()
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return _blank_state(), None, True
    except OSError as exc:
        return None, f"ledger unreadable: {exc}", False
    try:
        state = json.loads(raw)
    except (ValueError, TypeError) as exc:
        return None, f"ledger corrupt: {exc}", False
    if not isinstance(state, dict) or not isinstance(state.get("pending"), list):
        return None, "ledger corrupt: unexpected shape", False
    if not isinstance(state.get("overrides"), list):
        state["overrides"] = []
    return state, None, False


def _write_state(state: dict, where: str) -> bool:
    """Atomic write; on failure the counter/marker + warning are LOUD."""
    path = ledger_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        return True
    except OSError as exc:
        _note_write_failure(f"{where}: {exc}")
        return False


def _quarantine_corrupt() -> None:
    """Move an unreadable ledger aside so a fresh one can be written."""
    try:
        path = ledger_path()
        if path.exists():
            path.replace(path.with_name(path.name + ".corrupt"))
    except OSError:
        pass


def _load_for_write() -> dict:
    """Load for a mutating op: a corrupt ledger is quarantined, not fatal."""
    state, err, _missing = _load()
    if state is None:
        logger.warning(
            "[mesh] pending-reply ledger corrupt (%s) — quarantining and starting fresh",
            err,
        )
        _quarantine_corrupt()
        return _blank_state()
    return state


# ---------------------------------------------------------------------------
# check — the three-valued pre-send view
# ---------------------------------------------------------------------------

def check(peer: str) -> dict:
    """Pre-send view for *peer*: ``state`` in clear | pending | unknown.

    - ``clear``   — ledger read cleanly; no live entry for this peer.
    - ``pending`` — entries exist for this peer (count, oldest, note).
    - ``unknown`` — the check could not complete (unreadable/corrupt ledger, or a
      missing ledger while write failures are on record). Never rendered clear.
    """
    peer_s = str(peer or "").strip().lower()
    state, err, missing = _load()
    if state is None:
        return {
            "state": "unknown",
            "peer": peer_s,
            "note": f"pending-reply check failed: {err} — this is NOT a clear",
        }
    entries = [
        e for e in state.get("pending", [])
        if isinstance(e, dict) and str(e.get("peer", "")).lower() == peer_s
    ]
    if not entries:
        failures, _ = write_failure_state()
        if missing and failures > 0:
            return {
                "state": "unknown",
                "peer": peer_s,
                "note": (
                    "pending-reply ledger missing while write failures are on "
                    "record — absence is not evidence of clear"
                ),
            }
        return {"state": "clear", "peer": peer_s}

    now = time.time()
    oldest = min(entries, key=lambda e: float(e.get("sent_at", 0.0) or 0.0))
    sent_at = float(oldest.get("sent_at", 0.0) or 0.0)
    age_s = round(max(0.0, now - sent_at), 1)
    return {
        "state": "pending",
        "peer": peer_s,
        "count": len(entries),
        "oldest": {
            "id": oldest.get("id"),
            "sent_at": sent_at,
            "age_s": age_s,
        },
        "note": (
            f"you have an unanswered reply=yes to {peer_s} "
            f"(id {oldest.get('id')}, {int(age_s)}s ago) — §Pending-Reply: send "
            "nothing further until it arrives; an inbound reply with that ref, "
            "reply=end, or an explicit override_pending clears it"
        ),
    }


# ---------------------------------------------------------------------------
# SET
# ---------------------------------------------------------------------------

def note_sent(
    task_id: str,
    peer: str,
    *,
    action: str = "",
    thread: Optional[str] = None,
) -> bool:
    """Record a delivered (or unconfirmed) reply=yes as a pending obligation."""
    if not task_id or not peer:
        return False
    peer_s = str(peer).strip().lower()
    path = ledger_path()
    try:
        with _lock(path):
            state = _load_for_write()
            pending = state.setdefault("pending", [])
            if any(isinstance(e, dict) and e.get("id") == task_id for e in pending):
                return True  # already recorded
            pending.append(
                {
                    "id": str(task_id),
                    "peer": peer_s,
                    "action": str(action or ""),
                    "thread": str(thread) if thread else None,
                    "sent_at": time.time(),
                }
            )
            return _write_state(state, "note_sent")
    except Exception as exc:  # noqa: BLE001 — marker must never raise into a send
        _note_write_failure(f"note_sent: {exc}")
        return False


# ---------------------------------------------------------------------------
# CLEAR
# ---------------------------------------------------------------------------

def _clear_where(predicate, *, where: str) -> int:
    path = ledger_path()
    try:
        with _lock(path):
            state = _load_for_write()
            before = state.get("pending", [])
            kept = [
                e for e in before
                if not (isinstance(e, dict) and predicate(e))
            ]
            cleared = len(before) - len(kept)
            if not cleared:
                return 0
            state["pending"] = kept
            _write_state(state, where)
            return cleared
    except Exception as exc:  # noqa: BLE001
        _note_write_failure(f"{where}: {exc}")
        return 0


def clear_by_ref(ref: str, *, sender: Optional[str] = None) -> int:
    """An inbound message whose ref == a pending id clears that entry, whatever
    its reply value. When *sender* is given it must match the entry's peer."""
    if not ref:
        return 0
    sender_s = str(sender).strip().lower() if sender else None

    def _match(e: dict) -> bool:
        if e.get("id") != ref:
            return False
        if sender_s is not None and str(e.get("peer", "")).lower() != sender_s:
            return False
        return True

    return _clear_where(_match, where="clear_by_ref")


def clear_for_peer(peer: str) -> int:
    """``reply=end`` from *peer* closes the obligation to that peer."""
    if not peer:
        return 0
    peer_s = str(peer).strip().lower()

    return _clear_where(
        lambda e: str(e.get("peer", "")).lower() == peer_s,
        where="clear_for_peer",
    )


def apply_override(peer: str, reason: str) -> dict:
    """Recorded explicit override: append the record, clear that peer's entries."""
    if not peer or not isinstance(reason, str) or not reason.strip():
        return {"overridden": False, "cleared": 0}
    peer_s = str(peer).strip().lower()
    path = ledger_path()
    try:
        with _lock(path):
            state = _load_for_write()
            before = state.get("pending", [])
            kept = [
                e for e in before
                if not (isinstance(e, dict) and str(e.get("peer", "")).lower() == peer_s)
            ]
            cleared_ids = [
                e.get("id") for e in before
                if isinstance(e, dict) and str(e.get("peer", "")).lower() == peer_s
            ]
            cleared = len(cleared_ids)
            state["pending"] = kept
            state.setdefault("overrides", []).append(
                {
                    "peer": peer_s,
                    "at": time.time(),
                    "reason": reason.strip(),
                    "cleared": cleared_ids,
                }
            )
            ok = _write_state(state, "apply_override")
            return {"overridden": bool(ok), "cleared": cleared}
    except Exception as exc:  # noqa: BLE001
        _note_write_failure(f"apply_override: {exc}")
        return {"overridden": False, "cleared": 0}

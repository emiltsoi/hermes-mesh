"""Mesh finding budget (WO-20261218-5) — the per-seat ledger of finding-class
messages, and §A4's exchange budget: 2 per (unordered pair, path).

A message counts **iff it carries ``finding=1``** — sender-declared. The local
seat counts its own outbound ``finding=1`` messages **and** the inbound
``finding=1`` messages from that peer under ONE key, so the count is the same
from either seat's view (the pair is unordered; a direction does not double it).

The key is ``(peer, path)``: the ``path`` part of ``about``, **sha ignored** — a
round's fix changes the sha, and a per-sha key would reset the budget exactly
while the loop is running. A finding with no ``about`` keys on the pair ALONE
and the refusal says so (``key: "pair"``) — never silently rendered as the
stronger key.

A count increments **only for a message accepted for delivery** (delivered or
unconfirmed — the same acceptance receipt/1 uses). A refused or failed send
never counts.

Storage: ``<profile>/mesh-finding-budget.json`` — MESH_FINDING_BUDGET_FILE wins —
where profile = HERMES_HOME (default ``~/.hermes``), matching receipts' and
pending_replies' convention. Shape::

    {version,
     counts: [{peer, path|null, count, updated_at}],
     resets: [{peer, path|null, at, wo_id}]}

The durable write-failure marker is
``<profile>/mesh-finding-budget.write-failures.json``.

Same primitives as pending_replies.py: a dedicated ``.lock`` beside the ledger
serialises writers (flock), the write is atomic (tmp + fsync + os.replace). A
write failure is LOUD — warning, counter, health, degraded status — and never
raises into the send path: the budget is a nudge, not a wall.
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

#: §A4.1 — the exchange budget: 2 finding-class messages per (unordered pair, path).
LIMIT = 2

_MEM_FAILURES = 0
_MEM_LAST_FAILURE_AT = 0.0

_WRITE_FAILURE_MARKER = ".write-failures.json"


# ---------------------------------------------------------------------------
# paths
# ---------------------------------------------------------------------------

def ledger_path() -> Path:
    """The finding-budget ledger — MESH_FINDING_BUDGET_FILE wins, else
    <profile>/mesh-finding-budget.json."""
    override = os.environ.get("MESH_FINDING_BUDGET_FILE")
    if override:
        return Path(override).expanduser()
    return (
        Path(os.environ.get("HERMES_HOME", "~/.hermes")).expanduser()
        / "mesh-finding-budget.json"
    )


def failure_marker_path() -> Path:
    """<profile>/mesh-finding-budget.write-failures.json (same stem as the ledger)."""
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
    """(finding_budget_write_failures, last_failure_at) for mesh_health."""
    dcount, dlast = _durable_failures()
    return max(dcount, _MEM_FAILURES), max(dlast, _MEM_LAST_FAILURE_AT)


def _note_write_failure(where: str) -> None:
    """Bump the in-memory floor, persist it best-effort, and say so loudly."""
    global _MEM_FAILURES, _MEM_LAST_FAILURE_AT
    _MEM_FAILURES += 1
    _MEM_LAST_FAILURE_AT = time.time()
    logger.warning(
        "[mesh] finding-budget ledger write FAILED (%s) — the §A4 exchange "
        "budget this call was recording is NOT on file",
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
    return {"version": STATE_VERSION, "counts": [], "resets": []}


def _load() -> tuple:
    """Return ``(state, error, missing)``.

    ``(state, None, False)`` clean read; ``(_blank, None, True)`` absent file;
    ``(None, reason, False)`` unreadable/corrupt — the caller treats the count as
    0 (a nudge must not wedge the channel) and the warning is logged.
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
    if not isinstance(state, dict) or not isinstance(state.get("counts"), list):
        return None, "ledger corrupt: unexpected shape", False
    if not isinstance(state.get("resets"), list):
        state["resets"] = []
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
            "[mesh] finding-budget ledger corrupt (%s) — quarantining and starting fresh",
            err,
        )
        _quarantine_corrupt()
        return _blank_state()
    return state


# ---------------------------------------------------------------------------
# the key — (peer, path), the unordered pair; path = the about's path, sha ignored
# ---------------------------------------------------------------------------

def _norm_key(peer, path) -> tuple:
    peer_s = str(peer or "").strip().lower()
    path_val = path if (isinstance(path, str) and path) else None
    return peer_s, path_val


def key_name(path) -> str:
    """The §A4.2 key name a refusal must say out loud."""
    return "pair-path" if (isinstance(path, str) and path) else "pair"


def count_for(peer: str, path: Optional[str]) -> int:
    """The current count for (peer, path). A corrupt/unreadable ledger counts as
    0 — the budget is a nudge, not a wall — and the read failure is logged."""
    peer_s, path_val = _norm_key(peer, path)
    if not peer_s:
        return 0
    state, err, _missing = _load()
    if state is None:
        logger.warning(
            "[mesh] finding-budget ledger unreadable (%s) — count read as 0", err
        )
        return 0
    for entry in state.get("counts", []):
        if (
            isinstance(entry, dict)
            and str(entry.get("peer", "")).lower() == peer_s
            and entry.get("path") == path_val
        ):
            try:
                return int(entry.get("count", 0) or 0)
            except (TypeError, ValueError):
                return 0
    return 0


def record_finding(peer: str, path: Optional[str]) -> bool:
    """Increment (peer, path) by one — the §A4.1 count.

    Called at acceptance (outbound, delivered/unconfirmed) and on inbound
    receipt of a finding=1 envelope. Never raises; a write failure is LOUD.
    """
    peer_s, path_val = _norm_key(peer, path)
    if not peer_s:
        return False
    try:
        ledger = ledger_path()
        with _lock(ledger):
            state = _load_for_write()
            counts = state.setdefault("counts", [])
            now = time.time()
            for entry in counts:
                if (
                    isinstance(entry, dict)
                    and str(entry.get("peer", "")).lower() == peer_s
                    and entry.get("path") == path_val
                ):
                    entry["count"] = int(entry.get("count", 0) or 0) + 1
                    entry["updated_at"] = now
                    break
            else:
                counts.append(
                    {
                        "peer": peer_s,
                        "path": path_val,
                        "count": 1,
                        "updated_at": now,
                    }
                )
            return _write_state(state, "record_finding")
    except Exception as exc:  # noqa: BLE001 — a budget write must never raise into a send
        _note_write_failure(f"record_finding: {exc}")
        return False


def reset(peer: str, path: Optional[str], wo_id: str) -> dict:
    """The §A4.3 reset — an explicit, recorded act.

    Appends ``{peer, path|null, at, wo_id}`` to ``resets`` and zeroes that key's
    count; the send then proceeds. ``wo_id`` is recorded as given — the substrate
    cannot see the WO ledger and never validates it. Never raises.
    """
    peer_s, path_val = _norm_key(peer, path)
    wo = wo_id.strip() if isinstance(wo_id, str) else ""
    if not peer_s or not wo:
        return {"reset": False, "zeroed": 0}
    try:
        ledger = ledger_path()
        with _lock(ledger):
            state = _load_for_write()
            zeroed = 0
            for entry in state.setdefault("counts", []):
                if (
                    isinstance(entry, dict)
                    and str(entry.get("peer", "")).lower() == peer_s
                    and entry.get("path") == path_val
                ):
                    try:
                        zeroed = int(entry.get("count", 0) or 0)
                    except (TypeError, ValueError):
                        zeroed = 0
                    entry["count"] = 0
                    entry["updated_at"] = time.time()
            state.setdefault("resets", []).append(
                {"peer": peer_s, "path": path_val, "at": time.time(), "wo_id": wo}
            )
            ok = _write_state(state, "reset")
            return {"reset": bool(ok), "zeroed": zeroed, "wo_id": wo}
    except Exception as exc:  # noqa: BLE001 — never raises into the send path
        _note_write_failure(f"reset: {exc}")
        return {"reset": False, "zeroed": 0}

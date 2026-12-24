"""Mesh delivery receipts (receipt/1) — the receiver's own record of what it did
with a message.

A receipt is a fact about the RECEIVER: written by the receiver, served by the
receiver, and asked for by the sender. The record is append-only — one row per
state transition (`delivered` → `turn_started` → `turn_completed` /
`turn_aborted`), order is append order (oldest retained generation to live file,
line order within each), and `at` is never the ordering key.

Storage (SPEC rev5 §B2): ``<profile>/mesh-receipts/<target_agent>.jsonl`` where
``<profile>`` is ``Path(os.environ.get("HERMES_HOME", "~/.hermes")).expanduser()``,
overridable by ``MESH_RECEIPTS_DIR``. The durable write-failure marker is
``<profile>/mesh-receipts/.write-failures.json``. Rotation is 16 MiB / 3 retained
generations; a query scans the live file and the retained generations in append
order. Appends hold an exclusive flock on a dedicated non-rotated
``<target_agent>.lock`` — locking the data file itself would race ``os.rename()``.

A corrupt or torn line anywhere in the scanned files poisons every answer to
``unknown``: the fold can no longer prove completeness for ANY message, and
silently skipping a line is how a lost `delivered` row becomes a confident
`absent`.
"""
from __future__ import annotations

import fcntl
import json
import logging
import os
import time
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse, urlunparse

from .coalesce import peer_stem

logger = logging.getLogger(__name__)

PROTOCOL = "receipt/1"
ENDPOINT_PATH = "/mesh/receipt"
QUERY_TIMEOUT_S = 1.5          # the whole pre-send query budget, 0 retries
TIMESTAMP_WINDOW_S = 300       # ±5 min on X-Mesh-Timestamp
RATE_LIMIT_PER_MINUTE = 60     # on by default, separate from the send-path limiter

RECEIPT_MAX_BYTES = 16 * 1024 * 1024
RECEIPT_MAX_GENERATIONS = 3

DEFAULT_BLOCK_MAX_AGE_S = 900.0
MIN_BLOCK_MAX_AGE_S = 60.0

_STATES = {"delivered", "turn_started", "turn_completed", "turn_aborted"}
_BLOCKING_STATES = {"delivered", "turn_started"}

_FAILURE_MARKER = ".write-failures.json"


def receipts_root() -> Path:
    """The receipt directory — MESH_RECEIPTS_DIR wins, else <profile>/mesh-receipts."""
    override = os.environ.get("MESH_RECEIPTS_DIR")
    if override:
        return Path(override).expanduser()
    return Path(os.environ.get("HERMES_HOME", "~/.hermes")).expanduser() / "mesh-receipts"


def _now_iso() -> str:
    """ISO-8601 with offset and milliseconds — the `at` row field's shape."""
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="milliseconds")


def _parse_at(value) -> Optional[float]:
    """Epoch seconds for an ISO-8601 `at`, or None when it cannot be read."""
    try:
        dt = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        return None
    return dt.timestamp()


def sign_input(timestamp: str, asker: str, body: bytes) -> bytes:
    """The exact byte string a receipt query signs (SPEC §A6.1).

    Literal LF bytes; the path line is the LITERAL canonical string
    ``/mesh/receipt`` regardless of any URL prefix the peer is mounted under.
    """
    return f"{timestamp}\nPOST\n{ENDPOINT_PATH}\n{asker}\n".encode("utf-8") + body


def receipt_url_for(webhook_url: str) -> str:
    """The peer's receipt endpoint — webhook URL with its final path segment
    replaced by ``receipt`` (SPEC §A6.2, normative fallback)."""
    parsed = urlparse(webhook_url)
    stripped = (parsed.path or "").rstrip("/")
    if not stripped:
        new_path = ENDPOINT_PATH
    else:
        head, _, _last = stripped.rpartition("/")
        new_path = f"{head}/receipt" if head else "/receipt"
    return urlunparse(parsed._replace(path=new_path, query="", fragment=""))


class ReceiptStore:
    """Append-only per-agent receipt store plus the write-failure accounting.

    The in-memory tail index (``_by_id`` / ``_delivered_seq``) is fed
    incrementally: appends index their own row, and ``_sync`` consumes only the
    bytes appended since the last scan. When the file SET changes — a rotation
    or a prune — the index is rebuilt whole, because a renamed file's rows must
    not be double-counted and a pruned file's rows must not linger.
    """

    def __init__(self, root: Optional[str] = None) -> None:
        self._root_override = Path(root).expanduser() if root else None
        self._write_failures = 0
        self._last_failure_at = 0.0
        self._files_seen: list[str] = []
        self._offsets: dict[str, int] = {}
        self._corrupt: set[str] = set()
        self._by_id: dict[str, list[dict]] = {}
        self._delivered_seq: list[tuple] = []
        self._newest_at = 0.0          # newest parseable `at` in this agent's file
        self._last_pos: dict[str, int] = {}   # message_id -> append counter of its LAST row
        self._seq = 0                          # append-order counter (drop-in seat activity)

    @property
    def root(self) -> Path:
        return self._root_override or receipts_root()

    # -- paths -----------------------------------------------------------
    def _live_path(self, agent: str) -> Path:
        return self.root / f"{peer_stem(agent)}.jsonl"

    def _lock_path(self, agent: str) -> Path:
        return self.root / f"{peer_stem(agent)}.lock"

    def _marker_path(self) -> Path:
        return self.root / _FAILURE_MARKER

    def _files(self, agent: str) -> list[Path]:
        """The scanned set in append order: retained generations, then live."""
        stem = peer_stem(agent)
        root = self.root
        live = root / f"{stem}.jsonl"
        try:
            gens = sorted(
                (p for p in root.glob(f"{stem}.*.jsonl") if p.is_file()),
                key=lambda p: p.name,
            )
        except OSError:
            gens = []
        gens = gens[-RECEIPT_MAX_GENERATIONS:]
        files = list(gens)
        if live.is_file():
            files.append(live)
        return files

    # -- failure accounting ----------------------------------------------
    def _durable_failures(self) -> tuple:
        try:
            data = json.loads(self._marker_path().read_text(encoding="utf-8"))
            return int(data.get("count", 0)), float(data.get("last_at", 0.0))
        except Exception:
            return 0, 0.0

    def failure_state(self) -> tuple:
        """(count, last_at_epoch): ``max(durable, in-memory)`` on both fields."""
        dcount, dlast = self._durable_failures()
        return max(dcount, self._write_failures), max(dlast, self._last_failure_at)

    def _note_write_failure(self) -> None:
        """Bump the in-memory floor and try to persist it — best effort.

        On a filesystem that can hold neither (ENOSPC, read-only) the seat
        cannot durably record its own failure; the in-memory value stands for
        the life of the process. That is a named residual, not a silent miss.
        """
        self._write_failures += 1
        self._last_failure_at = time.time()
        count, last_at = self.failure_state()
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            self._marker_path().write_text(
                json.dumps({"count": count, "last_at": last_at}), encoding="utf-8"
            )
        except OSError:
            pass

    def clear_failures(self) -> dict:
        """Unlink the durable marker FIRST, then zero the in-memory floor.

        An OSError on the unlink is reported as an error — deleting the marker
        alone would leave the in-memory floor standing, and a durable clear
        that cannot clear must not report success.
        """
        try:
            self._marker_path().unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            return {"error": f"could not clear durable failure marker: {exc}"}
        self._write_failures = 0
        self._last_failure_at = 0.0
        return {"cleared": True}

    # -- append ----------------------------------------------------------
    def append(
        self,
        agent: str,
        *,
        message_id: str,
        sender: str,
        state: str,
        session=None,
        ref=None,
        reply: str = "no",
        kind: str = "message",
        at: Optional[str] = None,
    ) -> bool:
        """Append one state-transition row. Returns False on write failure —
        the failure itself is then recorded (counter + durable marker)."""
        row = {
            "message_id": message_id,
            "target_agent": agent,
            "session": session,
            "state": state,
            "at": at or _now_iso(),
            "sender": sender,
            "ref": ref,
            "reply": reply,
            "kind": kind,
        }
        line = (json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n").encode(
            "utf-8"
        )
        live = self._live_path(agent)
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            with open(self._lock_path(agent), "a+b") as lock_fh:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
                try:
                    self._rotate_if_needed(live)
                    with open(live, "ab") as fh:
                        fh.write(line)
                finally:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        except OSError as exc:
            logger.warning("[mesh] receipt write failed for %s: %s", message_id, exc)
            self._note_write_failure()
            return False
        # The row is durable — index it directly so the next query needs no rescan.
        # _files_seen is deliberately NOT refreshed here: if rotation just ran,
        # the set changed and _sync's whole-rebuild is exactly what keeps the
        # index from double-counting a renamed file's rows.
        try:
            self._offsets[str(live)] = live.stat().st_size
        except OSError:
            pass
        self._index_row(row)
        return True

    def _rotate_if_needed(self, live: Path) -> None:
        """Rename an oversized live file aside as a timestamped generation.

        The consumed byte offset follows the rename so the renamed content is
        never re-indexed, then generations beyond the cap are pruned.
        """
        try:
            st = live.stat()
        except OSError:
            return
        if st.st_size <= RECEIPT_MAX_BYTES:
            return
        root = live.parent
        stem = live.name[: -len(".jsonl")]
        stamp = time.strftime("%Y%m%dT%H%M%S", time.localtime())
        rotated = root / f"{stem}.{stamp}.jsonl"
        n = 0
        while rotated.exists():
            n += 1
            rotated = root / f"{stem}.{stamp}.{n}.jsonl"
        os.rename(live, rotated)
        self._offsets[str(rotated)] = self._offsets.pop(str(live), 0)
        # Prune to RECEIPT_MAX_GENERATIONS rotated files, oldest names first —
        # names carry the rotation stamp, so name order is append order.
        gens = sorted(
            (p for p in root.glob(f"{stem}.*.jsonl") if p.is_file()),
            key=lambda p: p.name,
        )
        excess = len(gens) - RECEIPT_MAX_GENERATIONS
        for old in gens[: max(0, excess)]:
            try:
                old.unlink()
            except OSError:
                continue

    # -- index -----------------------------------------------------------
    def _index_row(self, row: dict) -> None:
        mid = row.get("message_id")
        state = row.get("state")
        if not isinstance(mid, str) or not mid or state not in _STATES:
            raise ValueError("receipt row is missing message_id or a valid state")
        self._by_id.setdefault(mid, []).append(row)
        self._seq += 1
        self._last_pos[mid] = self._seq
        at = _parse_at(row.get("at"))
        if at is not None:
            self._newest_at = max(self._newest_at, at)
        if state == "delivered" and row.get("kind") != "dsn":
            self._delivered_seq.append((row.get("sender"), mid))

    def _sync(self, agent: str) -> None:
        """Feed the tail index — incrementally when the file set is unchanged,
        by full rebuild when a generation appeared or vanished."""
        try:
            files = self._files(agent)
        except OSError:
            files = []
        names = [str(p) for p in files]
        if names != self._files_seen:
            self._files_seen = names
            self._offsets = {}
            self._corrupt = set()
            self._by_id = {}
            self._delivered_seq = []
            self._newest_at = 0.0
            self._last_pos = {}
            self._seq = 0
        for path in files:
            name = str(path)
            offset = self._offsets.get(name, 0)
            try:
                size = path.stat().st_size
            except OSError:
                self._corrupt.add(name)
                continue
            if size < offset:        # file was replaced/truncated — rescan whole
                offset = 0
            if size == offset:
                continue
            try:
                with open(path, "rb") as fh:
                    fh.seek(offset)
                    data = fh.read()
            except OSError:
                self._corrupt.add(name)
                continue
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                self._corrupt.add(name)
                continue
            for line in text.splitlines():
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                    if not isinstance(row, dict):
                        raise ValueError("receipt row is not an object")
                    self._index_row(row)
                except (ValueError, TypeError):
                    # A corrupt or torn line (a crash mid-append leaves a final
                    # line without its newline) is never silently skipped: the
                    # file is poisoned and every query answers unknown.
                    self._corrupt.add(name)
            self._offsets[name] = size

    @property
    def corrupt(self) -> bool:
        """Any scanned file held a line the fold could not use."""
        return bool(self._corrupt)

    def rows_for(self, agent: str, message_id: str) -> list:
        """All rows for one message in append order (after _sync)."""
        return self._by_id.get(message_id, [])

    def latest_delivered_id(self, agent: str, sender: str) -> Optional[str]:
        """The message_id on the most recent `delivered` row from `sender` —
        append order, kind=dsn excluded (SPEC §A4)."""
        for row_sender, mid in reversed(self._delivered_seq):
            if row_sender == sender:
                return mid
        return None

    def latest_rows_by_message(self, agent: str) -> dict:
        """Every indexed message's row list — the connect() reconciliation view."""
        return dict(self._by_id)

    def activity(self, agent: str) -> dict:
        """Seat-level activity (WO-20261224-17, SPEC §A1): what this seat is ON.

        Reads the tail index this store already keeps (caller synced):
          active         — **turn_started beats delivered** (rev 2, gate finding):
                           if any message's LAST row state is turn_started, the
                           newest of those by append order; only when none
                           exists, the newest message whose last state is
                           delivered. {message_id, from, state, at} or None
                           (measured idle). A later-delivered queue item must
                           never displace the message the turn is executing.
          last_completed — the newest message whose last state is turn_completed:
                           {message_id, from, at} or None. turn_aborted is NOT
                           completed.
        kind=dsn rows are notifications, not inbound messages — never either
        field. A crashed turn keeps `active` set; `at` is the staleness read.
        """
        active_ts = None
        active_ts_pos = -1
        active_del = None
        active_del_pos = -1
        completed = None
        completed_pos = -1
        for mid, rows in self._by_id.items():
            if not rows:
                continue
            last = rows[-1]
            if last.get("kind") == "dsn":
                continue
            state = last.get("state")
            pos = self._last_pos.get(mid, 0)
            if state == "turn_started":
                if pos > active_ts_pos:
                    active_ts_pos = pos
                    active_ts = {
                        "message_id": mid,
                        "from": last.get("sender"),
                        "state": state,
                        "at": last.get("at"),
                    }
            elif state == "delivered":
                if pos > active_del_pos:
                    active_del_pos = pos
                    active_del = {
                        "message_id": mid,
                        "from": last.get("sender"),
                        "state": state,
                        "at": last.get("at"),
                    }
            elif state == "turn_completed":
                if pos > completed_pos:
                    completed_pos = pos
                    completed = {
                        "message_id": mid,
                        "from": last.get("sender"),
                        "at": last.get("at"),
                    }
        active = active_ts if active_ts is not None else active_del
        return {"active": active, "last_completed": completed}

    def sync(self, agent: str) -> None:
        self._sync(agent)


# ---------------------------------------------------------------------------
# The 200 answer (§A6.4 field table + §A5.1 positive confirmation)
# ---------------------------------------------------------------------------

def _state_fields(message_id: str, rows: list) -> dict:
    """Fold a message's rows into the `state` answer's fields."""
    last = rows[-1]
    sessions = []
    for row in rows:
        sess = row.get("session")
        if sess and sess not in sessions:
            sessions.append(sess)
    delivered_row = next((r for r in rows if r.get("state") == "delivered"), None)
    age_s = 0
    if delivered_row is not None:
        delivered_at = _parse_at(delivered_row.get("at"))
        if delivered_at is not None:
            age_s = max(0, int(time.time() - delivered_at))
    # `reply` is the message's reply intent — written at intake on the
    # `delivered` row; turn-transition rows are receiver bookkeeping and do
    # not restate it.
    reply = (delivered_row or last).get("reply")
    return {
        "message_id": message_id,
        "state": last.get("state"),
        "session": last.get("session"),
        "sessions": sessions,
        "ambiguous": len(sessions) >= 2,
        "at": last.get("at"),
        "age_s": age_s,
        "reply": reply,
    }


def receipt_answer(
    store: ReceiptStore,
    agent: str,
    asker: str,
    *,
    message_id: Optional[str] = None,
    latest: bool = False,
) -> tuple:
    """The endpoint's answer as (http_status, body_dict).

    Ordering follows §A5.1/§A6.5: a corrupt store or an unconfirmed row under a
    nonzero failure count answers `unknown` — which BYPASSES the sender==asker
    entitlement (accepted residual); entitlement only applies to rows the store
    can positively confirm.
    """
    store.sync(agent)
    failures, last_failure_at = store.failure_state()
    base = {
        "target_agent": agent,
        "receipt_write_failures": failures,
        "protocol": PROTOCOL,
    }
    echoed = message_id if not latest else None
    if store.corrupt:
        return 200, {**base, "message_id": echoed, "answer": "unknown"}

    # An `absent` answer under a nonzero failure count is itself an overclaim
    # unless this agent's file can prove it accepted a write after the last
    # failure — the lost append could BE the row being asked about.
    def _absent() -> tuple:
        if failures > 0 and store._newest_at <= last_failure_at:
            return 200, {**base, "message_id": echoed, "answer": "unknown"}
        return 200, {**base, "message_id": echoed, "answer": "absent"}

    if latest:
        mid = store.latest_delivered_id(agent, asker)
        if mid is None:
            return _absent()
        rows = store.rows_for(agent, mid)
        if not rows:
            return _absent()
        if failures > 0:
            # A `latest` query is confirmed by the SELECTED MESSAGE'S
            # `delivered` row — never its latest row, or a finished older
            # message would attest to a store that lost the newer delivery.
            delivered_row = next(
                (r for r in rows if r.get("state") == "delivered"), None
            )
            at = _parse_at(delivered_row.get("at")) if delivered_row else None
            if at is None or at <= last_failure_at:
                return 200, {**base, "message_id": None, "answer": "unknown"}
        return 200, {**base, "answer": "state", **_state_fields(mid, rows)}

    rows = store.rows_for(agent, message_id)
    if not rows:
        return _absent()
    if failures > 0:
        at = _parse_at(rows[-1].get("at"))
        if at is None or at <= last_failure_at:
            return 200, {**base, "message_id": message_id, "answer": "unknown"}
    # Entitlement keys on the delivered row's sender — the intake fact — not
    # on whichever transition row happens to be last.
    delivered_row = next((r for r in rows if r.get("state") == "delivered"), None)
    if (delivered_row or rows[-1]).get("sender") != asker:
        return 403, {"error": "forbidden", "message_id": message_id}
    return 200, {**base, "answer": "state", **_state_fields(message_id, rows)}


# ---------------------------------------------------------------------------
# Sender side — the pre-send predecessor query (§A6.2, §A7, §A8)
# ---------------------------------------------------------------------------

def predecessor_block_max_age_s(extra: Optional[dict] = None) -> float:
    """`T` for the block — platforms.mesh.extra.predecessor_block_max_age_s,
    env MESH_PREDECESSOR_BLOCK_MAX_AGE_S, default 900. A value under the 60s
    floor is a configuration error, not a silent disable."""
    raw = (extra or {}).get("predecessor_block_max_age_s")
    if raw is None:
        raw = os.environ.get("MESH_PREDECESSOR_BLOCK_MAX_AGE_S")
    if raw is None or raw == "":
        return DEFAULT_BLOCK_MAX_AGE_S
    try:
        value = float(raw)
    except (TypeError, ValueError):
        raise ValueError(f"predecessor_block_max_age_s {raw!r} is not a number")
    if value < MIN_BLOCK_MAX_AGE_S:
        raise ValueError(
            f"predecessor_block_max_age_s {value:g}s is below the {MIN_BLOCK_MAX_AGE_S:g}s minimum"
        )
    return value


def query_peer_receipt(
    target_url: str,
    from_agent: str,
    signing_material: str,
    target_agent: str,
    *,
    message_id: Optional[str] = None,
    timeout: float = QUERY_TIMEOUT_S,
    allow_loopback: bool = False,
) -> dict:
    """POST the peer's /mesh/receipt and normalize whatever comes back to the
    three-valued answer. Never raises — the sender can only ever act on
    `state`; everything else folds to `absent` or `unknown` (§A5, §A6.3)."""
    if message_id is None:
        payload = {"latest": True, "target_agent": target_agent}
    else:
        payload = {"message_id": message_id, "target_agent": target_agent}
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    timestamp = str(int(time.time()))
    signed = sign_input(timestamp, from_agent, body)
    try:
        from . import auth

        signature = auth.sign_ed25519(signing_material, signed)
    except Exception as exc:
        logger.warning("[mesh] receipt query could not sign for %s: %s", target_agent, exc)
        return {"answer": "unknown", "target_agent": target_agent, "error": "signing-failed"}

    url = receipt_url_for(target_url)
    headers = {
        "Content-Type": "application/json",
        "X-Mesh-From": from_agent,
        "X-Mesh-Timestamp": timestamp,
        "X-Mesh-Signature": signature,
    }
    try:
        from .session_relay import _pinned_request, _resolve_target_url

        # SPEC: 1.5 s TOTAL, 0 retries — so resolve once and pin exactly one
        # address. _pinned_request's multi-IP fallback would silently hand the
        # query N x timeout, which is more than the send path is allowed to
        # spend before claiming a lease.
        _clean_url, ip_objs = _resolve_target_url(url, allow_loopback=allow_loopback)
        data = _pinned_request(
            _clean_url,
            body,
            headers,
            timeout,
            allow_loopback=allow_loopback,
            resolved_ip_objs=ip_objs[:1],
        )
    except urllib.error.HTTPError as exc:
        if exc.code in (400, 401, 403):
            # A signed, well-formed query refused outright is a
            # misconfiguration/auth alert, not a transient gap.
            logger.warning(
                "[mesh] receipt query to %s answered %d — auth/misconfiguration",
                target_agent, exc.code,
            )
        return {"answer": "unknown", "target_agent": target_agent, "error": f"http-{exc.code}"}
    except Exception as exc:
        return {"answer": "unknown", "target_agent": target_agent, "error": str(exc)[:200]}

    try:
        answer = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {"answer": "unknown", "target_agent": target_agent, "error": "unparseable"}
    if not isinstance(answer, dict):
        return {"answer": "unknown", "target_agent": target_agent, "error": "unparseable"}
    if answer.get("protocol") != PROTOCOL:
        return {"answer": "unknown", "target_agent": target_agent, "error": "protocol"}
    if answer.get("answer") not in {"state", "absent", "unknown"}:
        return {"answer": "unknown", "target_agent": target_agent, "error": "bad-answer"}
    return answer


def query_predecessor(
    agent: str,
    from_agent: str,
    *,
    extra: Optional[dict] = None,
    allow_loopback: bool = False,
) -> dict:
    """The send path's `latest` query — resolves the peer and signing key,
    asks with the 1.5s budget, and never raises."""
    from . import auth

    target_url, error = auth.resolve_target(agent)
    if error:
        return {"answer": "unknown", "target_agent": agent, "error": error}
    signing_material, error = auth.resolve_sender(from_agent, extra)
    if error:
        return {"answer": "unknown", "target_agent": agent, "error": error}
    # Same loopback rule the delivery path uses: env override, or a stored URL
    # that is itself a local/loopback target.
    from .session_relay import _is_local_url, _webhook_allow_loopback

    allow = allow_loopback or _webhook_allow_loopback() or _is_local_url(target_url)
    return query_peer_receipt(
        target_url,
        from_agent,
        signing_material,
        agent,
        allow_loopback=allow,
    )


def predecessor_view(answer: dict, agent: str) -> dict:
    """The §A7 `predecessor` object for a send that was allowed through."""
    view = {
        "message_id": None,
        "target_agent": agent,
        "session": None,
        "state": answer.get("answer", "unknown"),
        "age_s": None,
        "ambiguous": False,
    }
    if answer.get("answer") == "state":
        # §A7 `state` carries the folded receipt state (delivered/turn_started/
        # turn_completed/turn_aborted); `absent`/`unknown` are the envelope's
        # degenerate answers, not row states.
        view.update(
            {
                "message_id": answer.get("message_id"),
                "session": answer.get("session"),
                "state": answer.get("state"),
                "age_s": answer.get("age_s"),
                "ambiguous": bool(answer.get("ambiguous")),
            }
        )
    return view


def is_blocked(*, terminator: bool, answer: dict, max_age_s: float) -> bool:
    """§A8: blocked iff the outgoing send is not a genuine terminator AND the
    predecessor asked for a reply, is still unprocessed, and is younger than T.

    The ruling's narrow exemption: only a genuine terminator — reply=end AND
    anchored (ref or thread) AND action=info — is never refused. `unknown`
    always passes.
    """
    if terminator:
        return False
    if answer.get("answer") != "state":
        return False
    if answer.get("reply") != "yes":
        return False
    if answer.get("state") not in _BLOCKING_STATES:
        return False
    try:
        age_s = float(answer.get("age_s"))
    except (TypeError, ValueError):
        return False
    return age_s < max_age_s


def predecessor_refusal(agent: str, answer: dict, max_age_s: float) -> dict:
    """The §A8.1 named refusal — never transport-looking, nothing sent."""
    try:
        age_s = float(answer.get("age_s"))
    except (TypeError, ValueError):
        age_s = 0.0
    return {
        "error": "predecessor_unprocessed",
        "target_agent": agent,
        "message_id": answer.get("message_id"),
        "state": answer.get("state"),
        "session": answer.get("session"),
        "age_s": answer.get("age_s"),
        "retry_after_s": max(0, int(max_age_s - age_s)),
        "nothing_sent": True,
        "hint": "her reply has not arrived — wait for it, or use another channel",
    }


# ---------------------------------------------------------------------------
# The shared accessor (§B3) — the adapter registers its store; mesh_health and
# `clear-receipt-failures` read it. A process without a registered adapter sees
# only the durable side, so a CLI clear removes the file but no in-memory floor.
# ---------------------------------------------------------------------------

_ACTIVE_STORE: Optional[ReceiptStore] = None


def register_store(store: ReceiptStore) -> None:
    global _ACTIVE_STORE
    _ACTIVE_STORE = store


def _active_store() -> ReceiptStore:
    global _ACTIVE_STORE
    if _ACTIVE_STORE is None:
        _ACTIVE_STORE = ReceiptStore()
    return _ACTIVE_STORE


def write_failure_state() -> tuple:
    """(receipt_write_failures, last_failure_at) for the health endpoint."""
    return _active_store().failure_state()


def clear_receipt_failures() -> dict:
    """Durable-first clear — must run inside the gateway process so the
    adapter's in-memory floor is the one being zeroed."""
    return _active_store().clear_failures()

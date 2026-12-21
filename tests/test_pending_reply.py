"""WO-20261215-2 — mesh pending-reply markers (sender's §Pending-Reply ledger).

Covers: the three-valued pre-send view (clear/pending/unknown), SET on a
delivered reply=yes, CLEAR on an inbound ref match / reply=end / recorded
override, the loud write-failure surface, warn-never-refuse, no TTL decay,
and the two mutants the DoD demands:

  MUTANT 1 — remove the mark call (note_sent on delivery)     -> test 1 red
  MUTANT 2 — remove the clear call (clear_by_ref / clear_for_peer) -> test 2 red
"""

import asyncio
import json
import os
import sys
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from hermes_mesh import pending_replies as pr  # noqa: E402
from hermes_mesh import threads  # noqa: E402
from hermes_mesh import auth as mesh_auth  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    """Per-test ledger + thread registries (no host state leaks in)."""
    monkeypatch.setenv(
        "MESH_PENDING_REPLIES_FILE", str(tmp_path / "mesh-pending-replies.json")
    )
    monkeypatch.setenv("MESH_CLOSED_THREADS", str(tmp_path / "mesh" / "closed-threads.json"))
    monkeypatch.setenv("MESH_OPEN_THREADS", str(tmp_path / "mesh" / "open-threads.json"))
    monkeypatch.setenv("MESH_OUTBOX_PATH", str(tmp_path / "mesh" / "outbox"))
    monkeypatch.setenv("MESH_OUTBOX_ENABLED", "0")
    monkeypatch.setenv("MESH_AGENT_NAME", "sender")
    threads._LOCKED.clear()
    threads._LOADED = False
    pr._MEM_FAILURES = 0
    pr._MEM_LAST_FAILURE_AT = 0.0
    yield
    threads._LOCKED.clear()
    threads._LOADED = False
    pr._MEM_FAILURES = 0
    pr._MEM_LAST_FAILURE_AT = 0.0


def _send(tmp_path, args=None, *, kwargs=None, deliver=("dlv-1", None), pred_answer=None):
    """Drive handle_mesh_send with resolve/deliver patched; canned receipt answer."""
    from hermes_mesh.session_relay import handle_mesh_send

    private_pem, _ = mesh_auth.load_or_generate_keypair(
        "sender", extra={"private_key_path": str(tmp_path / "sender.pem")}
    )
    if pred_answer is None:
        pred_answer = {"answer": "unknown", "protocol": "receipt/1"}
    deliver_mock = MagicMock(return_value=deliver)
    pinned = MagicMock(return_value=json.dumps(pred_answer).encode())
    with patch(
        "hermes_mesh.auth.resolve_target",
        return_value=("http://127.0.0.1:9/mesh/receive", None),
    ), patch("hermes_mesh.auth.resolve_sender", return_value=(private_pem, None)), \
        patch("hermes_mesh.session_relay._deliver_webhook", deliver_mock), \
        patch("hermes_mesh.session_relay._pinned_request", pinned), \
        patch("hermes_mesh.session_relay._float.send"):
        if kwargs is not None:
            result = handle_mesh_send(None, **kwargs)
        else:
            result = handle_mesh_send(dict(args or {}))
    return result, deliver_mock


def _ledger():
    with open(os.environ["MESH_PENDING_REPLIES_FILE"], encoding="utf-8") as fh:
        return json.load(fh)


# ---------------------------------------------------------------------------
# pre-send view + SET (MUTANT 1 target: test 1)
# ---------------------------------------------------------------------------


def test_first_reply_yes_reads_clear_then_next_send_reads_pending(tmp_path):
    """Q3: the view is the PRE-SEND state — the first reply=yes to a fresh peer
    reads clear (not 'pending' because of itself); the next send reads pending.

    MUTANT 1 (remove the note_sent call on delivery): the second send's view
    stays clear -> this test turns red.
    """
    r1, _ = _send(tmp_path, {"message": "q1", "agent": "vera", "action": "do", "reply": "yes"})
    assert r1["status"] == "delivered"
    assert r1["pending_reply"] == {"state": "clear", "peer": "vera"}
    qid = r1["task_id"]

    r2, _ = _send(tmp_path, {"message": "just a note", "agent": "vera", "action": "info", "reply": "no"})
    assert r2["status"] == "delivered"
    view = r2["pending_reply"]
    assert view["state"] == "pending"
    assert view["peer"] == "vera"
    assert view["count"] == 1
    assert view["oldest"]["id"] == qid
    assert "note" in view and "§Pending-Reply" in view["note"]


def test_reply_no_never_sets_a_marker(tmp_path):
    r, _ = _send(tmp_path, {"message": "fyi", "agent": "vera", "action": "info", "reply": "no"})
    assert r["status"] == "delivered"
    assert pr.check("vera")["state"] == "clear"


# ---------------------------------------------------------------------------
# CLEAR (MUTANT 2 target: test 2 / 3)
# ---------------------------------------------------------------------------


def test_inbound_ref_match_clears_whatever_the_reply_label(tmp_path):
    """An inbound whose ref == a pending id clears that entry, whatever its
    reply value — the answer is the ref match, not the label.

    MUTANT 2 (remove the clear_by_ref call): state stays pending -> red.
    """
    r1, _ = _send(tmp_path, {"message": "q1", "agent": "vera", "action": "do", "reply": "yes"})
    qid = r1["task_id"]
    assert pr.check("vera")["state"] == "pending"

    # wrong sender cannot clear someone else's entry
    assert pr.clear_by_ref(qid, sender="other") == 0
    assert pr.check("vera")["state"] == "pending"

    # the sender's ref match clears it (a reply=no is still an answer by ref)
    assert pr.clear_by_ref(qid, sender="vera") == 1
    assert pr.check("vera")["state"] == "clear"

    r2, _ = _send(tmp_path, {"message": "follow-up", "agent": "vera", "action": "info", "reply": "no"})
    assert r2["pending_reply"]["state"] == "clear"


def test_reply_end_from_peer_clears_the_obligation(tmp_path):
    r1, _ = _send(tmp_path, {"message": "q1", "agent": "vera", "action": "do", "reply": "yes"})
    assert r1["pending_reply"]["state"] == "clear"
    assert pr.check("vera")["state"] == "pending"

    assert pr.clear_for_peer("vera") == 1
    assert pr.check("vera")["state"] == "clear"


def test_adapter_inbound_ref_clears_via_the_wired_path(tmp_path):
    """The adapter hook (not just the module) clears on an inbound ref."""
    from gateway.config import PlatformConfig
    from hermes_mesh.adapter import MeshAdapter

    adapter = MeshAdapter(
        PlatformConfig(
            extra={
                "secret": "INSECURE_NO_AUTH",
                "agent_name": "ada",
                "target_session": "telegram:dm:123",
            }
        )
    )
    pr.note_sent("qid-1", "vera", action="do")
    assert pr.check("vera")["state"] == "pending"

    text = "[mesh][from:vera][to:ada][id:ans-1][action:info][reply:no][ref:qid-1] answer"
    request = MagicMock()
    request.read = AsyncMock(
        return_value=json.dumps({"from": "vera", "text": text}, sort_keys=True).encode()
    )
    request.headers = {"X-Mesh-Timestamp": str(time.time())}
    asyncio.run(adapter._handle_mesh(request))
    assert pr.check("vera")["state"] == "clear"


def test_non_reply_inbound_does_not_clear(tmp_path):
    """AC3's third clause: a NON-reply inbound from the peer clears nothing.

    A message from the same peer that carries no ref and is not reply=end is
    not an answer — the pending obligation stands.

    MUTANT (AC3-clause guard): call clear_for_peer(sender) for every inbound
    (drop the `reply == "end"` condition) -> state goes clear -> red.
    """
    from gateway.config import PlatformConfig
    from hermes_mesh.adapter import MeshAdapter

    adapter = MeshAdapter(
        PlatformConfig(
            extra={
                "secret": "INSECURE_NO_AUTH",
                "agent_name": "ada",
                "target_session": "telegram:dm:123",
            }
        )
    )
    pr.note_sent("qid-1", "vera", action="do")
    assert pr.check("vera")["state"] == "pending"

    text = "[mesh][from:vera][to:ada][id:m-1][action:info][reply:no] unrelated, no ref"
    request = MagicMock()
    request.read = AsyncMock(
        return_value=json.dumps({"from": "vera", "text": text}, sort_keys=True).encode()
    )
    request.headers = {"X-Mesh-Timestamp": str(time.time())}
    asyncio.run(adapter._handle_mesh(request))
    assert pr.check("vera")["state"] == "pending"


def test_unmatched_or_empty_ref_clears_nothing(tmp_path):
    """A ref that matches no pending id (or an empty ref) clears nothing."""
    pr.note_sent("qid-1", "vera", action="do")
    assert pr.clear_by_ref("", sender="vera") == 0
    assert pr.clear_by_ref("not-a-pending-id", sender="vera") == 0
    assert pr.check("vera")["state"] == "pending"


# ---------------------------------------------------------------------------
# three-valued: unknown never clear
# ---------------------------------------------------------------------------


def test_corrupt_ledger_reads_unknown_never_clear(tmp_path):
    ledger = os.environ["MESH_PENDING_REPLIES_FILE"]
    with open(ledger, "w", encoding="utf-8") as fh:
        fh.write("{not json")
    view = pr.check("vera")
    assert view["state"] == "unknown"
    assert "note" in view and "NOT a clear" in view["note"]


def test_missing_ledger_is_clear_unless_write_failures_on_record(tmp_path):
    assert pr.check("vera")["state"] == "clear"  # nothing ever written -> clear

    # a recorded write failure makes a missing ledger NOT evidence of clear
    os.environ["MESH_PENDING_REPLIES_FILE"] = str(
        tmp_path / "nonexistent-dir-not-created" / "sub" / "mesh-pending-replies.json"
    )
    blocker = tmp_path / "blocked"
    blocker.write_text("x")
    os.environ["MESH_PENDING_REPLIES_FILE"] = str(blocker / "mesh-pending-replies.json")
    assert pr.note_sent("id-x", "vera") is False  # write fails loudly
    assert pr.write_failure_state()[0] >= 1
    # ledger path is unreadable/as-missing: check must NOT answer clear
    view = pr.check("vera")
    assert view["state"] == "unknown"


# ---------------------------------------------------------------------------
# write failure is LOUD (warning + counter + health + clear action)
# ---------------------------------------------------------------------------


def test_write_failure_is_loud_and_health_surfaces_it(tmp_path, monkeypatch, caplog):
    from hermes_mesh.session_relay import handle_mesh_health

    blocker = tmp_path / "blocker-file"
    blocker.write_text("x")
    monkeypatch.setenv("MESH_PENDING_REPLIES_FILE", str(blocker / "ledger.json"))

    import logging

    with caplog.at_level(logging.WARNING):
        ok = pr.note_sent("id-1", "vera")
    assert ok is False
    assert "pending-reply marker write FAILED" in caplog.text

    count, _ = pr.write_failure_state()
    assert count >= 1

    health = handle_mesh_health({})
    assert health["pending_reply_write_failures"] >= 1
    assert health["status"] == "degraded"

    # after the fix the seat is on a writable path again — the clear action
    # zeroes the in-memory floor and (absent) durable marker
    monkeypatch.setenv(
        "MESH_PENDING_REPLIES_FILE", str(tmp_path / "mesh-pending-replies.json")
    )
    cleared = handle_mesh_health({"action": "clear-pending-reply-failures"})
    assert cleared.get("cleared") is True
    health2 = handle_mesh_health({})
    assert health2["pending_reply_write_failures"] == 0
    assert health2["status"] == "healthy"


# ---------------------------------------------------------------------------
# warn, never refuse; stale marker is a warning not a wedge; no TTL decay
# ---------------------------------------------------------------------------


def test_stale_pending_marker_warns_but_never_blocks(tmp_path):
    r1, _ = _send(tmp_path, {"message": "q1", "agent": "vera", "action": "do", "reply": "yes"})
    assert r1["status"] == "delivered"

    # no answer ever arrives; sends still go through with the warning view
    r2, dm = _send(tmp_path, {"message": "again", "agent": "vera", "action": "info", "reply": "no"})
    assert r2["status"] == "delivered"
    assert r2["pending_reply"]["state"] == "pending"
    dm.assert_called_once()

    # no TTL: age the entry artificially and confirm it is still pending
    ledger = os.environ["MESH_PENDING_REPLIES_FILE"]
    data = json.load(open(ledger, encoding="utf-8"))
    for e in data["pending"]:
        e["sent_at"] = time.time() - 30 * 24 * 3600
    with open(ledger, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    assert pr.check("vera")["state"] == "pending"


# ---------------------------------------------------------------------------
# override_pending: explicit, recorded, non-empty string only
# ---------------------------------------------------------------------------


def test_override_pending_records_and_clears(tmp_path):
    r1, _ = _send(tmp_path, {"message": "q1", "agent": "vera", "action": "do", "reply": "yes"})
    qid = r1["task_id"]
    assert pr.check("vera")["state"] == "pending"

    r2, _ = _send(tmp_path, {
        "message": "closing the loop myself",
        "agent": "vera",
        "action": "info",
        "reply": "no",
        "override_pending": "answer no longer needed — closing",
    })
    assert r2["status"] == "delivered"
    assert r2["pending_reply"].get("overridden") is True
    assert pr.check("vera")["state"] == "clear"

    data = _ledger()
    assert any(
        o.get("peer") == "vera" and "closing" in o.get("reason", "") and o.get("cleared") == [qid]
        for o in data["overrides"]
    )


def test_whitespace_override_is_not_an_override(tmp_path):
    r1, _ = _send(tmp_path, {"message": "q1", "agent": "vera", "action": "do", "reply": "yes"})
    assert pr.check("vera")["state"] == "pending"

    r2, _ = _send(tmp_path, {
        "message": "still sending",
        "agent": "vera",
        "action": "info",
        "reply": "no",
        "override_pending": "   ",
    })
    # send still goes (warn-never-refuse) but nothing was cleared / recorded
    assert r2["status"] == "delivered"
    assert "overridden" not in r2["pending_reply"]
    assert pr.check("vera")["state"] == "pending"


# ---------------------------------------------------------------------------
# F-A — the echo is the RECORD (apply_override's return), not the argument
# ---------------------------------------------------------------------------


def test_fa_refused_send_never_echoes_overridden(tmp_path):
    """F-A (1): override_pending on a send refused BEFORE the override block —
    the impl returns early, apply_override never runs, so no echo."""
    blocking = {
        "answer": "state", "state": "delivered", "reply": "yes", "age_s": 41,
        "message_id": "m1", "session": "s1", "ambiguous": False, "protocol": "receipt/1",
    }
    r, dm = _send(
        tmp_path,
        {"message": "hi", "agent": "vera", "action": "do", "reply": "yes",
         "override_pending": "I said so"},
        pred_answer=blocking,
    )
    assert r.get("error") == "predecessor_unprocessed"
    assert "overridden" not in r["pending_reply"]
    dm.assert_not_called()


def test_fa_override_write_failure_echoes_false_not_true(tmp_path, monkeypatch):
    """F-A (2): when apply_override returns overridden False (write failed), the
    echo must not claim true."""
    r1, _ = _send(tmp_path, {"message": "q1", "agent": "vera", "action": "do", "reply": "yes"})
    assert pr.check("vera")["state"] == "pending"

    monkeypatch.setattr(
        pr, "apply_override", lambda peer, reason: {"overridden": False, "cleared": 0}
    )
    r2, _ = _send(tmp_path, {
        "message": "again", "agent": "vera", "action": "info", "reply": "no",
        "override_pending": "reason",
    })
    assert r2["status"] == "delivered"
    assert r2["pending_reply"].get("overridden") is False


def test_fa_override_via_kwargs_applies_and_echoes(tmp_path):
    """F-A (3): override passed via kwargs reaches the impl's merged and is
    applied — the echo comes from the record, so it is present."""
    r1, _ = _send(tmp_path, {"message": "q1", "agent": "vera", "action": "do", "reply": "yes"})
    assert pr.check("vera")["state"] == "pending"

    r2, _ = _send(
        tmp_path,
        None,
        kwargs={
            "message": "via kwargs", "agent": "vera", "action": "info", "reply": "no",
            "override_pending": "via kwargs reason",
        },
    )
    assert r2["status"] == "delivered"
    assert r2["pending_reply"].get("overridden") is True
    assert pr.check("vera")["state"] == "clear"


# ---------------------------------------------------------------------------
# F1 — unconfirmed sets the marker too; a hard failure does not
# ---------------------------------------------------------------------------


def test_unconfirmed_delivery_sets_the_marker(tmp_path):
    r, _ = _send(
        tmp_path,
        {"message": "q1", "agent": "vera", "action": "do", "reply": "yes"},
        deliver=(None, "unconfirmed"),
    )
    assert "error" in r
    assert pr.check("vera")["state"] == "pending"


def test_hard_failure_does_not_set_the_marker(tmp_path):
    r, _ = _send(
        tmp_path,
        {"message": "q1", "agent": "vera", "action": "do", "reply": "yes"},
        deliver=(None, "unreachable"),
    )
    assert "error" in r
    assert pr.check("vera")["state"] == "clear"


# ---------------------------------------------------------------------------
# F2 — the outbox retry path sets the marker on delivery
# ---------------------------------------------------------------------------


def test_outbox_delivered_reply_yes_sets_the_marker(tmp_path):
    from hermes_mesh import outbox

    envelope = (
        "[mesh][v:1][from:sender][to:vera][id:queued-1]"
        "[action:do][reply:yes] did the thing land?"
    )
    item = {
        "id": "ob-1",
        "from": "sender",
        "to": "vera",
        "padded_message": envelope,
        "body": envelope,
        "ref": None,
        "is_dsn": False,
        "anchor": None,
    }
    with patch(
        "hermes_mesh.outbox._resolve_material_and_url",
        return_value=(b"key", "http://127.0.0.1:9/mesh/receive", None),
    ), patch(
        "hermes_mesh.session_relay._deliver_webhook", return_value=("dlv-9", None)
    ):
        assert outbox._attempt_item(item) is True

    view = pr.check("vera")
    assert view["state"] == "pending"
    assert view["oldest"]["id"] == "queued-1"

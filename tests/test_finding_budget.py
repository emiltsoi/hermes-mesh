"""WO-20261218-5 piece 2 — mesh standing/1: the finding tokens and the budget.

SPEC rev 2 (a2f382a7) Part C, AC2–AC10. Written RED-FIRST: the feature does not
exist yet; each test names the AC it is the leg for.

  AC2  the 3rd finding=1 send to the same peer + path → finding_budget_exhausted,
       key "pair-path", count 2, limit 2, nothing_sent true, nothing delivered
  AC3  after 2 findings on one path: a different path, or a different peer, is fresh
  AC4  a finding with no about → the refusal carries "key": "pair" (never pair-path)
  AC5  finding_budget_reset="<WO id>" on a send with the path's about → accepted,
       the reset recorded, the next finding accepted
  AC6  the unordered half: inbound finding=1 from the peer increments the same
       count; the peer's 3rd direction is refused at her seat
  AC8  mesh_health reports standing: "standing/1"
  AC9  a non-finding message (or a refused / failed send) never increments the count
  AC10 the §A6 carrier: a pre-send latest answer carrying standing: "standing/1" →
       the envelope carries about/claim/finding; without standing → omitted

AC7 (MUTATION) is the claim-check instrument's, not this file's:
  removing the budget-count write turns AC2 red; removing the inbound record
  turns AC6 red — run through fleet/shared/scripts/claim-check.py mutation.

The ledger is read as an ARTIFACT (the JSON file on disk) — the store AC9 names.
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

from hermes_mesh import auth as mesh_auth  # noqa: E402
from hermes_mesh import pending_replies as pr  # noqa: E402
from hermes_mesh import threads  # noqa: E402

PATH = "fleet/shared/scripts/x.py"
SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ABOUT = f"{PATH}@{SHA}"
CID = "C-0123456789abcdef"
STANDING = {"answer": "unknown", "protocol": "receipt/1", "standing": "standing/1"}


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    """Per-test ledgers + registries (no host state leaks in)."""
    monkeypatch.setenv(
        "MESH_FINDING_BUDGET_FILE", str(tmp_path / "mesh-finding-budget.json")
    )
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
    try:
        from hermes_mesh import finding_budget as _fb

        _fb._MEM_FAILURES = 0
        _fb._MEM_LAST_FAILURE_AT = 0.0
    except Exception:  # noqa: BLE001 — the module arrives with the feature (red-first)
        pass
    yield
    threads._LOCKED.clear()
    threads._LOADED = False
    pr._MEM_FAILURES = 0
    pr._MEM_LAST_FAILURE_AT = 0.0
    try:
        from hermes_mesh import finding_budget as _fb

        _fb._MEM_FAILURES = 0
        _fb._MEM_LAST_FAILURE_AT = 0.0
    except Exception:  # noqa: BLE001
        pass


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


def _send_adv(tmp_path, args=None, **kw):
    """_send to a peer that ADVERTISES standing/1 (the §A6 carrier is on).

    The §A4.1 budget counts what the wire CARRIES (ruling 2026-12-25, WO-20261225-19):
    with the carrier off the token is omitted and nothing is counted or gated.
    """
    kw.setdefault("pred_answer", STANDING)
    return _send(tmp_path, args, **kw)


def _delivered_text(deliver_mock):
    """The padded envelope the transport was handed (the wire artifact)."""
    return deliver_mock.call_args[0][1]


def _ledger():
    """The ledger as an ARTIFACT — the JSON file, read directly (AC9's store)."""
    path = os.environ["MESH_FINDING_BUDGET_FILE"]
    if not os.path.exists(path):
        return {"version": 1, "counts": [], "resets": []}
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _count(peer, path):
    for entry in _ledger().get("counts", []):
        if entry.get("peer") == peer and entry.get("path") == path:
            return entry.get("count", 0)
    return 0


def _finding(agent="cleopatra", message="a finding", **extra):
    base = {"message": message, "agent": agent, "action": "info", "reply": "no",
            "finding": "1"}
    base.update(extra)
    return base


# ---------------------------------------------------------------------------
# AC2 — the third finding to the same pair + path is refused
# ---------------------------------------------------------------------------


def test_ac2_third_finding_to_same_pair_and_path_is_refused(tmp_path):
    r1, dm1 = _send_adv(tmp_path, _finding(message="f1", about=ABOUT))
    assert r1["status"] == "delivered"
    r2, dm2 = _send_adv(tmp_path, _finding(message="f2", about=ABOUT))
    assert r2["status"] == "delivered"
    dm1.assert_called_once()
    dm2.assert_called_once()

    r3, dm3 = _send_adv(tmp_path, _finding(message="f3", about=ABOUT))
    assert r3["error"] == "finding_budget_exhausted"
    assert r3["target_agent"] == "cleopatra"
    assert r3["path"] == PATH
    assert r3["key"] == "pair-path"
    assert r3["count"] == 2
    assert r3["limit"] == 2
    assert r3["nothing_sent"] is True
    assert "finding_budget_reset" in r3["hint"]
    assert "WO" in r3["hint"]
    dm3.assert_not_called()  # nothing delivered
    assert _count("cleopatra", PATH) == 2


# ---------------------------------------------------------------------------
# AC3 — a different path, or a different peer, is fresh
# ---------------------------------------------------------------------------


def test_ac3_different_path_is_fresh(tmp_path):
    for i in (1, 2):
        r, _ = _send_adv(tmp_path, _finding(message=f"f{i}", about=ABOUT))
        assert r["status"] == "delivered"
    other = f"fleet/shared/scripts/y.py@{SHA}"
    r3, dm3 = _send_adv(tmp_path, _finding(message="f3", about=other))
    assert r3["status"] == "delivered"
    dm3.assert_called_once()
    assert _count("cleopatra", PATH) == 2
    assert _count("cleopatra", "fleet/shared/scripts/y.py") == 1


def test_ac3_different_peer_is_fresh(tmp_path):
    for i in (1, 2):
        r, _ = _send_adv(tmp_path, _finding(message=f"f{i}", about=ABOUT))
        assert r["status"] == "delivered"
    r3, dm3 = _send_adv(tmp_path, _finding(agent="hotaru", message="f3", about=ABOUT))
    assert r3["status"] == "delivered"
    dm3.assert_called_once()
    assert _count("hotaru", PATH) == 1
    assert _count("cleopatra", PATH) == 2


# ---------------------------------------------------------------------------
# AC4 — a finding with no about keys on the pair and SAYS SO
# ---------------------------------------------------------------------------


def test_ac4_no_about_refusal_carries_key_pair(tmp_path):
    for i in (1, 2):
        r, _ = _send_adv(tmp_path, _finding(message=f"f{i}"))
        assert r["status"] == "delivered"
    r3, dm3 = _send_adv(tmp_path, _finding(message="f3"))
    assert r3["error"] == "finding_budget_exhausted"
    assert r3["path"] is None
    assert r3["key"] == "pair"
    assert r3["count"] == 2
    assert r3["limit"] == 2
    assert r3["nothing_sent"] is True
    dm3.assert_not_called()
    # the pair key is its own key — the path budget on the same pair is untouched
    r4, dm4 = _send_adv(tmp_path, _finding(message="f4", about=ABOUT))
    assert r4["status"] == "delivered"


# ---------------------------------------------------------------------------
# AC5 — finding_budget_reset records, zeroes, and the send proceeds
# ---------------------------------------------------------------------------


def test_ac5_reset_recorded_zeroes_and_next_finding_accepted(tmp_path):
    for i in (1, 2):
        r, _ = _send_adv(tmp_path, _finding(message=f"f{i}", about=ABOUT))
        assert r["status"] == "delivered"
    r3, _ = _send_adv(tmp_path, _finding(message="f3", about=ABOUT))
    assert r3["error"] == "finding_budget_exhausted"

    r4, dm4 = _send_adv(
        tmp_path,
        _finding(message="f4 after the WO row", about=ABOUT,
                 finding_budget_reset="WO-20261219-1"),
    )
    assert r4["status"] == "delivered"
    dm4.assert_called_once()
    ledger = _ledger()
    assert any(
        entry.get("wo_id") == "WO-20261219-1"
        and entry.get("path") == PATH
        and entry.get("peer") == "cleopatra"
        and "at" in entry
        for entry in ledger.get("resets", [])
    ), f"reset record absent from {ledger.get('resets')}"
    # the reset zeroed the key and the accepted reset send counted (as 1)
    assert _count("cleopatra", PATH) == 1

    r5, dm5 = _send_adv(tmp_path, _finding(message="f5", about=ABOUT))
    assert r5["status"] == "delivered"
    dm5.assert_called_once()
    assert _count("cleopatra", PATH) == 2


# ---------------------------------------------------------------------------
# AC6 — the unordered half: inbound finding=1 counts on the same key
# ---------------------------------------------------------------------------


def _inbound_finding(adapter, sender, recipient, msg_id, about=ABOUT):
    text = (
        f"[mesh][v:1][from:{sender}][to:{recipient}][id:{msg_id}]"
        f"[action:info][reply:no][about:{about}][finding:1] a finding from {sender}"
    )
    request = MagicMock()
    request.read = AsyncMock(
        return_value=json.dumps({"from": sender, "text": text}, sort_keys=True).encode()
    )
    request.headers = {"X-Mesh-Timestamp": str(time.time())}
    return asyncio.run(adapter._handle_mesh(request))


def test_ac6_inbound_finding_increments_the_same_count(tmp_path, monkeypatch):
    from gateway.config import PlatformConfig
    from hermes_mesh.adapter import MeshAdapter

    monkeypatch.setenv("MESH_AGENT_NAME", "ada")
    adapter = MeshAdapter(
        PlatformConfig(
            extra={
                "secret": "INSECURE_NO_AUTH",
                "agent_name": "ada",
                "target_session": "telegram:dm:123",
            }
        )
    )
    assert _count("vera", PATH) == 0
    for i in (1, 2):
        resp = _inbound_finding(adapter, "vera", "ada", f"in-{i}")
        assert resp.status == 202
        assert _count("vera", PATH) == i

    # the peer's 3rd direction is refused AT HER SEAT: this seat's own finding
    # to vera on the same path sees the same unordered-pair count of 2.
    r, dm = _send_adv(tmp_path, _finding(agent="vera", message="third direction", about=ABOUT))
    assert r["error"] == "finding_budget_exhausted"
    assert r["key"] == "pair-path"
    assert r["count"] == 2
    assert r["limit"] == 2
    assert r["nothing_sent"] is True
    dm.assert_not_called()


def test_ac6_inbound_finding_without_about_keys_on_the_pair(tmp_path, monkeypatch):
    """The inbound half keys exactly like the outbound half: no about → pair."""
    from gateway.config import PlatformConfig
    from hermes_mesh.adapter import MeshAdapter

    monkeypatch.setenv("MESH_AGENT_NAME", "ada")
    adapter = MeshAdapter(
        PlatformConfig(
            extra={
                "secret": "INSECURE_NO_AUTH",
                "agent_name": "ada",
                "target_session": "telegram:dm:123",
            }
        )
    )
    for i in (1, 2):
        text = (
            f"[mesh][v:1][from:vera][to:ada][id:noabout-{i}]"
            "[action:info][reply:no][finding:1] finding without an object"
        )
        request = MagicMock()
        request.read = AsyncMock(
            return_value=json.dumps({"from": "vera", "text": text}, sort_keys=True).encode()
        )
        request.headers = {"X-Mesh-Timestamp": str(time.time())}
        resp = asyncio.run(adapter._handle_mesh(request))
        assert resp.status == 202
    assert _count("vera", None) == 2
    r, dm = _send_adv(tmp_path, _finding(agent="vera", message="third"))
    assert r["error"] == "finding_budget_exhausted"
    assert r["key"] == "pair"
    assert r["path"] is None
    dm.assert_not_called()


# ---------------------------------------------------------------------------
# AC8 — mesh_health reports standing: "standing/1" (store: registry)
# ---------------------------------------------------------------------------


def test_ac8_mesh_health_reports_standing():
    from hermes_mesh.session_relay import handle_mesh_health

    health = handle_mesh_health({})
    assert health["standing"] == "standing/1"


# ---------------------------------------------------------------------------
# AC9 — a non-finding message, a refused send, or a failed send never counts
# (store: artifact — the ledger file on disk)
# ---------------------------------------------------------------------------


def test_ac9_non_finding_messages_never_increment(tmp_path):
    for reply in ("no", "yes", "no"):
        r, _ = _send(
            tmp_path,
            {"message": "just talking", "agent": "cleopatra", "action": "info",
             "reply": reply, "about": ABOUT},
        )
        assert r["status"] == "delivered"
    assert _count("cleopatra", PATH) == 0
    assert _ledger().get("counts", []) == []


def test_ac9_failed_transport_send_never_increments(tmp_path):
    r, _ = _send(
        tmp_path,
        _finding(message="f1", about=ABOUT),
        deliver=(None, "unreachable"),
    )
    assert "error" in r
    assert _count("cleopatra", PATH) == 0


def test_ac9_refused_send_never_increments(tmp_path):
    for i in (1, 2):
        r, _ = _send_adv(tmp_path, _finding(message=f"f{i}", about=ABOUT))
        assert r["status"] == "delivered"
    assert _count("cleopatra", PATH) == 2
    r3, dm3 = _send_adv(tmp_path, _finding(message="f3", about=ABOUT))
    assert r3["error"] == "finding_budget_exhausted"
    dm3.assert_not_called()
    # the refusal is not a count — the ledger stays at 2
    assert _count("cleopatra", PATH) == 2


def test_ac9_predecessor_refusal_never_increments(tmp_path):
    blocking = {
        "answer": "state", "state": "delivered", "reply": "yes", "age_s": 41,
        "message_id": "m1", "session": "s1", "ambiguous": False, "protocol": "receipt/1",
        "standing": "standing/1",
    }
    r, dm = _send(tmp_path, _finding(message="f1", about=ABOUT), pred_answer=blocking)
    assert r.get("error") == "predecessor_unprocessed"
    dm.assert_not_called()
    assert _count("cleopatra", PATH) == 0


def test_unconfirmed_delivery_counts_as_accepted(tmp_path):
    """§A4.1: the count increments for a message accepted for delivery —
    delivered OR unconfirmed (the same acceptance receipt/1 uses)."""
    r, _ = _send_adv(
        tmp_path,
        _finding(message="f1", about=ABOUT),
        deliver=(None, "unconfirmed"),
    )
    assert "error" in r
    assert _count("cleopatra", PATH) == 1


# ---------------------------------------------------------------------------
# AC10 — the §A6 carrier: the pre-send `latest` answer decides the tokens
# ---------------------------------------------------------------------------


def test_ac10_carrier_standing_advertised_emits_the_three_tokens(tmp_path):
    r, dm = _send(
        tmp_path,
        {"message": "see the script", "agent": "cleopatra", "action": "info",
         "reply": "no", "about": ABOUT, "claim": CID, "finding": "1"},
        pred_answer=STANDING,
    )
    assert r["status"] == "delivered"
    text = _delivered_text(dm)
    assert f"[about:{ABOUT}]" in text
    assert f"[claim:{CID}]" in text
    assert "[finding:1]" in text
    # canonical order after ref: about → claim → finding
    assert text.index("[about:") < text.index("[claim:") < text.index("[finding:")
    # the emitted envelope is one the strict parser accepts (round-trip)
    from mesh_core import parse_envelope

    parsed = parse_envelope(text)
    assert parsed.about == ABOUT
    assert parsed.claim == CID
    assert parsed.finding == "1"
    assert parsed.body == "see the script"


def test_ac10_carrier_no_standing_omits_the_three_tokens(tmp_path):
    r, dm = _send(
        tmp_path,
        {"message": "see the script", "agent": "cleopatra", "action": "info",
         "reply": "no", "about": ABOUT, "claim": CID, "finding": "1"},
        pred_answer={"answer": "unknown", "protocol": "receipt/1"},
    )
    assert r["status"] == "delivered"
    text = _delivered_text(dm)
    assert "[about:" not in text
    assert "[claim:" not in text
    assert "[finding:" not in text
    assert "see the script" in text  # the message still goes


def test_ac10_carrier_unknown_standing_value_omits_the_three_tokens(tmp_path):
    r, dm = _send(
        tmp_path,
        {"message": "see the script", "agent": "cleopatra", "action": "info",
         "reply": "no", "about": ABOUT, "claim": CID, "finding": "1"},
        pred_answer={"answer": "unknown", "protocol": "receipt/1", "standing": "unknown"},
    )
    assert r["status"] == "delivered"
    text = _delivered_text(dm)
    assert "[about:" not in text
    assert "[claim:" not in text
    assert "[finding:" not in text


def test_ac10_carrier_other_standing_value_omits_the_three_tokens(tmp_path):
    r, dm = _send(
        tmp_path,
        {"message": "see the script", "agent": "cleopatra", "action": "info",
         "reply": "no", "about": ABOUT, "finding": "1"},
        pred_answer={"answer": "unknown", "protocol": "receipt/1", "standing": "standing/2"},
    )
    assert r["status"] == "delivered"
    text = _delivered_text(dm)
    assert "[about:" not in text
    assert "[finding:" not in text


# ---------------------------------------------------------------------------
# §A2 / §A4.2 — an uncarryable about degrades to the pair key, named
# ---------------------------------------------------------------------------


def test_a2_malformed_about_is_dropped_and_degrades_to_the_pair_key(tmp_path):
    bad_about = "fleet/shared/scripts/x.py"  # no @ — cannot be carried
    for i in (1, 2):
        r, dm = _send(tmp_path, _finding(message=f"f{i}", about=bad_about),
                      pred_answer=STANDING)
        assert r["status"] == "delivered"
        assert "[about:" not in _delivered_text(dm)
    r3, _ = _send(tmp_path, _finding(message="f3", about=bad_about), pred_answer=STANDING)
    assert r3["error"] == "finding_budget_exhausted"
    assert r3["key"] == "pair"
    assert r3["path"] is None


# ---------------------------------------------------------------------------
# the ledger's write failure is LOUD — counter, health, degraded status — and
# never raises into the send path (SPEC Part B, finding_budget.py)
# ---------------------------------------------------------------------------


def test_finding_budget_write_failure_is_loud_and_health_surfaces_it(
    tmp_path, monkeypatch, caplog
):
    import logging

    from hermes_mesh import finding_budget as fb
    from hermes_mesh.session_relay import handle_mesh_health

    blocker = tmp_path / "blocker-file"
    blocker.write_text("x")
    monkeypatch.setenv("MESH_FINDING_BUDGET_FILE", str(blocker / "ledger.json"))

    with caplog.at_level(logging.WARNING):
        ok = fb.record_finding("vera", PATH)
    assert ok is False
    assert "finding-budget ledger write FAILED" in caplog.text

    count, _ = fb.write_failure_state()
    assert count >= 1

    health = handle_mesh_health({})
    assert health["finding_budget_write_failures"] >= 1
    assert health["status"] == "degraded"

    monkeypatch.setenv("MESH_FINDING_BUDGET_FILE", str(tmp_path / "mesh-finding-budget.json"))
    cleared = handle_mesh_health({"action": "clear-finding-budget-failures"})
    assert cleared.get("cleared") is True
    health2 = handle_mesh_health({})
    assert health2["finding_budget_write_failures"] == 0
    assert health2["status"] == "healthy"


def test_send_never_raises_when_the_budget_ledger_is_unwritable(tmp_path, monkeypatch):
    """The budget is a nudge, not a wall: an unwritable ledger must not refuse
    or crash the send — the write failure is loud, the message still goes."""
    blocker = tmp_path / "blocker-file"
    blocker.write_text("x")
    monkeypatch.setenv("MESH_FINDING_BUDGET_FILE", str(blocker / "ledger.json"))
    r, dm = _send(tmp_path, _finding(message="f1", about=ABOUT))
    assert r["status"] == "delivered"
    dm.assert_called_once()


# ---------------------------------------------------------------------------
# the tool surface — the args are registered, the schema declares them
# ---------------------------------------------------------------------------


class _Ctx:
    def __init__(self):
        self.schemas = {}
        self.tools = {}

    def register_tool(self, name, toolset, schema, handler):
        self.schemas[name] = schema
        self.tools[name] = handler

    def register_platform(self, *a, **k):
        pass


def test_mesh_send_schema_declares_the_standing_args():
    import hermes_mesh

    ctx = _Ctx()
    hermes_mesh.register(ctx)
    properties = ctx.schemas["mesh_send"]["parameters"]["properties"]
    assert "finding_budget_reset" in properties
    assert properties["finding_budget_reset"]["type"] == "string"
    assert "about" in properties
    assert "claim" in properties
    assert "finding" in properties


# ---------------------------------------------------------------------------
# WO-20261225-19 — §A4.1 carried-token ruling (2026-12-25): the budget counts
# what the wire CARRIES. Under §A6 skew (peer does not advertise standing/1)
# the token is omitted — so the send is neither budget-gated nor counted.
# ---------------------------------------------------------------------------


def test_skew_finding_to_non_advertising_peer_is_not_counted(tmp_path):
    """finding=1 to a peer that does not advertise standing/1: delivered, count 0.

    Covers the three skew shapes: no `standing` key, `unknown`, another value.
    """
    for pred in (
        {"answer": "unknown", "protocol": "receipt/1"},
        {"answer": "unknown", "protocol": "receipt/1", "standing": "unknown"},
        {"answer": "unknown", "protocol": "receipt/1", "standing": "standing/2"},
    ):
        r, dm = _send(tmp_path, _finding(message="skew", about=ABOUT), pred_answer=pred)
        assert r["status"] == "delivered"
        dm.assert_called_once()
        assert "[finding:" not in _delivered_text(dm)  # the token is not carried
    assert _count("cleopatra", PATH) == 0
    assert _ledger().get("counts", []) == []


def test_skew_finding_budget_does_not_gate_a_non_advertising_peer(tmp_path):
    """At the limit for an advertised pair, a skew send still goes through."""
    for i in (1, 2):
        r, _ = _send_adv(tmp_path, _finding(message=f"f{i}", about=ABOUT))
        assert r["status"] == "delivered"
    assert _count("cleopatra", PATH) == 2  # at LIMIT

    # carrier OFF: not gated, not counted
    r, dm = _send(tmp_path, _finding(message="skew at the limit", about=ABOUT))
    assert r["status"] == "delivered"
    dm.assert_called_once()
    assert _count("cleopatra", PATH) == 2  # unchanged

    # carrier ON (advertised peer behaves as today): still refused
    r3, dm3 = _send_adv(tmp_path, _finding(message="f3", about=ABOUT))
    assert r3["error"] == "finding_budget_exhausted"
    assert r3["count"] == 2
    assert r3["nothing_sent"] is True
    dm3.assert_not_called()

    # and the unconfirmed-acceptance count is gated the same way
    ledger_before = _count("cleopatra", PATH)
    r4, _ = _send(
        tmp_path,
        _finding(message="skew unconfirmed", about=ABOUT),
        deliver=(None, "unconfirmed"),
    )
    assert "error" in r4
    assert _count("cleopatra", PATH) == ledger_before

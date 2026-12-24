"""sessions/1 — doors for the mesh (WO-20261222-1, SPEC rev4 + adjudication S1–S8).

Two surfaces, both exercised through shipped code:

* the receiving seat: the `doors` roster riding the `latest` receipt answer,
  the reserved `main` bypass in _build_event, the `[from_session:<name>]`
  render in the delivered display text;
* the sending seat: the door check as the FIRST pre-send refusal
  (door_required / unknown_door), and the mesh_sessions peek.

AC map (the test that carries each acceptance criterion):

    AC1  test_ac1_   — exact D1 roster on the `latest` answer
    AC2  test_ac2_   — doorless seat: no `doors` key at all
    AC3  test_ac3_   — unnamed send refuses door_required (+ FIRST in order)
    AC4  test_ac4_   — bad name refuses unknown_door, echoing `session`
    AC5  test_ac5_   — `main` is always legal, on wire and in routing
    AC6  test_ac6_   — doorless seat: unnamed send still lands
    AC7  test_ac7_   — no doors / `unknown` answer never refuses
    AC8  test_ac8_   — named door lands; the receipt answer reports the session
    AC9  test_ac9_   — no default_door -> reserved `main` entry appended
    AC10 test_ac10_  — mesh_sessions shapes (roster / doorless / unknown)
    AC11 test_ac11_  — from_session carried; reply lands in the sender's door
    AC12 MUTATION — AC1/AC3/AC5 are the anchors: drop the advert, the check,
         or the `main` reservation and those tests go red (no dedicated test —
         the anchors are written to exact-equality so the mutants cannot pass)
    AC13 test_ac13_  — `[from_session:<name>]` in the delivered display text
    AC14 test_ac14_  — literal `main` key dropped; bad default_door -> reserved
"""
import asyncio
import json
import os
import sys
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from hermes_mesh import auth as mesh_auth  # noqa: E402
from hermes_mesh import receipts as _receipts  # noqa: E402


# ---------------------------------------------------------------------------
# fixtures — the D1 door-owning seat (cleopatra) and helpers
# ---------------------------------------------------------------------------

CLEOPATRA = {
    "agent_name": "cleopatra",
    "target_session": "telegram:dm:7945905361",
    "session_map": {"work": "telegram:dm:1001", "review": "telegram:dm:1002"},
    "session_use_when": {
        "work": "when a task is in flight",
        "review": "for a review handoff",
    },
    "default_door": "work",
}

# VECTORS D1 — the roster as it appears on the wire.
D1_ROSTER = [
    {"name": "work", "use_when": "when a task is in flight", "default": True},
    {"name": "review", "use_when": "for a review handoff", "default": False},
]

# The reserved entry every door-owning seat appends when nothing else is
# named default (S7).
MAIN_ENTRY = {"name": "main", "use_when": "the default room", "default": True}


def _adapter(tmp_path, secret="INSECURE_NO_AUTH", **extra):
    """The real MeshAdapter on the gateway stubs."""
    from gateway.config import PlatformConfig
    from hermes_mesh.adapter import MeshAdapter

    base = {
        "secret": secret,
        "agent_name": "cleopatra",
        "target_session": "telegram:dm:7945905361",
        "host": "127.0.0.1",
        "port": 0,
    }
    base.update(extra)
    return MeshAdapter(PlatformConfig(extra=base))


def _keypair(tmp_path, name):
    return mesh_auth.load_or_generate_keypair(
        name, extra={"private_key_path": str(tmp_path / f"{name}.pem")}
    )


def _identity_patch(public_pem, sender):
    return patch(
        "hermes_mesh.adapter.get_raw_agent_identity",
        return_value={
            "id": sender,
            "transports": {
                "hermes_webhook": {
                    "url": "http://127.0.0.1:9999/mesh/receive",
                    "auth": {"public_key": public_pem},
                },
            },
        },
    )


def _latest_answer(adapter, tmp_path, asker="linda"):
    """Drive the real signed endpoint: POST /mesh/receipt {latest: true}."""
    private_pem, public_pem = _keypair(tmp_path, asker)
    body = json.dumps(
        {"latest": True, "target_agent": adapter._agent_name},
        separators=(",", ":"),
    ).encode()
    ts = str(int(time.time()))
    sig = mesh_auth.sign_ed25519(private_pem, _receipts.sign_input(ts, asker, body))
    req = MagicMock()
    req.read = AsyncMock(return_value=body)
    req.headers = {
        "X-Mesh-From": asker,
        "X-Mesh-Timestamp": ts,
        "X-Mesh-Signature": sig,
    }
    with _identity_patch(public_pem, asker):
        resp = asyncio.run(adapter._handle_receipt_query(req))
    assert resp.status == 200
    return json.loads(resp.body)


def _mesh_request(body, headers=None):
    req = MagicMock()
    payload = body if isinstance(body, bytes) else json.dumps(body, sort_keys=True).encode()
    req.read = AsyncMock(return_value=payload)
    req.headers = headers or {"X-Mesh-Timestamp": str(time.time())}
    return req


def _deliver_envelope(adapter, text, sender):
    """POST the wire artifact to a real adapter's intake; returns (resp, event)."""
    resp = asyncio.run(adapter._handle_mesh(_mesh_request({"from": sender, "text": text})))
    event = adapter._mesh_inbox.get_nowait() if resp.status == 202 else None
    return resp, event


def _send(tmp_path, args, pred_answer):
    """Drive handle_mesh_send: resolve/deliver patched, a canned `latest` answer."""
    from hermes_mesh.session_relay import handle_mesh_send

    private_pem, _ = _keypair(tmp_path, "ada")
    deliver = MagicMock(return_value=("dlv-1", None))
    pinned = MagicMock(return_value=json.dumps(pred_answer).encode())
    with patch(
        "hermes_mesh.auth.resolve_target",
        return_value=("http://127.0.0.1:9/mesh/receive", None),
    ), patch(
        "hermes_mesh.auth.resolve_sender", return_value=(private_pem, None)
    ), patch(
        "hermes_mesh.session_relay._deliver_webhook", deliver
    ), patch(
        "hermes_mesh.session_relay._pinned_request", pinned
    ), patch(
        "hermes_mesh.session_relay._float.send"
    ):
        return handle_mesh_send(args), deliver, pinned


def _install_turn_stubs(adapter, outcome=None):
    adapter._apply_topic_recovery = lambda event: None
    event_holder = {}

    async def bg(event):
        event_holder["event"] = event
        if outcome is not None:
            await adapter.on_processing_complete(event, outcome)

    def start(event, session_key):
        task = asyncio.ensure_future(bg(event))
        adapter._session_tasks[session_key] = task
        return True

    adapter._start_session_processing = start
    return event_holder


# ---------------------------------------------------------------------------
# the advert — what the `latest` answer carries
# ---------------------------------------------------------------------------

class TestDoorsAdvert:
    def test_ac1_latest_answer_carries_exact_d1_roster(self, tmp_path):
        """AC1: the door-owning seat advertises its roster, verbatim, in map
        order — the checker's D1, byte for byte."""
        seat = _adapter(tmp_path, secret="ed25519", **CLEOPATRA)
        answer = _latest_answer(seat, tmp_path)
        assert answer["doors"] == D1_ROSTER
        assert answer["standing"] == "standing/1"

    def test_ac1_roster_rides_whatever_answer_standing_rides(self, tmp_path):
        """§A1 attachment: `doors` rides every dict answer — state, absent,
        unknown — exactly where `standing` is attached."""
        seat = _adapter(tmp_path, secret="ed25519", **CLEOPATRA)
        # absent: no rows yet
        answer = _latest_answer(seat, tmp_path)
        assert answer["answer"] == "absent" and answer["doors"] == D1_ROSTER
        # state: a delivered row makes it `state`
        seat._receipt_store.append(
            "cleopatra", message_id="m1", sender="linda",
            state="delivered", reply="yes",
        )
        answer = _latest_answer(seat, tmp_path)
        assert answer["answer"] == "state" and answer["doors"] == D1_ROSTER
        # unknown: a corrupt store still carries the (config-derived) roster
        live = seat._receipt_store._live_path("cleopatra")
        with open(live, "a") as fh:
            fh.write("not-json{{{\n")
        answer = _latest_answer(seat, tmp_path)
        assert answer["answer"] == "unknown" and answer["doors"] == D1_ROSTER

    def test_ac2_doorless_seat_emits_no_doors_key(self, tmp_path):
        """AC2/S1: an empty roster is not `doors: []` — the field is absent."""
        seat = _adapter(tmp_path, secret="ed25519")
        answer = _latest_answer(seat, tmp_path)
        assert "doors" not in answer
        assert answer["standing"] == "standing/1"

    def test_ac9_no_default_door_appends_reserved_main(self, tmp_path):
        """AC9: doors, then the reserved `main` entry, default, last."""
        seat = _adapter(
            tmp_path, secret="ed25519",
            session_map=CLEOPATRA["session_map"],
            session_use_when=CLEOPATRA["session_use_when"],
        )
        answer = _latest_answer(seat, tmp_path)
        assert answer["doors"] == [
            {"name": "work", "use_when": "when a task is in flight", "default": False},
            {"name": "review", "use_when": "for a review handoff", "default": False},
            MAIN_ENTRY,
        ]

    def test_ac9_explicit_main_default_keeps_single_main_entry(self, tmp_path):
        """default_door='main' -> the reserved entry carries default=true and
        no door does (it is the same case as absent, S7)."""
        seat = _adapter(
            tmp_path, secret="ed25519",
            session_map=CLEOPATRA["session_map"], default_door="main",
        )
        answer = _latest_answer(seat, tmp_path)
        assert answer["doors"][-1] == MAIN_ENTRY

    def test_ac14_literal_main_key_dropped_bad_default_falls_back(self, tmp_path):
        """AC14/S8-adjacent: a map key literally named `main` is never a door
        (the reserved name wins), and a default_door naming neither door nor
        `main` is ignored — the reserved default applies."""
        seat = _adapter(
            tmp_path, secret="ed25519",
            session_map={"main": "telegram:dm:9999", "work": "telegram:dm:1001"},
            default_door="ghost",
        )
        answer = _latest_answer(seat, tmp_path)
        assert answer["doors"] == [
            {"name": "work", "use_when": "", "default": False},
            MAIN_ENTRY,
        ]

    def test_ac14_map_of_only_main_emits_no_doors_key(self, tmp_path):
        """S8: a map holding only `main` produces an empty roster, and an
        empty roster emits no `doors` field (S1)."""
        seat = _adapter(
            tmp_path, secret="ed25519",
            session_map={"main": "telegram:dm:9999"},
        )
        answer = _latest_answer(seat, tmp_path)
        assert "doors" not in answer

    def test_s3_bad_grammar_key_is_never_a_door(self, tmp_path):
        """S3: a key that fails the door-name grammar cannot be carried as
        `session=` anyway — it is dropped from the roster."""
        seat = _adapter(
            tmp_path,
            session_map={"bad key": "telegram:dm:9", "work": "telegram:dm:1001"},
        )
        assert [d["name"] for d in seat._doors_roster()] == ["work", "main"]

    def test_s4_s5_use_when_collapses_newlines_and_caps_at_200(self, tmp_path):
        seat = _adapter(
            tmp_path, session_map={"w": "x"},
            session_use_when={"w": "a\r\nb\rc\nd"},
        )
        assert seat._doors_roster()[0]["use_when"] == "a b c d"
        seat = _adapter(
            tmp_path, session_map={"w": "x"},
            session_use_when={"w": "z" * 300},
        )
        assert len(seat._doors_roster()[0]["use_when"]) == 200

    def test_s6_orphan_use_when_keys_are_ignored(self, tmp_path):
        """S6: session_use_when names that are not doors contribute nothing."""
        seat = _adapter(
            tmp_path,
            session_map={"work": "telegram:dm:1001"},
            session_use_when={"ghost": "never rendered"},
        )
        names = [d["name"] for d in seat._doors_roster()]
        assert "ghost" not in names
        assert seat._doors_roster()[0]["use_when"] == ""


# ---------------------------------------------------------------------------
# the door check — the FIRST pre-send refusal
# ---------------------------------------------------------------------------

class TestDoorCheck:
    def test_ac3_unnamed_send_refuses_door_required(self, tmp_path):
        """AC3 + D3: a door-owning peer asked without `session` gets the
        refusal dict — error, target_agent, nothing_sent, the roster verbatim,
        and a hint naming every ready call."""
        result, deliver, _ = _send(
            tmp_path,
            {"message": "hi", "agent": "cleopatra", "action": "info", "reply": "no"},
            {"answer": "absent", "protocol": "receipt/1",
             "target_agent": "cleopatra", "doors": D1_ROSTER},
        )
        assert result["error"] == "door_required"
        assert result["target_agent"] == "cleopatra"
        assert result["nothing_sent"] is True
        assert result["doors"] == D1_ROSTER
        # a refusal is a question with two ready answers: a real door, and main
        assert 'session="work"' in result["hint"]
        assert 'session="review"' in result["hint"]
        assert 'session="main"' in result["hint"]
        deliver.assert_not_called()

    def test_ac3_door_check_runs_before_the_predecessor_block(self, tmp_path):
        """D1 ordering: an answer that is BOTH a live un-replied predecessor
        AND a roster — the refusal is door_required, not
        predecessor_unprocessed. The door check is first."""
        blocking = {
            "answer": "state", "state": "delivered", "reply": "yes",
            "age_s": 5, "message_id": "m-1", "session": "s",
            "ambiguous": False, "protocol": "receipt/1",
            "doors": D1_ROSTER,
        }
        result, deliver, _ = _send(
            tmp_path,
            {"message": "hi", "agent": "cleopatra", "action": "info", "reply": "no"},
            blocking,
        )
        assert result["error"] == "door_required"
        deliver.assert_not_called()

    def test_ac3_refusal_never_claims_a_lease(self, tmp_path):
        """nothing_sent means nothing — not even a reply=yes lease."""
        with patch("hermes_mesh.open_threads.claim") as claim:
            result, deliver, _ = _send(
                tmp_path,
                {"message": "hi", "agent": "cleopatra",
                 "action": "do", "reply": "yes"},
                {"answer": "absent", "protocol": "receipt/1", "doors": D1_ROSTER},
            )
        assert result["error"] == "door_required"
        deliver.assert_not_called()
        claim.assert_not_called()

    def test_ac3_empty_session_counts_as_unnamed(self, tmp_path):
        result, deliver, _ = _send(
            tmp_path,
            {"message": "hi", "agent": "cleopatra", "action": "info",
             "reply": "no", "session": ""},
            {"answer": "absent", "protocol": "receipt/1", "doors": D1_ROSTER},
        )
        assert result["error"] == "door_required"
        deliver.assert_not_called()

    def test_ac4_unknown_name_refuses_unknown_door(self, tmp_path):
        """AC4 + D4: a `session` that is no door and not `main` — refused,
        echoing the name the sender tried."""
        result, deliver, _ = _send(
            tmp_path,
            {"message": "hi", "agent": "cleopatra", "action": "info",
             "reply": "no", "session": "nope"},
            {"answer": "absent", "protocol": "receipt/1",
             "target_agent": "cleopatra", "doors": D1_ROSTER},
        )
        assert result["error"] == "unknown_door"
        assert result["session"] == "nope"
        assert result["target_agent"] == "cleopatra"
        assert result["nothing_sent"] is True
        assert result["doors"] == D1_ROSTER
        assert 'session="work"' in result["hint"]
        assert 'session="main"' in result["hint"]
        deliver.assert_not_called()

    def test_ac5_session_main_is_always_legal(self, tmp_path):
        """AC5: `main` names the default room — it always passes the check,
        whatever the roster."""
        result, deliver, _ = _send(
            tmp_path,
            {"message": "hi", "agent": "cleopatra", "action": "info",
             "reply": "no", "session": "main"},
            {"answer": "absent", "protocol": "receipt/1", "doors": D1_ROSTER},
        )
        assert result.get("status") == "delivered", result
        assert "[session:main]" in deliver.call_args[0][1]

    def test_ac5_main_bypasses_a_literal_main_map_key(self, tmp_path):
        """AC5: even with `main` literally in session_map, the reserved name
        resolves to target_session — the map value cannot reroute it."""
        seat = _adapter(
            tmp_path,
            session_map={"main": "telegram:dm:9999", "work": "telegram:dm:1001"},
        )
        event, err = seat._build_event(
            {}, "linda", "cleopatra", "m-1", "info", "no", None, "hi",
            session="main",
        )
        assert err is None
        assert event.source.chat_id == "7945905361"

    def test_ac6_doorless_seat_unnamed_send_still_lands(self, tmp_path, monkeypatch):
        """AC6: no roster on the answer -> no refusal, and the envelope (no
        session token) lands in the peer's target_session."""
        monkeypatch.setenv("MESH_AGENT_NAME", "ada")
        result, deliver, _ = _send(
            tmp_path,
            {"message": "hi", "agent": "linda", "action": "info", "reply": "no"},
            {"answer": "absent", "protocol": "receipt/1"},
        )
        assert result.get("status") == "delivered", result
        padded = deliver.call_args[0][1]
        assert "[session:" not in padded
        linda = _adapter(tmp_path, agent_name="linda")
        resp, event = _deliver_envelope(linda, padded, "ada")
        assert resp.status == 202
        assert event.source.chat_id == "7945905361"

    @pytest.mark.parametrize("pred_answer", [
        {"answer": "absent", "protocol": "receipt/1"},                      # no key
        {"answer": "state", "state": "delivered", "reply": "no",
         "protocol": "receipt/1"},                                          # doorless
        {"answer": "unknown", "protocol": "receipt/1", "error": "timeout"},
        # skew: an unknown answer carrying doors must not refuse either —
        # a sender must not refuse on absence (§A2 last row)
        {"answer": "unknown", "protocol": "receipt/1", "doors": D1_ROSTER},
    ])
    def test_ac7_no_doors_or_unknown_answer_never_refuses(self, tmp_path, pred_answer):
        result, deliver, _ = _send(
            tmp_path,
            {"message": "hi", "agent": "cleopatra", "action": "info", "reply": "no"},
            pred_answer,
        )
        assert result.get("status") == "delivered", result
        deliver.assert_called_once()


# ---------------------------------------------------------------------------
# end-to-end — the named door lands, the reply finds its way back
# ---------------------------------------------------------------------------

class TestEndToEnd:
    def test_ac8_named_door_lands_and_receipt_reports_the_session(
        self, tmp_path, monkeypatch
    ):
        """AC8: session='work' delivers, lands in the mapped session (the
        door's target, not target_session), and the seat's `latest` answer
        then reports that session."""
        monkeypatch.setenv("MESH_AGENT_NAME", "ada")
        result, deliver, _ = _send(
            tmp_path,
            {"message": "question", "agent": "cleopatra", "action": "info",
             "reply": "no", "session": "work"},
            {"answer": "absent", "protocol": "receipt/1", "doors": D1_ROSTER},
        )
        assert result.get("status") == "delivered", result
        padded = deliver.call_args[0][1]
        assert "[session:work]" in padded

        # the intake seat writes its rows to the shared receipt dir; the
        # answering seat reads them — same HERMES_HOME, same store root.
        intake = _adapter(tmp_path, **CLEOPATRA)
        resp, event = _deliver_envelope(intake, padded, "ada")
        assert resp.status == 202
        assert event.source.chat_id == "1001"   # the door's target, not the default

        _install_turn_stubs(intake, outcome=SimpleNamespace(value="success"))
        asyncio.run(intake._process_mesh_event(event))

        answering = _adapter(tmp_path, secret="ed25519", **CLEOPATRA)
        answer = _latest_answer(answering, tmp_path, asker="ada")
        assert answer["answer"] == "state"
        assert answer["session"] == "agent:main:telegram:dm:1001"
        assert answer["doors"] == D1_ROSTER

    def test_ac11_ac13_from_session_carried_reply_lands_in_the_door(
        self, tmp_path, monkeypatch
    ):
        """AC11 + D7/D8: linda asks from her `work` door — the wire carries
        [from_session:work]; cleopatra's reply names session='work' and lands
        in linda's mapped session."""
        linda = _adapter(
            tmp_path, agent_name="linda",
            session_map={"work": "telegram:dm:1001"},
        )
        cleopatra = _adapter(tmp_path, **CLEOPATRA)

        monkeypatch.setenv("MESH_AGENT_NAME", "linda")
        result, deliver, _ = _send(
            tmp_path,
            {"message": "how is the migration?", "agent": "cleopatra",
             "action": "info", "reply": "no",
             "session": "main", "from_session": "work"},
            {"answer": "absent", "protocol": "receipt/1", "doors": D1_ROSTER},
        )
        assert result.get("status") == "delivered", result
        padded = deliver.call_args[0][1]
        assert "[from_session:work]" in padded

        resp, event = _deliver_envelope(cleopatra, padded, "linda")
        assert resp.status == 202
        assert "[from_session:work]" in event.text   # AC13 — she can read the door

        monkeypatch.setenv("MESH_AGENT_NAME", "cleopatra")
        result, deliver, _ = _send(
            tmp_path,
            {"message": "it is done", "agent": "linda",
             "action": "info", "reply": "no", "session": "work"},
            {"answer": "absent", "protocol": "receipt/1",
             "doors": [{"name": "work", "use_when": "", "default": True}]},
        )
        assert result.get("status") == "delivered", result
        assert "[session:work]" in deliver.call_args[0][1]

        resp, event = _deliver_envelope(linda, deliver.call_args[0][1], "cleopatra")
        assert resp.status == 202
        assert event.source.chat_id == "1001"   # linda's `work` door, not default

    def test_ac13_delivered_text_renders_the_door_tag(self, tmp_path):
        """AC13: the receiver's display text prefixes the mesh sender with
        the door the sender answered from."""
        seat = _adapter(tmp_path, **CLEOPATRA)
        text = (
            "[mesh][from:linda][to:cleopatra][id:m-1][session:work]"
            "[from_session:review][action:info][reply:yes] hello"
        )
        resp, event = _deliver_envelope(seat, text, "linda")
        assert resp.status == 202
        assert event.text.startswith(
            "⬡ [Mesh from:linda][from_session:review]"
        )
        # and absent from_session renders nothing extra
        event2, _ = seat._build_event(
            {}, "linda", "cleopatra", "m-2", "info", "no", None, "hi",
        )
        assert "[from_session:" not in event2.text


# ---------------------------------------------------------------------------
# the peek — mesh_sessions
# ---------------------------------------------------------------------------

class TestMeshSessions:
    def _peek(self, tmp_path, pred_answer=None, resolve_error=None):
        from hermes_mesh.session_relay import handle_mesh_sessions

        private_pem, _ = _keypair(tmp_path, "ada")
        pinned = MagicMock(
            return_value=json.dumps(pred_answer).encode() if pred_answer is not None else b""
        )
        deliver = MagicMock()
        resolve_ret = (
            (None, resolve_error)
            if resolve_error
            else ("http://127.0.0.1:9/mesh/receive", None)
        )
        with patch(
            "hermes_mesh.auth.resolve_target", return_value=resolve_ret
        ), patch(
            "hermes_mesh.auth.resolve_sender", return_value=(private_pem, None)
        ), patch(
            "hermes_mesh.session_relay._deliver_webhook", deliver
        ), patch(
            "hermes_mesh.session_relay._pinned_request", pinned
        ):
            return handle_mesh_sessions({"agent": "cleopatra"}), deliver, pinned

    def test_ac10_roster_shape_and_nothing_sent(self, tmp_path):
        """AC10: {agent, answer, doors, doorless:false} — and a peek is a
        read: it sends nothing to the peer's receive webhook."""
        result, deliver, pinned = self._peek(
            tmp_path,
            {"answer": "absent", "protocol": "receipt/1",
             "target_agent": "cleopatra", "doors": D1_ROSTER},
        )
        assert result == {
            "agent": "cleopatra",
            "answer": "absent",
            "doors": D1_ROSTER,
            "doorless": False,
        }
        deliver.assert_not_called()
        pinned.assert_called_once()   # the receipt read only

    def test_ac10_doorless_shape(self, tmp_path):
        result, deliver, _ = self._peek(
            tmp_path, {"answer": "state", "state": "delivered", "reply": "no",
                       "protocol": "receipt/1"},
        )
        assert result["answer"] == "state"
        assert result["doors"] == []
        assert result["doorless"] is True
        deliver.assert_not_called()

    def test_ac10_unknown_shape(self, tmp_path):
        """AC10: unknown/unreachable -> answer 'unknown', doors [], doorless
        null, error present."""
        result, deliver, _ = self._peek(
            tmp_path, resolve_error="no-such-agent"
        )
        assert result["agent"] == "cleopatra"
        assert result["answer"] == "unknown"
        assert result["doors"] == []
        assert result["doorless"] is None
        assert result.get("error")
        deliver.assert_not_called()

    def test_ac10_unknown_answer_drops_even_a_carried_roster(self, tmp_path):
        """Skew: an `unknown` answer carrying doors reports doorless null and
        doors [] — the peek never claims a roster from an unread answer."""
        result, _, _ = self._peek(
            tmp_path,
            {"answer": "unknown", "protocol": "receipt/1", "doors": D1_ROSTER},
        )
        assert result["answer"] == "unknown"
        assert result["doors"] == []
        assert result["doorless"] is None

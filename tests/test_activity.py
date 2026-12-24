"""seat-activity (WO-20261224-17, SPEC rev1 §A1–A4): ``active`` / ``last_completed``
on the pre-send ``latest`` answer — the seat-level slice ("what is this seat on,
whoever sent it"), an append-order fold over the seat's own receipt stream.

Arms: the store fold (AC1–AC4, AC7–AC9) and the endpoint attach (AC5, AC6):
the slice rides state/absent answers, is ABSENT on unknown / old peers, and
never renders absent as null.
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
from hermes_mesh import receipts as _receipts  # noqa: E402
from hermes_mesh.receipts import ReceiptStore  # noqa: E402


def _adapter(tmp_path, **extra):
    from gateway.config import PlatformConfig
    from hermes_mesh.adapter import MeshAdapter

    base = {
        "secret": "INSECURE_NO_AUTH",
        "agent_name": "ada",
        "target_session": "telegram:dm:123",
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


def _signed_receipt_request(tmp_path, payload, asker="ada"):
    private_pem, public_pem = _keypair(tmp_path, asker)
    body = json.dumps(payload, separators=(",", ":")).encode()
    ts = str(int(time.time()))
    signed = _receipts.sign_input(ts, asker, body)
    sig = mesh_auth.sign_ed25519(private_pem, signed)
    req = MagicMock()
    req.read = AsyncMock(return_value=body)
    req.headers = {
        "X-Mesh-From": asker,
        "X-Mesh-Timestamp": ts,
        "X-Mesh-Signature": sig,
    }
    return req, public_pem


def _query_latest(adapter, tmp_path, asker="ada"):
    req, pub = _signed_receipt_request(
        tmp_path, {"latest": True, "target_agent": "ada"}, asker=asker
    )
    with _identity_patch(pub, asker):
        resp = asyncio.run(adapter._handle_receipt_query(req))
    assert resp.status == 200
    return json.loads(resp.body)


# ---------------------------------------------------------------------------
# the fold — AC1–AC4, AC7–AC9
# ---------------------------------------------------------------------------

class TestActivityFold:
    def test_active_turn_started_message(self, tmp_path):
        """AC1: newest non-terminal message whose last row is turn_started."""
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="britney", state="delivered")
        store.append("ada", message_id="m1", sender="britney", state="turn_started", session="s1")
        store.sync("ada")
        act = store.activity("ada")
        assert act["active"]["message_id"] == "m1"
        assert act["active"]["from"] == "britney"
        assert act["active"]["state"] == "turn_started"
        assert act["active"]["at"] == store.rows_for("ada", "m1")[-1]["at"]
        assert act["last_completed"] is None

    def test_turn_started_beats_delivered(self, tmp_path):
        """A1 rev 2 (gate finding): a later delivered queue item must NOT
        displace the message the turn is executing."""
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="A", sender="kore", state="delivered")
        store.append("ada", message_id="A", sender="kore", state="turn_started")
        store.append("ada", message_id="B", sender="linda", state="delivered")
        store.sync("ada")
        act = store.activity("ada")
        assert act["active"]["message_id"] == "A"
        assert act["active"]["state"] == "turn_started"

    def test_newest_turn_started_wins_among_them(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="A", sender="kore", state="turn_started")
        store.append("ada", message_id="C", sender="linda", state="turn_started")
        store.sync("ada")
        assert store.activity("ada")["active"]["message_id"] == "C"

    def test_active_delivered_state(self, tmp_path):
        """AC2: a delivered message with no turn_started is active, state delivered."""
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="kore", state="delivered")
        store.sync("ada")
        act = store.activity("ada")
        assert act["active"]["message_id"] == "m1"
        assert act["active"]["state"] == "delivered"
        assert act["active"]["from"] == "kore"

    def test_active_clears_and_takes_next(self, tmp_path):
        """AC3: turn_completed clears; the next non-terminal (append order) takes over."""
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="kore", state="delivered")
        store.append("ada", message_id="m1", sender="kore", state="turn_started")
        store.append("ada", message_id="m1", sender="kore", state="turn_completed", session="s1")
        store.sync("ada")
        assert store.activity("ada")["active"] is None
        store.append("ada", message_id="m2", sender="linda", state="delivered")
        store.sync("ada")
        assert store.activity("ada")["active"]["message_id"] == "m2"
        assert store.activity("ada")["active"]["state"] == "delivered"

    def test_aborted_clears_active_but_is_not_completed(self, tmp_path):
        """AC3+AC4: turn_aborted clears the active slot and does NOT set last_completed."""
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="kore", state="delivered")
        store.append("ada", message_id="m1", sender="kore", state="turn_started")
        store.append("ada", message_id="m2", sender="kore", state="delivered")
        store.append("ada", message_id="m2", sender="kore", state="turn_started")
        store.append("ada", message_id="m2", sender="kore", state="turn_aborted")
        store.sync("ada")
        act = store.activity("ada")
        assert act["active"]["message_id"] == "m1"   # the older non-terminal still open
        assert act["last_completed"] is None          # aborted is not completed

    def test_last_completed_is_newest_turn_completed(self, tmp_path):
        """AC4: newest turn_completed by append position."""
        store = ReceiptStore(str(tmp_path))
        for mid in ("m1", "m2"):
            store.append("ada", message_id=mid, sender="linda", state="delivered")
            store.append("ada", message_id=mid, sender="linda", state="turn_completed")
        store.sync("ada")
        act = store.activity("ada")
        assert act["last_completed"]["message_id"] == "m2"
        assert act["last_completed"]["from"] == "linda"
        assert set(act["last_completed"]) == {"message_id", "from", "at"}

    def test_ordering_is_append_not_at(self, tmp_path):
        """AC7: a later-appended message wins even when its `at` is older."""
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="kore", state="delivered",
                     at="2030-01-01T00:00:00+00:00")
        store.append("ada", message_id="m2", sender="linda", state="delivered",
                     at="2020-01-01T00:00:00+00:00")
        store.sync("ada")
        assert store.activity("ada")["active"]["message_id"] == "m2"

    def test_crash_sticks(self, tmp_path):
        """AC8: turn_started with no terminal keeps active set (at = staleness read)."""
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="kore", state="turn_started")
        store.sync("ada")
        act = store.activity("ada")
        assert act["active"]["state"] == "turn_started"
        assert act["active"]["at"]

    def test_dsn_rows_never_active_or_completed(self, tmp_path):
        """AC9: kind=dsn rows are notifications, not inbound messages."""
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="d1", sender="kore", state="turn_started", kind="dsn")
        store.append("ada", message_id="d2", sender="kore", state="turn_completed", kind="dsn")
        store.sync("ada")
        act = store.activity("ada")
        assert act["active"] is None
        assert act["last_completed"] is None


# ---------------------------------------------------------------------------
# the endpoint — the slice rides the latest answer (AC5, AC6)
# ---------------------------------------------------------------------------

class TestActivityEndpoint:
    def test_latest_state_answer_carries_active(self, tmp_path):
        adapter = _adapter(tmp_path, secret="ed25519")
        st = adapter._receipt_store
        st.append("ada", message_id="m9", sender="ada", state="delivered", reply="yes")
        st.append("ada", message_id="m9", sender="ada", state="turn_started", session="s")
        body = _query_latest(adapter, tmp_path)
        assert body["answer"] == "state"
        assert body["active"]["message_id"] == "m9"
        assert body["active"]["state"] == "turn_started"
        assert "last_completed" in body and body["last_completed"] is None
        assert body["standing"] == "standing/1"        # the neighbour field intact

    def test_absent_answer_still_carries_active(self, tmp_path):
        """AC5+AC6: absent is about the asker's own traffic — the seat's activity rides."""
        adapter = _adapter(tmp_path, secret="ed25519")
        st = adapter._receipt_store
        st.append("ada", message_id="m1", sender="linda", state="turn_started")
        body = _query_latest(adapter, tmp_path, asker="britney")
        assert body["answer"] == "absent"              # britney never sent anything
        assert body["active"]["message_id"] == "m1"    # per-seat, not per-asker
        assert body["active"]["from"] == "linda"

    def test_unknown_answer_omits_the_fields(self, tmp_path):
        """AC6: unknown = not measured — the fields are ABSENT, never null."""
        adapter = _adapter(tmp_path, secret="ed25519")
        st = adapter._receipt_store
        st.append("ada", message_id="m1", sender="ada", state="delivered")
        st.sync("ada")
        live = st._live_path("ada")
        with open(live, "ab") as fh:
            fh.write(b'{"torn":\n')                    # corrupt the store -> unknown
        body = _query_latest(adapter, tmp_path)
        assert body["answer"] == "unknown"
        assert "active" not in body
        assert "last_completed" not in body
        assert body["standing"] == "standing/1"

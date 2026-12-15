"""receipt/1 — mesh delivery receipts (WO-20261209-3, SPEC rev5).

Covers the AC surface: the append-only store (order, fold, rotation, corruption),
the signed /mesh/receipt endpoint (auth, rate limit, answer shapes, entitlement),
the pre-send predecessor block (incl. the narrowed terminator exemption), the
turn-state write sites on the real MeshAdapter, connect() reconciliation, the
disconnect() drain, the failure counter + health surface, and the mesh_receipt
tool.
"""
import asyncio
import ipaddress
import json
import os
import sys
import time
import urllib.error
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from hermes_mesh import auth as mesh_auth  # noqa: E402
from hermes_mesh import receipts as _receipts  # noqa: E402
from hermes_mesh.receipts import ReceiptStore  # noqa: E402


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _adapter(tmp_path, **extra):
    """The real MeshAdapter on the gateway stubs — receipt tests exercise
    shipped code, so the write sites are driven through the real class."""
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


def _envelope(sender="ada", recipient="ada", msg_id="m-1", action="info", reply="yes", ref=None, body="hi"):
    header = (
        f"[mesh][from:{sender}][to:{recipient}][id:{msg_id}]"
        f"[action:{action}][reply:{reply}]"
    )
    if ref:
        header += f"[ref:{ref}]"
    return f"{header} {body}"


def _mesh_request(body, headers=None):
    req = MagicMock()
    payload = body if isinstance(body, bytes) else json.dumps(body, sort_keys=True).encode()
    req.read = AsyncMock(return_value=payload)
    req.headers = headers or {"X-Mesh-Timestamp": str(time.time())}
    return req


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


def _signed_receipt_request(tmp_path, payload: dict, asker="ada", sign_asker=None, bad_sig=False, ts=None):
    """A POST /mesh/receipt request signed exactly per §A6.1."""
    private_pem, public_pem = _keypair(tmp_path, asker)
    body = json.dumps(payload, separators=(",", ":")).encode()
    ts = ts if ts is not None else str(int(time.time()))
    signed = _receipts.sign_input(ts, sign_asker or asker, body)
    sig = mesh_auth.sign_ed25519(private_pem, signed)
    if bad_sig:
        sig = "aW52YWxpZA=="
    req = MagicMock()
    req.read = AsyncMock(return_value=body)
    req.headers = {
        "X-Mesh-From": asker,
        "X-Mesh-Timestamp": ts,
        "X-Mesh-Signature": sig,
    }
    return req, public_pem


def _rows(store, agent, mid):
    store.sync(agent)
    return store.rows_for(agent, mid)


def _states(store, agent, mid):
    return [r["state"] for r in _rows(store, agent, mid)]


def _install_turn_stubs(adapter, outcome=None, hang=False, raise_after_hook=False):
    """Stand in for the real host: _apply_topic_recovery is a no-op, and
    _start_session_processing mints a task shaped like
    _process_message_background — it swallows any in-turn exception and fires
    on_processing_complete with the recorded outcome (or just returns)."""
    adapter._apply_topic_recovery = lambda event: None
    event_holder = {}

    async def bg(event):
        event_holder["event"] = event
        try:
            if hang:
                await asyncio.sleep(3600)
            if raise_after_hook:
                raise RuntimeError("boom")
        except asyncio.CancelledError:
            await adapter.on_processing_complete(event, SimpleNamespace(value="cancelled"))
            raise
        except Exception:
            await adapter.on_processing_complete(event, SimpleNamespace(value="failure"))
            return
        if outcome is not None:
            await adapter.on_processing_complete(event, outcome)

    def start(event, session_key):
        task = asyncio.ensure_future(bg(event))
        adapter._session_tasks[session_key] = task
        return True

    adapter._start_session_processing = start
    return event_holder


# ---------------------------------------------------------------------------
# the store — order, fold, latest, rotation, corruption, failure accounting
# ---------------------------------------------------------------------------

class TestReceiptStore:
    def test_append_then_fold_last_row_wins(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="ada", state="delivered")
        store.append("ada", message_id="m1", sender="ada", state="turn_started", session="s1")
        store.append("ada", message_id="m1", sender="ada", state="turn_completed", session="s1")
        rows = _rows(store, "ada", "m1")
        assert [r["state"] for r in rows] == ["delivered", "turn_started", "turn_completed"]
        assert rows[-1]["session"] == "s1"
        assert rows[-1]["reply"] == "no"

    def test_append_order_is_the_ordering_never_at(self, tmp_path):
        """`at` carries only ms — a later row with an EARLIER stamp still wins
        the fold; sorting by `at` would resurrect a dead state."""
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="ada", state="delivered",
                     at="2030-01-01T00:00:00+00:00")
        store.append("ada", message_id="m1", sender="ada", state="turn_completed",
                     at="2020-01-01T00:00:00+00:00")
        assert _rows(store, "ada", "m1")[-1]["state"] == "turn_completed"

    def test_latest_is_per_sender_and_skips_dsn(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="a1", sender="ada", state="delivered")
        store.append("ada", message_id="b1", sender="britney", state="delivered")
        store.append("ada", message_id="a2", sender="ada", state="delivered", kind="dsn")
        store.sync("ada")
        assert store.latest_delivered_id("ada", "ada") == "a1"
        assert store.latest_delivered_id("ada", "britney") == "b1"
        assert store.latest_delivered_id("ada", "nobody") is None

    def test_rotation_retains_generations_and_queries_them(self, tmp_path, monkeypatch):
        monkeypatch.setattr(_receipts, "RECEIPT_MAX_BYTES", 120)
        store = ReceiptStore(str(tmp_path))
        for i in range(6):
            store.append("ada", message_id=f"m{i}", sender="ada", state="delivered")
        files = list(tmp_path.glob("*.jsonl"))
        # stem is `ada.<sha1>` — live has 2 dots, a rotated generation 3.
        rotated = [p for p in files if p.name.count(".") > 2]
        assert rotated, "rotation never ran"
        live = [p for p in files if p.name.count(".") == 2]
        assert len(live) == 1
        # Rows in rotated generations still answer queries.
        assert _rows(store, "ada", "m0")[-1]["state"] == "delivered"

    def test_rotation_prunes_to_three_generations(self, tmp_path, monkeypatch):
        monkeypatch.setattr(_receipts, "RECEIPT_MAX_BYTES", 60)
        store = ReceiptStore(str(tmp_path))
        for i in range(8):
            store.append("ada", message_id=f"very-long-message-id-{i}", sender="ada", state="delivered")
            time.sleep(0.002)
        gens = [p for p in tmp_path.glob("*.*.*.jsonl")]
        assert len(gens) <= _receipts.RECEIPT_MAX_GENERATIONS

    def test_corrupt_line_poisons_queries(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="ada", state="delivered")
        live = store._live_path("ada")
        with open(live, "a") as fh:
            fh.write('{"message_id": "torn", "sta')   # torn write, no newline
        # _sync has no stale index for 'torn' — but the corruption flag must
        # poison even CONFIRMED-looking rows like m1.
        store.sync("ada")
        assert store.corrupt
        status, body = _receipts.receipt_answer(store, "ada", "ada", message_id="m1")
        assert status == 200 and body["answer"] == "unknown"

    def test_lock_file_is_dedicated_and_never_rotates(self, tmp_path, monkeypatch):
        monkeypatch.setattr(_receipts, "RECEIPT_MAX_BYTES", 60)
        store = ReceiptStore(str(tmp_path))
        for i in range(4):
            store.append("ada", message_id=f"long-id-{i}", sender="ada", state="delivered")
        locks = list(tmp_path.glob("*.lock"))
        assert len(locks) == 1

    def test_mesh_receipts_dir_override(self, tmp_path, monkeypatch):
        monkeypatch.setenv("MESH_RECEIPTS_DIR", str(tmp_path / "override"))
        store = ReceiptStore()
        store.append("ada", message_id="m1", sender="ada", state="delivered")
        assert (tmp_path / "override").is_dir()

    def test_write_failure_bumps_counter_and_marker(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        store._note_write_failure()
        count, last_at = store.failure_state()
        assert count == 1 and last_at > 0
        marker = json.loads((tmp_path / ".write-failures.json").read_text())
        assert marker["count"] == 1

    def test_failure_state_is_max_of_durable_and_memory(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        store._note_write_failure()
        # A second seat's view: durable says 1, fresh memory says 0 -> 1.
        other = ReceiptStore(str(tmp_path))
        assert other.failure_state()[0] == 1
        # In-memory floor beats a cleared marker.
        store._write_failures = 5
        assert store.failure_state()[0] == 5

    def test_clear_failures_unlinks_marker_and_zeroes_memory(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        store._note_write_failure()
        store._write_failures = 3
        assert store.clear_failures() == {"cleared": True}
        assert store.failure_state() == (0, 0.0)
        assert not (tmp_path / ".write-failures.json").exists()

    def test_write_failure_returns_false(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        live = store._live_path("ada")
        live.parent.mkdir(parents=True, exist_ok=True)
        live.write_bytes(b"x")
        os.chmod(live.parent, 0o555)  # read-only dir: lock open + append fail
        try:
            ok = store.append("ada", message_id="m1", sender="ada", state="delivered")
            assert ok is False
            assert store.failure_state()[0] == 1
        finally:
            os.chmod(live.parent, 0o755)


# ---------------------------------------------------------------------------
# receipt_answer — the answer shapes
# ---------------------------------------------------------------------------

class TestReceiptAnswer:
    def test_absent_echoes_the_queried_id(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        status, body = _receipts.receipt_answer(store, "ada", "ada", message_id="nope")
        assert status == 200
        assert body["answer"] == "absent"
        assert body["message_id"] == "nope"
        assert body["receipt_write_failures"] == 0
        assert body["protocol"] == "receipt/1"

    def test_latest_absent_has_null_message_id(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        status, body = _receipts.receipt_answer(store, "ada", "ada", latest=True)
        assert status == 200
        assert body["answer"] == "absent" and body["message_id"] is None

    def test_state_fields_per_field_table(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="ada", state="delivered", reply="yes")
        store.append("ada", message_id="m1", sender="ada", state="turn_started", session="s1")
        store.append("ada", message_id="m1", sender="ada", state="turn_completed", session="s1")
        status, body = _receipts.receipt_answer(store, "ada", "ada", message_id="m1")
        assert status == 200
        assert body["answer"] == "state"
        assert body["state"] == "turn_completed"
        assert body["session"] == "s1"
        assert body["sessions"] == ["s1"]
        assert body["ambiguous"] is False
        assert body["reply"] == "yes"
        assert body["age_s"] >= 0
        assert body["message_id"] == "m1"

    def test_ambiguous_when_two_sessions(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="ada", state="turn_started", session="s1")
        store.append("ada", message_id="m1", sender="ada", state="turn_aborted", session="s1")
        store.append("ada", message_id="m1", sender="ada", state="turn_started", session="s2")
        status, body = _receipts.receipt_answer(store, "ada", "ada", message_id="m1")
        assert body["ambiguous"] is True
        assert body["sessions"] == ["s1", "s2"]

    def test_non_sender_gets_403(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="ada", state="delivered")
        status, body = _receipts.receipt_answer(store, "ada", "mallory", message_id="m1")
        assert status == 403

    def test_unconfirmed_row_answers_unknown_and_bypasses_403(self, tmp_path):
        """failures>0 and the row is not provably newer than last_failure_at →
        unknown — which bypasses sender==asker (the accepted residual)."""
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="ada", state="delivered")
        store._write_failures = 1
        store._last_failure_at = time.time() + 60   # failure after the row
        status, body = _receipts.receipt_answer(store, "ada", "mallory", message_id="m1")
        assert status == 200 and body["answer"] == "unknown"

    def test_confirmed_row_still_enforces_entitlement(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="ada", state="delivered")
        store._write_failures = 1
        store._last_failure_at = time.time() - 3600  # failure BEFORE the row
        status, body = _receipts.receipt_answer(store, "ada", "mallory", message_id="m1")
        assert status == 403
        status, body = _receipts.receipt_answer(store, "ada", "ada", message_id="m1")
        assert status == 200 and body["answer"] == "state"

    def test_latest_confirmed_by_the_delivered_row(self, tmp_path):
        """A `latest` query is confirmed by the SELECTED message's delivered
        row — never its latest row, or an old completed turn would attest a
        store that lost the newer delivery."""
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="ada", state="delivered",
                     at="2020-01-01T00:00:00+00:00")
        store.append("ada", message_id="m1", sender="ada", state="turn_completed",
                     session="s", at="2030-01-01T00:00:00+00:00")
        store._write_failures = 1
        store._last_failure_at = time.time()
        status, body = _receipts.receipt_answer(store, "ada", "ada", latest=True)
        # delivered row (2020) predates the failure → unconfirmed → unknown,
        # even though the turn_completed row (2030) looks newer.
        assert body["answer"] == "unknown"

    def test_absent_under_unconfirmed_failures_is_unknown(self, tmp_path):
        """AC13: a nonzero failure count means the missing row may BE the lost
        append — `absent` needs positive confirmation too: a write in THIS
        agent's file provably newer than the last failure."""
        store = ReceiptStore(str(tmp_path))
        store._note_write_failure()
        status, body = _receipts.receipt_answer(store, "ada", "ada", message_id="ghost")
        assert body["answer"] == "unknown"
        # A row appended AFTER the failure proves writes land — absence is real.
        store2 = ReceiptStore(str(tmp_path / "s2"))
        store2._note_write_failure()
        time.sleep(0.01)   # `at` is ms-granular; same-ms is conservatively unconfirmed
        store2.append("ada", message_id="kept", sender="ada", state="delivered")
        status, body = _receipts.receipt_answer(store2, "ada", "ada", message_id="ghost")
        assert body["answer"] == "absent"

    def test_latest_returns_latest_delivered_state(self, tmp_path):
        store = ReceiptStore(str(tmp_path))
        store.append("ada", message_id="m1", sender="ada", state="delivered")
        store.append("ada", message_id="m2", sender="ada", state="delivered", reply="yes")
        status, body = _receipts.receipt_answer(store, "ada", "ada", latest=True)
        assert body["answer"] == "state"
        assert body["message_id"] == "m2"
        assert body["reply"] == "yes"


# ---------------------------------------------------------------------------
# the endpoint — auth first, then rate limit, then the query shapes
# ---------------------------------------------------------------------------

class TestReceiptEndpoint:
    def _secure_adapter(self, tmp_path):
        return _adapter(tmp_path, secret="ed25519")

    def test_unsigned_query_is_401(self, tmp_path):
        adapter = self._secure_adapter(tmp_path)
        req = MagicMock()
        req.read = AsyncMock(return_value=b'{"message_id":"m1","target_agent":"ada"}')
        req.headers = {}
        resp = asyncio.run(adapter._handle_receipt_query(req))
        assert resp.status == 401

    def test_signed_message_query(self, tmp_path):
        adapter = self._secure_adapter(tmp_path)
        adapter._receipt_store.append(
            "ada", message_id="m1", sender="ada", state="delivered", reply="yes"
        )
        req, pub = _signed_receipt_request(
            tmp_path, {"message_id": "m1", "target_agent": "ada"}
        )
        with _identity_patch(pub, "ada"):
            resp = asyncio.run(adapter._handle_receipt_query(req))
        assert resp.status == 200
        body = json.loads(resp.body)
        assert body["answer"] == "state" and body["state"] == "delivered"

    def test_signed_latest_query(self, tmp_path):
        adapter = self._secure_adapter(tmp_path)
        adapter._receipt_store.append(
            "ada", message_id="m9", sender="ada", state="delivered", reply="yes"
        )
        req, pub = _signed_receipt_request(
            tmp_path, {"latest": True, "target_agent": "ada"}
        )
        with _identity_patch(pub, "ada"):
            resp = asyncio.run(adapter._handle_receipt_query(req))
        body = json.loads(resp.body)
        assert resp.status == 200 and body["answer"] == "state"
        assert body["message_id"] == "m9"

    def test_bad_signature_is_401(self, tmp_path):
        adapter = self._secure_adapter(tmp_path)
        req, pub = _signed_receipt_request(
            tmp_path, {"message_id": "m1", "target_agent": "ada"}, bad_sig=True
        )
        with _identity_patch(pub, "ada"):
            resp = asyncio.run(adapter._handle_receipt_query(req))
        assert resp.status == 401

    def test_stale_timestamp_is_401(self, tmp_path):
        adapter = self._secure_adapter(tmp_path)
        req, pub = _signed_receipt_request(
            tmp_path, {"message_id": "m1", "target_agent": "ada"},
            ts=str(int(time.time()) - 400),
        )
        with _identity_patch(pub, "ada"):
            resp = asyncio.run(adapter._handle_receipt_query(req))
        assert resp.status == 401

    def test_swapped_asker_in_signing_input_is_401(self, tmp_path):
        """Signed as 'mallory' but claiming 'ada' in the header — the signing
        input's asker line is the header value verbatim, so verify fails."""
        adapter = self._secure_adapter(tmp_path)
        private_pem, _ = _keypair(tmp_path, "mallory")
        _, pub_ada = _keypair(tmp_path, "ada")
        body = json.dumps({"message_id": "m1", "target_agent": "ada"}).encode()
        ts = str(int(time.time()))
        # sign with mallory's key but over the 'ada' asker line
        sig = mesh_auth.sign_ed25519(private_pem, _receipts.sign_input(ts, "ada", body))
        req = MagicMock()
        req.read = AsyncMock(return_value=body)
        req.headers = {"X-Mesh-From": "ada", "X-Mesh-Timestamp": ts, "X-Mesh-Signature": sig}
        with _identity_patch(pub_ada, "ada"):
            resp = asyncio.run(adapter._handle_receipt_query(req))
        assert resp.status == 401

    def test_body_only_signature_is_401(self, tmp_path):
        """AC16: a signature over the bare body — the send path's legacy
        contract — must NOT satisfy this endpoint (§A6.1 forbids the fallback:
        it replays forever behind a fresh header). Neither 'no timestamp at
        all' nor 'body-only sig under a fresh timestamp' gets past auth; the
        send-path contract (ts\\n<body>) fails too — method, path and asker
        are bound into the receipt signing input."""
        adapter = self._secure_adapter(tmp_path)
        private_pem, pub = _keypair(tmp_path, "ada")
        body = json.dumps({"message_id": "m1", "target_agent": "ada"}).encode()
        sig = mesh_auth.sign_ed25519(private_pem, body)
        with _identity_patch(pub, "ada"):
            req = MagicMock()
            req.read = AsyncMock(return_value=body)
            req.headers = {"X-Mesh-From": "ada", "X-Mesh-Signature": sig}
            assert asyncio.run(adapter._handle_receipt_query(req)).status == 401

            ts = str(int(time.time()))
            req2 = MagicMock()
            req2.read = AsyncMock(return_value=body)
            req2.headers = {
                "X-Mesh-From": "ada",
                "X-Mesh-Timestamp": ts,
                "X-Mesh-Signature": sig,
            }
            assert asyncio.run(adapter._handle_receipt_query(req2)).status == 401

            send_sig = mesh_auth.sign_ed25519(private_pem, f"{ts}\n".encode() + body)
            req3 = MagicMock()
            req3.read = AsyncMock(return_value=body)
            req3.headers = {
                "X-Mesh-From": "ada",
                "X-Mesh-Timestamp": ts,
                "X-Mesh-Signature": send_sig,
            }
            assert asyncio.run(adapter._handle_receipt_query(req3)).status == 401

    def test_no_pubkey_for_asker_is_401(self, tmp_path):
        adapter = self._secure_adapter(tmp_path)
        req, _ = _signed_receipt_request(
            tmp_path, {"message_id": "m1", "target_agent": "ada"}
        )
        with patch("hermes_mesh.adapter.get_raw_agent_identity", return_value=None):
            resp = asyncio.run(adapter._handle_receipt_query(req))
        assert resp.status == 401

    def test_insecure_mode_never_serves(self, tmp_path):
        adapter = _adapter(tmp_path)  # INSECURE_NO_AUTH
        req = MagicMock()
        req.read = AsyncMock(return_value=b"{}")
        req.headers = {}
        resp = asyncio.run(adapter._handle_receipt_query(req))
        assert resp.status == 401

    def test_non_sender_state_is_403(self, tmp_path):
        adapter = self._secure_adapter(tmp_path)
        adapter._receipt_store.append(
            "ada", message_id="m1", sender="britney", state="delivered"
        )
        req, pub = _signed_receipt_request(
            tmp_path, {"message_id": "m1", "target_agent": "ada"}
        )
        with _identity_patch(pub, "ada"):
            resp = asyncio.run(adapter._handle_receipt_query(req))
        assert resp.status == 403

    def test_wrong_target_agent_is_400(self, tmp_path):
        adapter = self._secure_adapter(tmp_path)
        req, pub = _signed_receipt_request(
            tmp_path, {"message_id": "m1", "target_agent": "britney"}
        )
        with _identity_patch(pub, "ada"):
            resp = asyncio.run(adapter._handle_receipt_query(req))
        assert resp.status == 400

    def test_dual_message_id_and_latest_is_400(self, tmp_path):
        adapter = self._secure_adapter(tmp_path)
        req, pub = _signed_receipt_request(
            tmp_path, {"message_id": "m1", "latest": True, "target_agent": "ada"}
        )
        with _identity_patch(pub, "ada"):
            resp = asyncio.run(adapter._handle_receipt_query(req))
        assert resp.status == 400

    def test_latest_false_is_400(self, tmp_path):
        adapter = self._secure_adapter(tmp_path)
        req, pub = _signed_receipt_request(
            tmp_path, {"latest": False, "target_agent": "ada"}
        )
        with _identity_patch(pub, "ada"):
            resp = asyncio.run(adapter._handle_receipt_query(req))
        assert resp.status == 400

    def test_rate_limit_429_after_auth(self, tmp_path):
        adapter = self._secure_adapter(tmp_path)
        adapter._receipt_rate_limit = 1
        req1, pub = _signed_receipt_request(
            tmp_path, {"latest": True, "target_agent": "ada"}
        )
        req2, _ = _signed_receipt_request(
            tmp_path, {"latest": True, "target_agent": "ada"}
        )
        with _identity_patch(pub, "ada"):
            resp1 = asyncio.run(adapter._handle_receipt_query(req1))
            resp2 = asyncio.run(adapter._handle_receipt_query(req2))
        assert resp1.status == 200
        assert resp2.status == 429


# ---------------------------------------------------------------------------
# the send path — the predecessor block (§A8) and §A7 reporting
# ---------------------------------------------------------------------------

def _send_with_receipt(tmp_path, args, pred_answer, private_name="ada"):
    """Drive handle_mesh_send with resolve/deliver patched and a canned
    receipt answer. Returns (result, mocks) for assertions."""
    from hermes_mesh.session_relay import handle_mesh_send

    private_pem, _ = _keypair(tmp_path, private_name)
    deliver = MagicMock(return_value=("dlv-1", None))
    # the query resolves once and pins one IP; the fake accepts resolved_ip_objs=
    pinned = MagicMock(return_value=json.dumps(pred_answer).encode())
    with patch("hermes_mesh.auth.resolve_target",
               return_value=("http://127.0.0.1:9/mesh/receive", None)), \
         patch("hermes_mesh.auth.resolve_sender", return_value=(private_pem, None)), \
         patch("hermes_mesh.session_relay._deliver_webhook", deliver), \
         patch("hermes_mesh.session_relay._pinned_request", pinned):
        return handle_mesh_send(args), deliver, pinned


class TestPredecessorBlock:
    _BLOCKING = {
        "answer": "state", "state": "delivered", "reply": "yes",
        "age_s": 41, "message_id": "m1", "session": "s1",
        "ambiguous": False, "protocol": "receipt/1",
    }

    def test_blocked_send_refuses_with_named_error(self, tmp_path):
        result, deliver, pinned = _send_with_receipt(
            tmp_path, {"message": "hi", "agent": "vera", "action": "info", "reply": "no"},
            dict(self._BLOCKING),
        )
        assert result["error"] == "predecessor_unprocessed"
        assert result["nothing_sent"] is True
        assert result["retry_after_s"] == 859
        assert result["message_id"] == "m1"
        deliver.assert_not_called()   # nothing left the box
        pinned.assert_called_once()   # the query ran — once, inside budget

    def test_block_leaves_no_lease_and_no_thread_record(self, tmp_path):
        with patch("hermes_mesh.open_threads.claim") as claim, \
             patch("hermes_mesh.session_relay.threads.record") as rec:
            result, deliver, _ = _send_with_receipt(
                tmp_path, {"message": "hi", "agent": "vera", "action": "do", "reply": "yes"},
                dict(self._BLOCKING),
            )
        assert result["error"] == "predecessor_unprocessed"
        claim.assert_not_called()
        rec.assert_not_called()

    def test_unknown_always_passes(self, tmp_path):
        result, deliver, _ = _send_with_receipt(
            tmp_path, {"message": "hi", "agent": "vera", "action": "info", "reply": "no"},
            {"answer": "unknown", "protocol": "receipt/1"},
        )
        assert result.get("status") == "delivered"
        assert result["predecessor"]["state"] == "unknown"
        assert result["predecessor"]["message_id"] is None

    def test_reply_no_predecessor_never_blocks(self, tmp_path):
        answer = dict(self._BLOCKING, reply="no")
        result, _, _ = _send_with_receipt(
            tmp_path, {"message": "hi", "agent": "vera", "action": "info", "reply": "no"},
            answer,
        )
        assert result.get("status") == "delivered"

    def test_completed_predecessor_never_blocks(self, tmp_path):
        answer = dict(self._BLOCKING, state="turn_completed")
        result, _, _ = _send_with_receipt(
            tmp_path, {"message": "hi", "agent": "vera", "action": "info", "reply": "no"},
            answer,
        )
        assert result.get("status") == "delivered"

    def test_block_decays_at_T(self, tmp_path):
        answer = dict(self._BLOCKING, age_s=901)
        result, _, _ = _send_with_receipt(
            tmp_path, {"message": "hi", "agent": "vera", "action": "info", "reply": "no"},
            answer,
        )
        assert result.get("status") == "delivered"
        assert result["predecessor"]["age_s"] == 901
        assert result["predecessor"]["state"] == "delivered"

    def test_genuine_terminator_is_exempt(self, tmp_path):
        """reply=end anchored on ref, action=info — the E-BUSY repair shape."""
        result, deliver, _ = _send_with_receipt(
            tmp_path,
            {"message": "closing", "agent": "vera", "action": "info",
             "reply": "end", "ref": "m1"},
            dict(self._BLOCKING),
        )
        assert result.get("status") == "delivered"
        deliver.assert_called_once()

    def test_unanchored_reply_end_is_blocked(self, tmp_path):
        """The ruling's narrowing: reply=end with no ref/thread is blocked like
        any send — an unconditional exemption let a blocked caller mint a newer
        delivered row and clear its own block."""
        result, deliver, _ = _send_with_receipt(
            tmp_path, {"message": "urgent", "agent": "vera", "action": "info", "reply": "end"},
            dict(self._BLOCKING),
        )
        assert result["error"] == "predecessor_unprocessed"
        deliver.assert_not_called()

    def test_reply_end_with_action_do_is_blocked(self, tmp_path):
        result, _, _ = _send_with_receipt(
            tmp_path,
            {"message": "work", "agent": "vera", "action": "do",
             "reply": "end", "ref": "m1"},
            dict(self._BLOCKING),
        )
        assert result["error"] == "predecessor_unprocessed"

    def test_allowed_send_reports_predecessor_state(self, tmp_path):
        answer = dict(self._BLOCKING, state="turn_completed", age_s=100)
        result, _, _ = _send_with_receipt(
            tmp_path, {"message": "hi", "agent": "vera", "action": "info", "reply": "no"},
            answer,
        )
        pred = result["predecessor"]
        assert pred["message_id"] == "m1"
        assert pred["session"] == "s1"
        assert pred["state"] == "turn_completed"
        assert pred["age_s"] == 100
        assert pred["target_agent"] == "vera"

    def test_outbox_queued_send_carries_no_predecessor(self, tmp_path, monkeypatch):
        monkeypatch.setenv("MESH_OUTBOX_ENABLED", "1")
        private_pem, _ = _keypair(tmp_path, "ada")
        from hermes_mesh.session_relay import handle_mesh_send
        answer = {"answer": "unknown", "protocol": "receipt/1"}
        with patch("hermes_mesh.auth.resolve_target",
                   return_value=("http://127.0.0.1:9/mesh/receive", None)), \
             patch("hermes_mesh.auth.resolve_sender", return_value=(private_pem, None)), \
             patch("hermes_mesh.session_relay._deliver_webhook",
                   return_value=(None, "unreachable")), \
             patch("hermes_mesh.session_relay._pinned_request",
                   return_value=json.dumps(answer).encode()), \
             patch("hermes_mesh.session_relay.outbox.outbox_enabled", return_value=True), \
             patch("hermes_mesh.session_relay.outbox.queue_message", return_value="q1"):
            result = handle_mesh_send(
                {"message": "hi", "agent": "vera", "action": "info", "reply": "no"}
            )
        assert result.get("state") == "queued"
        assert "predecessor" not in result

    def test_below_floor_T_is_rejected(self, tmp_path, monkeypatch):
        monkeypatch.setenv("MESH_PREDECESSOR_BLOCK_MAX_AGE_S", "30")
        from hermes_mesh.session_relay import handle_mesh_send
        result = handle_mesh_send(
            {"message": "hi", "agent": "vera", "action": "info", "reply": "no"}
        )
        assert "error" in result and "60" in result["error"]

    @pytest.mark.parametrize("key", ["force", "override", "bypass"])
    def test_no_bypass_parameter(self, tmp_path, key):
        """AC12: there is no way through the block but a different recipient —
        force/override/bypass each die at the args allowlist, before any peer
        is resolved or a byte leaves the box (§A8.1)."""
        from hermes_mesh.session_relay import handle_mesh_send
        with patch("hermes_mesh.session_relay._pinned_request") as pinned:
            result = handle_mesh_send(
                {"message": "hi", "agent": "vera", "action": "info",
                 "reply": "no", key: True}
            )
        assert result.get("unknown_argument") == key
        assert "unknown argument" in result["error"]
        pinned.assert_not_called()


# ---------------------------------------------------------------------------
# the query client — every failure folds to `unknown` (§A5, §A6.3)
# ---------------------------------------------------------------------------

class TestPeerQueryFolds:
    """AC14: 404 / 429 / 5xx / timeout / transport, an unrecognised protocol,
    and an unparseable body each fold to `unknown` — never raise, never block."""

    def _query(self, tmp_path, *, side_effect=None, return_value=None):
        private_pem, _ = _keypair(tmp_path, "ada")
        pinned = MagicMock()
        if side_effect is not None:
            pinned.side_effect = side_effect
        else:
            pinned.return_value = return_value
        resolved = (
            "http://peer.example/mesh/receipt",
            [ipaddress.ip_address("203.0.113.5")],
        )
        with patch(
            "hermes_mesh.session_relay._resolve_target_url", return_value=resolved
        ), patch("hermes_mesh.session_relay._pinned_request", pinned):
            result = _receipts.query_peer_receipt(
                "http://peer.example/mesh/receive", "ada", private_pem, "vera",
                message_id="m1",
            )
        return result, pinned

    @pytest.mark.parametrize("code", [404, 429, 500, 503])
    def test_http_error_folds_to_unknown(self, tmp_path, code):
        err = urllib.error.HTTPError(
            "http://peer.example/mesh/receipt", code, "err", {}, None
        )
        result, _ = self._query(tmp_path, side_effect=err)
        assert result["answer"] == "unknown"
        assert result["error"] == f"http-{code}"
        assert result["target_agent"] == "vera"

    def test_timeout_folds_to_unknown(self, tmp_path):
        result, _ = self._query(tmp_path, side_effect=TimeoutError("timed out"))
        assert result["answer"] == "unknown"
        assert result["error"]

    def test_unrecognised_protocol_folds_to_unknown(self, tmp_path):
        body = json.dumps(
            {"answer": "state", "state": "delivered", "protocol": "receipt/2"}
        ).encode()
        result, _ = self._query(tmp_path, return_value=body)
        assert result["answer"] == "unknown"
        assert result["error"] == "protocol"

    def test_unparseable_body_folds_to_unknown(self, tmp_path):
        for blob in (b"not json{{{", b"[1,2,3]"):
            result, _ = self._query(tmp_path, return_value=blob)
            assert result["answer"] == "unknown"
            assert result["error"] == "unparseable"

    def test_bad_answer_value_folds_to_unknown(self, tmp_path):
        body = json.dumps({"answer": "read", "protocol": "receipt/1"}).encode()
        result, _ = self._query(tmp_path, return_value=body)
        assert result["answer"] == "unknown"
        assert result["error"] == "bad-answer"

    def test_valid_answer_passes_through(self, tmp_path):
        body = json.dumps(
            {"answer": "absent", "protocol": "receipt/1", "target_agent": "vera"}
        ).encode()
        result, _ = self._query(tmp_path, return_value=body)
        assert result["answer"] == "absent"


# ---------------------------------------------------------------------------
# the intake write sites — delivered / turn_* / drain / reconcile
# ---------------------------------------------------------------------------

class TestWriteSites:
    def test_accepted_delivery_writes_delivered(self, tmp_path):
        adapter = _adapter(tmp_path)
        req = _mesh_request({"from": "ada", "text": _envelope(msg_id="m-d1")})
        resp = asyncio.run(adapter._handle_mesh(req))
        assert resp.status == 202
        rows = _rows(adapter._receipt_store, "ada", "m-d1")
        assert [r["state"] for r in rows] == ["delivered"]
        assert rows[0]["session"] is None
        assert rows[0]["kind"] == "message"
        assert rows[0]["reply"] == "yes"

    def test_dsn_delivery_marks_kind(self, tmp_path):
        adapter = _adapter(tmp_path)
        req = _mesh_request(
            {"from": "ada", "text": _envelope(msg_id="m-dsn", reply="no")},
            headers={
                "X-Mesh-Timestamp": str(time.time()),
                "X-Mesh-DSN": "1",
            },
        )
        resp = asyncio.run(adapter._handle_mesh(req))
        assert resp.status == 202
        assert _rows(adapter._receipt_store, "ada", "m-dsn")[0]["kind"] == "dsn"

    def test_coalesced_dsn_keeps_kind_through_fan_out(self, tmp_path):
        """AC15: a DSN held in the coalescing window is a DSN on every row it
        earns — intake's `delivered` AND the digest's turn rows. kind must ride
        the pending item (coalesce.add) or the fan-out would re-tag it a
        message and leak it into `latest`."""
        adapter = _adapter(
            tmp_path, coalesce={"enabled": True, "dir": str(tmp_path / "p")}
        )
        req = _mesh_request(
            {"from": "ada", "text": _envelope(msg_id="m-dsn", reply="no")},
            headers={
                "X-Mesh-Timestamp": str(time.time()),
                "X-Mesh-DSN": "1",
            },
        )
        resp = asyncio.run(adapter._handle_mesh(req))
        assert resp.status == 202

        adapter._flush_coalesced("ada")
        event = adapter._mesh_inbox.get_nowait()
        _install_turn_stubs(adapter, outcome=SimpleNamespace(value="success"))
        asyncio.run(adapter._process_mesh_event(event))

        rows = _rows(adapter._receipt_store, "ada", "m-dsn")
        assert [r["state"] for r in rows] == [
            "delivered", "turn_started", "turn_completed"
        ]
        assert all(r["kind"] == "dsn" for r in rows)
        # and the consequence that matters: a DSN can never be `latest`
        adapter._receipt_store.sync("ada")
        assert adapter._receipt_store.latest_delivered_id("ada", "ada") is None

    def test_coalesced_delivery_writes_delivered(self, tmp_path):
        adapter = _adapter(tmp_path, coalesce={"enabled": True, "dir": str(tmp_path / "p")})
        req = _mesh_request({"from": "ada", "text": _envelope(msg_id="m-c1", reply="no")})
        resp = asyncio.run(adapter._handle_mesh(req))
        assert resp.status == 202
        rows = _rows(adapter._receipt_store, "ada", "m-c1")
        assert [r["state"] for r in rows] == ["delivered"]

    def test_rejected_delivery_writes_nothing(self, tmp_path):
        adapter = _adapter(tmp_path)
        req = _mesh_request(
            {"from": "ada", "text": _envelope(msg_id="m-x", recipient="britney")}
        )
        # The 404 branch calls _send_receive_dsn -> auth.resolve_target("ada") ->
        # the REAL webhook of a live seat. Without this stub the suite leaks
        # DSN traffic onto a production inbox (ada measured 13). Stay hermetic.
        with patch.object(type(adapter), "_send_receive_dsn") as dsn:
            resp = asyncio.run(adapter._handle_mesh(req))
        assert resp.status == 404
        assert dsn.call_count == 1 and dsn.call_args[0][4] == "not-found"
        assert _rows(adapter._receipt_store, "ada", "m-x") == []

    def test_turn_completed_via_processing_hook(self, tmp_path):
        adapter = _adapter(tmp_path)
        event, err = adapter._build_event(
            {}, "ada", "ada", "m-t1", "info", "yes", None, "hi"
        )
        event._mesh_receipt = {
            "message_id": "m-t1", "sender": "ada", "ref": None,
            "reply": "yes", "kind": "message",
        }
        adapter._receipt_store.append(
            "ada", message_id="m-t1", sender="ada", state="delivered", reply="yes"
        )
        _install_turn_stubs(adapter, outcome=SimpleNamespace(value="success"))

        asyncio.run(adapter._process_mesh_event(event))
        assert _states(adapter._receipt_store, "ada", "m-t1") == [
            "delivered", "turn_started", "turn_completed"
        ]

    def test_swallowed_exception_folds_to_aborted(self, tmp_path):
        """The host shape: the turn raises, _process_message_background
        swallows it and fires FAILURE — `await task` returns normally, yet the
        row must still say aborted (the pre-commit-1 gate's whole point)."""
        adapter = _adapter(tmp_path)
        event, _ = adapter._build_event({}, "ada", "ada", "m-t2", "info", "yes", None, "hi")
        event._mesh_receipt = {
            "message_id": "m-t2", "sender": "ada", "ref": None,
            "reply": "yes", "kind": "message",
        }
        adapter._receipt_store.append(
            "ada", message_id="m-t2", sender="ada", state="delivered", reply="yes"
        )
        _install_turn_stubs(adapter, raise_after_hook=True)

        asyncio.run(adapter._process_mesh_event(event))
        assert _states(adapter._receipt_store, "ada", "m-t2")[-1] == "turn_aborted"

    def test_cancelled_turn_folds_to_aborted(self, tmp_path):
        adapter = _adapter(tmp_path)
        event, _ = adapter._build_event({}, "ada", "ada", "m-t3", "info", "yes", None, "hi")
        event._mesh_receipt = {
            "message_id": "m-t3", "sender": "ada", "ref": None,
            "reply": "yes", "kind": "message",
        }
        adapter._receipt_store.append(
            "ada", message_id="m-t3", sender="ada", state="delivered", reply="yes"
        )
        _install_turn_stubs(adapter, outcome=None, hang=True)

        async def run():
            proc = asyncio.ensure_future(adapter._process_mesh_event(event))
            await asyncio.sleep(0.1)
            for task in list(adapter._session_tasks.values()):
                task.cancel()
            await proc

        asyncio.run(run())
        states = _states(adapter._receipt_store, "ada", "m-t3")
        assert "turn_started" in states
        assert states[-1] == "turn_aborted"

    def test_no_hook_outcome_falls_back_to_await_result(self, tmp_path):
        """Cores without on_processing_complete: a clean `await task` return
        still means completed (the documented fallback)."""
        adapter = _adapter(tmp_path)
        event, _ = adapter._build_event({}, "ada", "ada", "m-t4", "info", "no", None, "hi")
        event._mesh_receipt = {
            "message_id": "m-t4", "sender": "ada", "ref": None,
            "reply": "no", "kind": "message",
        }
        _install_turn_stubs(adapter, outcome=None)
        asyncio.run(adapter._process_mesh_event(event))
        assert _states(adapter._receipt_store, "ada", "m-t4")[-1] == "turn_completed"

    def test_digest_turn_covers_every_item(self, tmp_path):
        adapter = _adapter(tmp_path, coalesce={"enabled": True, "dir": str(tmp_path / "p")})
        adapter._coalesce.add("ada", {"id": "d1", "action": "info", "reply": "yes",
                                      "ref": None, "kind": "message", "body": "one"})
        adapter._coalesce.add("ada", {"id": "d2", "action": "info", "reply": "no",
                                      "ref": "x", "kind": "message", "body": "two"})
        adapter._flush_coalesced("ada")
        event = adapter._mesh_inbox.get_nowait()
        _install_turn_stubs(adapter, outcome=SimpleNamespace(value="success"))
        asyncio.run(adapter._process_mesh_event(event))
        for mid in ("d1", "d2"):
            states = _states(adapter._receipt_store, "ada", mid)
            assert states[-2:] == ["turn_started", "turn_completed"]

    def test_disconnect_drain_aborts_stranded_events(self, tmp_path):
        adapter = _adapter(tmp_path)
        event, _ = adapter._build_event({}, "ada", "ada", "m-q1", "info", "yes", None, "hi")
        event._mesh_receipt = {
            "message_id": "m-q1", "sender": "ada", "ref": None,
            "reply": "yes", "kind": "message",
        }
        adapter._mesh_inbox.put_nowait(None)   # sentinel is skipped, no row
        adapter._mesh_inbox.put_nowait(event)
        asyncio.run(adapter.disconnect())
        rows = _rows(adapter._receipt_store, "ada", "m-q1")
        assert [r["state"] for r in rows] == ["turn_aborted"]
        assert rows[0]["session"] is None

    def test_connect_reconciliation_closes_open_rows(self, tmp_path):
        adapter = _adapter(tmp_path)
        # A crash left these open: delivered + turn_started, neither pending.
        adapter._receipt_store.append(
            "ada", message_id="m-orphan-d", sender="ada", state="delivered", reply="yes"
        )
        adapter._receipt_store.append(
            "ada", message_id="m-orphan-t", sender="ada", state="delivered", reply="yes"
        )
        adapter._receipt_store.append(
            "ada", message_id="m-orphan-t", sender="ada", state="turn_started",
            session="agent:main:telegram:dm:1",
        )
        # A completed row stays closed.
        adapter._receipt_store.append(
            "ada", message_id="m-done", sender="ada", state="delivered"
        )
        adapter._receipt_store.append(
            "ada", message_id="m-done", sender="ada", state="turn_completed", session="s"
        )

        async def run():
            assert await adapter.connect()
            await adapter.disconnect()

        asyncio.run(run())
        assert _states(adapter._receipt_store, "ada", "m-orphan-d") == [
            "delivered", "turn_aborted"
        ]
        assert _states(adapter._receipt_store, "ada", "m-orphan-t") == [
            "delivered", "turn_started", "turn_aborted"
        ]
        assert _states(adapter._receipt_store, "ada", "m-done") == [
            "delivered", "turn_completed"
        ]

    def test_connect_reconciliation_keeps_pending_mail_delivered(self, tmp_path):
        adapter = _adapter(
            tmp_path, coalesce={"enabled": True, "dir": str(tmp_path / "p")}
        )
        adapter._coalesce.add("ada", {"id": "m-pend", "action": "info",
                                      "reply": "yes", "body": "held"})
        adapter._receipt_store.append(
            "ada", message_id="m-pend", sender="ada", state="delivered", reply="yes"
        )

        async def run():
            assert await adapter.connect()
            await adapter.disconnect()

        asyncio.run(run())
        # Still pending in the coalescer — the crash check must not abort it.
        assert _states(adapter._receipt_store, "ada", "m-pend") == ["delivered"]

    def test_reconcile_skips_a_corrupt_store(self, tmp_path):
        adapter = _adapter(tmp_path)
        adapter._receipt_store.append(
            "ada", message_id="m-o", sender="ada", state="delivered"
        )
        live = adapter._receipt_store._live_path("ada")
        with open(live, "a") as fh:
            fh.write("not-json{{{")

        async def run():
            assert await adapter.connect()
            await adapter.disconnect()

        asyncio.run(run())
        # Corrupt → reconcile declines rather than fabricate aborts.
        assert _states(adapter._receipt_store, "ada", "m-o") == ["delivered"]


# ---------------------------------------------------------------------------
# health surface + the mesh_receipt tool
# ---------------------------------------------------------------------------

class TestHealthAndTool:
    def test_health_reports_protocol_and_failures(self, tmp_path):
        adapter = _adapter(tmp_path)
        from hermes_mesh.session_relay import handle_mesh_health
        result = handle_mesh_health()
        assert result["status"] == "healthy"
        assert result["receipt_protocol"] == "receipt/1"
        assert result["receipt_endpoint"] == "/mesh/receipt"
        assert result["receipt_write_failures"] == 0
        adapter._receipt_store._note_write_failure()
        result = handle_mesh_health()
        assert result["status"] == "degraded"
        assert result["receipt_write_failures"] == 1

    def test_clear_receipt_failures_action(self, tmp_path):
        adapter = _adapter(tmp_path)
        from hermes_mesh.session_relay import handle_mesh_health
        adapter._receipt_store._note_write_failure()
        result = handle_mesh_health({"action": "clear-receipt-failures"})
        assert result["cleared"] is True
        assert result["receipt_write_failures"] == 0
        assert handle_mesh_health()["status"] == "healthy"

    def test_clear_receipt_failures_oserror_keeps_floor(self, tmp_path):
        """AC19: an OSError unlinking the durable marker is reported as an
        error — never {"cleared": true} — and the in-memory floor stands
        (§A5.2: the durable clear is attempted BEFORE the memory zero, so a
        failed unlink must not fake success)."""
        adapter = _adapter(tmp_path)
        from hermes_mesh.session_relay import handle_mesh_health
        store = adapter._receipt_store
        store._note_write_failure()
        store._write_failures = 3
        # A directory at the marker path makes the real unlink() raise OSError.
        marker = store._marker_path()
        marker.unlink()
        marker.mkdir()

        result = handle_mesh_health({"action": "clear-receipt-failures"})
        assert "error" in result
        assert "cleared" not in result
        assert store._write_failures == 3
        assert store._last_failure_at > 0
        # the failure is still on the health surface — nothing was swept away
        health = handle_mesh_health()
        assert health["receipt_write_failures"] == 3
        assert health["status"] == "degraded"

    def test_mesh_receipt_tool_queries_peer(self, tmp_path, monkeypatch):
        monkeypatch.setenv("MESH_AGENT_NAME", "ada")
        private_pem, _ = _keypair(tmp_path, "ada")
        from hermes_mesh.session_relay import handle_mesh_receipt
        answer = {
            "answer": "state", "state": "turn_completed", "message_id": "m9",
            "session": "s", "sessions": ["s"], "ambiguous": False,
            "at": "2026-12-15T00:00:00+00:00", "age_s": 30, "reply": "yes",
            "receipt_write_failures": 0, "protocol": "receipt/1",
            "target_agent": "vera",
        }
        captured = {}

        def pinned(url, body, headers, timeout, allow_loopback=False, **kw):
            captured["url"] = url
            captured["body"] = body
            captured["headers"] = headers
            return json.dumps(answer).encode()

        with patch("hermes_mesh.auth.resolve_target",
                   return_value=("http://127.0.0.1:9/mesh/receive", None)), \
             patch("hermes_mesh.auth.resolve_sender", return_value=(private_pem, None)), \
             patch("hermes_mesh.session_relay._pinned_request", pinned):
            result = handle_mesh_receipt({"agent": "vera", "message_id": "m9"})
        assert result["answer"] == "state"
        assert result["state"] == "turn_completed"
        # the URL derivation: last path segment replaced by `receipt`
        assert captured["url"] == "http://127.0.0.1:9/mesh/receipt"
        assert json.loads(captured["body"]) == {
            "message_id": "m9", "target_agent": "vera"
        }
        # and the signed input is exactly the §A6.1 shape
        from hermes_mesh import auth as _a
        sig = captured["headers"]["X-Mesh-Signature"]
        ts = captured["headers"]["X-Mesh-Timestamp"]
        _, pub = _keypair(tmp_path, "ada")
        assert _a.verify_ed25519(
            pub, _receipts.sign_input(ts, "ada", captured["body"]), sig
        )

    def test_mesh_receipt_tool_latest_shape(self, tmp_path, monkeypatch):
        monkeypatch.setenv("MESH_AGENT_NAME", "ada")
        private_pem, _ = _keypair(tmp_path, "ada")
        from hermes_mesh.session_relay import handle_mesh_receipt
        captured = {}

        def pinned(url, body, headers, timeout, allow_loopback=False, **kw):
            captured["body"] = body
            return b'{"answer":"absent","protocol":"receipt/1","message_id":null}'

        with patch("hermes_mesh.auth.resolve_target",
                   return_value=("http://127.0.0.1:9/mesh/receive", None)), \
             patch("hermes_mesh.auth.resolve_sender", return_value=(private_pem, None)), \
             patch("hermes_mesh.session_relay._pinned_request", side_effect=pinned):
            result = handle_mesh_receipt({"agent": "vera"})
        assert json.loads(captured["body"]) == {"latest": True, "target_agent": "vera"}
        assert result["answer"] == "absent"

    def test_receipt_url_derivation(self):
        assert _receipts.receipt_url_for("http://h:1/mesh/receive") == "http://h:1/mesh/receipt"
        assert _receipts.receipt_url_for("http://h/a/b/c") == "http://h/a/b/receipt"
        assert _receipts.receipt_url_for("http://h/receive") == "http://h/receipt"
        assert _receipts.receipt_url_for("http://h/") == "http://h/mesh/receipt"

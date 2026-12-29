"""Inbound replies must book the open-thread lease they answer.

A non-hermes peer often answers on a fresh outbound thread and carries the
original lease id only in [ref:...]. The inbound adapter already treats that
ref as the answer for pending-reply bookkeeping; these tests pin the same fact
for open-thread leases, without letting registry failure reject delivery.
"""
import asyncio
import json
import os
import sys
import time
from unittest.mock import AsyncMock, MagicMock

import pytest

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from hermes_mesh import open_threads as ot  # noqa: E402
from hermes_mesh import threads  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_mesh_state(tmp_path, monkeypatch):
    monkeypatch.setenv("MESH_OPEN_THREADS", str(tmp_path / "open-threads.json"))
    monkeypatch.setenv("MESH_CLOSED_THREADS", str(tmp_path / "closed-threads.json"))
    monkeypatch.setenv(
        "MESH_PENDING_REPLIES_FILE", str(tmp_path / "mesh-pending-replies.json")
    )
    monkeypatch.setenv("MESH_OUTBOX_ENABLED", "0")
    monkeypatch.setenv("MESH_DSN_ENABLED", "0")
    monkeypatch.delenv("MESH_LEASE_RESIZE_MINUTES", raising=False)
    threads._LOCKED.clear()
    threads._LOADED = False
    threads._MTIME = None
    yield
    threads._LOCKED.clear()
    threads._LOADED = False
    threads._MTIME = None


def _freeze_clock(monkeypatch, now=1_000_000.0):
    monkeypatch.setattr(ot, "_now", lambda: now)
    return now


def _make_adapter():
    from gateway.config import PlatformConfig
    from hermes_mesh.adapter import MeshAdapter

    return MeshAdapter(
        PlatformConfig(
            extra={
                "secret": "INSECURE_NO_AUTH",
                "agent_name": "britney",
                "target_session": "telegram:dm:123",
            }
        )
    )


def _envelope(*, sender="lily", recipient="britney", msg_id, reply="no", ref=None, body="answer"):
    header = (
        f"[mesh][from:{sender}][to:{recipient}][id:{msg_id}]"
        f"[action:info][reply:{reply}]"
    )
    if ref:
        header += f"[ref:{ref}]"
    return f"{header} {body}"


def _request(text, *, sender="lily", headers=None):
    request = MagicMock()
    request.read = AsyncMock(
        return_value=json.dumps({"from": sender, "text": text}, sort_keys=True).encode()
    )
    request.headers = {"X-Mesh-Timestamp": str(time.time())}
    if headers:
        request.headers.update(headers)
    return request


def _deliver(adapter, text, *, sender="lily", headers=None):
    return asyncio.run(adapter._handle_mesh(_request(text, sender=sender, headers=headers)))


def _open_lease(thread_id="lease-inbound-1"):
    rec = ot.open_thread(thread_id, "britney", "lily", lease_minutes=30)
    assert rec is not None
    return rec


def test_inbound_ref_reply_counts_and_resizes_open_lease(monkeypatch):
    now = _freeze_clock(monkeypatch)
    lease_id = "lease-inbound-count"
    opened = _open_lease(lease_id)
    assert opened["replies"] == 0
    assert opened["resized"] is False

    adapter = _make_adapter()
    text = _envelope(
        msg_id="lily-answer-1",
        reply="no",
        ref=lease_id,
        body="answered on lily's own thread",
    )
    resp = _deliver(adapter, text)

    assert resp.status == 202
    rec = ot.get(lease_id)
    assert rec is not None
    assert rec["replies"] == 1
    assert rec["resized"] is True
    assert rec["lease_minutes"] == 120
    assert rec["lease_until"] == pytest.approx(now + 120 * 60)


def test_inbound_ref_resize_uses_mesh_lease_resize_minutes(monkeypatch):
    now = _freeze_clock(monkeypatch)
    monkeypatch.setenv("MESH_LEASE_RESIZE_MINUTES", "45")
    lease_id = "lease-inbound-custom-resize"
    _open_lease(lease_id)

    adapter = _make_adapter()
    text = _envelope(msg_id="lily-answer-custom", ref=lease_id)
    resp = _deliver(adapter, text)

    assert resp.status == 202
    rec = ot.get(lease_id)
    assert rec["replies"] == 1
    assert rec["lease_minutes"] == 45
    assert rec["lease_until"] == pytest.approx(now + 45 * 60)


def test_inbound_ref_terminator_releases_lease_as_sending_party(monkeypatch):
    _freeze_clock(monkeypatch)
    lease_id = "lease-inbound-end"
    _open_lease(lease_id)
    calls = []
    real_release = ot.release_if_party_status

    def spy_release(thread_id, who):
        calls.append((thread_id, who))
        return real_release(thread_id, who)

    monkeypatch.setattr(ot, "release_if_party_status", spy_release)

    adapter = _make_adapter()
    text = _envelope(
        msg_id="lily-end-1",
        reply="end",
        ref=lease_id,
        body="done",
    )
    resp = _deliver(adapter, text)

    assert resp.status == 202
    assert calls == [(lease_id, "lily")]
    assert ot.get(lease_id) is None


def test_dsn_with_ref_leaves_open_lease_untouched(monkeypatch):
    _freeze_clock(monkeypatch)
    lease_id = "lease-inbound-dsn"
    opened = _open_lease(lease_id)

    adapter = _make_adapter()
    text = _envelope(msg_id="lily-dsn-1", ref=lease_id, body="delivery notice")
    resp = _deliver(adapter, text, headers={"X-Mesh-DSN": "1"})

    assert resp.status == 202
    rec = ot.get(lease_id)
    assert rec is not None
    assert rec["replies"] == opened["replies"] == 0
    assert rec["resized"] is False
    assert rec["lease_until"] == pytest.approx(opened["lease_until"])


def test_corrupt_open_thread_registry_never_breaks_inbound_delivery():
    path = os.environ["MESH_OPEN_THREADS"]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("{not json")

    adapter = _make_adapter()
    text = _envelope(msg_id="lily-answer-corrupt", ref="lease-corrupt")
    resp = _deliver(adapter, text)

    assert resp.status == 202
    assert not adapter._mesh_inbox.empty()


def test_lease_bookkeeping_exception_never_breaks_inbound_delivery(monkeypatch):
    def explode(*_args, **_kwargs):
        raise RuntimeError("registry exploded")

    monkeypatch.setattr(ot, "touch", explode)

    adapter = _make_adapter()
    text = _envelope(msg_id="lily-answer-explode", ref="lease-explode")
    resp = _deliver(adapter, text)

    assert resp.status == 202
    assert not adapter._mesh_inbox.empty()

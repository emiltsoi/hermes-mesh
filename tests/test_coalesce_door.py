"""WO-20261227-3 — a coalesced digest keeps the sessions/1 door.

A door-addressed INFO message (session=<door>, action=info, reply=no) is coalesced
per peer. The digest was built by _build_event without a session argument and
build_digest never read the pending row's `session` — so the digest landed in
target_session (the main room) instead of the door. Reproduced live 2026-12-27 on
linda: session=quiet -> coalesced -> digest -> arrived in the telegram main session.

The fix: _flush_coalesced takes only the leading run of rows that share the first
row's session, and passes that session to _build_event.
"""
import os
import sys

import pytest

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)


def _make_adapter(tmp_path):
    from gateway.config import PlatformConfig
    from hermes_mesh.adapter import MeshAdapter

    return MeshAdapter(
        PlatformConfig(
            extra={
                "secret": "INSECURE_NO_AUTH",
                "agent_name": "testagent",
                "target_session": "telegram:dm:123",
                "session_map": {"quiet": "local:dm:local-abc123"},
                "coalesce": {
                    "enabled": True,
                    "dir": str(tmp_path / "pending"),
                    "window_seconds": 600,
                },
            }
        )
    )


def _drain(adapter):
    out = []
    while not adapter._mesh_inbox.empty():
        out.append(adapter._mesh_inbox.get_nowait())
    return out


def _row(i, session=None, body="hi"):
    row = {"id": i, "action": "info", "reply": "no", "body": body}
    if session is not None:
        row["session"] = session
    return row


def test_digest_of_a_door_addressed_row_goes_to_the_door(tmp_path):
    adapter = _make_adapter(tmp_path)
    adapter._coalesce.add("peer_a", _row("m1", "quiet", "quiet hello"))
    adapter._flush_coalesced("peer_a")

    events = _drain(adapter)
    assert len(events) == 1
    assert events[0].source.chat_id == "local-abc123"     # the door, not target_session
    assert adapter._coalesce.pending("peer_a") == []


def test_digest_without_a_session_still_goes_to_target_session(tmp_path):
    adapter = _make_adapter(tmp_path)
    adapter._coalesce.add("peer_a", _row("m1", None, "plain"))
    adapter._flush_coalesced("peer_a")

    events = _drain(adapter)
    assert len(events) == 1
    assert events[0].source.chat_id == "123"


def test_digest_with_session_main_goes_to_target_session(tmp_path):
    adapter = _make_adapter(tmp_path)
    adapter._coalesce.add("peer_a", _row("m1", "main", "main room"))
    adapter._flush_coalesced("peer_a")

    events = _drain(adapter)
    assert len(events) == 1
    assert events[0].source.chat_id == "123"


def test_one_digest_never_mixes_doors(tmp_path):
    """A session change ends the run: the leading door's rows digest on this flush,
    the next door's rows stay pending and digest on the next flush."""
    adapter = _make_adapter(tmp_path)
    adapter._coalesce.add("peer_a", _row("q1", "quiet", "one"))
    adapter._coalesce.add("peer_a", _row("q2", "quiet", "two"))
    adapter._coalesce.add("peer_a", _row("p1", None, "plain"))
    adapter._flush_coalesced("peer_a")

    events = _drain(adapter)
    assert len(events) == 1
    assert events[0].source.chat_id == "local-abc123"
    assert [i["id"] for i in adapter._coalesce.pending("peer_a")] == ["p1"]

    adapter._flush_coalesced("peer_a")
    events = _drain(adapter)
    assert len(events) == 1
    assert events[0].source.chat_id == "123"
    assert adapter._coalesce.pending("peer_a") == []


def test_digest_cap_still_bounds_a_single_session_run(tmp_path):
    """limit must not lift the max_items cap: a long same-session run is capped."""
    adapter = _make_adapter(tmp_path)
    adapter._coalesce.max_items = 2
    for i in range(5):
        adapter._coalesce.add("peer_a", _row(f"q{i}", "quiet", f"m{i}"))
    adapter._flush_coalesced("peer_a")

    events = _drain(adapter)
    assert len(events) == 1
    assert events[0].source.chat_id == "local-abc123"
    assert [i["id"] for i in adapter._coalesce.pending("peer_a")] == ["q2", "q3", "q4"]

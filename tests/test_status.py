"""WO-20261224-12 — mesh_status: the family roster's liveness (read-only probe).

Gate arms (Britney, 2026-12-24): one stub per class (answer / absent /
timeout / refused / 404 / garbage / signing-fail), a per-peer exception that
must not fail the call, the cached second call does not re-probe, and a names
subset is honoured.

Run: mesh_core is path-imported from the mesh-peer-registry repo where the
registry package is not installed — a bare venv needs it on PYTHONPATH
(15 passed with it, 14 failed without it):

    PYTHONPATH=/Volumes/External/fleet/cascadeprojects/mesh-peer-registry \
        python -m pytest tests/test_status.py -q
"""

import os
import sys
import time
from datetime import datetime

import pytest

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from hermes_mesh import status  # noqa: E402


ROSTER = [
    {"name": "ada", "role": "Reviewer", "platform": "hermes",
     "url": "http://192.168.1.79:8752/mesh/receive"},
    {"name": "lily", "role": "Architect of Presence", "platform": "dsh",
     "url": "http://192.168.1.48:8760/mesh/receive"},
]


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    status._CACHE.update({"expires": 0.0, "checked_at": None, "peers": None})
    monkeypatch.setattr(status, "_roster", lambda: [dict(r) for r in ROSTER])
    monkeypatch.setattr(status, "_probe_context", lambda: ("zero", "KEY", None))
    yield
    status._CACHE.update({"expires": 0.0, "checked_at": None, "peers": None})


def _state_answer(**kw):
    base = {
        "answer": "state",
        "protocol": "receipt/1",
        "standing": "standing/1",
        "message_id": "m-1",
        "state": "turn_completed",
        "session": "s-1",
        "sessions": ["s-1"],
        "ambiguous": False,
        "at": "2026-12-24T05:21:09+08:00",
        "age_s": 10,
        "reply": "no",
    }
    base.update(kw)
    return base


def _install_probe(monkeypatch, table):
    """Monkeypatch the probe: name -> answer dict, Exception, or default timeout."""
    calls = []

    def _probe(url, name, from_agent, signing_material, allow_loopback):
        calls.append(name)
        value = table.get(name, {"answer": "unknown", "error": "timed out"})
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr(status, "_probe_peer", _probe)
    return calls


def _peer(out, name):
    return next(p for p in out["peers"] if p["name"] == name)


def test_answer_online_fields(monkeypatch):
    _install_probe(monkeypatch, {"ada": _state_answer(), "lily": _state_answer()})
    out = status.build_status({})
    ada = _peer(out, "ada")
    assert ada["reach"] == "online"
    assert ada["error"] is None
    assert ada["protocol"] == "receipt/1"
    assert ada["standing"] == "standing/1"
    assert ada["my_last_state"] == "turn_completed"
    assert ada["my_last_message_id"] == "m-1"
    assert ada["my_last_age_s"] is not None and ada["my_last_age_s"] >= 0
    assert ada["platform"] == "hermes"
    assert out["cached"] is False
    assert out["ttl_s"] == status.TTL_S
    assert out["checked_at"]
    assert out["summary"] == {"total": 2, "online": 2, "no_answer": 0, "unknown": 0}


def test_absent_is_online_without_my_last_state(monkeypatch):
    _install_probe(
        monkeypatch,
        {"ada": {"answer": "absent", "protocol": "receipt/1", "message_id": None},
         "lily": _state_answer()},
    )
    out = status.build_status({})
    ada = _peer(out, "ada")
    assert ada["reach"] == "online"
    assert ada["protocol"] == "receipt/1"
    assert ada["standing"] is None
    assert ada["my_last_state"] is None
    assert ada["my_last_age_s"] is None


@pytest.mark.parametrize(
    "answer,reach,tag",
    [
        ({"answer": "unknown", "error": "<urlopen error timed out>"}, "no_answer", "timeout"),
        ({"answer": "unknown", "error": "Connection refused"}, "no_answer", "refused"),
        ({"answer": "unknown", "error": "http-404"}, "unknown", "http-404"),
        ({"answer": "unknown", "error": "unparseable"}, "unknown", "unparseable"),
        ({"answer": "unknown", "error": "protocol"}, "unknown", "protocol"),
        ({"answer": "unknown", "error": "signing-failed"}, "unknown", "signing-failed"),
    ],
)
def test_error_classes(monkeypatch, answer, reach, tag):
    _install_probe(monkeypatch, {"ada": answer, "lily": _state_answer()})
    out = status.build_status({})
    ada = _peer(out, "ada")
    assert ada["reach"] == reach
    assert ada["error"] == tag
    assert ada["my_last_state"] is None


def test_one_peer_exception_does_not_fail_call(monkeypatch):
    _install_probe(monkeypatch, {"ada": RuntimeError("boom"), "lily": _state_answer()})
    out = status.build_status({})  # must not raise
    ada = _peer(out, "ada")
    assert ada["reach"] == "unknown"
    assert ada["error"] == "internal"
    assert "boom" in (ada["error_detail"] or "")
    lily = _peer(out, "lily")
    assert lily["reach"] == "online"
    assert out["summary"]["online"] == 1 and out["summary"]["unknown"] == 1


def test_signing_failure_marks_all_unknown_without_probing(monkeypatch):
    calls = _install_probe(monkeypatch, {"ada": _state_answer(), "lily": _state_answer()})
    monkeypatch.setattr(status, "_probe_context", lambda: ("zero", None, "no key"))

    out = status.build_status({})
    assert calls == []
    for p in out["peers"]:
        assert p["reach"] == "unknown"
        assert p["error"] == "signing-failed"
    assert out["summary"]["unknown"] == 2


def test_second_call_cached_does_not_reprobe(monkeypatch):
    calls = _install_probe(monkeypatch, {"ada": _state_answer(), "lily": _state_answer()})
    first = status.build_status({})
    second = status.build_status({})
    assert sorted(calls) == ["ada", "lily"]  # each peer probed once, not twice
    assert first["cached"] is False
    assert second["cached"] is True
    assert second["checked_at"] == first["checked_at"]


def test_names_subset_honoured(monkeypatch):
    calls = _install_probe(monkeypatch, {"ada": _state_answer(), "lily": _state_answer()})
    out = status.build_status({"names": ["lily"]})
    assert [p["name"] for p in out["peers"]] == ["lily"]
    assert out["summary"] == {"total": 1, "online": 1, "no_answer": 0, "unknown": 0}
    assert sorted(calls) == ["ada", "lily"]  # a full snapshot is probed, then filtered

    # a subset served from the cache must not re-probe and says so
    again = status.build_status({"names": ["ada"]})
    assert again["cached"] is True
    assert [p["name"] for p in again["peers"]] == ["ada"]
    assert len(calls) == 2


def test_reach_is_enum_string_never_bool_or_null(monkeypatch):
    _install_probe(
        monkeypatch,
        {"ada": _state_answer(), "lily": {"answer": "unknown", "error": "http-404"}},
    )
    out = status.build_status({})
    for p in out["peers"]:
        assert isinstance(p["reach"], str)
        assert p["reach"] in ("online", "no_answer", "unknown")


def test_my_last_age_origin_is_the_receipt_at(monkeypatch):
    at_epoch = int(time.time()) - 42
    at_iso = datetime.fromtimestamp(at_epoch).astimezone().isoformat(timespec="seconds")
    _install_probe(monkeypatch, {"ada": _state_answer(at=at_iso), "lily": _state_answer()})
    out = status.build_status({})
    ada = _peer(out, "ada")
    # checked_at minus the receipt row's `at` — seconds; small slack for test runtime
    assert 42 <= ada["my_last_age_s"] <= 44


def test_handler_exists_and_delegates(monkeypatch):
    from hermes_mesh import session_relay

    _install_probe(monkeypatch, {"ada": _state_answer(), "lily": _state_answer()})
    out = session_relay.handle_mesh_status({})
    assert out["summary"]["total"] == 2

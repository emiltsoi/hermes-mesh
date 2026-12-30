"""WO-20261227-6: Darwin hot-reconcile EADDRINUSE bind retry in MeshAdapter.connect.

A hot-reconcile restart tears the mesh listener down and rebinds ~13 ms later.
The Darwin exclusive bind (reuse_address=False) refuses the port while a
server-side TIME_WAIT socket from the listener just closed lingers (2*MSL =
30 s) although nobody is listening. These arms pin: the bounded retry when no
listener is live, the fail-fast when one IS live, the non-Darwin path, the
non-EADDRINUSE path, the deadline, and the probe-host normalization. On
failure the old behaviour (error log, connect() -> False) is unchanged.
"""
import asyncio
import errno

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from gateway.config import PlatformConfig
from hermes_mesh import adapter as adapter_module
from hermes_mesh.adapter import DEFAULT_PORT, MeshAdapter


class _BindScript:
    """Sequenced TCPSite factory: each created site consumes the next outcome.

    outcome: "ok" | "inuse" (OSError EADDRINUSE) | an exception instance.
    """

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.created = 0
        self.reuse_args = []

    def tcpsite(self, runner, host, port, reuse_address=None):
        self.reuse_args.append((host, port, reuse_address))
        self.created += 1
        script = self

        class _Site:
            async def start(_self):
                nxt = script.outcomes.pop(0) if script.outcomes else "ok"
                if isinstance(nxt, BaseException):
                    raise nxt
                if nxt == "inuse":
                    raise OSError(errno.EADDRINUSE, "address already in use")
                return None

            async def stop(_self):
                return None

        return _Site()


def _make_adapter(host="127.0.0.1"):
    return MeshAdapter(
        PlatformConfig(
            extra={
                "secret": "INSECURE_NO_AUTH",
                "agent_name": "ada",
                "target_session": "telegram:dm:123",
                "host": host,
            }
        )
    )


def _run_connect(script, *, darwin=True, probe=False, deadline=None, interval=None):
    """connect() against the scripted site factory; returns (result, adapter, calls_log)."""
    adapter = _make_adapter()
    probes = []

    def _probe(host, port):
        probes.append((host, port))
        return probe

    patches = [
        patch("hermes_mesh.adapter.web"),
        patch("hermes_mesh.adapter._IS_DARWIN", darwin),
        patch("hermes_mesh.adapter._has_live_listener", side_effect=_probe),
    ]
    if deadline is not None:
        patches.append(patch("hermes_mesh.adapter.BIND_RETRY_DEADLINE_S", deadline))
    if interval is not None:
        patches.append(patch("hermes_mesh.adapter.BIND_RETRY_INTERVAL_S", interval))

    async def go():
        return await adapter.connect()

    with patches[0] as web:
        web.AppRunner.return_value.setup = AsyncMock()
        web.AppRunner.return_value.cleanup = AsyncMock()
        web.TCPSite.side_effect = script.tcpsite
        from contextlib import ExitStack
        with ExitStack() as stack:
            for p in patches[1:]:
                stack.enter_context(p)
            result = asyncio.run(go())
    return result, adapter, probes


def test_darwin_eaddr_inuse_retries_when_no_live_listener():
    """The hot-reconcile case: EADDRINUSE + nobody listening -> retry (exclusive
    bind kept, no SO_REUSEADDR) until a retry binds; connect() returns True."""
    script = _BindScript(["inuse", "inuse", "ok"])
    result, adapter, probes = _run_connect(script, darwin=True, probe=False,
                                           deadline=5.0, interval=0.01)
    assert result is True
    assert script.created == 3          # initial + two retries
    assert probes, "the live-listener probe must run before waiting"
    assert all(reuse is False for _h, _p, reuse in script.reuse_args), (
        "the Darwin flag must stay exclusive: no SO_REUSEADDR retry"
    )


def test_darwin_live_listener_fails_fast_without_retry():
    """A real live listener on the port keeps winning: no wait, one bind attempt."""
    script = _BindScript(["inuse"])
    result, _adapter, probes = _run_connect(script, darwin=True, probe=True,
                                           deadline=5.0, interval=0.01)
    assert result is False
    assert script.created == 1
    assert probes == [("127.0.0.1", DEFAULT_PORT)]  # probed once, with the adapter's host


def test_non_darwin_eaddr_inuse_fails_without_retry():
    """On Linux reuse_address stays default and there is no retry path."""
    script = _BindScript(["inuse"])
    result, _adapter, probes = _run_connect(script, darwin=False, probe=False,
                                           deadline=5.0, interval=0.01)
    assert result is False
    assert script.created == 1
    assert probes == []


def test_non_eaddr_oserror_is_not_retried():
    """EACCES (or any non-EADDRINUSE errno) re-raises into the old path at once."""
    script = _BindScript([OSError(errno.EACCES, "permission denied"), "ok"])
    result, _adapter, probes = _run_connect(script, darwin=True, probe=False,
                                           deadline=5.0, interval=0.01)
    assert result is False
    assert script.created == 1
    assert probes == []


def test_retry_is_bounded_by_the_deadline():
    """Always EADDRINUSE: attempts stop at the deadline, connect() -> False."""
    script = _BindScript(["inuse"] * 10000)
    result, _adapter, probes = _run_connect(script, darwin=True, probe=False,
                                           deadline=0.05, interval=0.005)
    assert result is False
    assert len(probes) == 1             # probed once, not per attempt
    assert 2 <= script.created <= 60   # retried, then stopped inside the bound


def test_probe_host_normalization():
    assert adapter_module._bind_probe_host(None) == "127.0.0.1"
    assert adapter_module._bind_probe_host("") == "127.0.0.1"
    assert adapter_module._bind_probe_host("0.0.0.0") == "127.0.0.1"
    assert adapter_module._bind_probe_host("::") == "::1"
    assert adapter_module._bind_probe_host("192.168.1.79") == "192.168.1.79"
    assert adapter_module._bind_probe_host("127.0.0.1") == "127.0.0.1"

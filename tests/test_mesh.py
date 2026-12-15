"""Tests for hermes-mesh session relay — includes SEC-01 and SEC-02 regression tests."""
import asyncio
import json
import os
import stat
import tempfile
import time
import urllib.error
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from hermes_mesh import auth as mesh_auth
from hermes_mesh import outbox
from hermes_mesh import threads
from hermes_mesh.adapter import MeshAdapter
from hermes_mesh.network import is_loopback_bind_host
from hermes_mesh.common import validate_envelope_token
from hermes_mesh.identity import (
    resolve_agent,
    get_raw_agent_identity,
    list_agents,
    _resolve_env,
    write_agent_identity,
)
from hermes_mesh.session_relay import (
    handle_mesh_send,
    handle_mesh_list,
    handle_mesh_register,
    _deliver_webhook,
    _validate_target_url,
    _validate_agent_name,
    _pinned_request,
    _is_ip_blocked,
)
from gateway.config import PlatformConfig
from hermes_mesh import float as float_module

@pytest.fixture()
def _isolate_registry(tmp_path, monkeypatch):
    """Pin the closed-threads registry to a per-test temp file and clear the
    in-memory snapshot so the F1/F2 adapter tests start from a known state."""
    monkeypatch.setenv(
        "MESH_CLOSED_THREADS",
        str(tmp_path / "mesh" / "closed-threads.json"),
    )
    threads._LOCKED.clear()
    threads._LOADED = False
    yield
    threads._LOCKED.clear()
    threads._LOADED = False




class TestIdentity:
    def test_resolve_agent_not_found(self):
        with patch("hermes_mesh.identity._mesh_agents_root") as mock_mesh:
            mock_mesh.return_value = Path("/nonexistent/path")
            result = resolve_agent("nonexistent")
            assert result is None

    def test_get_raw_agent_not_found(self):
        with patch("hermes_mesh.identity._mesh_agents_root") as mock_mesh:
            mock_mesh.return_value = Path("/nonexistent/path")
            result = get_raw_agent_identity("nonexistent")
            assert result is None

    def test_list_agents_empty(self):
        with patch("hermes_mesh.identity._mesh_agents_root") as mock_mesh:
            mock_mesh.return_value = Path("/nonexistent/path")
            result = list_agents()
            assert result == []

    def test_resolve_and_get_raw_agent(self):
        """Integration test: create a temp identity and resolve it."""
        with tempfile.TemporaryDirectory() as tmpdir:
            agent_dir = Path(tmpdir) / "testagent"
            agent_dir.mkdir()
            identity = {
                "id": "testagent",
                "name": "testagent",
                "description": "Test agent",
                "role": "tester",
                "transports": {
                    "hermes_webhook": {
                        "url": "http://127.0.0.1:9999/webhook",
                        "auth": {"public_key": "test-public-key-pem"},
                    },
                },
            }
            with open(agent_dir / "identity.yaml", "w") as f:
                import yaml
                yaml.safe_dump(identity, f)

            with patch("hermes_mesh.identity._mesh_agents_root") as mock_mesh:
                mock_mesh.return_value = Path(tmpdir)

                resolved = resolve_agent("testagent")
                assert resolved is not None
                assert resolved["name"] == "testagent"
                assert resolved["url"] == "http://127.0.0.1:9999/webhook"

                raw = get_raw_agent_identity("testagent")
                assert raw is not None
                assert raw["transports"]["hermes_webhook"]["auth"]["public_key"] == "test-public-key-pem"

    def test_resolve_agent_without_webhook_returns_empty_url(self):
        """Regression: identity without hermes_webhook should return no mesh url."""
        with tempfile.TemporaryDirectory() as tmpdir:
            agent_dir = Path(tmpdir) / "notarget"
            agent_dir.mkdir()
            identity = {
                "id": "notarget",
                "name": "notarget",
                "description": "No webhook",
                "role": "tester",
                "transports": {},
            }
            import yaml
            with open(agent_dir / "identity.yaml", "w") as f:
                yaml.safe_dump(identity, f)

            with patch("hermes_mesh.identity._mesh_agents_root") as mock_mesh:
                mock_mesh.return_value = Path(tmpdir)
                resolved = resolve_agent("notarget")
                assert resolved is not None
                assert resolved["url"] == ""


class TestSEC01_EnvVarProtection:
    """SEC-01: Fail-closed when env var is not set."""

    def test_unset_env_var_raises(self):
        with patch.dict(os.environ, {}, clear=True):
            with pytest.raises(RuntimeError, match="not set"):
                _resolve_env("${UNSET_VAR}")

    def test_set_env_var_resolves(self):
        with patch.dict(os.environ, {"MY_SECRET": "actual-secret"}):
            result = _resolve_env("${MY_SECRET}")
            assert result == "actual-secret"

    def test_plain_value_passes_through(self):
        result = _resolve_env("plain-secret")
        assert result == "plain-secret"

    def test_non_string_coerced_to_str(self):
        result = _resolve_env(42)
        assert result == "42"


class TestSEC02_AgentNameValidation:
    """SEC-02: Reject path traversal and injection characters in agent names."""

    def test_valid_names_accepted(self):
        for name in ["linda", "britney", "agent0", "my_agent", "test.agent", "agent-1"]:
            assert _validate_agent_name(name) == name.lower()

    def test_path_traversal_rejected(self):
        with pytest.raises(ValueError):
            _validate_agent_name("../../../etc/passwd")
        with pytest.raises(ValueError):
            _validate_agent_name("agent/../britney")

    def test_dots_only_rejected(self):
        with pytest.raises(ValueError, match="contains '..'"):
            _validate_agent_name("..")

    def test_injection_characters_rejected(self):
        for name in ["agent;", "agent\nbritney", "agent]", "linda?"]:
            with pytest.raises(ValueError):
                _validate_agent_name(name)

    def test_empty_rejected(self):
        with pytest.raises(ValueError, match="empty"):
            _validate_agent_name("")

    def test_strips_whitespace(self):
        assert _validate_agent_name("  linda  ") == "linda"

    def test_rejected_at_session_relay_level(self):
        result = handle_mesh_send(
            {"message": "hello", "agent": "../../../etc", "action": "info", "reply": "no"}
        )
        assert "error" in result
        assert "contains '..'" in result["error"]


class TestSSRF:
    def test_blocks_loopback(self):
        with pytest.raises(ValueError, match="Loopback"):
            _validate_target_url("http://127.0.0.1:8080/webhook")

    def test_allows_loopback_when_permitted(self):
        url = _validate_target_url("http://127.0.0.1:8080/webhook", allow_loopback=True)
        assert "127.0.0.1" in url

    def test_blocks_private_ip(self):
        with pytest.raises(ValueError, match="Private"):
            _validate_target_url("http://192.168.1.1/admin")

    def test_allows_public_ip(self):
        # Use a literal public IP so the test does not depend on external DNS.
        url = _validate_target_url("https://1.1.1.1/api")
        assert url == "https://1.1.1.1/api"

    def test_blocks_172_17_private(self):
        # 172.16.0.0/12 is private; string-prefix checks used to miss 172.17-172.31.
        with pytest.raises(ValueError, match="Private"):
            _validate_target_url("http://172.17.0.1/admin")

    def test_rejects_non_http(self):
        with pytest.raises(ValueError, match="http/https"):
            _validate_target_url("ftp://example.com")

    def test_blocks_benchmark_when_loopback_allowed(self):
        # 198.18.0.0/15 is benchmark; it must not be treated as a local target.
        with pytest.raises(ValueError):
            _validate_target_url("http://198.18.0.1/admin", allow_loopback=True)

    def test_ip_blocked_blocks_benchmark_even_in_local_mode(self):
        import ipaddress
        assert _is_ip_blocked(ipaddress.ip_address("198.18.0.1"), allow_loopback=True)
        assert _is_ip_blocked(ipaddress.ip_address("100.64.0.1"), allow_loopback=True)




class TestSessionRelay:
    def test_missing_message(self):
        result = handle_mesh_send({"agent": "test", "action": "info", "reply": "no"})
        assert "error" in result
        assert "message" in result["error"].lower()

    def test_missing_agent(self):
        result = handle_mesh_send({"message": "hello", "action": "info", "reply": "no"})
        assert "error" in result
        assert "agent" in result["error"].lower()

    def test_missing_action(self):
        result = handle_mesh_send({"message": "hello", "agent": "test", "reply": "no"})
        assert "error" in result
        assert "action" in result["error"].lower()
        assert "hint" in result

    def test_missing_reply(self):
        result = handle_mesh_send({"message": "hello", "agent": "test", "action": "info"})
        assert "error" in result
        assert "reply" in result["error"].lower()
        assert "hint" in result

    def test_agent_not_found(self):
        with patch("hermes_mesh.identity.get_raw_agent_identity") as mock_raw:
            mock_raw.return_value = None
            result = handle_mesh_send(
                {"message": "hello", "agent": "nonexistent", "action": "info", "reply": "no"}
            )
            assert "error" in result
            assert "not found" in result["error"].lower()

    def test_successful_delivery(self):
        """End-to-end test of session relay delivery."""
        import os
        import yaml

        with tempfile.TemporaryDirectory() as tmpdir:
            agent_dir = Path(tmpdir) / "testagent"
            agent_dir.mkdir()
            identity = {
                "id": "testagent",
                "name": "testagent",
                "transports": {
                    "hermes_webhook": {
                        "url": "http://127.0.0.1:19999/webhook",
                        "auth": {"public_key": "test-public-key-pem"},
                    },
                },
            }
            with open(agent_dir / "identity.yaml", "w") as f:
                yaml.safe_dump(identity, f)

            private_pem, _ = mesh_auth.load_or_generate_keypair(
                "testagent",
                extra={"private_key_path": str(Path(tmpdir) / "testagent.pem")},
            )

            with (
                patch.dict(os.environ, {"MESH_AGENT_NAME": "testagent"}),
                patch("hermes_mesh.identity.get_raw_agent_identity") as mock_raw,
                patch("hermes_mesh.auth.resolve_sender") as mock_resolve_sender,
                patch("hermes_mesh.session_relay._deliver_webhook") as mock_deliver,
                patch("hermes_mesh.session_relay._float.send") as mock_float,
            ):
                mock_raw.return_value = identity
                mock_resolve_sender.return_value = (private_pem, None)
                mock_deliver.return_value = ("delivery-123", None)

                result = handle_mesh_send(
                    {"message": "hello test", "agent": "testagent", "action": "info", "reply": "no"}
                )

                assert result.get("state") == "completed"
                assert result.get("status") == "delivered"
                assert result.get("agent") == "testagent"
                assert result.get("message_id") == "delivery-123"
                assert "task_id" in result

                mock_deliver.assert_called_once()
                body = mock_deliver.call_args[0][1]
                assert "hello test" in body
                assert "[mesh]" in body

                mock_float.assert_called_once()

class TestMeshListRegister:
    """mesh_list and mesh_register tool handlers."""

    def test_mesh_list(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            agent_dir = Path(tmpdir) / "agent0"
            agent_dir.mkdir()
            identity = {
                "id": "agent0",
                "name": "agent0",
                "transports": {
                    "hermes_webhook": {
                        "url": "http://127.0.0.1:8645/mesh/receive",
                        "auth": {"public_key": "agent0-public-key"},
                    },
                },
            }
            import yaml
            with open(agent_dir / "identity.yaml", "w") as f:
                yaml.safe_dump(identity, f)

            with patch("hermes_mesh.identity._mesh_agents_root") as mock_mesh:
                mock_mesh.return_value = Path(tmpdir)

                from hermes_mesh.session_relay import handle_mesh_list
                result = handle_mesh_list()
                assert result["count"] == 1
                assert result["agents"][0]["name"] == "agent0"

    def test_mesh_register(self, tmp_path):
        with patch.dict(os.environ, {"MESH_REGISTER_ALLOW_LOOPBACK": "1"}), \
             patch("hermes_mesh.identity._mesh_agents_root") as mock_mesh:
            mock_mesh.return_value = tmp_path

            _, public_pem = mesh_auth.load_or_generate_keypair(
                "daji",
                extra={"private_key_path": str(tmp_path / "daji.pem")},
            )

            from hermes_mesh.session_relay import handle_mesh_register
            result = handle_mesh_register({
                "name": "daji",
                "url": "http://127.0.0.1:8645/mesh/receive",
                "public_key": public_pem,
                "role": "operator",
            })
            assert result["registered"] is True
            assert result["name"] == "daji"

            # mesh_list should now include daji
            from hermes_mesh.session_relay import handle_mesh_list
            result2 = handle_mesh_list()
            assert any(a["name"] == "daji" for a in result2["agents"])



class TestEd25519Signing:
    """mesh_send signs with the sender's Ed25519 private key."""

    def test_uses_sender_private_key(self, tmp_path):
        """When a sender identity exists, mesh_send signs with that private key."""
        import os
        from unittest.mock import patch
        from hermes_mesh.session_relay import handle_mesh_send

        target_identity = {
            "id": "target",
            "name": "target",
            "transports": {
                "hermes_webhook": {
                    "url": "http://127.0.0.1:8645/mesh/receive",
                    "auth": {"public_key": "target-public-key"},
                },
            },
        }

        sender_private, sender_public = mesh_auth.load_or_generate_keypair(
            "sender",
            extra={"private_key_path": str(tmp_path / "sender.pem")},
        )

        def _raw(name):
            if name == "target":
                return target_identity
            return None

        with patch.dict(os.environ, {"MESH_AGENT_NAME": "sender"}), \
             patch("hermes_mesh.identity.get_raw_agent_identity", side_effect=_raw), \
             patch("hermes_mesh.auth.resolve_sender") as mock_resolve_sender, \
             patch("hermes_mesh.session_relay._deliver_webhook") as mock_deliver, \
             patch("hermes_mesh.session_relay._float.send"):
            mock_resolve_sender.return_value = (sender_private, None)
            mock_deliver.return_value = ("delivered", None)

            result = handle_mesh_send({"message": "hi", "agent": "target", "action": "info", "reply": "no"})
            assert result.get("status") == "delivered"
            mock_deliver.assert_called_once()
            signing_material = mock_deliver.call_args[0][2]
            assert "BEGIN PRIVATE KEY" in signing_material
            body = mock_deliver.call_args[0][1]
            sig = mesh_auth.sign_ed25519(signing_material, body.encode())
            assert mesh_auth.verify_ed25519(sender_public, body.encode(), sig)

    def test_deliver_webhook_signs_with_ed25519(self, tmp_path, monkeypatch):
        """_deliver_webhook adds an X-Mesh-Signature header that verifies."""
        from unittest.mock import patch

        monkeypatch.setenv("MESH_WEBHOOK_ALLOW_LOOPBACK", "1")

        private_pem, public_pem = mesh_auth.load_or_generate_keypair(
            "sender",
            extra={"private_key_path": str(tmp_path / "sender.pem")},
        )
        # New contract: callers pass the raw envelope string; _deliver_webhook
        # performs the JSON wire-wrap (default wire_format="json").
        envelope = "[mesh][from:sender][to:target][id:m1][action:info][reply:no] hello"

        with patch("hermes_mesh.session_relay._pinned_request") as mock_pinned:
            mock_pinned.return_value = b'{"delivery_id":"d1"}'
            delivery_id, error = _deliver_webhook(
                "http://127.0.0.1:8645/mesh/receive",
                envelope,
                private_pem,
                allow_loopback=True,
                sender="sender",
            )

        assert delivery_id == "d1"
        assert error is None
        mock_pinned.assert_called_once()
        url, sent_body, headers, *_ = mock_pinned.call_args[0]
        assert "X-Mesh-Signature" in headers
        assert "X-Mesh-Timestamp" in headers
        assert "X-Hub-Signature-256" not in headers

        sig = headers["X-Mesh-Signature"]
        assert mesh_auth.verify_ed25519(public_pem, sent_body, sig)

    def test_deliver_webhook_json_wire_wrap(self, tmp_path, monkeypatch):
        """wire_format='json' wraps the envelope in {"text":..,"from":..} and
        signs over the wrapped body (diploid-mesh / Phase-5 interop shape)."""
        from unittest.mock import patch

        monkeypatch.setenv("MESH_WEBHOOK_ALLOW_LOOPBACK", "1")

        private_pem, public_pem = mesh_auth.load_or_generate_keypair(
            "sender",
            extra={"private_key_path": str(tmp_path / "sender.pem")},
        )
        envelope = (
            "[mesh][v:1][from:hermes-0][to:diploid-0][id:interop-001]"
            "[action:do][reply:yes] hello from hermes"
        )

        with patch("hermes_mesh.session_relay._pinned_request") as mock_pinned:
            mock_pinned.return_value = b'{"delivery_id":"d1"}'
            delivery_id, error = _deliver_webhook(
                "http://127.0.0.1:8645/mesh/receive",
                envelope,
                private_pem,
                allow_loopback=True,
                sign_timestamp=True,
                wire_format="json",
                sender="hermes-0",
            )

        assert delivery_id == "d1"
        assert error is None
        url, sent_body, headers, *_ = mock_pinned.call_args[0]

        # Wire body is the JSON wrap diploid expects.
        assert headers.get("Content-Type") == "application/json"
        payload = json.loads(sent_body.decode("utf-8"))
        assert payload["text"] == envelope
        assert payload["from"] == "hermes-0"

        # Signature is over timestamp\n<wrapped-body>, matching diploid ingress.
        timestamp = headers["X-Mesh-Timestamp"]
        signed = f"{timestamp}\n{sent_body.decode('utf-8')}".encode()
        sig = headers["X-Mesh-Signature"]
        assert mesh_auth.verify_ed25519(public_pem, signed, sig)

    def test_deliver_webhook_raw_wire_format(self, tmp_path, monkeypatch):
        """wire_format='raw' sends the envelope verbatim and signs over it
        (legacy hermes<->hermes back-compat path)."""
        from unittest.mock import patch

        monkeypatch.setenv("MESH_WEBHOOK_ALLOW_LOOPBACK", "1")

        private_pem, public_pem = mesh_auth.load_or_generate_keypair(
            "sender",
            extra={"private_key_path": str(tmp_path / "sender.pem")},
        )
        envelope = "[mesh][from:sender][to:target][id:m1][action:info][reply:no] hello"

        with patch("hermes_mesh.session_relay._pinned_request") as mock_pinned:
            mock_pinned.return_value = b'{"delivery_id":"d1"}'
            delivery_id, error = _deliver_webhook(
                "http://127.0.0.1:8645/mesh/receive",
                envelope,
                private_pem,
                allow_loopback=True,
                wire_format="raw",
            )

        assert delivery_id == "d1"
        assert error is None
        url, sent_body, headers, *_ = mock_pinned.call_args[0]

        # Raw path: body is the envelope verbatim, no JSON wrap.
        assert sent_body == envelope.encode("utf-8")
        sig = headers["X-Mesh-Signature"]
        assert mesh_auth.verify_ed25519(public_pem, sent_body, sig)

    def test_deliver_webhook_default_wire_format_is_json(self, tmp_path, monkeypatch):
        """The default wire_format is 'json' (canonical) — omitting the kwarg
        produces the JSON wrap, and the sender is derived from [from:...] when
        no explicit sender is passed."""
        from unittest.mock import patch

        monkeypatch.setenv("MESH_WEBHOOK_ALLOW_LOOPBACK", "1")

        private_pem, public_pem = mesh_auth.load_or_generate_keypair(
            "sender",
            extra={"private_key_path": str(tmp_path / "sender.pem")},
        )
        envelope = "[mesh][from:hermes-0][to:target][id:m1][action:info][reply:no] hi"

        with patch("hermes_mesh.session_relay._pinned_request") as mock_pinned:
            mock_pinned.return_value = b'{"delivery_id":"d1"}'
            _deliver_webhook(
                "http://127.0.0.1:8645/mesh/receive",
                envelope,
                private_pem,
                allow_loopback=True,
            )

        url, sent_body, headers, *_ = mock_pinned.call_args[0]
        payload = json.loads(sent_body.decode("utf-8"))
        assert payload["text"] == envelope
        # sender derived from the envelope's [from:hermes-0] token
        assert payload["from"] == "hermes-0"

class TestAdapterHandleMesh:
    """Adapter intake: replay window, envelope validation, per-agent Ed25519."""

    @staticmethod
    def _make_adapter(secret="INSECURE_NO_AUTH", agent_name="ada", target_session="telegram:dm:123", host=None):
        return MeshAdapter(
            PlatformConfig(
                extra={
                    "secret": secret,
                    "agent_name": agent_name,
                    "target_session": target_session,
                    "host": host,
                }
            )
        )

    @staticmethod
    def _make_request(body, headers):
        request = MagicMock()
        request.read = AsyncMock(return_value=json.dumps(body, sort_keys=True).encode())
        request.headers = headers
        return request

    @staticmethod
    def _envelope(sender="ada", recipient="ADA", msg_id="testid-123", action="do", reply="yes", ref=None, body="hello"):
        header = (
            f"[mesh][from:{sender}][to:{recipient}][id:{msg_id}]"
            f"[action:{action}][reply:{reply}]"
        )
        if ref:
            header += f"[ref:{ref}]"
        return f"{header} {body}"

    @staticmethod
    def _run(coro):
        return asyncio.run(coro)

    def test_terminator_reaches_a_thread_it_closes(self):
        """Linda, 18:39 — reply:end refused by the door it was closing, six times over.

        The sender writes its close to the shared registry as it sends, so the terminating
        message arrives referencing an already-closed thread. The backstop must not eat it.
        """
        from hermes_mesh import threads as _threads

        adapter = self._make_adapter()
        closed_id = "lin-closed-939"
        _threads.record(closed_id, "linda")
        assert _threads.is_closed(closed_id)

        text = self._envelope(sender="linda", msg_id="lin-term-1", reply="end", ref=closed_id)
        req = self._make_request(
            {"from": "linda", "text": text},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status != 400, f"a terminator was refused: {resp.status}"

    def test_ordinary_reply_to_closed_thread_is_still_refused(self):
        """The backstop still works: a normal reply to a closed thread is rejected."""
        from hermes_mesh import threads as _threads

        adapter = self._make_adapter()
        closed_id = "lin-closed-940"
        _threads.record(closed_id, "linda")
        text = self._envelope(sender="linda", msg_id="lin-late-1", reply="yes", ref=closed_id)
        req = self._make_request(
            {"from": "linda", "text": text},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 400

    def test_lowercase_agent_name(self):
        adapter = self._make_adapter(agent_name="ADA")
        assert adapter._agent_name == "ada"

    def test_rejects_nan_timestamp(self):
        adapter = self._make_adapter()
        text = self._envelope()
        req = self._make_request(
            {"from": "ada", "text": text},
            {"X-Mesh-Timestamp": "NaN"},
        )
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 401

    def test_rejects_inf_timestamp(self):
        adapter = self._make_adapter()
        text = self._envelope()
        req = self._make_request(
            {"from": "ada", "text": text},
            {"X-Mesh-Timestamp": "Infinity"},
        )
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 401

    def test_rejects_past_timestamp(self):
        adapter = self._make_adapter()
        text = self._envelope()
        req = self._make_request(
            {"from": "ada", "text": text},
            {"X-Mesh-Timestamp": str(time.time() - 500)},
        )
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 401

    def test_rejects_future_timestamp(self):
        adapter = self._make_adapter()
        text = self._envelope()
        req = self._make_request(
            {"from": "ada", "text": text},
            {"X-Mesh-Timestamp": str(time.time() + 500)},
        )
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 401

    def test_accepts_valid_timestamp(self):
        adapter = self._make_adapter()
        text = self._envelope()
        req = self._make_request(
            {"from": "ada", "text": text},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 202

    def test_rejects_invalid_action(self):
        adapter = self._make_adapter()
        text = self._envelope(action="drop-table")
        req = self._make_request(
            {"from": "ada", "text": text},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 400

    def test_rejects_invalid_reply(self):
        """Gate 1b LOW: pin the invalid-reply guard (tolerance is for MISSING
        values only, never invalid ones)."""
        adapter = self._make_adapter()
        text = self._envelope(reply="maybe")
        req = self._make_request(
            {"from": "ada", "text": text},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 400

    def test_tolerant_receive_missing_action_and_reply(self):
        """FR-2: envelope without action/reply parses with conservative defaults."""
        adapter = self._make_adapter()
        text = (
            "[mesh][from:ada][to:ADA][id:testid-123] hello"
        )
        req = self._make_request(
            {"from": "ada", "text": text},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 202

    def test_tolerant_receive_missing_action_only(self):
        adapter = self._make_adapter()
        text = (
            "[mesh][from:ada][to:ADA][id:testid-123]"
            "[reply:no] hello"
        )
        req = self._make_request(
            {"from": "ada", "text": text},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 202

    def test_tolerant_receive_missing_reply_only(self):
        adapter = self._make_adapter()
        text = (
            "[mesh][from:ada][to:ADA][id:testid-123]"
            "[action:info] hello"
        )
        req = self._make_request(
            {"from": "ada", "text": text},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 202

    def test_rejects_invalid_sender(self):
        adapter = self._make_adapter()
        text = self._envelope(sender="ada; rm -rf /")
        req = self._make_request(
            {"from": "ada; rm -rf /", "text": text},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status in (400, 401)

    def test_ed25519_verifies_with_sender_key(self, tmp_path):
        adapter = self._make_adapter(secret="ed25519", agent_name="ada")
        sender = "daji"
        text = self._envelope(sender=sender, recipient="ada")
        body = {"from": sender, "text": text}
        body_bytes = json.dumps(body, sort_keys=True).encode()
        timestamp = str(time.time())
        signed_payload = f"{timestamp}\n".encode() + body_bytes

        private_pem, public_pem = mesh_auth.load_or_generate_keypair(
            sender,
            extra={"private_key_path": str(tmp_path / f"{sender}.pem")},
        )
        sig = mesh_auth.sign_ed25519(private_pem, signed_payload)

        req = self._make_request(
            body,
            {
                "X-Mesh-Timestamp": timestamp,
                "X-Mesh-Signature": sig,
            },
        )
        with patch("hermes_mesh.adapter.get_raw_agent_identity") as mock_raw:
            mock_raw.return_value = {
                "id": sender,
                "transports": {
                    "hermes_webhook": {
                        "url": "http://127.0.0.1:9999",
                        "auth": {"public_key": public_pem},
                    },
                },
            }
            resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 202

    def test_ed25519_rejects_bad_signature(self, tmp_path):
        adapter = self._make_adapter(secret="ed25519", agent_name="ada")
        sender = "daji"
        text = self._envelope(sender=sender, recipient="ada")
        body = {"from": sender, "text": text}
        timestamp = str(time.time())

        _, public_pem = mesh_auth.load_or_generate_keypair(
            sender,
            extra={"private_key_path": str(tmp_path / f"{sender}.pem")},
        )

        req = self._make_request(
            body,
            {
                "X-Mesh-Timestamp": timestamp,
                "X-Mesh-Signature": "aW52YWxpZA==",
            },
        )
        with patch("hermes_mesh.adapter.get_raw_agent_identity") as mock_raw:
            mock_raw.return_value = {
                "id": sender,
                "transports": {
                    "hermes_webhook": {
                        "url": "http://127.0.0.1:9999",
                        "auth": {"public_key": public_pem},
                    },
                },
            }
            resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 401

    def test_rejects_non_object_json_body(self):
        adapter = self._make_adapter()
        req = self._make_request("plain string", {"X-Mesh-Timestamp": str(time.time())})
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 400

    def test_rejects_unspecified_ipv6_for_insecure_mode(self):
        # :: is the unspecified (all-interfaces) address, not loopback.
        assert not is_loopback_bind_host("::")
        assert is_loopback_bind_host("::1")

    # --- FR-1 (adapter-cta-reply-end): incoming reply=end renders a no-obligation CTA ---

    def _drain_event(self, adapter, req):
        resp = self._run(adapter._handle_mesh(req))
        assert resp.status == 202
        event = adapter._mesh_inbox.get_nowait()
        assert event is not None
        return event

    def test_inbound_end_renders_no_obligation_cta(self):
        adapter = self._make_adapter()
        req = self._make_request(
            {"from": "ada", "text": self._envelope(reply="end")},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        event = self._drain_event(adapter, req)
        assert "thread closed by sender — no reply owed; new message = new thread" in event.text
        assert "Reply via mesh" not in event.text
        assert "reply: end" not in event.text

    def test_inbound_yes_cta_unchanged(self):
        adapter = self._make_adapter()
        req = self._make_request(
            {"from": "ada", "text": self._envelope(action="do", reply="yes")},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        event = self._drain_event(adapter, req)
        assert "[Reply via mesh to ada — action: do, reply: yes]" in event.text

    def test_inbound_no_cta_unchanged(self):
        adapter = self._make_adapter()
        req = self._make_request(
            {"from": "ada", "text": self._envelope(action="info", reply="no")},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        event = self._drain_event(adapter, req)
        assert "[Reply via mesh to ada — action: info, reply: no]" in event.text

    def test_inbound_missing_reply_defaults_to_no_cta(self):
        # Tolerant receive (mesh-economy): missing reply -> "no" -> CTA renders reply: no
        adapter = self._make_adapter()
        header = "[mesh][from:ada][to:ADA][id:testid-123][action:info] no-reply-field"
        req = self._make_request(
            {"from": "ada", "text": header},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        event = self._drain_event(adapter, req)
        assert "[Reply via mesh to ada — action: info, reply: no]" in event.text


class TestPinnedRequest:
    """_pinned_request should try every resolved IP, not just the first."""

    def test_tries_multiple_resolved_ips(self):
        import socket as _socket

        addrinfo = [
            (_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("1.2.3.4", 80)),
            (_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("1.2.3.5", 80)),
        ]

        conn1 = MagicMock()
        conn1.request.side_effect = ConnectionRefusedError("refused")
        conn2 = MagicMock()
        fake_resp = MagicMock()
        fake_resp.status = 200
        fake_resp.reason = "OK"
        fake_resp.headers = {}
        fake_resp.read.return_value = b'{"status":"ok"}'
        conn2.getresponse.return_value = fake_resp

        with patch("hermes_mesh.session_relay.socket.getaddrinfo", return_value=addrinfo), \
             patch("hermes_mesh.session_relay.http.client.HTTPConnection") as MockConn:
            MockConn.side_effect = [conn1, conn2]
            data = _pinned_request("http://example.com/webhook", b"body", {}, 5.0, allow_loopback=False)

        assert data == b'{"status":"ok"}'
        assert MockConn.call_count == 2
        assert conn1.request.called
        assert conn2.request.called

    def test_blocks_private_ip_immediately(self):
        import socket as _socket

        addrinfo = [
            (_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("192.168.1.1", 80)),
        ]
        with patch("hermes_mesh.session_relay.socket.getaddrinfo", return_value=addrinfo), \
             patch("hermes_mesh.session_relay.http.client.HTTPConnection"):
            with pytest.raises(ValueError, match="Private"):
                _pinned_request("http://example.com/webhook", b"body", {}, 5.0, allow_loopback=False)


class TestIdentityFilePermissions:
    """Identity files should be 0o600 and parent directories 0o700."""

    def test_write_agent_identity_sets_secure_permissions(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("hermes_mesh.identity._mesh_agents_root") as mock_mesh:
                mock_mesh.return_value = Path(tmpdir)
                path = write_agent_identity("testagent", {"id": "testagent"})
                assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
                assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700


class TestFloatTokenRedaction:
    """Telegram bot token must not appear in float logs."""

    def test_http_error_logs_redact_token(self, caplog):
        with patch.dict(os.environ, {"HERMES_TELEGRAM_BOT_TOKEN": "secret-token-123", "HERMES_TELEGRAM_DEFAULT_CHAT_ID": "987654"}), \
             patch("urllib.request.urlopen") as mock_open:
            err = urllib.error.HTTPError(
                "https://api.telegram.org/botsecret-token-123/sendMessage",
                401,
                "Forbidden",
                None,
                None,
            )
            mock_open.side_effect = err
            with caplog.at_level("ERROR", logger="hermes_mesh.float"):
                float_module.send("hello", sender_name="test")
        assert "secret-token-123" not in caplog.text

    def test_generic_exception_logs_redact_token(self, caplog):
        with patch.dict(os.environ, {"HERMES_TELEGRAM_BOT_TOKEN": "secret-token-123", "HERMES_TELEGRAM_DEFAULT_CHAT_ID": "987654"}), \
             patch("urllib.request.urlopen") as mock_open:
            mock_open.side_effect = Exception(
                "failed: https://api.telegram.org/botsecret-token-123/sendMessage"
            )
            with caplog.at_level("ERROR", logger="hermes_mesh.float"):
                float_module.send("hello", sender_name="test")
        assert "secret-token-123" not in caplog.text


class TestMeshRegister:
    """mesh_register should create and optionally overwrite identities."""

    def test_refuses_overwrite_by_default(self, tmp_path):
        with patch.dict(os.environ, {"MESH_REGISTER_ALLOW_LOOPBACK": "1"}), \
             patch("hermes_mesh.identity._mesh_agents_root") as mock_mesh:
            mock_mesh.return_value = tmp_path

            _, public_pem = mesh_auth.load_or_generate_keypair(
                "daji",
                extra={"private_key_path": str(tmp_path / "daji.pem")},
            )

            handle_mesh_register({
                "name": "daji",
                "url": "http://127.0.0.1:8645/mesh/receive",
                "public_key": public_pem,
            })
            result = handle_mesh_register({
                "name": "daji",
                "url": "http://127.0.0.1:8646/mesh/receive",
                "public_key": public_pem,
            })
            assert result["registered"] is False
            assert "overwrite=True" in result["error"]

    def test_allows_overwrite_when_requested(self, tmp_path):
        with patch.dict(os.environ, {"MESH_REGISTER_ALLOW_LOOPBACK": "1"}), \
             patch("hermes_mesh.identity._mesh_agents_root") as mock_mesh:
            mock_mesh.return_value = tmp_path

            _, public_pem = mesh_auth.load_or_generate_keypair(
                "daji",
                extra={"private_key_path": str(tmp_path / "daji.pem")},
            )

            handle_mesh_register({
                "name": "daji",
                "url": "http://127.0.0.1:8645/mesh/receive",
                "public_key": public_pem,
            })
            result = handle_mesh_register({
                "name": "daji",
                "url": "http://127.0.0.1:8646/mesh/receive",
                "public_key": public_pem,
                "overwrite": True,
            })
            assert result["registered"] is True


class TestEnvelopeToken:
    """Shared envelope-token validator."""

    def test_accepts_valid_tokens(self):
        assert validate_envelope_token("msg-123") == "msg-123"
        assert validate_envelope_token("a.b_c:1-2") == "a.b_c:1-2"

    def test_rejects_empty_or_too_long(self):
        with pytest.raises(ValueError):
            validate_envelope_token("")
        with pytest.raises(ValueError):
            validate_envelope_token("x" * 129)

    def test_rejects_invalid_characters(self):
        with pytest.raises(ValueError):
            validate_envelope_token("bad token")
        with pytest.raises(ValueError):
            validate_envelope_token("bad\nchar")


class TestMeshSendValidation:
    """handle_mesh_send validates envelope tokens including task_id."""

    def test_rejects_invalid_task_id(self):
        with pytest.raises(ValueError):
            validate_envelope_token("bad id")

    def test_uses_custom_task_id_in_envelope(self, tmp_path):
        import os

        target_identity = {
            "id": "target",
            "name": "target",
            "transports": {
                "hermes_webhook": {
                    "url": "http://127.0.0.1:8645/mesh/receive",
                    "auth": {"public_key": "target-public-key"},
                },
            },
        }
        sender_private, _ = mesh_auth.load_or_generate_keypair(
            "sender",
            extra={"private_key_path": str(tmp_path / "sender.pem")},
        )

        def _raw(name):
            if name == "target":
                return target_identity
            return None

        with patch.dict(os.environ, {"MESH_AGENT_NAME": "sender"}), \
             patch("hermes_mesh.identity.get_raw_agent_identity", side_effect=_raw), \
             patch("hermes_mesh.auth.resolve_sender") as mock_resolve_sender, \
             patch("hermes_mesh.session_relay._deliver_webhook") as mock_deliver, \
             patch("hermes_mesh.session_relay._float.send"):
            mock_resolve_sender.return_value = (sender_private, None)
            mock_deliver.return_value = ("delivered", None)
            result = handle_mesh_send({"message": "hi", "agent": "target", "action": "info", "reply": "no", "task_id": "custom-123"})
            assert result.get("status") == "delivered"
            assert result.get("task_id") == "custom-123"
            body = mock_deliver.call_args[0][1]
            assert "[id:custom-123]" in body


class TestAdapterCoalesce:
    """Coalescing wiring on the adapter: an unguarded flush must never reject an urgent
    message, the flusher is a single managed task across reconnects, and digest ids are
    unique per peer."""

    @staticmethod
    def _make_adapter(tmp_path):
        return MeshAdapter(
            PlatformConfig(
                extra={
                    "secret": "INSECURE_NO_AUTH",
                    "agent_name": "ada",
                    "target_session": "telegram:dm:123",
                    "coalesce": {
                        "enabled": True,
                        "dir": str(tmp_path / "pending"),
                        "window_seconds": 0,
                    },
                }
            )
        )

    def test_urgent_message_delivered_when_flush_raises(self, tmp_path):
        """F3: a broken pending file must not reject the urgent message that triggered the
        flush — otherwise a persistent fault refuses EVERY urgent message from that peer."""
        adapter = self._make_adapter(tmp_path)

        def boom(peer):
            raise OSError("pending file unreadable")

        adapter._coalesce.build_digest = boom
        text = TestAdapterHandleMesh._envelope(
            sender="kore", recipient="ada", msg_id="urg-1", action="do", reply="yes"
        )
        req = TestAdapterHandleMesh._make_request(
            {"from": "kore", "text": text},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        resp = asyncio.run(adapter._handle_mesh(req))
        assert resp.status == 202
        assert adapter._mesh_inbox.qsize() == 1

    def test_disconnect_cancels_the_coalesce_flusher(self, tmp_path):
        """F5: the flush task is cancelled on disconnect, and cancelling again is a no-op."""
        adapter = self._make_adapter(tmp_path)

        async def go():
            adapter._coalesce_flusher = asyncio.create_task(asyncio.sleep(60))
            await adapter.disconnect()
            assert adapter._coalesce_flusher is None
            await adapter.disconnect()      # second call must not raise or resurrect a task
            assert adapter._coalesce_flusher is None

        asyncio.run(go())

    def test_reconnect_does_not_stack_flushers(self, tmp_path):
        """F5: connect() cancels a leftover flusher before creating its replacement."""
        with patch("hermes_mesh.adapter.web") as mock_web:
            mock_web.AppRunner.return_value.setup = AsyncMock()
            mock_web.AppRunner.return_value.cleanup = AsyncMock()
            site = MagicMock()
            site.start = AsyncMock()
            mock_web.TCPSite.return_value = site
            adapter = self._make_adapter(tmp_path)

            async def go():
                assert await adapter.connect() is True
                first = adapter._coalesce_flusher
                assert first is not None
                await adapter.connect()
                assert adapter._coalesce_flusher is not None
                assert adapter._coalesce_flusher is not first
                assert first.done()
                await adapter.disconnect()
                assert adapter._coalesce_flusher is None

            asyncio.run(go())

    def test_digest_ids_are_unique_per_peer_in_one_tick(self, tmp_path, monkeypatch):
        """F6: two peers flushed in the same second must not share an event id — anything
        downstream that keys on id would drop all but one, after take() already ran."""
        adapter = self._make_adapter(tmp_path)
        adapter._coalesce.add("kore", {"id": "k1", "action": "info", "reply": "no", "body": "one"})
        adapter._coalesce.add("linda", {"id": "l1", "action": "info", "reply": "no", "body": "two"})
        frozen = MagicMock()
        frozen.time.return_value = 1_700_000_000.0   # same tick for both flushes, deterministically
        monkeypatch.setattr("hermes_mesh.adapter.time", frozen)
        adapter._flush_coalesced("kore")
        adapter._flush_coalesced("linda")
        ids = set()
        while adapter._mesh_inbox.qsize():
            ids.add(adapter._mesh_inbox.get_nowait().message_id)
        assert len(ids) == 2

    def test_closing_adapter_never_flushes(self, tmp_path):
        """BROKEN from the third review: disconnect() cancels the flusher first, but aiohttp
        keeps serving requests until the runner is cleaned up — so the urgent path can still
        mint a digest during shutdown, and that digest lands behind the inbox's None sentinel:
        stranded, its items already taken from disk. The guard lives inside _flush_coalesced
        so one check covers both producers, the loop and the urgent path."""
        adapter = self._make_adapter(tmp_path)
        adapter._coalesce.add("kore", {"id": "k1", "action": "info", "reply": "no", "body": "held"})
        adapter._closing = True                                   # disconnect() has begun
        adapter._flush_coalesced("kore")
        assert adapter._mesh_inbox.qsize() == 0                    # nothing behind the sentinel
        assert [i["id"] for i in adapter._coalesce.pending("kore")] == ["k1"]   # still on disk

    def test_default_coalesce_root_is_per_agent(self, tmp_path, monkeypatch):
        """MAJOR from the third review: ~/.hermes/mesh-pending is keyed only by peer name and
        every gateway runs as the same user — a second seat enabling coalescing would read and
        flush the first seat's queues. The default root must carry the agent name."""
        monkeypatch.setenv("HOME", str(tmp_path))    # keep the real home out of the test
        adapter = MeshAdapter(
            PlatformConfig(
                extra={
                    "secret": "INSECURE_NO_AUTH",
                    "agent_name": "ada",
                    "target_session": "telegram:dm:123",
                    "coalesce": {"enabled": True},
                }
            )
        )
        assert adapter._coalesce.root.endswith(os.path.join("mesh-pending", "ada"))

    def test_explicit_coalesce_dir_is_used_verbatim(self, tmp_path):
        """MAJOR from the third review: a configured coalesce.dir wins over the per-agent
        default — the root is the configured path unchanged, and it is the directory the
        Coalescer actually operates on."""
        pending = tmp_path / "pending"
        pending.mkdir()
        (pending / "kore.delivered.jsonl").write_text(
            json.dumps({"id": "old1", "body": "archived"}) + "\n", encoding="utf-8"
        )
        adapter = self._make_adapter(tmp_path)
        assert adapter._coalesce.root == str(pending)          # no agent suffix, no defaulting
        # `kore.delivered` is a valid sender whose live queue has exactly this name — the dir
        # is really in use when construction sees it, and construction must never move mail.
        assert "kore.delivered" in adapter._coalesce.peers()


class TestMeshAdapterLifecycle:
    """MeshAdapter send/connect behavior."""

    def test_send_is_no_op(self):
        adapter = TestAdapterHandleMesh._make_adapter()
        result = self._run(adapter.send("mesh:sender:123", "reply text"))
        assert result.success is True

    def test_insecure_no_auth_blocks_non_loopback_bind(self):
        with patch("hermes_mesh.adapter.web"):
            adapter = TestAdapterHandleMesh._make_adapter(host="0.0.0.0")
            with pytest.raises(ValueError, match="INSECURE_NO_AUTH"):
                self._run(adapter.connect())

    def test_insecure_no_auth_allows_loopback_bind(self):
        with patch("hermes_mesh.adapter.web") as mock_web:
            mock_web.AppRunner.return_value.setup = AsyncMock()
            site = MagicMock()
            site.start = AsyncMock()
            mock_web.TCPSite.return_value = site
            adapter = TestAdapterHandleMesh._make_adapter(host="127.0.0.1")
            ok = self._run(adapter.connect())
            assert ok is True

    @staticmethod
    def _run(coro):
        return asyncio.run(coro)



class TestRegistrySend:
    """mesh_send using mesh-peer-registry for identity and Ed25519 signing."""

    def test_registry_send_signs_with_ed25519(self, tmp_path, monkeypatch):
        pytest.importorskip("mesh_peer_registry")
        import yaml
        from mesh_peer_registry.crypto import (
            generate_keypair,
            verify_message,
        )
        from mesh_peer_registry.models import PeerInfo
        from cryptography.hazmat.primitives import serialization

        hermes_home = tmp_path
        monkeypatch.setenv("HERMES_HOME", str(hermes_home))
        monkeypatch.setenv("MESH_AGENT_NAME", "sender")

        # Pre-generate sender keypair so handle_mesh_send can load it
        private_pem, public_pem = generate_keypair()
        key_dir = hermes_home / ".mesh" / "keys"
        key_dir.mkdir(parents=True)
        key_path = key_dir / "sender.pem"
        key_path.write_text(private_pem)

        # Agent config
        config = {
            "platforms": {
                "mesh": {
                    "extra": {
                        "identity_source": "registry",
                        "registry_url": "http://127.0.0.1:8646",
                        "private_key_path": str(key_path),
                    }
                }
            }
        }
        (hermes_home / "config.yaml").write_text(yaml.safe_dump(config))

        # Public key for verification
        priv_key = serialization.load_pem_private_key(
            private_pem.encode("utf-8"), password=None
        )
        sender_public = priv_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

        fake_peer = PeerInfo(
            name="target",
            url="http://127.0.0.1:8646/mock-receive",
            public_key=sender_public,
        )

        # Seed the local cache so auth.resolve_target finds the target.
        write_agent_identity("target", {
            "id": "target",
            "name": "target",
            "description": "registry peer",
            "role": "agent",
            "transports": {
                "hermes_webhook": {
                    "url": fake_peer.url,
                    "auth": {"public_key": sender_public},
                },
            },
        })

        with patch("hermes_mesh.session_relay._pinned_request") as mock_pinned, \
             patch("hermes_mesh.registry_bridge.RegistryClient") as MockClient:
            mock_pinned.return_value = b'{"delivery_id":"d1"}'
            MockClient.return_value.get_peer.return_value = fake_peer

            result = handle_mesh_send({"message": "hello registry", "agent": "target", "action": "info", "reply": "no"})

        assert result.get("status") == "delivered"
        assert result.get("message_id") == "d1"
        assert mock_pinned.call_count == 2

        # receipt/1: the first pinned call is the pre-send predecessor query —
        # §A6.2 swaps the webhook's last path segment for `receipt`.
        assert mock_pinned.call_args_list[0][0][0] == "http://127.0.0.1:8646/receipt"

        url, body, headers, *_ = mock_pinned.call_args[0]
        assert url == "http://127.0.0.1:8646/mock-receive"
        assert "hello registry" in body.decode("utf-8")
        assert headers.get("X-Mesh-Signature")
        assert headers.get("X-Mesh-Timestamp")
        assert "X-Hub-Signature-256" not in headers

        sig = headers["X-Mesh-Signature"]
        ts = headers["X-Mesh-Timestamp"]
        # Canonical contract (2026-08-29): signature is over timestamp\n<body>
        # when X-Mesh-Timestamp is present (default ON for json wire format).
        assert verify_message(sender_public, f"{ts}\n{body.decode()}".encode(), sig)


class TestRegistryClient:
    """Registry client construction with pin and allow_insecure options."""

    def test_registry_client_passes_pin_and_allow_insecure(self, monkeypatch):
        pytest.importorskip("mesh_peer_registry")
        from hermes_mesh import registry_bridge

        monkeypatch.setenv("MESH_AGENT_NAME", "sender")
        with patch("hermes_mesh.registry_bridge.auth.load_or_generate_keypair", return_value=("private", "public")), \
             patch.object(registry_bridge, "RegistryClient") as MockClient:
            MockClient.return_value.list_peers.return_value = []
            extra = {
                "registry_url": "http://127.0.0.1:8646",
                "registry_pin": "deadbeef",
                "allow_insecure_registry": True,
            }
            result = registry_bridge.list_peers(extra)
            assert result == []
            args, kwargs = MockClient.call_args
            assert kwargs["pin"] == "deadbeef"
            assert kwargs["allow_insecure"] is True

    def test_registry_client_env_fallbacks(self, monkeypatch):
        pytest.importorskip("mesh_peer_registry")
        from hermes_mesh import registry_bridge

        monkeypatch.setenv("MESH_AGENT_NAME", "sender")
        monkeypatch.setenv("MESH_REGISTRY_PIN", "envpin")
        monkeypatch.setenv("MESH_REGISTRY_ALLOW_INSECURE", "1")
        with patch("hermes_mesh.registry_bridge.auth.load_or_generate_keypair", return_value=("private", "public")), \
             patch.object(registry_bridge, "RegistryClient") as MockClient:
            MockClient.return_value.list_peers.return_value = []
            extra = {"registry_url": "http://127.0.0.1:8646"}
            registry_bridge.list_peers(extra)
            args, kwargs = MockClient.call_args
            assert kwargs["pin"] == "envpin"
            assert kwargs["allow_insecure"] is True

    def test_registry_client_extra_overrides_env(self, monkeypatch):
        pytest.importorskip("mesh_peer_registry")
        from hermes_mesh import registry_bridge

        monkeypatch.setenv("MESH_AGENT_NAME", "sender")
        monkeypatch.setenv("MESH_REGISTRY_PIN", "envpin")
        monkeypatch.setenv("MESH_REGISTRY_ALLOW_INSECURE", "0")
        with patch("hermes_mesh.registry_bridge.auth.load_or_generate_keypair", return_value=("private", "public")), \
             patch.object(registry_bridge, "RegistryClient") as MockClient:
            MockClient.return_value.list_peers.return_value = []
            extra = {
                "registry_url": "http://127.0.0.1:8646",
                "registry_pin": "overpin",
                "allow_insecure_registry": True,
            }
            registry_bridge.list_peers(extra)
            args, kwargs = MockClient.call_args
            assert kwargs["pin"] == "overpin"
            assert kwargs["allow_insecure"] is True


class TestF1_GuardWinsOverDedup:
    """F1 (HIGH): the THREAD_CLOSED guard runs before the dedup record, so a
    retried msg_id that references a closed anchor is rejected twice (AC-1.1)
    while duplicate non-ref messages still dedup to 200 (AC-1.2)."""

    def test_retried_msg_id_to_closed_anchor_400_twice(self, _isolate_registry):
        threads.record("term-1", closed_by="ada")
        adapter = TestAdapterHandleMesh._make_adapter()
        text = TestAdapterHandleMesh._envelope(
            reply="no", ref="term-1", msg_id="retry-me", body="late reply"
        )
        for _ in range(2):
            req = TestAdapterHandleMesh._make_request(
                {"from": "ada", "text": text},
                {"X-Mesh-Timestamp": str(time.time())},
            )
            resp = TestAdapterHandleMesh._run(adapter._handle_mesh(req))
            assert resp.status == 400
            payload = json.loads(resp.body)
            assert payload["error"] == "THREAD_CLOSED: thread closed by terminal message term-1"
        assert adapter._mesh_inbox.empty()

    def test_duplicate_non_ref_msg_id_dedups_to_200(self):
        adapter = TestAdapterHandleMesh._make_adapter()
        text = TestAdapterHandleMesh._envelope(reply="no", msg_id="dup-me", body="hello")
        for i in range(2):
            req = TestAdapterHandleMesh._make_request(
                {"from": "ada", "text": text},
                {"X-Mesh-Timestamp": str(time.time())},
            )
            resp = TestAdapterHandleMesh._run(adapter._handle_mesh(req))
            if i == 0:
                assert resp.status == 202
            else:
                assert resp.status == 200
                assert json.loads(resp.body) == {"status": "duplicate"}


class TestF2_DSNExemptFromGuard:
    """F2/B2 (HIGH): ref-carrying DSNs skip THREAD_CLOSED (notifications, not
    replies) ONLY via the canonical X-Mesh-DSN header (B2). The former
    [mesh-dsn] body-substring fallback was dropped — a body that merely
    mentions the marker is client-controlled and no longer bypasses the guard.
    AC-2.1: body-mentioning reply to a closed anchor -> 400 THREAD_CLOSED.
    AC-2.2: header-carrying DSN to a closed anchor -> delivered."""

    def test_header_dsn_ref_to_closed_anchor_delivers(self, _isolate_registry):
        """AC-2.2: the X-Mesh-DSN header is the canonical DSN signal."""
        threads.record("term-1", closed_by="ada")
        adapter = TestAdapterHandleMesh._make_adapter()
        text = TestAdapterHandleMesh._envelope(
            reply="no", ref="term-1", msg_id="dsn-1", body="delivery failed"
        )
        headers = {"X-Mesh-Timestamp": str(time.time()), "X-Mesh-DSN": "1"}
        req = TestAdapterHandleMesh._make_request({"from": "ada", "text": text}, headers)
        resp = TestAdapterHandleMesh._run(adapter._handle_mesh(req))
        assert resp.status == 202
        event = adapter._mesh_inbox.get_nowait()
        assert event is not None

    def test_body_mention_ref_to_closed_anchor_400(self, _isolate_registry):
        """AC-2.1: the [mesh-dsn] body marker alone must NOT bypass the guard."""
        threads.record("term-1", closed_by="ada")
        adapter = TestAdapterHandleMesh._make_adapter()
        text = TestAdapterHandleMesh._envelope(
            reply="no", ref="term-1", msg_id="dsn-2", body="delivery failed"
        )
        text += " [mesh-dsn][status:failed][reason:unreachable]"
        headers = {"X-Mesh-Timestamp": str(time.time())}
        req = TestAdapterHandleMesh._make_request({"from": "ada", "text": text}, headers)
        resp = TestAdapterHandleMesh._run(adapter._handle_mesh(req))
        assert resp.status == 400
        payload = json.loads(resp.body)
        assert payload["error"] == "THREAD_CLOSED: thread closed by terminal message term-1"
        assert adapter._mesh_inbox.empty()

    def test_non_dsn_reply_to_closed_anchor_still_400(self, _isolate_registry):
        threads.record("term-1", closed_by="ada")
        adapter = TestAdapterHandleMesh._make_adapter()
        text = TestAdapterHandleMesh._envelope(
            reply="no", ref="term-1", msg_id="non-dsn-1", body="late reply"
        )
        req = TestAdapterHandleMesh._make_request(
            {"from": "ada", "text": text},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        resp = TestAdapterHandleMesh._run(adapter._handle_mesh(req))
        assert resp.status == 400
        payload = json.loads(resp.body)
        assert payload["error"] == "THREAD_CLOSED: thread closed by terminal message term-1"
        assert adapter._mesh_inbox.empty()


class TestF5_ResolveBeforeRecord:
    """F5 (MED): the terminal anchor is recorded only after resolution; a
    resolve-fail run records no anchor and still surfaces a delivery-error DSN
    (AC-5.1); a successful terminal send still records the anchor (AC-5.2)."""

    @pytest.mark.parametrize("which", ["target", "sender"])
    def test_resolve_fail_no_anchor_and_dsn(self, which, tmp_path):
        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {"MESH_AGENT_NAME": "sender"}))
            mock_record = stack.enter_context(
                patch("hermes_mesh.session_relay.threads.record")
            )
            mock_dsn = stack.enter_context(
                patch("hermes_mesh.session_relay._send_delivery_error")
            )
            if which == "target":
                stack.enter_context(
                    patch("hermes_mesh.auth.resolve_target", return_value=(None, "not found"))
                )
            else:
                stack.enter_context(
                    patch("hermes_mesh.auth.resolve_target", return_value=("http://t", None))
                )
                stack.enter_context(
                    patch("hermes_mesh.auth.resolve_sender", return_value=(None, "no key"))
                )
            result = handle_mesh_send({
                "message": "bye", "agent": "target", "action": "info",
                "reply": "end", "task_id": "f5-1",
            })
            assert "error" in result
            assert result.get("task_id") == "f5-1"
            mock_record.assert_not_called()
            mock_dsn.assert_called_once()

    def test_success_records_anchor_after_resolve(self, tmp_path):
        sender_private, _ = mesh_auth.load_or_generate_keypair(
            "sender", extra={"private_key_path": str(tmp_path / "sender.pem")}
        )
        order = []

        def _resolve_sender(name, extra=None):
            order.append("resolve")
            return (sender_private, None)

        def _record(anchor, closed_by, **kwargs):
            order.append("record")

        with patch.dict(os.environ, {"MESH_AGENT_NAME": "sender"}), \
             patch("hermes_mesh.auth.resolve_target", return_value=("http://t", None)), \
             patch("hermes_mesh.auth.resolve_sender", side_effect=_resolve_sender), \
             patch("hermes_mesh.session_relay.threads.record", side_effect=_record) as mock_record, \
             patch("hermes_mesh.session_relay._deliver_webhook", return_value=("d-1", None)), \
             patch("hermes_mesh.session_relay._float.send"):
            result = handle_mesh_send({
                "message": "bye", "agent": "target", "action": "info",
                "reply": "end", "task_id": "f5-ok",
            })
        assert result.get("status") == "delivered"
        # The anchor is written PENDING: it still closes the in-flight window before delivery
        # (this test's whole point — resolve first, then record, then deliver), but it no longer
        # claims a delivery that has not happened. Promoted on success, withdrawn on failure.
        mock_record.assert_called_once_with("f5-ok", closed_by="sender", pending=True)
        assert order.index("resolve") < order.index("record")


class TestF8_ErrorCorrelation:
    """F8 (LOW): every immediate-failure return carries task_id (AC-8.1):
    resolve_target failure, resolve_sender failure, and post-retries webhook."""

    @pytest.mark.parametrize("site", ["resolve_target", "resolve_sender", "webhook"])
    def test_immediate_failure_returns_carry_task_id(self, site):
        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {
                "MESH_AGENT_NAME": "sender", "MESH_OUTBOX_ENABLED": "0",
            }))
            stack.enter_context(patch("hermes_mesh.session_relay._send_delivery_error"))
            if site == "resolve_target":
                stack.enter_context(
                    patch("hermes_mesh.auth.resolve_target", return_value=(None, "boom"))
                )
            elif site == "resolve_sender":
                stack.enter_context(
                    patch("hermes_mesh.auth.resolve_target", return_value=("http://t", None))
                )
                stack.enter_context(
                    patch("hermes_mesh.auth.resolve_sender", return_value=(None, "boom"))
                )
            else:
                stack.enter_context(
                    patch("hermes_mesh.auth.resolve_target", return_value=("http://t", None))
                )
                stack.enter_context(
                    patch("hermes_mesh.auth.resolve_sender", return_value=("pem", None))
                )
                stack.enter_context(
                    patch("hermes_mesh.session_relay._deliver_webhook",
                          return_value=(None, "unreachable"))
                )
                stack.enter_context(patch("hermes_mesh.session_relay._float.send"))
            reply = "end" if site != "webhook" else "no"
            result = handle_mesh_send({
                "message": "hi", "agent": "target", "action": "info",
                "reply": reply, "task_id": "corr-1",
            })
            assert "error" in result
            assert result["task_id"] == "corr-1"


class TestB3_DedupAfterEnqueue:
    """B3 (HIGH): the dedup seen-record is written AFTER a successful enqueue.
    A busy (QueueFull) message is NOT marked seen, so the sender's retry is a
    fresh attempt that can succeed once the queue drains (AC-3.1). Delivered
    messages still dedup (AC-3.2, covered by test_duplicate_non_ref_msg_id_dedups_to_200)."""

    def test_busy_not_seen_retry_delivers(self, _isolate_registry):
        """AC-3.1: inbox full -> first attempt 503, id NOT in seen; retry after
        drain -> delivered (202), not a 200 duplicate."""
        adapter = TestAdapterHandleMesh._make_adapter()
        adapter._mesh_inbox = asyncio.Queue(maxsize=1)
        adapter._mesh_inbox.put_nowait(object())
        text = TestAdapterHandleMesh._envelope(reply="no", msg_id="busy-1", body="hello")
        with patch("hermes_mesh.adapter._send_delivery_error") as mock_dsn:
            req = TestAdapterHandleMesh._make_request(
                {"from": "ada", "text": text},
                {"X-Mesh-Timestamp": str(time.time())},
            )
            resp = TestAdapterHandleMesh._run(adapter._handle_mesh(req))
        assert resp.status == 503
        assert "busy-1" not in adapter._seen_message_ids
        mock_dsn.assert_called_once()

        # Drain the inbox; the retry is a fresh attempt -> delivered.
        adapter._mesh_inbox.get_nowait()
        req = TestAdapterHandleMesh._make_request(
            {"from": "ada", "text": text},
            {"X-Mesh-Timestamp": str(time.time())},
        )
        resp = TestAdapterHandleMesh._run(adapter._handle_mesh(req))
        assert resp.status == 202
        assert "busy-1" in adapter._seen_message_ids
        assert not adapter._mesh_inbox.empty()


class TestB4_RecordBeforeDelivery:
    """B4 (MED): the sender records the terminal anchor after auth resolve
    succeeds, BEFORE the delivery attempt (AC-4.2). Resolve-fail paths leave no
    anchor (AC-4.1 — held from wave-1 F5, covered by test_resolve_fail_no_anchor_and_dsn)."""

    def test_during_delivery_is_closed_true(self, _isolate_registry, tmp_path):
        """AC-4.2: while _deliver_webhook is running, is_closed(task_id) is True."""
        sender_private, _ = mesh_auth.load_or_generate_keypair(
            "sender", extra={"private_key_path": str(tmp_path / "sender.pem")}
        )
        seen = {}

        def _deliver(url, body, signing_material, **kwargs):
            seen["closed"] = threads.is_closed("b4-task")
            return ("d-1", None)

        with patch.dict(os.environ, {"MESH_AGENT_NAME": "sender"}), \
             patch("hermes_mesh.auth.resolve_target", return_value=("http://t", None)), \
             patch("hermes_mesh.auth.resolve_sender", return_value=(sender_private, None)), \
             patch("hermes_mesh.session_relay._deliver_webhook", side_effect=_deliver), \
             patch("hermes_mesh.session_relay._float.send"):
            result = handle_mesh_send({
                "message": "bye", "agent": "target", "action": "info",
                "reply": "end", "task_id": "b4-task",
            })
        assert result.get("status") == "delivered"
        assert seen.get("closed") is True
        assert threads.is_closed("b4-task") is True


class TestB5_OutboxRecheck:
    """B5 (MED): outbox _attempt_item re-checks _threads.is_closed(ref) before
    POST; closed -> drop + log (AC-5.1); open thread -> retries unchanged
    (AC-5.2). DSN items are exempt — their ref is correlation, not reply intent."""

    def test_queued_reply_to_closed_thread_dropped(self, _isolate_registry):
        """AC-5.1: queued reply to a thread closed while queued -> attempt
        skipped, no recipient POST."""
        threads.record("term-1", closed_by="ada")
        item = {
            "id": "out-1",
            "from": "sender",
            "to": "target",
            "padded_message": "[mesh][from:sender][to:target][id:m1] hi",
            "body": '{"from":"sender","text":"hi"}',
            "ref": "term-1",
            "is_dsn": False,
        }
        with patch("hermes_mesh.outbox._resolve_material_and_url") as mock_resolve, \
             patch("hermes_mesh.session_relay._deliver_webhook") as mock_deliver:
            ok = outbox._attempt_item(item)
        assert ok is True
        mock_resolve.assert_not_called()
        mock_deliver.assert_not_called()

    def test_open_thread_retries_unchanged(self, _isolate_registry):
        """AC-5.2: open thread -> POST still happens (regression)."""
        item = {
            "id": "out-2",
            "from": "sender",
            "to": "target",
            "padded_message": "[mesh][from:sender][to:target][id:m2] hi",
            "body": '{"from":"sender","text":"hi"}',
            "ref": "open-ref",
            "is_dsn": False,
        }
        with patch("hermes_mesh.outbox._resolve_material_and_url",
                   return_value=("pem", "http://127.0.0.1:8645/mesh/receive", "")), \
             patch("hermes_mesh.session_relay._deliver_webhook",
                   return_value=("d-1", None)) as mock_deliver:
            ok = outbox._attempt_item(item)
        assert ok is True
        mock_deliver.assert_called_once()

    def test_dsn_item_ref_closed_not_dropped(self, _isolate_registry):
        """A queued DSN whose correlation ref is closed is still delivered
        (delivery-failure notifications must survive thread closure)."""
        threads.record("term-1", closed_by="ada")
        item = {
            "id": "out-3",
            "from": "sender",
            "to": "target",
            "padded_message": "[mesh][from:sender][to:target][id:m3] [mesh-dsn]...",
            "body": '{"from":"sender","text":"dsn"}',
            "ref": "term-1",
            "is_dsn": True,
        }
        with patch("hermes_mesh.outbox._resolve_material_and_url",
                   return_value=("pem", "http://127.0.0.1:8645/mesh/receive", "")), \
             patch("hermes_mesh.session_relay._deliver_webhook",
                   return_value=("d-1", None)) as mock_deliver:
            ok = outbox._attempt_item(item)
        assert ok is True
        mock_deliver.assert_called_once()

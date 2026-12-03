"""Tests for direct Agent Monitor hook-event delivery."""

from __future__ import annotations

import base64
import json
import os
from unittest.mock import patch

import aiohttp
import pytest

from agent_scan import guard
from agent_scan.hook_events import _HOOK_REQUEST_TIMEOUT_SECONDS, classify_failure_detail, send_hook_event
from agent_scan.hook_version import HOOK_VERSION
from agent_scan.version import version_info
from tests.unit._hook_surface_cases import HOOK_SURFACE_CASES


class _FakeResponse:
    def __init__(self, status: int) -> None:
        self.status = status

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _FakeSession:
    """Stand-in for the aiohttp session the shared backend factory builds."""

    def __init__(self, status: int = 200, error: BaseException | None = None) -> None:
        self.status = status
        self.error = error
        self.posts: list[dict] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def post(self, url, **kwargs):
        self.posts.append({"url": url, **kwargs})
        if self.error is not None:
            raise self.error
        return _FakeResponse(self.status)


def _patch_session(session: _FakeSession):
    """Patch the shared factory, so a test failure here means the TLS posture was bypassed."""
    return patch("agent_scan.hook_events.backend_client_session", return_value=session)


@pytest.mark.parametrize("client", ["claude-code", "cursor", "codex"])
@pytest.mark.parametrize("serial", ["", "C02XYZ123", "control-\x01\b\f\x1f"])
def test_sends_existing_hook_wire_contract(client, serial, monkeypatch):
    monkeypatch.setenv("MACHINE_SERIAL", "ambient-serial")
    session = _FakeSession()
    payload = '{"hook_event_name":"hooksConfiguredServerDiscovery"}'

    with (
        patch("agent_scan.hook_events.get_hostname", return_value="host-1"),
        patch("agent_scan.hook_events.get_username", return_value="user-1"),
        _patch_session(session),
    ):
        result = send_hook_event(
            "https://api.snyk.io/", client, "push-key", payload, "machine-1", machine_serial=serial
        )

    assert result == (True, "")
    assert len(session.posts) == 1
    post = session.posts[0]
    assert post["url"] == f"https://api.snyk.io/hidden/agent-monitor/hooks/{client}?version={HOOK_VERSION}"
    assert post["timeout"] == aiohttp.ClientTimeout(total=_HOOK_REQUEST_TIMEOUT_SECONDS)
    assert base64.b64decode(post["data"].decode().removeprefix("base64:")).decode() == payload
    headers = post["headers"]
    assert headers["Content-Type"] == "text/plain"
    assert headers["X-Client-Id"] == "push-key"
    assert headers["User-Agent"] == f"snyk/agent-scan Agent Scan v{version_info}"
    assert json.loads(headers["X-User"]) == {
        "hostname": "host-1",
        "machine_serial": serial or None,
        "username": "user-1",
        "identifier": "machine-1",
        "cli_version": version_info,
    }


@pytest.mark.parametrize("client", ["claude-code", "cursor", "codex", "github-copilot"])
def test_machine_auth_posts_to_the_tenant_route_with_a_bearer_token(client):
    from agent_scan.machine_auth import MachineAuth

    session = _FakeSession()
    payload = '{"hook_event_name":"hooksConfiguredServerDiscovery"}'
    auth = MachineAuth(base_url="https://api.eu.snyk.io/", tenant_id="tenant-1", access_token="machine-token")

    with _patch_session(session):
        result = send_hook_event(
            "https://ignored.example", client, "push-key", payload, "machine-1", machine_serial="", machine_auth=auth
        )

    assert result == (True, "")
    post = session.posts[0]
    assert post["url"] == (
        f"https://api.eu.snyk.io/hidden/tenants/tenant-1/agent-monitor/hooks/{client}?version=2025-11-11"
    )
    headers = post["headers"]
    assert headers["Authorization"] == "Bearer machine-token"
    assert "X-Client-Id" not in headers
    # Everything else is the push-key wire contract.
    assert headers["Content-Type"] == "text/plain"
    assert json.loads(headers["X-User"])["identifier"] == "machine-1"
    assert base64.b64decode(post["data"].decode().removeprefix("base64:")).decode() == payload


@pytest.mark.parametrize(("client", "runtime_env", "expected_surface"), HOOK_SURFACE_CASES)
def test_discovery_distinguishes_installation_from_runtime(client, runtime_env, expected_surface):
    session = _FakeSession()
    with (
        patch.dict(os.environ, runtime_env, clear=True),
        patch.object(guard, "_discover_servers_payload", return_value=[]),
        _patch_session(session),
    ):
        assert guard._send_servers_discovered_event(
            "push-key", "https://api.snyk.io", client, "machine", machine_serial="serial-1"
        )
        guard._report_test_event_unconfirmed(
            "push-key",
            "https://api.snyk.io",
            client,
            "machine",
            guard._TestEventResult("unconfirmed", 1, 0.1, "timeout", ""),
            machine_serial="serial-1",
        )
        assert guard._send_servers_discovered_event(
            "push-key",
            "https://api.snyk.io",
            client,
            "machine",
            event_name="sessionStartServerDiscovery",
            machine_serial="serial-1",
        )
    payloads = [json.loads(base64.b64decode(post["data"].removeprefix(b"base64:"))) for post in session.posts]
    assert [payload["hook_event_name"] for payload in payloads] == [
        "hooksConfiguredServerDiscovery",
        "hooksConfiguredTestEventUnconfirmed",
        "sessionStartServerDiscovery",
    ]
    assert [json.loads(post["headers"]["X-User"])["machine_serial"] for post in session.posts] == ["serial-1"] * 3
    installer_posts = session.posts[:-1]
    runtime_headers = session.posts[-1]["headers"]
    if expected_surface is None:
        assert "X-Agent-Surface" not in runtime_headers
    else:
        assert runtime_headers["X-Agent-Surface"] == expected_surface
    assert all("X-Agent-Surface" not in post["headers"] for post in installer_posts)


@pytest.mark.parametrize("client", ["claude-code", "codex", "cursor"])
def test_other_clients_never_send_copilot_surface(client):
    """The env describes the environment, not the caller, and it is inherited.

    Run another agent from a shell a Copilot session spawned and its hooks see AI_AGENT
    and COPILOT_CLI too — but the hook that fired belongs to whichever config invoked us,
    so only the Copilot client may report a Copilot surface.
    """
    session = _FakeSession()
    copilot_env = {"AI_AGENT": "github_copilot_vscode_agent", "COPILOT_CLI": "1"}

    with (
        patch.dict(os.environ, copilot_env, clear=True),
        patch.object(guard, "_discover_servers_payload", return_value=[]),
        patch("agent_scan.hook_events.get_hostname", return_value="host-1"),
        patch("agent_scan.hook_events.get_username", return_value="user-1"),
        _patch_session(session),
    ):
        assert guard._send_servers_discovered_event(
            "push-key",
            "https://api.snyk.io",
            client,
            "machine-1",
            event_name="sessionStartServerDiscovery",
            machine_serial="",
        )

    assert "X-Agent-Surface" not in session.posts[0]["headers"]


@pytest.mark.parametrize(
    "base_url, expected_base_url",
    [
        ("localhost", "http://localhost"),
        ("localhost:8000/", "http://localhost:8000"),
        ("127.0.0.1:8000", "http://127.0.0.1:8000"),
        ("localhost:8000/proxy/https://upstream", "http://localhost:8000/proxy/https://upstream"),
    ],
)
def test_send_hook_event_defaults_scheme_less_base_url_to_http(base_url, expected_base_url):
    session = _FakeSession()

    with _patch_session(session):
        result = send_hook_event(base_url, "claude-code", "push-key", "{}", "machine-1", machine_serial="")

    assert result == (True, "")
    assert session.posts[0]["url"] == (
        f"{expected_base_url}/hidden/agent-monitor/hooks/claude-code?version={HOOK_VERSION}"
    )


def test_uses_the_shared_backend_session_factory():
    """Hook events must ride the same connector as the analysis path (certifi + extra CAs)."""
    session = _FakeSession()

    with _patch_session(session) as factory:
        send_hook_event("https://api.snyk.io", "claude-code", "push-key", "{}", "machine-1", machine_serial="")

    factory.assert_called_once()


def test_rejects_missing_machine_identifier_without_request():
    session = _FakeSession()

    with _patch_session(session) as factory:
        result = send_hook_event("https://api.snyk.io", "claude-code", "push-key", "{}", "  ", machine_serial="")

    assert result == (False, "machine ID is required")
    factory.assert_not_called()


def test_rejects_unknown_client_without_request():
    session = _FakeSession()

    with _patch_session(session) as factory:
        result = send_hook_event("https://api.snyk.io", "unknown", "push-key", "{}", "machine-1", machine_serial="")

    assert result == (False, "unknown client: unknown")
    factory.assert_not_called()


@pytest.mark.parametrize("status, expected", [(403, "HTTP 403"), (404, "HTTP 404"), (500, "HTTP 500")])
def test_reports_http_failures(status, expected):
    session = _FakeSession(status=status)

    with _patch_session(session):
        result = send_hook_event("https://api.snyk.io", "claude-code", "push-key", "{}", "machine-1", machine_serial="")

    assert result == (False, expected)


@pytest.mark.parametrize(
    "error, expected",
    [
        (aiohttp.ClientConnectionError("offline"), "offline"),
        (TimeoutError("timed out"), "timed out"),
    ],
)
def test_reports_transport_failures(error, expected):
    session = _FakeSession(error=error)

    with _patch_session(session):
        ok, detail = send_hook_event(
            "https://api.snyk.io", "claude-code", "push-key", "{}", "machine-1", machine_serial=""
        )

    assert ok is False
    assert expected in detail


def test_transport_failures_are_retried_when_requested():
    session = _FakeSession(error=aiohttp.ClientConnectionError("offline"))

    with _patch_session(session), patch("agent_scan.hook_events.asyncio.sleep") as sleep:
        ok, _ = send_hook_event(
            "https://api.snyk.io", "claude-code", "push-key", "{}", "machine-1", max_retries=3, machine_serial=""
        )

    assert ok is False
    assert len(session.posts) == 3
    assert sleep.await_count == 2


def test_single_attempt_by_default():
    """SessionStart discovery runs inside a hook budget, so retries are opt-in."""
    session = _FakeSession(error=aiohttp.ClientConnectionError("offline"))

    with _patch_session(session):
        send_hook_event("https://api.snyk.io", "claude-code", "push-key", "{}", "machine-1", machine_serial="")

    assert len(session.posts) == 1


def test_http_errors_are_not_retried():
    session = _FakeSession(status=403)

    with _patch_session(session):
        send_hook_event(
            "https://api.snyk.io", "claude-code", "push-key", "{}", "machine-1", max_retries=3, machine_serial=""
        )

    assert len(session.posts) == 1


def test_http_5xx_is_retried_within_policy():
    from agent_scan.hook_events import RetryPolicy

    session = _FakeSession(status=503)

    with _patch_session(session), patch("agent_scan.hook_events.asyncio.sleep") as sleep:
        ok, detail = send_hook_event(
            "https://api.snyk.io",
            "claude-code",
            "push-key",
            "{}",
            "machine-1",
            retry_policy=RetryPolicy(1.0, 2.0, 10.0),
            machine_serial="",
        )

    assert ok is False
    assert detail == "HTTP 503"
    assert len(session.posts) > 1
    assert [c.args[0] for c in sleep.call_args_list][:2] == [1.0, 2.0]


def test_policy_lets_a_slow_request_use_the_remaining_budget():
    from agent_scan.hook_events import RetryPolicy

    session = _FakeSession()

    with _patch_session(session):
        send_hook_event(
            "https://api.snyk.io",
            "claude-code",
            "k",
            "{}",
            "m",
            retry_policy=RetryPolicy(1.0, 2.0, 60.0),
            machine_serial="",
        )

    total = session.posts[0]["timeout"].total
    assert _HOOK_REQUEST_TIMEOUT_SECONDS < total <= 60.0


@pytest.mark.parametrize(
    "detail, expected",
    [
        (
            "The underlying connection was closed: Could not establish trust relationship for the SSL/TLS secure channel.",
            ("rejected", False),
        ),
        ("Could not create SSL/TLS secure channel", ("rejected", False)),
        (
            "The underlying connection was closed: An unexpected error occurred on a receive.",
            ("connection_reset", True),
        ),
    ],
)
def test_classify_failure_detail_does_not_retry_certificate_failures(detail, expected):
    assert tuple(classify_failure_detail(detail)) == expected

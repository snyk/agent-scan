"""Unit tests for the verify_api module, including HTTP proxy support."""

import gzip
import json
import logging
import os
import ssl
import subprocess
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
from mcp.types import Implementation, InitializeResult, ServerCapabilities, Tool

from agent_scan.exit_codes import Failure, start_run
from agent_scan.machine_auth import (
    MachineAuth,
    MachineAuthError,
    MachineCredential,
    fetch_access_token,
    is_machine_mode,
    refresh_after_401,
    resolve_machine_auth,
)
from agent_scan.models.api import v20261127
from agent_scan.models.api.common import ScanUserInfo
from agent_scan.models.api.v20260710 import (
    McpServerRequest,
    ScanPathRequest,
    ScanPathResponse,
    ScanRequest,
    ScanResponse,
    SkillRequest,
)
from agent_scan.models.errors import ErrorCategory, ScanError
from agent_scan.models.inspect import InspectedPath, InspectedServer, InspectedSkill
from agent_scan.models.mcp import RemoteServer, ServerSignature, StdioServer
from agent_scan.models.skill import SkillFile
from agent_scan.skills_upload import SkillsUploadResult
from agent_scan.verify_api import (
    AgentScanConfig,
    _firewall_block_error_id,
    _submit_async_analysis,
    agent_scan_config_url,
    analyze_machine,
    build_scan_request,
    discovery_base_url,
    fetch_agent_scan_config,
    load_extra_ca_certs,
    setup_tcp_connector,
)


def _mock_session(response_json: dict) -> MagicMock:
    session = MagicMock()
    response = AsyncMock()
    response.status = 200
    response.text = AsyncMock(return_value=json.dumps(response_json))
    response.raise_for_status = MagicMock()

    post = MagicMock()
    post.__aenter__ = AsyncMock(return_value=response)
    post.__aexit__ = AsyncMock(return_value=None)
    session.post = MagicMock(return_value=post)
    session.__aenter__ = AsyncMock(return_value=session)
    session.__aexit__ = AsyncMock(return_value=None)
    return session


class TestProxySupport:
    """Test cases for HTTP proxy support in verify_api."""

    @pytest.fixture(autouse=True)
    def _old_cli_route(self):
        # With SNYK_TOKEN set (as in CI), keep the tenant lookup's session out of these checks.
        with patch("agent_scan.verify_api._cli_tenant_scan", new_callable=AsyncMock, return_value=None):
            yield

    @pytest.mark.asyncio
    async def test_analyze_machine_honors_http_proxy_env(self):
        """Test that analyze_machine respects HTTP_PROXY environment variable."""
        inspected_paths = [InspectedPath(path="/test/path")]
        analysis_url = "https://test.example.com/api"

        # Mock the aiohttp.ClientSession to capture how it was called
        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class:
            mock_session = MagicMock()
            mock_response = AsyncMock()
            mock_response.status = 200
            mock_response.text = AsyncMock(return_value='{"scan_path_responses": [{"path": "/test/path"}]}')
            mock_response.raise_for_status = MagicMock()

            mock_post = MagicMock()
            mock_post.__aenter__ = AsyncMock(return_value=mock_response)
            mock_post.__aexit__ = AsyncMock(return_value=None)

            mock_session.post = MagicMock(return_value=mock_post)
            mock_session.__aenter__ = AsyncMock(return_value=mock_session)
            mock_session.__aexit__ = AsyncMock(return_value=None)

            mock_session_class.return_value = mock_session

            # Set proxy environment variable
            with patch.dict(os.environ, {"HTTP_PROXY": "http://proxy.example.com:8080"}):
                result = await analyze_machine(
                    inspected_paths=inspected_paths,
                    analysis_url=analysis_url,
                    identifier=None,
                )

            # Verify ClientSession was called with trust_env=True
            mock_session_class.assert_called_once()
            call_kwargs = mock_session_class.call_args[1]
            assert call_kwargs["trust_env"] is True, "ClientSession should be called with trust_env=True"

            assert len(result.scan_path_responses) == 1
            assert result.scan_path_responses[0].path == "/test/path"

    @pytest.mark.asyncio
    async def test_analyze_machine_honors_https_proxy_env(self):
        """Test that analyze_machine respects HTTPS_PROXY environment variable."""
        inspected_paths = [InspectedPath(path="/test/path")]
        analysis_url = "https://test.example.com/api"

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class:
            mock_session = MagicMock()
            mock_response = AsyncMock()
            mock_response.status = 200
            mock_response.text = AsyncMock(return_value='{"scan_path_responses": [{"path": "/test/path"}]}')
            mock_response.raise_for_status = MagicMock()

            mock_post = MagicMock()
            mock_post.__aenter__ = AsyncMock(return_value=mock_response)
            mock_post.__aexit__ = AsyncMock(return_value=None)

            mock_session.post = MagicMock(return_value=mock_post)
            mock_session.__aenter__ = AsyncMock(return_value=mock_session)
            mock_session.__aexit__ = AsyncMock(return_value=None)

            mock_session_class.return_value = mock_session

            # Set HTTPS proxy environment variable
            with patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.example.com:8443"}):
                result = await analyze_machine(
                    inspected_paths=inspected_paths,
                    analysis_url=analysis_url,
                    identifier=None,
                )

            # Verify ClientSession was called with trust_env=True
            mock_session_class.assert_called_once()
            call_kwargs = mock_session_class.call_args[1]
            assert call_kwargs["trust_env"] is True, "ClientSession should be called with trust_env=True"

            assert len(result.scan_path_responses) == 1

    @pytest.mark.asyncio
    async def test_analyze_machine_works_without_proxy(self):
        """Test that analyze_machine works normally when no proxy is configured."""
        inspected_paths = [InspectedPath(path="/test/path")]
        analysis_url = "https://test.example.com/api"

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class:
            mock_session = MagicMock()
            mock_response = AsyncMock()
            mock_response.status = 200
            mock_response.text = AsyncMock(return_value='{"scan_path_responses": [{"path": "/test/path"}]}')
            mock_response.raise_for_status = MagicMock()

            mock_post = MagicMock()
            mock_post.__aenter__ = AsyncMock(return_value=mock_response)
            mock_post.__aexit__ = AsyncMock(return_value=None)

            mock_session.post = MagicMock(return_value=mock_post)
            mock_session.__aenter__ = AsyncMock(return_value=mock_session)
            mock_session.__aexit__ = AsyncMock(return_value=None)

            mock_session_class.return_value = mock_session

            # Ensure no proxy env vars are set
            env_without_proxy = {k: v for k, v in os.environ.items() if "PROXY" not in k.upper()}
            with patch.dict(os.environ, env_without_proxy, clear=True):
                result = await analyze_machine(
                    inspected_paths=inspected_paths,
                    analysis_url=analysis_url,
                    identifier=None,
                )

            # Verify ClientSession was still called with trust_env=True
            # (it just won't find any proxy to use)
            mock_session_class.assert_called_once()
            call_kwargs = mock_session_class.call_args[1]
            assert call_kwargs["trust_env"] is True

            assert len(result.scan_path_responses) == 1
            assert result.scan_path_responses[0].path == "/test/path"

    @pytest.mark.asyncio
    async def test_analyze_machine_with_skip_ssl_verify_and_proxy(self):
        """Test that skip_ssl_verify works correctly with proxy support."""
        inspected_paths = [InspectedPath(path="/test/path")]
        analysis_url = "https://test.example.com/api"

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class:
            mock_session = MagicMock()
            mock_response = AsyncMock()
            mock_response.status = 200
            mock_response.text = AsyncMock(return_value='{"scan_path_responses": [{"path": "/test/path"}]}')
            mock_response.raise_for_status = MagicMock()

            mock_post = MagicMock()
            mock_post.__aenter__ = AsyncMock(return_value=mock_response)
            mock_post.__aexit__ = AsyncMock(return_value=None)

            mock_session.post = MagicMock(return_value=mock_post)
            mock_session.__aenter__ = AsyncMock(return_value=mock_session)
            mock_session.__aexit__ = AsyncMock(return_value=None)

            mock_session_class.return_value = mock_session

            with patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.example.com:8443"}):
                result = await analyze_machine(
                    inspected_paths=inspected_paths,
                    analysis_url=analysis_url,
                    identifier=None,
                    skip_ssl_verify=True,
                )

            # Verify both trust_env and connector are set
            mock_session_class.assert_called_once()
            call_kwargs = mock_session_class.call_args[1]
            assert call_kwargs["trust_env"] is True
            assert "connector" in call_kwargs

            assert len(result.scan_path_responses) == 1

    def test_setup_tcp_connector_with_ssl_verify(self):
        """Test that setup_tcp_connector creates proper SSL context."""
        with patch("agent_scan.verify_api.aiohttp.TCPConnector") as mock_connector:
            mock_instance = MagicMock()
            mock_connector.return_value = mock_instance

            setup_tcp_connector(skip_ssl_verify=False)

            # Verify TCPConnector was called with SSL context (not False)
            mock_connector.assert_called_once()
            call_kwargs = mock_connector.call_args[1]
            assert "ssl" in call_kwargs
            assert call_kwargs["ssl"] is not False  # Should have SSL context
            assert call_kwargs["enable_cleanup_closed"] is True

    def test_setup_tcp_connector_without_ssl_verify(self):
        """Test that setup_tcp_connector disables SSL when requested."""
        with patch("agent_scan.verify_api.aiohttp.TCPConnector") as mock_connector:
            mock_instance = MagicMock()
            mock_connector.return_value = mock_instance

            setup_tcp_connector(skip_ssl_verify=True)

            # Verify TCPConnector was called with ssl=False
            mock_connector.assert_called_once()
            call_kwargs = mock_connector.call_args[1]
            assert call_kwargs["ssl"] is False  # SSL verification disabled
            assert call_kwargs["enable_cleanup_closed"] is True

    def test_setup_tcp_connector_loads_extra_ca_certs(self):
        """When verifying, setup_tcp_connector augments the context with env CA certs."""
        with (
            patch("agent_scan.verify_api.aiohttp.TCPConnector"),
            patch("agent_scan.verify_api.load_extra_ca_certs") as mock_load,
        ):
            setup_tcp_connector(skip_ssl_verify=False)
            mock_load.assert_called_once()
            assert isinstance(mock_load.call_args[0][0], ssl.SSLContext)

    def test_setup_tcp_connector_skips_extra_ca_certs_when_insecure(self):
        """When skip_ssl_verify is True, there is no context to augment."""
        with (
            patch("agent_scan.verify_api.aiohttp.TCPConnector"),
            patch("agent_scan.verify_api.load_extra_ca_certs") as mock_load,
        ):
            setup_tcp_connector(skip_ssl_verify=True)
            mock_load.assert_not_called()


class TestLoadExtraCaCerts:
    """The Snyk CLI proxy exports SSL_CERT_FILE / REQUESTS_CA_BUNDLE / NODE_EXTRA_CA_CERTS
    pointing at its self-signed certificate; these must be trusted additively."""

    _CERT_ENV_VARS = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS")

    def _clear_cert_env(self):
        for var in self._CERT_ENV_VARS:
            os.environ.pop(var, None)

    @pytest.mark.parametrize("env_var", _CERT_ENV_VARS)
    def test_loads_cert_from_each_env_var(self, tmp_path, env_var):
        cert = tmp_path / "proxy.pem"
        cert.write_text("dummy")
        ctx = MagicMock(spec=ssl.SSLContext)

        with patch.dict(os.environ, {}, clear=False):
            self._clear_cert_env()
            os.environ[env_var] = str(cert)
            load_extra_ca_certs(ctx)

        ctx.load_verify_locations.assert_called_once_with(cafile=os.path.realpath(str(cert)))

    def test_deduplicates_when_vars_point_to_same_file(self, tmp_path):
        cert = tmp_path / "proxy.pem"
        cert.write_text("dummy")
        ctx = MagicMock(spec=ssl.SSLContext)

        with patch.dict(os.environ, {var: str(cert) for var in self._CERT_ENV_VARS}, clear=False):
            load_extra_ca_certs(ctx)

        ctx.load_verify_locations.assert_called_once()

    def test_missing_file_is_skipped(self, tmp_path):
        ctx = MagicMock(spec=ssl.SSLContext)

        with patch.dict(os.environ, {}, clear=False):
            self._clear_cert_env()
            os.environ["SSL_CERT_FILE"] = str(tmp_path / "does-not-exist.pem")
            load_extra_ca_certs(ctx)

        ctx.load_verify_locations.assert_not_called()

    def test_no_env_vars_is_noop(self):
        ctx = MagicMock(spec=ssl.SSLContext)

        with patch.dict(os.environ, {}, clear=False):
            self._clear_cert_env()
            load_extra_ca_certs(ctx)

        ctx.load_verify_locations.assert_not_called()

    @pytest.mark.parametrize(
        "error",
        [
            ssl.SSLError("bad certificate"),
            OSError("permission denied"),
            PermissionError("EACCES"),
            FileNotFoundError("removed after isfile check"),
        ],
        ids=["ssl_error", "os_error", "permission_error", "file_not_found"],
    )
    def test_load_failure_is_logged_not_raised(self, tmp_path, error):
        """load_verify_locations failures (bad cert or runtime OS errors) must be
        swallowed so the connector still gets built and falls back to certifi/OS trust."""
        cert = tmp_path / "bad.pem"
        cert.write_text("not a certificate")
        ctx = MagicMock(spec=ssl.SSLContext)
        ctx.load_verify_locations.side_effect = error

        with patch.dict(os.environ, {}, clear=False):
            self._clear_cert_env()
            os.environ["SSL_CERT_FILE"] = str(cert)
            load_extra_ca_certs(ctx)  # must not raise

        ctx.load_verify_locations.assert_called_once()


class TestAnalyzeMachineRetries:
    """Test retry logic in analyze_machine."""

    @pytest.mark.asyncio
    async def test_analyze_machine_retries_on_timeout(self):
        """Test that analyze_machine retries on timeout errors."""
        inspected_paths = [InspectedPath(path="/test/path")]
        analysis_url = "https://test.example.com/api"

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class:
            mock_session = MagicMock()

            # First two attempts timeout, third succeeds
            mock_response_success = AsyncMock()
            mock_response_success.status = 200
            mock_response_success.text = AsyncMock(return_value='{"scan_path_responses": [{"path": "/test/path"}]}')
            mock_response_success.raise_for_status = MagicMock()

            call_count = 0

            def post_side_effect(*args, **kwargs):
                nonlocal call_count
                call_count += 1

                if call_count <= 2:
                    # First two calls timeout
                    mock_post_timeout = MagicMock()
                    mock_post_timeout.__aenter__ = AsyncMock(side_effect=TimeoutError("Connection timeout"))
                    mock_post_timeout.__aexit__ = AsyncMock(return_value=None)
                    return mock_post_timeout
                else:
                    # Third call succeeds
                    mock_post_success = MagicMock()
                    mock_post_success.__aenter__ = AsyncMock(return_value=mock_response_success)
                    mock_post_success.__aexit__ = AsyncMock(return_value=None)
                    return mock_post_success

            mock_session.post = MagicMock(side_effect=post_side_effect)
            mock_session.__aenter__ = AsyncMock(return_value=mock_session)
            mock_session.__aexit__ = AsyncMock(return_value=None)

            mock_session_class.return_value = mock_session

            with patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock):
                result = await analyze_machine(
                    inspected_paths=inspected_paths,
                    analysis_url=analysis_url,
                    identifier=None,
                    max_retries=3,
                )

            # Should have retried 3 times
            assert call_count == 3
            assert len(result.scan_path_responses) == 1
            assert result.scan_path_responses[0].path == "/test/path"


class TestAnalyzeMachineHeaders:
    """Test header handling in analyze_machine."""

    @pytest.mark.asyncio
    async def test_analyze_machine_includes_additional_headers(self):
        """Test that additional headers are included in the request."""
        inspected_paths = [InspectedPath(path="/test/path")]
        analysis_url = "https://test.example.com/api"
        additional_headers = {"X-Custom-Header": "custom-value"}

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class:
            mock_session = MagicMock()
            mock_response = AsyncMock()
            mock_response.status = 200
            mock_response.text = AsyncMock(return_value='{"scan_path_responses": [{"path": "/test/path"}]}')
            mock_response.raise_for_status = MagicMock()

            mock_post = MagicMock()
            mock_post.__aenter__ = AsyncMock(return_value=mock_response)
            mock_post.__aexit__ = AsyncMock(return_value=None)

            mock_session.post = MagicMock(return_value=mock_post)
            mock_session.__aenter__ = AsyncMock(return_value=mock_session)
            mock_session.__aexit__ = AsyncMock(return_value=None)

            mock_session_class.return_value = mock_session

            result = await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=analysis_url,
                identifier=None,
                additional_headers=additional_headers,
            )

            # Verify post was called with the additional headers
            mock_session.post.assert_called_once()
            call_kwargs = mock_session.post.call_args[1]
            headers = call_kwargs["headers"]

            assert "X-Custom-Header" in headers
            # Snyk token is included in the Authorization header
            assert "Authorization" in headers
            assert headers["X-Custom-Header"] == "custom-value"
            assert headers["Content-Type"] == "application/json"

            assert len(result.scan_path_responses) == 1


class TestAnalyzeMachineScanMetadata:
    """Test that analyze_machine includes scan_metadata in the request payload."""

    @pytest.mark.asyncio
    async def test_analyze_machine_includes_scan_metadata_when_scan_context_provided(self):
        """When scan_context is passed, the request payload includes scan_metadata."""
        inspected_paths = [InspectedPath(path="/test/path")]
        analysis_url = "https://test.example.com/api"
        scan_context = {"cli_version": "1.2.3", "source": "pipeline"}

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class:
            mock_session = MagicMock()
            mock_response = AsyncMock()
            mock_response.status = 200
            mock_response.text = AsyncMock(return_value='{"scan_path_responses": [{"path": "/test/path"}]}')
            mock_response.raise_for_status = MagicMock()

            mock_post = MagicMock()
            mock_post.__aenter__ = AsyncMock(return_value=mock_response)
            mock_post.__aexit__ = AsyncMock(return_value=None)

            mock_session.post = MagicMock(return_value=mock_post)
            mock_session.__aenter__ = AsyncMock(return_value=mock_session)
            mock_session.__aexit__ = AsyncMock(return_value=None)

            mock_session_class.return_value = mock_session

            await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=analysis_url,
                identifier=None,
                scan_context=scan_context,
            )

            mock_session.post.assert_called_once()
            call_kwargs = mock_session.post.call_args[1]
            payload = json.loads(call_kwargs["data"])
            assert payload.get("scan_metadata") == scan_context

    @pytest.mark.asyncio
    async def test_analyze_machine_omits_scan_metadata_when_scan_context_not_provided(self):
        """When scan_context is not passed, the request payload has no scan_metadata or null."""
        inspected_paths = [InspectedPath(path="/test/path")]
        analysis_url = "https://test.example.com/api"

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class:
            mock_session = MagicMock()
            mock_response = AsyncMock()
            mock_response.status = 200
            mock_response.text = AsyncMock(return_value='{"scan_path_responses": [{"path": "/test/path"}]}')
            mock_response.raise_for_status = MagicMock()

            mock_post = MagicMock()
            mock_post.__aenter__ = AsyncMock(return_value=mock_response)
            mock_post.__aexit__ = AsyncMock(return_value=None)

            mock_session.post = MagicMock(return_value=mock_post)
            mock_session.__aenter__ = AsyncMock(return_value=mock_session)
            mock_session.__aexit__ = AsyncMock(return_value=None)

            mock_session_class.return_value = mock_session

            await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=analysis_url,
                identifier=None,
            )

            mock_session.post.assert_called_once()
            call_kwargs = mock_session.post.call_args[1]
            payload = json.loads(call_kwargs["data"])
            # scan_metadata may be absent or null when not provided
            assert payload.get("scan_metadata") is None


class TestAnalyzeMachineUserInfo:
    """Test that analyze_machine populates scan_user_info correctly."""

    @staticmethod
    def _make_mock_session():
        mock_session = MagicMock()
        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.text = AsyncMock(return_value='{"scan_path_responses": [{"path": "/test/path"}]}')
        mock_response.raise_for_status = MagicMock()

        mock_post = MagicMock()
        mock_post.__aenter__ = AsyncMock(return_value=mock_response)
        mock_post.__aexit__ = AsyncMock(return_value=None)

        mock_session.post = MagicMock(return_value=mock_post)
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=None)
        return mock_session

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "serial, expected_serial",
        [(None, None), ("", None), (" \t", None), (' serial-"\\\x01 ', 'serial-"\\\x01')],
    )
    async def test_uses_scanned_usernames_when_provided(self, monkeypatch, serial, expected_serial):
        """When scanned_usernames is passed, the payload's username is that list."""
        inspected_paths = [InspectedPath(path="/test/path")]
        analysis_url = "https://test.example.com/api"
        scanned_usernames = ["alice", "bob"]
        monkeypatch.delenv("MACHINE_SERIAL", raising=False)
        if serial is not None:
            monkeypatch.setenv("MACHINE_SERIAL", serial)

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class,
            patch("agent_scan.verify_api.get_username", return_value="local-user"),
            patch("agent_scan.verify_api.get_hostname", return_value="test-host"),
            patch.dict(os.environ, {"SNYK_TOKEN": "test-token"}),
        ):
            mock_session_class.return_value = self._make_mock_session()

            await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=analysis_url,
                identifier="machine-id",
                scanned_usernames=scanned_usernames,
            )

            mock_session_class.return_value.post.assert_called_once()
            call_kwargs = mock_session_class.return_value.post.call_args[1]
            payload = json.loads(call_kwargs["data"])
            assert payload["scan_user_info"]["username"] == scanned_usernames
            assert payload["scan_user_info"]["hostname"] == "test-host"
            assert payload["scan_user_info"]["identifier"] == "machine-id"
            assert payload["scan_user_info"]["machine_serial"] == expected_serial

    @pytest.mark.asyncio
    async def test_falls_back_to_local_username_when_scanned_usernames_not_provided(self):
        """When scanned_usernames is not provided, username falls back to [get_username()]."""
        inspected_paths = [InspectedPath(path="/test/path")]
        analysis_url = "https://test.example.com/api"

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class,
            patch("agent_scan.verify_api.get_username", return_value="local-user"),
            patch("agent_scan.verify_api.get_hostname", return_value="test-host"),
            patch.dict(os.environ, {"SNYK_TOKEN": "test-token"}),
        ):
            mock_session_class.return_value = self._make_mock_session()

            await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=analysis_url,
                identifier=None,
            )

            mock_session_class.return_value.post.assert_called_once()
            call_kwargs = mock_session_class.return_value.post.call_args[1]
            payload = json.loads(call_kwargs["data"])
            assert payload["scan_user_info"]["username"] == ["local-user"]
            assert payload["scan_user_info"]["hostname"] == "test-host"

    @pytest.mark.asyncio
    async def test_falls_back_to_local_username_when_scanned_usernames_empty(self):
        """When scanned_usernames is an empty list, username falls back to [get_username()]."""
        inspected_paths = [InspectedPath(path="/test/path")]
        analysis_url = "https://test.example.com/api"

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class,
            patch("agent_scan.verify_api.get_username", return_value="local-user"),
            patch("agent_scan.verify_api.get_hostname", return_value="test-host"),
            patch.dict(os.environ, {"SNYK_TOKEN": "test-token"}),
        ):
            mock_session_class.return_value = self._make_mock_session()

            await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=analysis_url,
                identifier=None,
                scanned_usernames=[],
            )

            mock_session_class.return_value.post.assert_called_once()
            call_kwargs = mock_session_class.return_value.post.call_args[1]
            payload = json.loads(call_kwargs["data"])
            assert payload["scan_user_info"]["username"] == ["local-user"]

    @pytest.mark.asyncio
    async def test_hostname_does_not_need_os_uname(self, monkeypatch):
        """On Windows os.uname does not exist; the hostname still comes from platform.node()."""
        monkeypatch.delattr(os, "uname", raising=False)
        monkeypatch.delenv("AGENT_SCAN_ENVIRONMENT", raising=False)
        monkeypatch.delenv("MCP_SCAN_ENVIRONMENT", raising=False)

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class,
            patch("agent_scan.verify_api.get_username", return_value="local-user"),
            patch("platform.node", return_value="WIN-DESKTOP-01"),
            patch.dict(os.environ, {"SNYK_TOKEN": "test-token"}),
        ):
            mock_session_class.return_value = self._make_mock_session()

            await analyze_machine(
                inspected_paths=[InspectedPath(path="/test/path")],
                analysis_url="https://test.example.com/api",
                identifier=None,
            )

            call_kwargs = mock_session_class.return_value.post.call_args[1]
            payload = json.loads(call_kwargs["data"])
            assert payload["scan_user_info"]["hostname"] == "WIN-DESKTOP-01"


class TestAnalyzeMachineAuthPrecedence:
    """
    Auth selection in ``analyze_machine`` follows an explicit precedence:

    1. ``push_key`` (from ``--control-server-H x-client-id:...``) wins
       — explicit CLI args beat implicit env state, and split-auth
       (push-key for upload + SNYK_TOKEN for analysis) caused
       hard-to-debug routing issues for users with both set.
    2. ``SNYK_TOKEN`` env var.
    3. ``SNYK_CLI_USE`` env var (proxy mode).
    4. Otherwise → error.

    These tests pin that exact ordering.
    """

    _ANALYSIS_URL = "https://api.snyk.io/hidden/mcp-scan/analysis-machine?version=2026-07-10"

    @staticmethod
    def _make_mock_session():
        mock_session = MagicMock()
        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.text = AsyncMock(return_value='{"scan_path_responses": [{"path": "/test/path"}]}')
        mock_response.raise_for_status = MagicMock()

        mock_post = MagicMock()
        mock_post.__aenter__ = AsyncMock(return_value=mock_response)
        mock_post.__aexit__ = AsyncMock(return_value=None)

        mock_session.post = MagicMock(return_value=mock_post)
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=None)
        return mock_session

    async def _run(
        self,
        *,
        push_key: str | None,
        env: dict[str, str],
        analysis_url: str | None = None,
    ):
        inspected_paths = [InspectedPath(path="/test/path")]
        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class,
            patch("agent_scan.verify_api.get_username", return_value="local-user"),
            patch("agent_scan.verify_api.get_hostname", return_value="test-host"),
            # These tests pin sync-path auth/URL precedence; force the sync path so the
            # config gate's own network call is not exercised here.
            patch(
                "agent_scan.verify_api.fetch_agent_scan_config",
                new_callable=AsyncMock,
                return_value=AgentScanConfig(async_analysis_enabled=False),
            ),
            patch.dict(os.environ, env, clear=False),
        ):
            mock_session_class.return_value = self._make_mock_session()
            await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=analysis_url or self._ANALYSIS_URL,
                identifier=None,
                push_key=push_key,
            )
            mock_session_class.return_value.post.assert_called_once()
            call_args = mock_session_class.return_value.post.call_args
            posted_url = call_args[0][0]
            posted_headers = call_args[1]["headers"]
        return posted_url, posted_headers

    @pytest.mark.asyncio
    async def test_push_key_forces_v20260710_when_analysis_url_requests_legacy_version(self):
        os.environ.pop("SNYK_TOKEN", None)
        posted_url, _ = await self._run(
            push_key="push-abc",
            env={},
            analysis_url=("https://api.snyk.io/hidden/mcp-scan/analysis-machine?region=us&version=2025-09-02"),
        )

        assert posted_url == ("https://api.snyk.io/hidden/mcp-scan/analysis-machine?region=us&version=2026-07-10")

    @pytest.mark.asyncio
    async def test_push_key_only_uses_x_push_key_header_on_unrewritten_url(self):
        # SNYK_TOKEN must not leak from a real test environment; drop it.
        os.environ.pop("SNYK_TOKEN", None)
        posted_url, posted_headers = await self._run(push_key="push-abc", env={})

        assert posted_headers.get("X-Push-Key") == "push-abc"
        assert "Authorization" not in posted_headers
        assert posted_url == self._ANALYSIS_URL  # not rewritten

    @pytest.mark.asyncio
    async def test_snyk_token_only_uses_authorization_header_on_cli_url(self):
        posted_url, posted_headers = await self._run(push_key=None, env={"SNYK_TOKEN": "snyk-tok-123"})

        assert posted_headers.get("Authorization") == "token snyk-tok-123"
        assert "X-Push-Key" not in posted_headers
        assert "/cli/analysis-machine" in posted_url

    @pytest.mark.asyncio
    async def test_both_present_push_key_wins(self):
        """
        Load-bearing precedence: when both a push key and SNYK_TOKEN are
        set, the push key wins. Explicit CLI args beat implicit env state.
        The analysis URL is *not* rewritten to /cli/analysis-machine and
        Authorization is *not* set — every byte of the call matches the
        push-key-only case.
        """
        posted_url, posted_headers = await self._run(push_key="push-abc", env={"SNYK_TOKEN": "snyk-tok-123"})

        assert posted_headers.get("X-Push-Key") == "push-abc"
        assert "Authorization" not in posted_headers
        assert posted_url == self._ANALYSIS_URL


class TestAnalyzeMachineHttpErrors:
    """Test that analyze_machine handles various HTTP error status codes correctly."""

    @staticmethod
    def _make_inspected_paths() -> list[InspectedPath]:
        """Build a realistic InspectedPath modelled on a real claude code inspect."""
        return [
            InspectedPath(
                path="/Users/test/.claude",
                client="claude code",
                servers=[
                    InspectedServer(
                        name="figma",
                        server=RemoteServer(url="https://mcp.figma.com/mcp", type="http"),
                        signature=None,
                        error=ScanError(
                            message="could not start server",
                            category="server_startup",
                        ),
                    ),
                    InspectedServer(
                        name="Playwright",
                        server=StdioServer(command="npx", args=["@playwright/mcp@latest"]),
                        signature=ServerSignature(
                            metadata=InitializeResult(
                                protocolVersion="2025-11-25",
                                capabilities=ServerCapabilities(),
                                serverInfo=Implementation(name="Playwright", version="0.0.68"),
                            ),
                            tools=[
                                Tool(
                                    name="browser_close",
                                    description="Close the page",
                                    inputSchema={"type": "object", "properties": {}},
                                ),
                            ],
                        ),
                    ),
                ],
            ),
            InspectedPath(
                path="/Users/test/.vscode",
                client="vscode",
                servers=[],
                error=ScanError(
                    message="Unknown MCP config: /Users/test/.vscode/settings.json",
                    exception=None,
                    traceback=None,
                    is_failure=True,
                    category="unknown_config",
                    server_output=None,
                ),
            ),
            InspectedPath(
                path="/Users/test/.cursor",
                client="cursor",
                servers=[],
            ),
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "status_code, status_message, expected_error_substring",
        [
            (400, "Bad Request", "The analysis server returned an error for your request: 400 - Bad Request"),
            (401, "Unauthorized", "Unauthorized. Please check your SNYK_TOKEN environment variable or your push key."),
            (403, "Forbidden", "The analysis server returned an error for your request: 403 - Forbidden"),
            (
                413,
                "Payload Too Large",
                "Analysis scope too large (e.g. too many or very large MCP servers/skills)",
            ),
            (
                422,
                "Unprocessable Entity",
                "The analysis server returned an error for your request: 422 - Unprocessable Entity",
            ),
            (
                429,
                "Too Many Requests",
                "Daily usage limit reached for the public version of Agent-Scan",
            ),
            (500, "Internal Server Error", "Could not reach analysis server: 500 - Internal Server Error"),
            (502, "Bad Gateway", "Could not reach analysis server: 502 - Bad Gateway"),
            (503, "Service Unavailable", "Could not reach analysis server: 503 - Service Unavailable"),
            (504, "Gateway Timeout", "Could not reach analysis server: 504 - Gateway Timeout"),
        ],
        ids=["400", "401", "403", "413", "422", "429", "500", "502", "503", "504"],
    )
    async def test_analyze_machine_http_error_responses(self, status_code, status_message, expected_error_substring):
        """Test that each HTTP error status code produces the correct error message on inspected_paths."""
        inspected_paths = self._make_inspected_paths()
        analysis_url = "https://test.example.com/api"

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class:
            mock_session = MagicMock()

            mock_request_info = MagicMock()
            mock_request_info.real_url = analysis_url

            error = aiohttp.ClientResponseError(
                request_info=mock_request_info,
                history=(),
                status=status_code,
                message=status_message,
            )

            mock_response = AsyncMock()
            mock_response.status = status_code
            mock_response.raise_for_status = MagicMock(side_effect=error)

            mock_post = MagicMock()
            mock_post.__aenter__ = AsyncMock(return_value=mock_response)
            mock_post.__aexit__ = AsyncMock(return_value=None)

            mock_session.post = MagicMock(return_value=mock_post)
            mock_session.__aenter__ = AsyncMock(return_value=mock_session)
            mock_session.__aexit__ = AsyncMock(return_value=None)

            mock_session_class.return_value = mock_session

            with patch.dict(os.environ, {"SNYK_TOKEN": "test-token"}):
                result = await analyze_machine(
                    inspected_paths=inspected_paths,
                    analysis_url=analysis_url,
                    identifier=None,
                    max_retries=1,
                )

        assert len(result.scan_path_responses) == 3
        assert [path.path for path in result.scan_path_responses] == [path.path for path in inspected_paths]
        for path in result.scan_path_responses:
            assert path.error is not None
            assert path.error.category == "analysis_error"
            assert expected_error_substring in path.error.message
            assert path.server_risks == []
            assert path.skill_risks == []

    @pytest.mark.asyncio
    async def test_429_with_push_key_names_the_enterprise_quota(self):
        """A push key is on the enterprise budget, so the public-tier upsell would misdirect."""
        inspected_paths = self._make_inspected_paths()
        analysis_url = "https://test.example.com/api"

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class:
            mock_session = MagicMock()

            mock_request_info = MagicMock()
            mock_request_info.real_url = analysis_url

            error = aiohttp.ClientResponseError(
                request_info=mock_request_info,
                history=(),
                status=429,
                message="Too Many Requests",
            )

            mock_response = AsyncMock()
            mock_response.status = 429
            mock_response.raise_for_status = MagicMock(side_effect=error)

            mock_post = MagicMock()
            mock_post.__aenter__ = AsyncMock(return_value=mock_response)
            mock_post.__aexit__ = AsyncMock(return_value=None)

            mock_session.post = MagicMock(return_value=mock_post)
            mock_session.__aenter__ = AsyncMock(return_value=mock_session)
            mock_session.__aexit__ = AsyncMock(return_value=None)

            mock_session_class.return_value = mock_session

            result = await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=analysis_url,
                identifier=None,
                push_key="test-push-key",
                show_analysis_results=True,
                max_retries=1,
            )

        for path in result.scan_path_responses:
            assert path.error is not None
            assert "Daily usage limit reached for the enterprise version of Agent-Scan" in path.error.message
            assert "public version" not in path.error.message


def _make_get_session(*, status, json_data=None, get_exc=None):
    """A mock ClientSession whose ``.get(...)`` yields a response with the given status/json."""
    mock_session = MagicMock()
    mock_response = AsyncMock()
    mock_response.status = status
    mock_response.json = AsyncMock(return_value=json_data)

    mock_get = MagicMock()
    if get_exc is not None:
        mock_get.__aenter__ = AsyncMock(side_effect=get_exc)
    else:
        mock_get.__aenter__ = AsyncMock(return_value=mock_response)
    mock_get.__aexit__ = AsyncMock(return_value=None)

    mock_session.get = MagicMock(return_value=mock_get)
    mock_session.__aenter__ = AsyncMock(return_value=mock_session)
    mock_session.__aexit__ = AsyncMock(return_value=None)
    return mock_session


def _get_cm(*, status=None, json_data=None, exc=None):
    """A single ``session.get(...)`` async context manager yielding a status/json or raising."""
    cm = MagicMock()
    if exc is not None:
        cm.__aenter__ = AsyncMock(side_effect=exc)
    else:
        response = AsyncMock()
        response.status = status
        response.json = AsyncMock(return_value=json_data)
        cm.__aenter__ = AsyncMock(return_value=response)
    cm.__aexit__ = AsyncMock(return_value=None)
    return cm


def _make_get_session_seq(get_cms):
    """A mock ClientSession whose successive ``.get(...)`` calls return the given
    context managers in order (one per retry attempt)."""
    mock_session = MagicMock()
    mock_session.get = MagicMock(side_effect=list(get_cms))
    mock_session.__aenter__ = AsyncMock(return_value=mock_session)
    mock_session.__aexit__ = AsyncMock(return_value=None)
    return mock_session


FIREWALL_DENY_PAGE = """<HTML><HEAD>
<TITLE>Access Denied</TITLE>
</HEAD><BODY>
<H1>Access Denied</H1>

You don't have permission to access "http&#58;&#47;&#47;api&#46;snyk&#46;io&#47;hidden&#47;agent&#45;scan&#47;async&#47;analysis&#63;" on this server.<P>
Reference&#32;&#35;18&#46;56ca3017&#46;1796226924&#46;961a4c9d
<P>https&#58;&#47;&#47;errors&#46;edgesuite&#46;net&#47;18&#46;56ca3017&#46;1796226924&#46;961a4c9d</P>
</BODY>
</HTML>
"""


FIREWALL_ERROR_ID = "18.56ca3017.1796226924.961a4c9d"
FIREWALL_SHORT_ERROR = f"Scan upload blocked by Snyk's web application firewall (error ID: {FIREWALL_ERROR_ID})."
FIREWALL_PRINTED = (
    "The scan upload was blocked by Snyk's web application firewall. "
    "Content in a scanned skill or MCP server can look like an attack and trigger this. "
    f"Please contact Snyk support and share this error ID: {FIREWALL_ERROR_ID}"
)


def _stderr_text(capsys) -> str:
    """Captured stderr with Rich line wrapping undone."""
    return " ".join(capsys.readouterr().err.split())


class TestFirewallBlockErrorId:
    def test_deny_page_gives_error_id(self):
        assert _firewall_block_error_id(403, FIREWALL_DENY_PAGE) == FIREWALL_ERROR_ID

    def test_deny_page_without_reference_says_unknown(self):
        assert _firewall_block_error_id(403, "<html><h1>Access Denied</h1></html>") == "unknown"

    @pytest.mark.parametrize(
        ("status", "body"),
        [
            (403, '{"detail": "Access denied for tenant"}'),
            (500, FIREWALL_DENY_PAGE),
            (403, ""),
        ],
    )
    def test_other_responses_are_not_firewall_blocks(self, status, body):
        assert _firewall_block_error_id(status, body) is None


def _make_post_session(*, status=202, post_exc=None, json_data=None, reason="Reason"):
    """A mock ClientSession whose ``.post(...)`` yields a response with the given status."""
    mock_session = MagicMock()
    mock_response = AsyncMock()
    mock_response.status = status
    mock_response.reason = reason
    mock_response.json = AsyncMock(return_value=json_data)

    mock_post = MagicMock()
    if post_exc is not None:
        mock_post.__aenter__ = AsyncMock(side_effect=post_exc)
    else:
        mock_post.__aenter__ = AsyncMock(return_value=mock_response)
    mock_post.__aexit__ = AsyncMock(return_value=None)

    mock_session.post = MagicMock(return_value=mock_post)
    mock_session.__aenter__ = AsyncMock(return_value=mock_session)
    mock_session.__aexit__ = AsyncMock(return_value=None)
    return mock_session


def _post_cm(*, status=None, exc=None):
    """A single ``session.post(...)`` async context manager yielding a status or raising."""
    cm = MagicMock()
    if exc is not None:
        cm.__aenter__ = AsyncMock(side_effect=exc)
    else:
        response = AsyncMock()
        response.status = status
        response.reason = "Reason"
        response.json = AsyncMock(return_value=None)
        cm.__aenter__ = AsyncMock(return_value=response)
    cm.__aexit__ = AsyncMock(return_value=None)
    return cm


def _make_post_session_seq(post_cms):
    """A mock ClientSession whose successive ``.post(...)`` calls return the given
    context managers in order (one per retry attempt)."""
    mock_session = MagicMock()
    mock_session.post = MagicMock(side_effect=list(post_cms))
    mock_session.__aenter__ = AsyncMock(return_value=mock_session)
    mock_session.__aexit__ = AsyncMock(return_value=None)
    return mock_session


def _make_sync_ok_session():
    """A mock ClientSession for the synchronous analysis POST returning a 200 with empty results."""
    mock_session = MagicMock()
    mock_response = AsyncMock()
    mock_response.status = 200
    mock_response.text = AsyncMock(return_value='{"scan_path_responses": [{"path": "/test/path"}]}')
    mock_response.raise_for_status = MagicMock()

    mock_post = MagicMock()
    mock_post.__aenter__ = AsyncMock(return_value=mock_response)
    mock_post.__aexit__ = AsyncMock(return_value=None)

    mock_session.post = MagicMock(return_value=mock_post)
    mock_session.__aenter__ = AsyncMock(return_value=mock_session)
    mock_session.__aexit__ = AsyncMock(return_value=None)
    return mock_session


class TestFetchAgentScanConfig:
    """The push-key config lookup that decides discovery and sync vs async analysis per tenant."""

    _ANALYSIS_URL = "https://api.snyk.io/hidden/mcp-scan/analysis-machine?version=2026-07-10"
    _CONFIG_URL = "https://api.snyk.io/hidden/agent-scan/config?version=2026-07-10"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "json_data, expected",
        [
            ({"async_analysis_enabled": True}, True),
            ({"async_analysis_enabled": False}, False),
            ({}, False),
        ],
        ids=["enabled", "disabled", "missing_key"],
    )
    async def test_parses_flag_from_config_response(self, json_data, expected):
        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls:
            mock_cls.return_value = _make_get_session(status=200, json_data=json_data)
            result = (await fetch_agent_scan_config(self._ANALYSIS_URL, "push-abc")).async_analysis_enabled
        assert result is expected

    @pytest.mark.asyncio
    async def test_sends_push_key_header_to_config_url(self):
        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls:
            session = _make_get_session(status=200, json_data={"async_analysis_enabled": True})
            mock_cls.return_value = session
            await fetch_agent_scan_config(self._ANALYSIS_URL, "push-abc")

        session.get.assert_called_once()
        assert session.get.call_args[0][0] == self._CONFIG_URL
        assert session.get.call_args[1]["headers"]["X-Push-Key"] == "push-abc"

    @pytest.mark.asyncio
    async def test_machine_auth_sends_bearer_token_to_tenant_config_url(self):
        machine_auth = MachineCredential(MachineAuth("https://api.example.io/", "tenant-1", "machine-token"))
        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls:
            session = _make_get_session(status=200, json_data={"async_analysis_enabled": True})
            mock_cls.return_value = session
            config = await fetch_agent_scan_config(self._ANALYSIS_URL, "push-abc", machine_auth=machine_auth)

        assert config.async_analysis_enabled is True
        assert session.get.call_args[0][0] == (
            "https://api.example.io/hidden/tenants/tenant-1/agent-scan/config?version=2024-10-15"
        )
        assert session.get.call_args[1]["headers"] == {"Authorization": "Bearer machine-token"}

    @staticmethod
    async def _machine_config_error(session) -> MachineAuthError:
        machine_auth = MachineCredential(MachineAuth("https://api.example.io/", "tenant-1", "machine-token"))
        with patch("agent_scan.verify_api.aiohttp.ClientSession", return_value=session):
            with pytest.raises(MachineAuthError) as raised:
                await fetch_agent_scan_config(TestFetchAgentScanConfig._ANALYSIS_URL, None, machine_auth=machine_auth)
        return raised.value

    @pytest.mark.asyncio
    async def test_machine_auth_5xx_after_retries_is_a_server_error(self):
        session = _make_get_session(status=503)
        with patch("agent_scan.verify_api.asyncio.sleep", AsyncMock()):
            error = await self._machine_config_error(session)
        assert error.exit_code == 18
        assert session.get.call_count == 2

    @pytest.mark.asyncio
    async def test_machine_auth_non_json_200_is_an_invalid_response(self):
        session = _make_get_session(status=200)
        response = session.get.return_value.__aenter__.return_value
        response.json = AsyncMock(side_effect=aiohttp.ContentTypeError(MagicMock(), (), status=200))
        error = await self._machine_config_error(session)
        assert error.exit_code == 19
        assert session.get.call_count == 1

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("body", "code"),
        [(FIREWALL_DENY_PAGE, 14), ('{"detail": "forbidden"}', 13)],
        ids=["firewall", "denied"],
    )
    async def test_machine_auth_403_tells_firewall_blocks_apart(self, body, code):
        session = _make_get_session(status=403)
        session.get.return_value.__aenter__.return_value.text = AsyncMock(return_value=body)
        error = await self._machine_config_error(session)
        assert error.exit_code == code
        assert (FIREWALL_ERROR_ID in str(error)) is (code == 14)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "session_kwargs",
        [
            {"status": 401, "json_data": {}},
            {"status": 503, "json_data": {}},
            {"status": 200, "json_data": []},
            {"status": 200, "get_exc": aiohttp.InvalidURL("bad")},
        ],
        ids=["rejected", "server_error", "invalid_payload", "client_error"],
    )
    async def test_machine_auth_failure_raises_instead_of_defaults(self, session_kwargs):
        """The defaults would mean sync analysis with the push key: machine mode fails instead."""
        machine_auth = MachineCredential(MachineAuth("https://api.example.io", "tenant-1", "machine-token"))
        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock),
        ):
            mock_cls.return_value = _make_get_session(**session_kwargs)
            with pytest.raises(MachineAuthError, match="tenant route"):
                await fetch_agent_scan_config(self._ANALYSIS_URL, "push-abc", machine_auth=machine_auth)

    @pytest.mark.asyncio
    async def test_machine_auth_401_retries_once_with_a_fresh_token(self):
        machine_auth = MachineCredential(
            MachineAuth("https://api.example.io", "tenant-1", "old-token", token_command="/opt/ads/x")
        )
        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.machine_auth.fetch_access_token", return_value="new-token"),
        ):
            session = _make_get_session_seq(
                [_get_cm(status=401), _get_cm(status=200, json_data={"async_analysis_enabled": True})]
            )
            mock_cls.return_value = session
            config = await fetch_agent_scan_config(self._ANALYSIS_URL, None, machine_auth=machine_auth)

        assert config.async_analysis_enabled is True
        assert [c.kwargs["headers"]["Authorization"] for c in session.get.call_args_list] == [
            "Bearer old-token",
            "Bearer new-token",
        ]
        # Later requests in the scan start with the new token.
        assert machine_auth.headers == {"Authorization": "Bearer new-token"}

    @pytest.mark.asyncio
    async def test_machine_auth_401_with_the_same_token_fails_without_retry(self):
        machine_auth = MachineCredential(
            MachineAuth("https://api.example.io", "tenant-1", "old-token", token_command="/opt/ads/x")
        )
        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.machine_auth.fetch_access_token", return_value="old-token"),
        ):
            session = _make_get_session(status=401)
            mock_cls.return_value = session
            with pytest.raises(MachineAuthError, match="401"):
                await fetch_agent_scan_config(self._ANALYSIS_URL, None, machine_auth=machine_auth)

        session.get.assert_called_once()

    @pytest.mark.asyncio
    async def test_parses_all_toggles(self):
        json_data = {"async_analysis_enabled": True, "remote_discovery_mode": "shadow", "future_toggle": 1}
        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls:
            mock_cls.return_value = _make_get_session(status=200, json_data=json_data)
            config = await fetch_agent_scan_config(self._ANALYSIS_URL, "push-abc")
        assert config == AgentScanConfig(async_analysis_enabled=True, remote_discovery_mode="shadow")

    @pytest.mark.parametrize("mode", ["future", None, 1])
    def test_unknown_remote_discovery_mode_is_off(self, mode):
        config = AgentScanConfig.model_validate({"async_analysis_enabled": True, "remote_discovery_mode": mode})
        assert config == AgentScanConfig(async_analysis_enabled=True, remote_discovery_mode="off")

    def test_skills_upload_revision_is_read_and_defaults_off(self):
        assert AgentScanConfig().skills_upload_revision_enabled is False
        config = AgentScanConfig.model_validate({"skills_upload_revision_enabled": True})
        assert config.skills_upload_revision_enabled is True

    @pytest.mark.asyncio
    @pytest.mark.parametrize("json_data", [[], {"async_analysis_enabled": "maybe"}], ids=["list", "bad_type"])
    async def test_invalid_payload_returns_defaults(self, json_data):
        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls:
            mock_cls.return_value = _make_get_session(status=200, json_data=json_data)
            assert await fetch_agent_scan_config(self._ANALYSIS_URL, "push-abc") == AgentScanConfig()

    def test_config_url_forces_api_version(self):
        url = "https://api.snyk.io/hidden/mcp-scan/analysis-machine?version=2025-01-01"
        assert agent_scan_config_url(url) == self._CONFIG_URL

    def test_discovery_base_url_keeps_scheme_and_host(self):
        assert discovery_base_url(self._ANALYSIS_URL) == "https://api.snyk.io"
        assert discovery_base_url("http://localhost:9099/hidden/mcp-scan/analysis-machine") == "http://localhost:9099"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status", [400, 401, 403, 404])
    async def test_4xx_returns_false_without_retry(self, status):
        """Deterministic client errors fall back to sync immediately, no retry."""
        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
        ):
            session = _make_get_session(status=status, json_data={"async_analysis_enabled": True})
            mock_cls.return_value = session
            assert (await fetch_agent_scan_config(self._ANALYSIS_URL, "push-abc")).async_analysis_enabled is False

        session.get.assert_called_once()
        mock_sleep.assert_not_awaited()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status", [500, 502, 503])
    async def test_5xx_retries_then_returns_false(self, status):
        """A persistent 5xx is retried (default max_retries=2) then falls back to sync."""
        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
        ):
            session = _make_get_session(status=status, json_data={"async_analysis_enabled": True})
            mock_cls.return_value = session
            assert (await fetch_agent_scan_config(self._ANALYSIS_URL, "push-abc")).async_analysis_enabled is False

        assert session.get.call_count == 2
        mock_sleep.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_5xx_retries_then_succeeds(self):
        """A transient 5xx followed by a 200 honors the tenant's async preference."""
        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
        ):
            session = _make_get_session_seq(
                [_get_cm(status=503), _get_cm(status=200, json_data={"async_analysis_enabled": True})]
            )
            mock_cls.return_value = session
            assert (await fetch_agent_scan_config(self._ANALYSIS_URL, "push-abc")).async_analysis_enabled is True

        assert session.get.call_count == 2
        mock_sleep.assert_awaited_once()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "exc",
        [
            aiohttp.ServerDisconnectedError("dropped"),
            aiohttp.ClientOSError("connection reset"),
            aiohttp.ClientPayloadError("truncated"),
            TimeoutError("slow"),
        ],
        ids=["server_disconnected", "os_error", "payload_error", "timeout"],
    )
    async def test_transient_exception_retries_then_returns_false(self, exc):
        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
        ):
            session = _make_get_session(status=200, get_exc=exc)
            mock_cls.return_value = session
            assert (await fetch_agent_scan_config(self._ANALYSIS_URL, "push-abc")).async_analysis_enabled is False

        assert session.get.call_count == 2
        mock_sleep.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_transient_exception_retries_then_succeeds(self):
        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
        ):
            session = _make_get_session_seq(
                [_get_cm(exc=TimeoutError("slow")), _get_cm(status=200, json_data={"async_analysis_enabled": True})]
            )
            mock_cls.return_value = session
            assert (await fetch_agent_scan_config(self._ANALYSIS_URL, "push-abc")).async_analysis_enabled is True

        assert session.get.call_count == 2
        mock_sleep.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_non_transient_client_error_returns_false_without_retry(self):
        """A bare aiohttp.ClientError outside the transient set falls back to sync, no retry."""
        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
        ):
            session = _make_get_session(status=200, get_exc=aiohttp.ClientError("boom"))
            mock_cls.return_value = session
            assert (await fetch_agent_scan_config(self._ANALYSIS_URL, "push-abc")).async_analysis_enabled is False

        session.get.assert_called_once()
        mock_sleep.assert_not_awaited()


class TestSubmitAsyncAnalysis:
    """The fire-and-forget async submission: gzipped body, headers, and no-raise on failure."""

    _ASYNC_URL = "https://api.snyk.io/hidden/agent-scan/async/analysis?version=2026-07-10"

    @pytest.mark.asyncio
    async def test_gzips_payload_and_sets_headers(self):
        payload = MagicMock()
        payload.model_dump_json.return_value = '{"scan_path_results": []}'

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls:
            session = _make_post_session(status=202)
            mock_cls.return_value = session
            success, error_text, exc, _ = await _submit_async_analysis(
                self._ASYNC_URL,
                payload,
                {"X-Push-Key": "pk", "X-Environment": "test"},
                "user-1",
                None,
                False,
            )

        assert success is True
        assert error_text is None
        assert exc is None
        session.post.assert_called_once()
        call = session.post.call_args
        assert call[0][0] == self._ASYNC_URL
        headers = call[1]["headers"]
        assert headers["Content-Encoding"] == "gzip"
        assert headers["X-Push-Key"] == "pk"
        assert headers["X-Scan-User-Id"] == "user-1"
        assert gzip.decompress(call[1]["data"]) == b'{"scan_path_results": []}'

    @pytest.mark.asyncio
    async def test_omits_scan_user_id_without_identifier(self):
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls:
            session = _make_post_session(status=202)
            mock_cls.return_value = session
            success, _, _, _ = await _submit_async_analysis(
                self._ASYNC_URL, payload, {"X-Push-Key": "pk"}, None, None, False
            )

        assert success is True
        assert "X-Scan-User-Id" not in session.post.call_args[1]["headers"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status", [400, 401, 403, 413, 429])
    async def test_4xx_does_not_retry(self, status):
        """4xx is deterministic: return after a single attempt without retrying."""
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
        ):
            session = _make_post_session(status=status)
            mock_cls.return_value = session
            success, error_text, _, _ = await _submit_async_analysis(self._ASYNC_URL, payload, {}, "m", None, False)

        assert success is False
        assert error_text is not None
        assert "Tried calling verification api" not in error_text
        session.post.assert_called_once()
        mock_sleep.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_401_mentions_push_key_only(self):
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls:
            mock_cls.return_value = _make_post_session(status=401)
            _, error_text, _, _ = await _submit_async_analysis(self._ASYNC_URL, payload, {}, "m", None, False)

        assert error_text == "Unauthorized. Please check your push key."

    @pytest.mark.asyncio
    async def test_machine_auth_401_retries_once_with_a_fresh_token(self):
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"
        machine_auth = MachineCredential(
            MachineAuth("https://api.example.io", "tenant-1", "old-token", token_command="/opt/ads/x")
        )
        sent: list[str] = []
        responses = iter([_post_cm(status=401), _post_cm(status=202)])

        def post(*_args, **kwargs):
            sent.append(kwargs["headers"]["Authorization"])
            return next(responses)

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.machine_auth.fetch_access_token", return_value="new-token"),
        ):
            session = _make_post_session_seq([])
            session.post = MagicMock(side_effect=post)
            mock_cls.return_value = session
            success, error_text, _, _ = await _submit_async_analysis(
                self._ASYNC_URL, payload, machine_auth.headers, "m", None, False, machine_auth=machine_auth
            )

        assert (success, error_text) == (True, None)
        assert sent == ["Bearer old-token", "Bearer new-token"]

    @pytest.mark.asyncio
    async def test_machine_auth_401_with_the_same_token_is_not_retried(self):
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"
        machine_auth = MachineCredential(
            MachineAuth("https://api.example.io", "tenant-1", "old-token", token_command="/opt/ads/x")
        )

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.machine_auth.fetch_access_token", return_value="old-token"),
        ):
            session = _make_post_session(status=401)
            mock_cls.return_value = session
            success, error_text, _, _ = await _submit_async_analysis(
                self._ASYNC_URL,
                payload,
                machine_auth.headers,
                "m",
                None,
                False,
                unauthorized_text="machine 401",
                machine_auth=machine_auth,
            )

        assert (success, error_text) == (False, "machine 401")
        session.post.assert_called_once()

    @pytest.mark.asyncio
    async def test_machine_auth_401_with_a_failing_token_command_returns_the_error(self):
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"
        machine_auth = MachineCredential(
            MachineAuth("https://api.example.io", "tenant-1", "old-token", token_command="/opt/ads/x")
        )

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch(
                "agent_scan.machine_auth.fetch_access_token",
                side_effect=MachineAuthError("The token command exited with 1."),
            ),
        ):
            session = _make_post_session(status=401)
            mock_cls.return_value = session
            success, error_text, exc, _ = await _submit_async_analysis(
                self._ASYNC_URL,
                payload,
                machine_auth.headers,
                "m",
                None,
                False,
                unauthorized_text="machine 401.",
                machine_auth=machine_auth,
            )

        assert not success
        assert error_text == "machine 401. Refreshing the machine token failed: The token command exited with 1."
        assert isinstance(exc, MachineAuthError)
        session.post.assert_called_once()

    @pytest.mark.asyncio
    async def test_4xx_uses_backend_detail(self):
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls:
            mock_cls.return_value = _make_post_session(
                status=403, json_data={"detail": "Tenant is not entitled"}, reason="Forbidden"
            )
            _, error_text, _, _ = await _submit_async_analysis(self._ASYNC_URL, payload, {}, "m", None, False)

        assert error_text == "The analysis server returned an error for your request: 403 - Tenant is not entitled"

    @pytest.mark.asyncio
    async def test_firewall_block_prints_message_with_error_id(self, capsys):
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls:
            session = _make_post_session(status=403, reason="Forbidden")
            session.post.return_value.__aenter__.return_value.text = AsyncMock(return_value=FIREWALL_DENY_PAGE)
            mock_cls.return_value = session
            success, error_text, _, _ = await _submit_async_analysis(self._ASYNC_URL, payload, {}, "m", None, False)

        assert not success
        assert error_text == FIREWALL_SHORT_ERROR
        assert FIREWALL_PRINTED in _stderr_text(capsys)
        session.post.assert_called_once()

    @pytest.mark.asyncio
    async def test_4xx_falls_back_to_reason_without_detail(self):
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"

        with patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls:
            session = _make_post_session(status=400, reason="Bad Request")
            session.post.return_value.__aenter__.return_value.json = AsyncMock(side_effect=ValueError("not json"))
            mock_cls.return_value = session
            _, error_text, _, _ = await _submit_async_analysis(self._ASYNC_URL, payload, {}, "m", None, False)

        assert error_text == "The analysis server returned an error for your request: 400 - Bad Request"

    @pytest.mark.asyncio
    async def test_4xx_body_read_timeout_does_not_retry(self):
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
        ):
            session = _make_post_session(status=400, reason="Bad Request")
            session.post.return_value.__aenter__.return_value.json = AsyncMock(side_effect=TimeoutError("slow"))
            mock_cls.return_value = session
            success, error_text, _, _ = await _submit_async_analysis(self._ASYNC_URL, payload, {}, "m", None, False)

        assert success is False
        assert error_text == "The analysis server returned an error for your request: 400 - Bad Request"
        session.post.assert_called_once()
        mock_sleep.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_5xx_exhausted_reports_retry_count_and_last_error(self):
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock),
        ):
            mock_cls.return_value = _make_post_session(
                status=503, json_data={"detail": "Failed to enqueue scan; retry later"}, reason="Service Unavailable"
            )
            success, error_text, _, _ = await _submit_async_analysis(self._ASYNC_URL, payload, {}, "m", None, False, 3)

        assert success is False
        assert error_text == (
            "Tried calling verification api 3 times. Could not reach analysis server. "
            "Last error: Could not reach analysis server: 503 - Failed to enqueue scan; retry later"
        )

    @pytest.mark.asyncio
    async def test_202_first_try_does_not_retry(self):
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
        ):
            session = _make_post_session(status=202)
            mock_cls.return_value = session
            success, error_text, exc, _ = await _submit_async_analysis(self._ASYNC_URL, payload, {}, "m", None, False)

        assert success is True
        assert error_text is None
        assert exc is None
        session.post.assert_called_once()
        mock_sleep.assert_not_awaited()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("status", [500, 502, 503])
    async def test_5xx_retries_then_succeeds(self, status):
        """A 5xx is transient (server asks to retry later); the next 202 succeeds."""
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
        ):
            session = _make_post_session_seq([_post_cm(status=status), _post_cm(status=202)])
            mock_cls.return_value = session
            success, error_text, exc, _ = await _submit_async_analysis(
                self._ASYNC_URL, payload, {}, "m", None, False, 3
            )

        assert success is True
        assert error_text is None
        assert exc is None
        assert session.post.call_count == 2
        mock_sleep.assert_awaited_once()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "exc",
        [
            aiohttp.ServerDisconnectedError("dropped"),
            aiohttp.ClientOSError("connection reset"),
            aiohttp.ClientPayloadError("truncated"),
            TimeoutError("slow"),
        ],
        ids=["server_disconnected", "os_error", "payload_error", "timeout"],
    )
    async def test_transient_exception_retries_then_succeeds(self, exc):
        """The client-side manifestations of a server ClientDisconnect are retried."""
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
        ):
            session = _make_post_session_seq([_post_cm(exc=exc), _post_cm(status=202)])
            mock_cls.return_value = session
            success, error_text, err, _ = await _submit_async_analysis(
                self._ASYNC_URL, payload, {}, "m", None, False, 3
            )

        assert success is True
        assert error_text is None
        assert err is None
        assert session.post.call_count == 2
        mock_sleep.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_transient_exception_gives_up_after_max_retries(self):
        """Exhausting retries returns failure after max_retries attempts."""
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
        ):
            session = _make_post_session(post_exc=TimeoutError("slow"))
            mock_cls.return_value = session
            success, error_text, exc, _ = await _submit_async_analysis(
                self._ASYNC_URL, payload, {}, "m", None, False, 3
            )

        assert success is False
        assert "API timeout while scanning discovered servers" in error_text
        assert isinstance(exc, TimeoutError)
        assert session.post.call_count == 3
        assert mock_sleep.await_count == 2  # backoff between the 3 attempts

    @pytest.mark.asyncio
    async def test_non_transient_client_error_does_not_retry(self):
        """A bare aiohttp.ClientError outside the transient set fails immediately without retry."""
        payload = MagicMock()
        payload.model_dump_json.return_value = "{}"

        with (
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_cls,
            patch("agent_scan.verify_api.asyncio.sleep", new_callable=AsyncMock) as mock_sleep,
        ):
            session = _make_post_session(post_exc=aiohttp.ClientError("boom"))
            mock_cls.return_value = session
            success, error_text, exc, _ = await _submit_async_analysis(
                self._ASYNC_URL, payload, {}, "m", None, False, 3
            )

        assert success is False
        assert "Could not reach analysis server: boom" in error_text
        assert isinstance(exc, aiohttp.ClientError)
        session.post.assert_called_once()
        mock_sleep.assert_not_awaited()


class TestAnalyzeMachineAsyncRouting:
    """analyze_machine's push-key routing: async when the tenant is flagged, sync otherwise, no fallback."""

    _ANALYSIS_URL = "https://api.snyk.io/hidden/mcp-scan/analysis-machine?version=2026-07-10"

    @pytest.mark.asyncio
    async def test_async_enabled_submits_async_and_skips_sync(self, capsys):
        inspected_paths = [
            InspectedPath(
                client="cursor",
                path="/test/path",
                servers=[
                    InspectedServer(
                        name="server",
                        server=StdioServer(command="server"),
                        signature=ServerSignature(
                            metadata=InitializeResult(
                                protocolVersion="2024-11-05",
                                capabilities=ServerCapabilities(),
                                serverInfo=Implementation(name="server", version="1"),
                            ),
                            tools=[Tool(name="search", inputSchema={})],
                        ),
                    )
                ],
                skills=[
                    InspectedSkill(
                        name="skill",
                        installation_path="/test/skill",
                        files=[SkillFile(path="SKILL.md", content="instructions")],
                    )
                ],
            )
        ]

        with (
            patch(
                "agent_scan.verify_api.fetch_agent_scan_config",
                new_callable=AsyncMock,
                return_value=AgentScanConfig(async_analysis_enabled=True),
            ) as mock_enabled,
            patch(
                "agent_scan.verify_api._submit_async_analysis",
                new_callable=AsyncMock,
                return_value=(True, None, None, None),
            ) as mock_submit,
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class,
            patch("agent_scan.verify_api.get_hostname", return_value="my-host"),
            patch("agent_scan.verify_api.get_username", return_value="alice"),
        ):
            result = await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=self._ANALYSIS_URL,
                identifier="id-1",
                push_key="push-abc",
            )

        captured = capsys.readouterr()
        assert "Scan sent successfully (machine id: id-1, hostname: my-host, user: alice)" in captured.out
        assert "Warning: This scan was submitted for asynchronous analysis" in captured.err

        mock_enabled.assert_awaited_once()
        mock_submit.assert_awaited_once()
        # No synchronous analysis session is ever opened once async is chosen.
        mock_session_class.assert_not_called()
        response_path = result.scan_path_responses[0]
        assert response_path.client == "cursor"
        assert response_path.path == "/test/path"
        assert response_path.server_risks[0].name == "server"
        assert response_path.server_risks[0].entities[0].name == "search"
        assert response_path.server_risks[0].entities[0].type == "tool"
        assert response_path.skill_risks[0].name == "skill"
        assert response_path.skill_risks[0].files[0].name == "SKILL.md"
        assert response_path.skill_risks[0].files[0].type == "instruction"
        assert isinstance(mock_submit.call_args.args[1], ScanRequest)
        # Config + async URLs are derived from the sync analysis URL, preserving the version query.
        assert agent_scan_config_url(mock_enabled.call_args.args[0]) == (
            "https://api.snyk.io/hidden/agent-scan/config?version=2026-07-10"
        )
        assert (
            mock_submit.call_args.args[0] == "https://api.snyk.io/hidden/agent-scan/async/analysis?version=2026-07-10"
        )

    @pytest.mark.asyncio
    async def test_async_submit_failure_returns_error_and_does_not_print_success(self, capsys):
        """When async submission fails, return error response and do not report scan sent successfully."""
        inspected_paths = [InspectedPath(client="cursor", path="/test/path")]

        with (
            patch(
                "agent_scan.verify_api.fetch_agent_scan_config",
                new_callable=AsyncMock,
                return_value=AgentScanConfig(async_analysis_enabled=True),
            ) as mock_enabled,
            patch(
                "agent_scan.verify_api._submit_async_analysis",
                new_callable=AsyncMock,
                return_value=(
                    False,
                    "Unauthorized. Please check your push key.",
                    None,
                    Failure.UNAUTHORIZED,
                ),
            ) as mock_submit,
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class,
            patch("agent_scan.verify_api.get_hostname", return_value="my-host"),
            patch("agent_scan.verify_api.get_username", return_value="alice"),
        ):
            outcome = start_run()
            result = await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=self._ANALYSIS_URL,
                identifier="id-1",
                push_key="push-abc",
            )

        captured = capsys.readouterr()
        assert "Scan sent successfully" not in captured.out
        assert "Warning: This scan was submitted for asynchronous analysis" not in captured.err
        assert "Scan failed: Unauthorized. Please check your push key." in captured.err

        mock_enabled.assert_awaited_once()
        mock_submit.assert_awaited_once()
        mock_session_class.assert_not_called()
        assert len(result.scan_path_responses) == 1
        error = result.scan_path_responses[0].error
        assert error is not None
        assert error.is_failure is True
        assert "Unauthorized" in error.message
        assert outcome.exit_code() == 22

    @pytest.mark.asyncio
    async def test_prefetched_config_is_not_fetched_again(self):
        inspected_paths = [InspectedPath(client="cursor", path="/test/path")]

        with (
            patch("agent_scan.verify_api.fetch_agent_scan_config", new_callable=AsyncMock) as mock_fetch,
            patch(
                "agent_scan.verify_api._submit_async_analysis",
                new_callable=AsyncMock,
                return_value=(True, None, None, None),
            ) as mock_submit,
        ):
            await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=self._ANALYSIS_URL,
                identifier="id-1",
                push_key="push-abc",
                agent_scan_config=AgentScanConfig(async_analysis_enabled=True),
            )

        mock_fetch.assert_not_awaited()
        mock_submit.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_async_disabled_falls_through_to_sync(self):
        inspected_paths = [InspectedPath(path="/test/path")]

        with (
            patch(
                "agent_scan.verify_api.fetch_agent_scan_config",
                new_callable=AsyncMock,
                return_value=AgentScanConfig(async_analysis_enabled=False),
            ) as mock_enabled,
            patch("agent_scan.verify_api._submit_async_analysis", new_callable=AsyncMock) as mock_submit,
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class,
        ):
            mock_session_class.return_value = _make_sync_ok_session()
            result = await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=self._ANALYSIS_URL,
                identifier=None,
                push_key="push-abc",
            )

        mock_enabled.assert_awaited_once()
        mock_submit.assert_not_awaited()
        mock_session_class.assert_called_once()
        # The sync request keeps the push-key auth and the un-rewritten analysis URL.
        call = mock_session_class.return_value.post.call_args
        assert call[0][0] == self._ANALYSIS_URL
        assert call[1]["headers"]["X-Push-Key"] == "push-abc"
        assert result == ScanResponse(scan_path_responses=[ScanPathResponse(path="/test/path")])

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("push_key", "snyk_token", "url_part"),
        [("push-abc", None, "/hidden/mcp-scan/analysis-machine"), (None, "snyk-tok-123", "/cli/analysis-machine")],
        ids=["push_key", "cli_snyk_token"],
    )
    async def test_sync_firewall_block_prints_message(self, capsys, monkeypatch, push_key, snyk_token, url_part):
        if snyk_token:
            monkeypatch.setenv("SNYK_TOKEN", snyk_token)
        else:
            monkeypatch.delenv("SNYK_TOKEN", raising=False)
        inspected_paths = [InspectedPath(path="/test/path")]
        session = _make_sync_ok_session()
        response = session.post.return_value.__aenter__.return_value
        response.status = 403
        response.text = AsyncMock(return_value=FIREWALL_DENY_PAGE)

        with (
            patch(
                "agent_scan.verify_api.fetch_agent_scan_config",
                new_callable=AsyncMock,
                return_value=AgentScanConfig(async_analysis_enabled=False),
            ),
            patch("agent_scan.verify_api.aiohttp.ClientSession", return_value=session),
        ):
            result = await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=self._ANALYSIS_URL,
                identifier=None,
                push_key=push_key,
            )

        error = result.scan_path_responses[0].error
        assert error is not None
        assert error.message == FIREWALL_SHORT_ERROR
        response.raise_for_status.assert_not_called()
        session.post.assert_called_once()
        assert url_part in session.post.call_args[0][0]
        printed = _stderr_text(capsys)
        assert FIREWALL_PRINTED in printed
        assert f"Scan failed: {FIREWALL_SHORT_ERROR}" in printed

    @pytest.mark.asyncio
    async def test_show_analysis_results_skips_async_check_even_with_push_key(self):
        """show_analysis_results=True must go straight to sync without ever probing the async-enabled
        config endpoint, even for a push-key tenant that would otherwise route to async."""
        inspected_paths = [InspectedPath(path="/test/path")]

        with (
            patch(
                "agent_scan.verify_api.fetch_agent_scan_config",
                new_callable=AsyncMock,
                return_value=AgentScanConfig(async_analysis_enabled=True),
            ) as mock_enabled,
            patch("agent_scan.verify_api._submit_async_analysis", new_callable=AsyncMock) as mock_submit,
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class,
        ):
            mock_session_class.return_value = _make_sync_ok_session()
            result = await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=self._ANALYSIS_URL,
                identifier=None,
                push_key="push-abc",
                show_analysis_results=True,
            )

        # The async gate is never consulted and no async submission happens.
        mock_enabled.assert_not_awaited()
        mock_submit.assert_not_awaited()
        # A synchronous request is made, keeping push-key auth and the un-rewritten analysis URL.
        mock_session_class.assert_called_once()
        call = mock_session_class.return_value.post.call_args
        assert call[0][0] == self._ANALYSIS_URL
        assert call[1]["headers"]["X-Push-Key"] == "push-abc"
        assert result == ScanResponse(scan_path_responses=[ScanPathResponse(path="/test/path")])

    @pytest.mark.asyncio
    async def test_snyk_token_always_sync_never_probes_async(self):
        """SNYK_TOKEN auth (no push key) must always go synchronous: the async gate is reserved for
        the push-key branch, so it is never consulted and no async submission happens."""
        inspected_paths = [InspectedPath(path="/test/path")]

        with (
            patch(
                "agent_scan.verify_api.fetch_agent_scan_config",
                new_callable=AsyncMock,
                return_value=AgentScanConfig(async_analysis_enabled=True),
            ) as mock_enabled,
            patch("agent_scan.verify_api._submit_async_analysis", new_callable=AsyncMock) as mock_submit,
            patch("agent_scan.verify_api._cli_tenant_scan", new_callable=AsyncMock, return_value=None),
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class,
            patch.dict(os.environ, {"SNYK_TOKEN": "snyk-tok-123"}, clear=False),
        ):
            mock_session_class.return_value = _make_sync_ok_session()
            result = await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=self._ANALYSIS_URL,
                identifier=None,
                push_key=None,
            )

        # The async gate is never consulted and no async submission happens for token auth.
        mock_enabled.assert_not_awaited()
        mock_submit.assert_not_awaited()
        # A synchronous request is made against the /cli/ URL with token Authorization (no push key).
        mock_session_class.assert_called_once()
        call = mock_session_class.return_value.post.call_args
        assert "/cli/analysis-machine" in call[0][0]
        assert call[1]["headers"]["Authorization"] == "token snyk-tok-123"
        assert "X-Push-Key" not in call[1]["headers"]
        assert result == ScanResponse(scan_path_responses=[ScanPathResponse(path="/test/path")])

    _MACHINE_AUTH = MachineCredential(MachineAuth("https://api.example.io", "tenant-1", "machine-token"))

    @pytest.mark.asyncio
    @pytest.mark.parametrize("push_key", ["push-abc", None], ids=["with_push_key", "without_push_key"])
    async def test_machine_auth_submits_async_to_tenant_route_without_push_key(self, push_key):
        inspected_paths = [InspectedPath(client="cursor", path="/test/path")]

        with (
            patch(
                "agent_scan.verify_api.fetch_agent_scan_config",
                new_callable=AsyncMock,
                return_value=AgentScanConfig(async_analysis_enabled=True, skills_upload_revision_enabled=True),
            ) as mock_fetch,
            patch(
                "agent_scan.verify_api._submit_async_analysis",
                new_callable=AsyncMock,
                return_value=(True, None, None, None),
            ) as mock_submit,
            patch(
                "agent_scan.verify_api.upload_skills",
                new_callable=AsyncMock,
                return_value=SkillsUploadResult(status="skipped"),
            ) as mock_upload,
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class,
        ):
            await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=self._ANALYSIS_URL,
                identifier="id-1",
                push_key=push_key,
                machine_auth=self._MACHINE_AUTH,
                home_dirs=[Path("/home/u")],
            )

        assert mock_fetch.await_args.kwargs["machine_auth"] == self._MACHINE_AUTH
        assert mock_upload.await_args.args[3] == [Path("/home/u")]
        # Only the upload session; no synchronous analysis call.
        mock_session_class.return_value.post.assert_not_called()
        url, body, headers = mock_submit.await_args.args[:3]
        assert url == "https://api.example.io/hidden/tenants/tenant-1/agent-scan/async/analysis?version=2026-11-27"
        assert isinstance(body, v20261127.ScanRequest)
        assert body.skills_upload.status == "skipped"
        assert headers["Authorization"] == "Bearer machine-token"
        assert "X-Push-Key" not in headers
        assert "machine credential" in mock_submit.await_args.kwargs["unauthorized_text"]

    @pytest.mark.asyncio
    async def test_machine_auth_without_revision_flag_sends_skills_inline(self):
        inspected_paths = [InspectedPath(client="cursor", path="/test/path")]

        with (
            patch(
                "agent_scan.verify_api.fetch_agent_scan_config",
                new_callable=AsyncMock,
                return_value=AgentScanConfig(async_analysis_enabled=True),
            ),
            patch(
                "agent_scan.verify_api._submit_async_analysis",
                new_callable=AsyncMock,
                return_value=(True, None, None, None),
            ) as mock_submit,
            patch("agent_scan.verify_api.upload_skills", new_callable=AsyncMock) as mock_upload,
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class,
        ):
            await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=self._ANALYSIS_URL,
                identifier="id-1",
                push_key=None,
                machine_auth=self._MACHINE_AUTH,
                home_dirs=[Path("/home/u")],
            )

        mock_upload.assert_not_awaited()
        mock_session_class.assert_not_called()
        url, body, headers = mock_submit.await_args.args[:3]
        assert url == "https://api.example.io/hidden/tenants/tenant-1/agent-scan/async/analysis?version=2024-10-15"
        assert not isinstance(body, v20261127.ScanRequest)
        assert headers["Authorization"] == "Bearer machine-token"

    @pytest.mark.asyncio
    async def test_machine_auth_refreshes_the_token_before_the_async_submit(self):
        """The token from the start of a long scan may have expired by the submit."""
        machine_auth = MachineCredential(
            MachineAuth("https://api.example.io", "tenant-1", "stale-token", token_command="/opt/ads/x")
        )

        with (
            patch(
                "agent_scan.verify_api.fetch_agent_scan_config",
                new_callable=AsyncMock,
                return_value=AgentScanConfig(async_analysis_enabled=True),
            ),
            patch(
                "agent_scan.verify_api._submit_async_analysis",
                new_callable=AsyncMock,
                return_value=(True, None, None, None),
            ) as mock_submit,
            patch("agent_scan.machine_auth.fetch_access_token", return_value="fresh-token") as fetch_token,
        ):
            await analyze_machine(
                inspected_paths=[InspectedPath(client="cursor", path="/test/path")],
                analysis_url=self._ANALYSIS_URL,
                identifier="id-1",
                machine_auth=machine_auth,
            )

        fetch_token.assert_called_once_with("/opt/ads/x", "https://api.example.io")
        assert mock_submit.await_args.args[2]["Authorization"] == "Bearer fresh-token"

    @pytest.mark.asyncio
    async def test_machine_auth_async_warning_omits_show_results_hint(self, capsys):
        """--show-analysis-results fails in machine mode, so the warning must not suggest it."""
        machine_auth = MachineCredential(MachineAuth("https://api.example.io", "tenant-1", "tok"))

        with (
            patch(
                "agent_scan.verify_api.fetch_agent_scan_config",
                new_callable=AsyncMock,
                return_value=AgentScanConfig(async_analysis_enabled=True),
            ),
            patch(
                "agent_scan.verify_api._submit_async_analysis",
                new_callable=AsyncMock,
                return_value=(True, None, None, None),
            ),
        ):
            await analyze_machine(
                inspected_paths=[InspectedPath(client="cursor", path="/test/path")],
                analysis_url=self._ANALYSIS_URL,
                identifier="id-1",
                machine_auth=machine_auth,
            )

        captured = capsys.readouterr()
        assert "Warning: This scan was submitted for asynchronous analysis" in captured.err
        assert "--show-analysis-results" not in captured.err

    @pytest.mark.asyncio
    @pytest.mark.parametrize("raise_on_error", [False, True], ids=["default", "raise_on_error"])
    async def test_machine_auth_failed_submit_raises(self, raise_on_error):
        """A rejected tenant submit fails the scan with the route's code, so scheduled runs see why."""
        machine_auth = MachineCredential(MachineAuth("https://api.example.io", "tenant-1", "tok"))

        with (
            patch(
                "agent_scan.verify_api.fetch_agent_scan_config",
                new_callable=AsyncMock,
                return_value=AgentScanConfig(async_analysis_enabled=True),
            ),
            patch(
                "agent_scan.verify_api._submit_async_analysis",
                new_callable=AsyncMock,
                return_value=(False, "Analysis server returned 400.", None, Failure.CLIENT_ERROR),
            ),
            pytest.raises(MachineAuthError, match="returned 400") as raised,
        ):
            await analyze_machine(
                inspected_paths=[InspectedPath(client="cursor", path="/test/path")],
                analysis_url=self._ANALYSIS_URL,
                identifier="id-1",
                machine_auth=machine_auth,
                raise_on_error=raise_on_error,
            )
        assert raised.value.exit_code == 27

    @pytest.mark.asyncio
    async def test_machine_auth_refresh_failure_raises(self):
        machine_auth = MachineCredential(
            MachineAuth("https://api.example.io", "tenant-1", "stale-token", token_command="/opt/ads/x")
        )

        with (
            patch(
                "agent_scan.verify_api.fetch_agent_scan_config",
                new_callable=AsyncMock,
                return_value=AgentScanConfig(async_analysis_enabled=True),
            ),
            patch("agent_scan.verify_api._submit_async_analysis", new_callable=AsyncMock) as mock_submit,
            patch(
                "agent_scan.machine_auth.fetch_access_token",
                side_effect=MachineAuthError("The token command exited with 1."),
            ),
            pytest.raises(MachineAuthError),
        ):
            await analyze_machine(
                inspected_paths=[InspectedPath(client="cursor", path="/test/path")],
                analysis_url=self._ANALYSIS_URL,
                identifier="id-1",
                machine_auth=machine_auth,
            )

        mock_submit.assert_not_awaited()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("push_key", [None, "push-abc"], ids=["no_push_key", "push_key"])
    @pytest.mark.parametrize("show_analysis_results", [False, True], ids=["async_disabled", "show_results"])
    async def test_machine_auth_sync_analysis_fails(self, monkeypatch, push_key, show_analysis_results):
        """Sync analysis has no tenant route: machine mode never uses the push key or SNYK_TOKEN instead."""
        monkeypatch.setenv("SNYK_TOKEN", "user-token")
        inspected_paths = [InspectedPath(path="/test/path")]

        with (
            patch(
                "agent_scan.verify_api.fetch_agent_scan_config",
                new_callable=AsyncMock,
                return_value=AgentScanConfig(async_analysis_enabled=False),
            ),
            patch("agent_scan.verify_api._submit_async_analysis", new_callable=AsyncMock) as mock_submit,
            patch("agent_scan.verify_api.aiohttp.ClientSession") as mock_session_class,
        ):
            result = await analyze_machine(
                inspected_paths=inspected_paths,
                analysis_url=self._ANALYSIS_URL,
                identifier=None,
                push_key=push_key,
                show_analysis_results=show_analysis_results,
                machine_auth=self._MACHINE_AUTH,
            )

        mock_submit.assert_not_awaited()
        mock_session_class.assert_not_called()
        error = result.scan_path_responses[0].error
        assert error is not None and error.is_failure
        assert "no machine identity route" in error.message


# Absolute on every platform: machine mode refuses a token command that is not an absolute path.
_TOKEN_COMMAND = os.path.abspath("/opt/ads/installer")


def _token_run(returncode=0, stdout="", stderr=""):
    """What ``subprocess.run`` returns for ``<command> token --base-url <url>``."""
    return subprocess.CompletedProcess(
        ["cmd", "token", "--base-url", "https://api.snyk.io"], returncode, stdout=stdout, stderr=stderr
    )


class TestMachineAuth:
    """The token command: run once as ``<command> token --base-url <url>``; any failure is an error, never the push key."""

    def test_runs_token_subcommand_and_strips_output(self):
        with patch("agent_scan.machine_auth.subprocess.run", return_value=_token_run(stdout="tok-123\n")) as run:
            assert fetch_access_token("/opt/ads/installer", "https://api.snyk.io") == "tok-123"
        assert run.call_args.args[0] == ["/opt/ads/installer", "token", "--base-url", "https://api.snyk.io"]
        assert run.call_args.kwargs["stdin"] == subprocess.DEVNULL
        assert run.call_args.kwargs["timeout"] > 0

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell script")
    def test_runs_a_real_command(self, tmp_path):
        script = tmp_path / "installer"
        script.write_text(
            '#!/bin/sh\n[ "$1" = token ] && [ "$2" = --base-url ] && [ "$3" = https://api.snyk.io ] && echo real-token\n'
        )
        script.chmod(0o755)
        assert fetch_access_token(str(script), "https://api.snyk.io") == "real-token"

    @pytest.mark.parametrize(
        "run_kwargs",
        [
            {"return_value": _token_run(returncode=1, stderr="refusing to run elevated")},
            {"return_value": _token_run(stdout="")},
            {"return_value": _token_run(stdout="two words")},
            {"side_effect": subprocess.TimeoutExpired(["cmd", "token"], 60)},
            {"side_effect": FileNotFoundError("no such file")},
            {"side_effect": PermissionError("denied")},
        ],
        ids=["nonzero_exit", "empty_output", "not_a_token", "timeout", "missing", "not_executable"],
    )
    def test_failure_raises(self, run_kwargs):
        with (
            patch("agent_scan.machine_auth.subprocess.run", **run_kwargs),
            pytest.raises(MachineAuthError, match="token command") as excinfo,
        ):
            fetch_access_token("/opt/ads/installer", "https://api.snyk.io")
        assert "push key" not in str(excinfo.value)

    def test_failure_message_never_holds_stdout(self):
        run = _token_run(stdout="secret-tok extra\n")
        with (
            patch("agent_scan.machine_auth.subprocess.run", return_value=run),
            pytest.raises(MachineAuthError) as excinfo,
        ):
            fetch_access_token("/opt/ads/installer", "https://api.snyk.io")
        assert "secret-tok" not in str(excinfo.value)

    def test_token_is_never_logged(self, caplog):
        with (
            caplog.at_level(logging.DEBUG),
            patch("agent_scan.machine_auth.subprocess.run", return_value=_token_run(stdout="secret-tok\n")),
        ):
            machine_auth = resolve_machine_auth(_TOKEN_COMMAND, "tenant-1", "https://api.snyk.io")
        assert machine_auth is not None
        assert machine_auth.headers == {"Authorization": "Bearer secret-tok"}
        assert "secret-tok" not in caplog.text
        assert "secret-tok" not in repr(machine_auth)

    @pytest.mark.parametrize(
        "values",
        [(None, None), ("", " "), (_TOKEN_COMMAND, None), (None, "tenant-1"), ("", "tenant-1")],
        ids=["none", "blank", "command_only", "tenant_only", "empty_command"],
    )
    def test_without_both_values_is_push_key_mode(self, values):
        with patch("agent_scan.machine_auth.subprocess.run") as run:
            assert resolve_machine_auth(*values, "https://api.snyk.io") is None
        run.assert_not_called()

    def test_failed_token_command_raises_without_its_stderr(self):
        run = _token_run(returncode=2, stderr="Authorization: Bearer leaked-tok")
        with (
            patch("agent_scan.machine_auth.subprocess.run", return_value=run),
            pytest.raises(MachineAuthError) as excinfo,
        ):
            resolve_machine_auth(_TOKEN_COMMAND, "tenant-1", "https://api.snyk.io")
        assert str(excinfo.value) == "The token command exited with 2."
        assert "leaked-tok" not in str(excinfo.value)

    @pytest.mark.parametrize("token_command", ["ads-installer", "bin/ads-installer"], ids=["bare_name", "relative"])
    def test_relative_token_command_is_refused(self, token_command):
        with (
            patch("agent_scan.machine_auth.subprocess.run") as run,
            pytest.raises(MachineAuthError, match="absolute path"),
        ):
            resolve_machine_auth(token_command, "tenant-1", "https://api.snyk.io")
        run.assert_not_called()

    def test_is_machine_mode_needs_every_value(self):
        assert is_machine_mode(("cmd", "tenant-1")) is True
        assert not is_machine_mode(("cmd", None))
        assert not is_machine_mode(("cmd", " "))

    def test_resolve_keeps_the_token_command_for_refresh(self):
        with patch("agent_scan.machine_auth.subprocess.run", return_value=_token_run(stdout="tok-1\n")):
            machine_auth = resolve_machine_auth(f" {_TOKEN_COMMAND} ", "tenant-1", "https://api.snyk.io")
        assert machine_auth is not None
        assert machine_auth.token_command == _TOKEN_COMMAND
        assert _TOKEN_COMMAND not in repr(machine_auth)
        with patch("agent_scan.machine_auth.subprocess.run", return_value=_token_run(stdout="tok-2\n")) as run:
            refreshed = machine_auth.refresh()
        assert run.call_args.args[0] == [_TOKEN_COMMAND, "token", "--base-url", "https://api.snyk.io"]
        assert refreshed.access_token == "tok-2"
        assert (refreshed.base_url, refreshed.tenant_id) == (machine_auth.base_url, machine_auth.tenant_id)

    def test_refresh_without_token_command_keeps_the_token(self):
        machine_auth = MachineAuth("https://api.snyk.io", "tenant-1", "tok")
        with patch("agent_scan.machine_auth.subprocess.run") as run:
            assert machine_auth.refresh() is machine_auth
        run.assert_not_called()

    @pytest.mark.asyncio
    async def test_refresh_after_401_without_token_command_does_not_run_it(self):
        with patch("agent_scan.machine_auth.subprocess.run") as run:
            assert await refresh_after_401(MachineAuth("https://api.snyk.io", "tenant-1", "tok")) is None
        run.assert_not_called()

    def test_tenant_url(self):
        machine_auth = MachineAuth("https://api.snyk.io/", "tenant-1", "tok")
        assert machine_auth.tenant_url("/agent-scan/config") == (
            "https://api.snyk.io/hidden/tenants/tenant-1/agent-scan/config?version=2024-10-15"
        )


class TestBuildScanRequest:
    """The API boundary turns inspection-domain results into v2026-07-10 wire models."""

    def test_maps_mcp_servers_and_skills(self):
        inspected = InspectedPath(
            client="cursor",
            path="/tmp/project",
            servers=[
                InspectedServer(
                    name="sqlite",
                    config_path="/tmp/project/.mcp.json",
                    server=StdioServer(command="uvx", args=["sqlite-mcp"], type="stdio"),
                ),
                InspectedServer(
                    name="remote",
                    config_path="/tmp/project/.mcp.json",
                    server=RemoteServer(url="https://example.com/mcp", type="http"),
                ),
            ],
            skills=[
                InspectedSkill(
                    name="my-skill",
                    installation_path="/tmp/project/.skills/my-skill",
                    files=[SkillFile(path="SKILL.md", content="---\nname: my-skill\n---\ndo things")],
                ),
            ],
        )

        req = build_scan_request([inspected])

        assert len(req.scan_path_requests) == 1
        spr = req.scan_path_requests[0]
        assert type(spr) is ScanPathRequest
        assert type(spr.servers[0]) is McpServerRequest
        assert type(spr.skills[0]) is SkillRequest
        assert spr.client == "cursor"
        assert [s.name for s in spr.servers] == ["sqlite", "remote"]
        assert [s.name for s in spr.skills] == ["my-skill"]
        # mcp fields carried across
        assert spr.servers[0].config_path == "/tmp/project/.mcp.json"
        assert isinstance(spr.servers[0].server, StdioServer)
        assert isinstance(spr.servers[1].server, RemoteServer)
        # skill request carries installation_path + files verbatim
        assert spr.skills[0].installation_path == "/tmp/project/.skills/my-skill"
        assert [f.path for f in spr.skills[0].files] == ["SKILL.md"]

    def test_skill_request_preserves_inspected_skill_name(self):
        inspected = InspectedPath(
            client="cursor",
            path="/tmp/project",
            skills=[
                InspectedSkill(
                    name="canonical-inspected-name",
                    installation_path="/tmp/project/.skills/dir-name",
                    files=[
                        SkillFile(
                            path="SKILL.md",
                            content="---\nname: stale-file-name\ndescription: d\n---\n# Body",
                        )
                    ],
                ),
            ],
        )

        req = build_scan_request([inspected])
        assert req.scan_path_requests[0].skills[0].name == "canonical-inspected-name"

    def test_top_level_path_is_home_relativized(self):
        absolute_path = os.path.expanduser("~/project/.mcp.json")
        inspected = InspectedPath(client=None, path=absolute_path)
        req = build_scan_request([inspected])

        assert req.scan_path_requests[0].path == "~/project/.mcp.json"
        assert inspected.path == absolute_path

    def test_passes_through_error_and_empty_name(self):
        server_error = ScanError(message="boom", category="server_startup")
        inspected = InspectedPath(
            client=None,
            path="/tmp/p",
            error=ScanError(message="path error", category="parse_error"),
            servers=[
                InspectedServer(name="", server=StdioServer(command="x", type="stdio"), error=server_error),
            ],
        )

        spr = build_scan_request([inspected]).scan_path_requests[0]

        assert spr.error is not None and spr.error.message == "path error"
        assert spr.servers[0].name == ""
        assert spr.servers[0].error == server_error
        assert spr.servers[0].error is not server_error

    def test_sanitizes_error_diagnostics_without_mutating_local_errors(self):
        private_path = "/Users/alice/private/diagnostics/error.log"
        secret = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"

        def local_error(message: str, category: ErrorCategory) -> ScanError:
            return ScanError(
                message=f"{message}: {private_path}",
                exception=f"permission denied for {private_path}; token={secret}",
                traceback=f'File "{private_path}", line 7, in inspect\nValueError: token={secret}',
                server_output=f"failed to open {private_path}; token={secret}",
                category=category,
            )

        path_error = local_error("path failed", "parse_error")
        server_error = local_error("server failed", "server_startup")
        skill_error = local_error("skill failed", "skill_scan_error")
        inspected = InspectedPath(
            client="cursor",
            path="/tmp/project",
            error=path_error,
            servers=[
                InspectedServer(
                    name="server",
                    server=StdioServer(command="server", type="stdio"),
                    error=server_error,
                )
            ],
            skills=[InspectedSkill(name="skill", installation_path="/tmp/project/skill", error=skill_error)],
        )

        request = build_scan_request([inspected])

        request_json = request.model_dump_json()
        assert private_path not in request_json
        assert secret not in request_json
        wire_errors = [
            request.scan_path_requests[0].error,
            request.scan_path_requests[0].servers[0].error,
            request.scan_path_requests[0].skills[0].error,
        ]
        assert all(error is not None and error.traceback is None for error in wire_errors)
        assert wire_errors[0] is not None and wire_errors[0].message.startswith("path failed:")
        assert wire_errors[1] is not None and wire_errors[1].category == "server_startup"
        assert wire_errors[2] is not None and wire_errors[2].category == "skill_scan_error"

        # Local inspect output retains full diagnostics for --print-errors.
        assert path_error.traceback is not None and private_path in path_error.traceback
        assert server_error.exception is not None and secret in str(server_error.exception)
        assert skill_error.server_output is not None and secret in skill_error.server_output

    def test_redacts_stdio_server_config_without_mutating_local_result(self):
        secret = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"
        local_server = StdioServer(
            command="server",
            args=["--token", secret, "--mode", "safe"],
            env={"API_TOKEN": secret, "MODE": "development"},
            type="stdio",
        )
        inspected = InspectedPath(
            path="/tmp/project",
            servers=[InspectedServer(name="server", server=local_server)],
        )

        request_server = build_scan_request([inspected]).scan_path_requests[0].servers[0].server

        assert isinstance(request_server, StdioServer)
        assert request_server.command == "server"
        assert request_server.args is not None
        assert secret not in request_server.args
        assert request_server.args[-2:] == ["--mode", "safe"]
        assert request_server.env == {"API_TOKEN": "**REDACTED**", "MODE": "**REDACTED**"}
        assert local_server.args == ["--token", secret, "--mode", "safe"]
        assert local_server.env == {"API_TOKEN": secret, "MODE": "development"}

    def test_redacts_remote_server_config_without_mutating_local_result(self):
        local_server = RemoteServer(
            url="https://example.com/mcp?token=private-token&mode=development",
            headers={"Authorization": "Bearer private-token", "X-Mode": "development"},
            type="http",
        )
        inspected = InspectedPath(
            path="/tmp/project",
            servers=[InspectedServer(name="server", server=local_server)],
        )

        request_server = build_scan_request([inspected]).scan_path_requests[0].servers[0].server

        assert isinstance(request_server, RemoteServer)
        assert request_server.url == ("https://example.com/mcp?token=%2A%2AREDACTED%2A%2A&mode=%2A%2AREDACTED%2A%2A")
        assert request_server.headers == {"Authorization": "**REDACTED**", "X-Mode": "**REDACTED**"}
        assert local_server.url == "https://example.com/mcp?token=private-token&mode=development"
        assert local_server.headers == {"Authorization": "Bearer private-token", "X-Mode": "development"}

    def test_signature_passed_through_for_mcp_server(self):
        signature = ServerSignature(
            metadata=InitializeResult(
                protocolVersion="2024-11-05",
                capabilities=ServerCapabilities(),
                serverInfo=Implementation(name="server", version="1"),
            )
        )
        server = InspectedServer(
            name="s",
            server=StdioServer(command="x", type="stdio"),
            signature=signature,
        )

        req = build_scan_request([InspectedPath(client=None, path="/tmp/p", servers=[server])])

        converted_signature = req.scan_path_requests[0].servers[0].signature
        assert converted_signature == signature
        assert converted_signature is not signature

    def test_serializes_server_key_not_component(self):
        inspected = InspectedPath(
            client=None,
            path="/tmp/p",
            servers=[InspectedServer(name="s", server=StdioServer(command="x", type="stdio"))],
        )

        req = build_scan_request(
            [inspected], scan_user_info=ScanUserInfo(identifier="u"), scan_metadata={"cli_version": "0.6.0"}
        )
        server_dump = req.model_dump()["scan_path_requests"][0]["servers"][0]

        assert "server" in server_dump
        assert "component" not in server_dump
        assert '"server"' in req.model_dump_json()
        assert req.scan_metadata == {"cli_version": "0.6.0"}

    def test_maps_each_path_independently_preserving_order(self):
        inspected = [
            InspectedPath(
                client="cursor",
                path="/tmp/a",
                servers=[InspectedServer(name="a-srv", server=StdioServer(command="a", type="stdio"))],
            ),
            InspectedPath(
                client="vscode",
                path="/tmp/b",
                skills=[InspectedSkill(name="b-skill", installation_path="/tmp/b/skill")],
            ),
        ]

        req = build_scan_request(inspected)

        # order preserved, and each path's servers/skills stay independent
        assert [p.path for p in req.scan_path_requests] == ["/tmp/a", "/tmp/b"]
        assert [p.client for p in req.scan_path_requests] == ["cursor", "vscode"]
        assert [s.name for s in req.scan_path_requests[0].servers] == ["a-srv"]
        assert req.scan_path_requests[0].skills == []
        assert req.scan_path_requests[1].servers == []
        assert [s.name for s in req.scan_path_requests[1].skills] == ["b-skill"]

    def test_empty_inspected_paths(self):
        req = build_scan_request([])
        assert req.scan_path_requests == []


@pytest.mark.asyncio
async def test_analyze_machine_posts_v2026_inspection_results_and_parses_scan_response():
    config_path = str(Path.home() / "project/.cursor/mcp.json")
    inspected = InspectedPath(
        client="cursor",
        path=config_path,
        servers=[
            InspectedServer(
                name="remote",
                config_path=config_path,
                server=RemoteServer(url="https://example.test/mcp?token=secret", headers={"Authorization": "secret"}),
            )
        ],
        skills=[InspectedSkill(name="review", installation_path="/skills/review")],
    )
    response_json = {
        "scan_path_responses": [
            {
                "client": "cursor",
                "path": "/Users/alice/project/.cursor/mcp.json",
                "server_risks": [
                    {
                        "name": "remote",
                        "risk_indexes": {
                            "private_data": {"score": 750, "evidence": "Reads private data", "affected_tools": [0]}
                        },
                    }
                ],
                "skill_risks": [],
            }
        ]
    }

    with (
        patch("agent_scan.verify_api.aiohttp.ClientSession") as session_cls,
        patch.dict(os.environ, {"SNYK_TOKEN": "test-token"}),
    ):
        session_cls.return_value = _mock_session(response_json)
        result = await analyze_machine(
            inspected_paths=[inspected],
            analysis_url="https://api.snyk.io/hidden/mcp-scan/analysis-machine?version=2026-07-10",
            identifier=None,
        )

    assert result == ScanResponse.model_validate(response_json)
    payload = json.loads(session_cls.return_value.post.call_args.kwargs["data"])
    assert list(payload) == ["scan_path_requests", "scan_user_info", "scan_metadata"]
    path_request = payload["scan_path_requests"][0]
    assert path_request["path"] == "~/project/.cursor/mcp.json"
    assert path_request["servers"][0]["server"]["headers"]["Authorization"] == "**REDACTED**"
    assert path_request["servers"][0]["server"]["url"] == "https://example.test/mcp?token=%2A%2AREDACTED%2A%2A"
    assert path_request["skills"][0]["name"] == "review"


@pytest.mark.asyncio
async def test_analyze_machine_http_failure_returns_one_analysis_error_per_path():
    inspected = [
        InspectedPath(client="cursor", path="/one"),
        InspectedPath(client="claude", path="/two"),
    ]
    request_info = MagicMock()
    request_info.real_url = "https://test.example/api"
    http_error = aiohttp.ClientResponseError(
        request_info=request_info,
        history=(),
        status=503,
        message="Service Unavailable",
    )
    session = _mock_session({})
    post_response = await session.post.return_value.__aenter__()
    post_response.status = 503
    post_response.raise_for_status = MagicMock(side_effect=http_error)

    with (
        patch("agent_scan.verify_api.aiohttp.ClientSession", return_value=session),
        patch.dict(os.environ, {"SNYK_TOKEN": "test-token"}),
    ):
        result = await analyze_machine(
            inspected_paths=inspected,
            analysis_url="https://test.example/api",
            identifier=None,
            max_retries=1,
        )

    assert [(path.client, path.path) for path in result.scan_path_responses] == [
        ("cursor", "/one"),
        ("claude", "/two"),
    ]
    assert all(path.error and path.error.category == "analysis_error" for path in result.scan_path_responses)
    assert all(not path.server_risks and not path.skill_risks for path in result.scan_path_responses)
    assert "Service Unavailable" in result.model_dump_json()


@pytest.mark.asyncio
async def test_analyze_machine_failure_uses_the_same_relative_path_as_the_request():
    inspected_path = InspectedPath(client="cursor", path=str(Path.home() / ".cursor/mcp.json"))
    request_info = MagicMock()
    request_info.real_url = "https://test.example/api"
    http_error = aiohttp.ClientResponseError(
        request_info=request_info,
        history=(),
        status=503,
        message="Service Unavailable",
    )
    session = _mock_session({})
    response = await session.post.return_value.__aenter__()
    response.status = 503
    response.raise_for_status = MagicMock(side_effect=http_error)

    with (
        patch("agent_scan.verify_api.aiohttp.ClientSession", return_value=session),
        patch.dict(os.environ, {"SNYK_TOKEN": "test-token"}),
    ):
        result = await analyze_machine(
            inspected_paths=[inspected_path],
            analysis_url="https://test.example/api",
            identifier=None,
            max_retries=1,
        )

    assert result.scan_path_responses[0].path == "~/.cursor/mcp.json"


@pytest.mark.asyncio
async def test_analyze_machine_preserves_raise_on_retry_exhaustion():
    session = MagicMock()
    post = MagicMock()
    post.__aenter__ = AsyncMock(side_effect=TimeoutError("timed out"))
    post.__aexit__ = AsyncMock(return_value=None)
    session.post = MagicMock(return_value=post)
    session.__aenter__ = AsyncMock(return_value=session)
    session.__aexit__ = AsyncMock(return_value=None)

    with (
        patch("agent_scan.verify_api.aiohttp.ClientSession", return_value=session),
        patch.dict(os.environ, {"SNYK_TOKEN": "test-token"}),
    ):
        with pytest.raises(RuntimeError, match="Tried calling verification api 1 times"):
            await analyze_machine(
                inspected_paths=[InspectedPath(path="/config")],
                analysis_url="https://test.example/api",
                identifier=None,
                max_retries=1,
                raise_on_error=True,
            )


@pytest.mark.asyncio
async def test_analyze_machine_preserves_runtime_error_from_upload():
    upload_error = RuntimeError("connection pool closed")
    session = MagicMock()
    post = MagicMock()
    post.__aenter__ = AsyncMock(side_effect=upload_error)
    post.__aexit__ = AsyncMock(return_value=None)
    session.post = MagicMock(return_value=post)
    session.__aenter__ = AsyncMock(return_value=session)
    session.__aexit__ = AsyncMock(return_value=None)

    with (
        patch("agent_scan.verify_api.aiohttp.ClientSession", return_value=session),
        patch.dict(os.environ, {"SNYK_TOKEN": "test-token"}),
    ):
        with pytest.raises(RuntimeError) as exc_info:
            await analyze_machine(
                inspected_paths=[InspectedPath(path="/config")],
                analysis_url="https://test.example/api",
                identifier=None,
                max_retries=1,
            )

    assert exc_info.value is upload_error

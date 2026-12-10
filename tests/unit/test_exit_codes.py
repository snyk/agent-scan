"""Exit codes of a scan run: the code mapping, the recorded outcome and where each route sets it."""

import asyncio
import re
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
from pydantic import BaseModel, ValidationError

from agent_scan import cli, exit_codes
from agent_scan.exit_codes import (
    ExitCode,
    Failure,
    Route,
    current_run,
    failure_for_exception,
    failure_for_status,
    record_degraded,
    record_fatal,
    route_code,
    start_run,
)
from agent_scan.machine_auth import MachineAuthError
from agent_scan.models.api.v20260710 import ScanPathResponse, ScanResponse
from agent_scan.models.errors import ScanError
from agent_scan.models.inspect import InspectedPath
from agent_scan.pipelines import _discovery_exit_code, discover_clients_remotely
from agent_scan.remote_discovery.client import RemoteDiscoveryError
from agent_scan.verify_api import AgentScanConfig, SnykTokenError, analyze_machine

_DOC = Path(__file__).resolve().parents[2] / "docs" / "exit-codes.md"
_ANALYSIS_URL = "https://api.snyk.io/hidden/mcp-scan/analysis-machine?version=2026-07-10"


@pytest.fixture(autouse=True)
def _no_run():
    # cli.main() starts a run in the calling thread's context, which outlives the test.
    token = exit_codes._outcome.set(None)
    yield
    exit_codes._outcome.reset(token)


class TestMapping:
    @pytest.mark.parametrize(
        ("status", "failure"),
        [
            (401, Failure.UNAUTHORIZED),
            (403, Failure.FORBIDDEN),
            (413, Failure.TOO_LARGE),
            (429, Failure.RATE_LIMITED),
            (400, Failure.CLIENT_ERROR),
            (404, Failure.CLIENT_ERROR),
            (500, Failure.SERVER_ERROR),
            (503, Failure.SERVER_ERROR),
            (200, Failure.INVALID_RESPONSE),
            (302, Failure.INVALID_RESPONSE),
        ],
    )
    def test_failure_for_status(self, status, failure):
        assert failure_for_status(status) == failure

    def test_failure_for_exception(self):
        class _Model(BaseModel):
            x: int

        with pytest.raises(ValidationError) as invalid:
            _Model.model_validate({"x": "nope"})
        request_info = MagicMock(real_url="https://x")
        assert failure_for_exception(TimeoutError()) == Failure.TIMEOUT
        assert failure_for_exception(asyncio.TimeoutError()) == Failure.TIMEOUT
        assert failure_for_exception(aiohttp.ClientConnectionError()) == Failure.CONNECTION
        assert failure_for_exception(OSError()) == Failure.CONNECTION
        assert failure_for_exception(aiohttp.InvalidURL("bad")) == Failure.CONNECTION
        assert failure_for_exception(aiohttp.ClientResponseError(request_info, (), status=429)) == Failure.RATE_LIMITED
        assert failure_for_exception(invalid.value) == Failure.INVALID_RESPONSE
        assert failure_for_exception(KeyError("ops")) == Failure.INVALID_RESPONSE

    def test_every_code_fits_a_process_exit_status(self):
        codes = [route_code(r, f) for r in Route for f in Failure] + list(ExitCode)
        assert len(codes) == len(set(codes))
        # Above 125 the shell reserves codes; 1 and 2 are crash and usage.
        assert all(0 <= code <= 125 for code in codes)
        assert all(route_code(r, f) not in (1, 2) for r in Route for f in Failure)


class TestRunOutcome:
    def test_no_run_records_nothing(self):
        record_fatal(21, "ignored")
        assert current_run() is None

    @pytest.mark.asyncio
    async def test_fatal_beats_degraded_and_the_first_one_wins(self):
        outcome = start_run()
        assert outcome.exit_code() == 0
        record_degraded(41, "discovery")
        assert (outcome.exit_code(), outcome.message()) == (41, "discovery")
        record_degraded(48, "later")
        record_fatal(28, "analysis")
        record_fatal(20, "later")
        assert (outcome.exit_code(), outcome.message()) == (28, "analysis")


def _sync_session(*, status=200, text='{"scan_path_responses": [{"path": "/p"}]}', post_error=None):
    response = AsyncMock()
    response.status = status
    response.text = AsyncMock(return_value=text)
    if status >= 400:
        response.raise_for_status = MagicMock(
            side_effect=aiohttp.ClientResponseError(MagicMock(real_url=_ANALYSIS_URL), (), status=status, message="x")
        )
    else:
        response.raise_for_status = MagicMock()
    post = MagicMock()
    post.__aenter__ = AsyncMock(return_value=response, side_effect=post_error)
    post.__aexit__ = AsyncMock(return_value=None)
    session = MagicMock()
    session.post = MagicMock(return_value=post)
    session.__aenter__ = AsyncMock(return_value=session)
    session.__aexit__ = AsyncMock(return_value=None)
    return session


async def _analyze(session, sleep=None, **kwargs):
    with (
        patch("agent_scan.verify_api.aiohttp.ClientSession", return_value=session),
        patch("agent_scan.verify_api.asyncio.sleep", sleep or AsyncMock()),
    ):
        return await analyze_machine(
            inspected_paths=[InspectedPath(path="/p")],
            analysis_url=_ANALYSIS_URL,
            identifier=None,
            agent_scan_config=AgentScanConfig(async_analysis_enabled=False),
            **kwargs,
        )


class TestSyncAnalysis:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("session_kwargs", "code"),
        [
            ({"status": 401}, 32),
            ({"status": 413}, 35),
            ({"status": 429}, 36),
            ({"status": 404}, 37),
            ({"status": 500}, 38),
            ({"text": "not json"}, 39),
            ({"status": 204}, 39),
        ],
    )
    async def test_failures(self, monkeypatch, session_kwargs, code):
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        outcome = start_run()
        result = await _analyze(_sync_session(**session_kwargs), push_key="pk")
        assert result.scan_path_responses[0].error.category == "analysis_error"
        assert outcome.exit_code() == code

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("error", "code"),
        [
            (aiohttp.ClientConnectorError(MagicMock(), ConnectionRefusedError("refused")), 30),
            (aiohttp.ClientConnectorDNSError(MagicMock(), OSError("no such host")), 30),
            (TimeoutError(), 31),
            (asyncio.TimeoutError(), 31),
        ],
        ids=["refused", "dns", "timeout", "asyncio_timeout"],
    )
    async def test_transport_errors_retry_then_fail(self, monkeypatch, error, code):
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        outcome = start_run()
        session = _sync_session(post_error=error)
        sleep = AsyncMock()
        result = await _analyze(session, sleep=sleep, push_key="pk", max_retries=3)
        assert session.post.call_count == 3
        # Exponential backoff between attempts, none after the last one.
        assert [c.args[0] for c in sleep.await_args_list] == [1, 2]
        error_result = result.scan_path_responses[0].error
        assert error_result.category == "analysis_error"
        assert "Tried calling verification api 3 times" in error_result.message
        assert outcome.exit_code() == code

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "error",
        [
            aiohttp.ServerDisconnectedError(),
            aiohttp.ClientOSError(104, "Connection reset by peer"),
            aiohttp.ClientPayloadError("truncated body"),
            aiohttp.InvalidURL("bad"),
        ],
        ids=["disconnected", "reset", "payload", "invalid_url"],
    )
    async def test_errors_after_sending_are_not_retried(self, monkeypatch, error):
        # The backend may have counted the scan already, so a retry could count it twice.
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        outcome = start_run()
        session = _sync_session(post_error=error)
        await _analyze(session, push_key="pk", max_retries=3)
        assert session.post.call_count == 1
        assert outcome.exit_code() == 30

    @pytest.mark.asyncio
    async def test_invalid_response_error_does_not_quote_the_response(self, monkeypatch):
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        outcome = start_run()
        result = await _analyze(_sync_session(text='{"scan_path_responses": "SECRET-VALUE"}'), push_key="pk")
        assert outcome.exit_code() == 39
        assert "SECRET-VALUE" not in result.model_dump_json()

    @pytest.mark.asyncio
    async def test_undecodable_response_is_an_invalid_response(self, monkeypatch):
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        outcome = start_run()
        session = _sync_session()
        response = session.post.return_value.__aenter__.return_value
        response.text = AsyncMock(side_effect=UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"))
        result = await _analyze(session, push_key="pk")
        assert result.scan_path_responses[0].error.category == "analysis_error"
        assert outcome.exit_code() == 39

    @pytest.mark.asyncio
    async def test_unexpected_error_still_raises(self, monkeypatch):
        # Bugs keep their traceback rather than looking like a network failure.
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        start_run()
        with pytest.raises(ZeroDivisionError):
            await _analyze(_sync_session(post_error=ZeroDivisionError()), push_key="pk")

    @pytest.mark.asyncio
    async def test_connection_error_then_success(self, monkeypatch):
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        outcome = start_run()
        session = _sync_session()
        ok_post = session.post.return_value
        failing_post = MagicMock()
        failing_post.__aenter__ = AsyncMock(
            side_effect=aiohttp.ClientConnectorError(MagicMock(), ConnectionRefusedError("refused"))
        )
        failing_post.__aexit__ = AsyncMock(return_value=None)
        session.post = MagicMock(side_effect=[failing_post, ok_post])
        result = await _analyze(session, push_key="pk")
        assert result.scan_path_responses[0].error is None
        assert outcome.exit_code() == 0

    @pytest.mark.asyncio
    @pytest.mark.parametrize("auth", ["snyk_token_tenant", "snyk_token_cli", "snyk_cli_proxy"])
    async def test_every_credential_shares_the_code(self, monkeypatch, auth):
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        if auth == "snyk_cli_proxy":
            monkeypatch.setenv("SNYK_CLI_USE", "true")
        else:
            monkeypatch.setenv("SNYK_TOKEN", "tok")
        tenant_url = "https://api.snyk.io/hidden/tenants/t/agent-scan/cli/analysis-machine?version=2026-11-27"
        payload = MagicMock()
        payload.model_dump_json = MagicMock(return_value="{}")
        cli_scan = (tenant_url, payload) if auth == "snyk_token_tenant" else None
        outcome = start_run()
        with patch("agent_scan.verify_api._cli_tenant_scan", new_callable=AsyncMock, return_value=cli_scan):
            await _analyze(_sync_session(status=403))
        assert outcome.exit_code() == 33

    @pytest.mark.asyncio
    async def test_no_auth_raises_snyk_token_error(self, monkeypatch, capsys):
        monkeypatch.delenv("SNYK_TOKEN", raising=False)
        monkeypatch.delenv("SNYK_CLI_USE", raising=False)
        with pytest.raises(SnykTokenError):
            await _analyze(_sync_session())
        # On stderr, so --json does not hide it.
        assert "set the SNYK_TOKEN environment variable" in capsys.readouterr().err


class TestDiscoveryExitCode:
    @pytest.mark.parametrize(
        ("error", "code"),
        [
            (RemoteDiscoveryError("x", "http_401", 401), 42),
            (RemoteDiscoveryError("x", "http_403", 403), 43),
            (RemoteDiscoveryError("x", "http_403", 403, firewall_error_id="ref-1"), 44),
            (RemoteDiscoveryError("x", "http_503", 503), 48),
            (RemoteDiscoveryError("too many rounds", "too_many_rounds"), 49),
            (asyncio.TimeoutError(), 41),
            (aiohttp.ClientConnectionError(), 40),
            (KeyError("ops"), 49),
            (MachineAuthError("token command failed"), 101),
            (RuntimeError("bug"), None),
        ],
    )
    def test_mapping(self, error, code):
        assert _discovery_exit_code(error) == code

    @pytest.mark.asyncio
    async def test_firewall_block_message_has_the_error_id(self):
        error = RemoteDiscoveryError("x", "http_403", 403, firewall_error_id="ref-1")
        with patch("agent_scan.pipelines.run_remote_discovery", AsyncMock(side_effect=error)):
            outcome = await discover_clients_remotely(MagicMock(), "https://api.snyk.io", "pk", None)
        assert outcome.exit_code == 44
        assert "ref-1" in outcome.exit_message


class TestCliExit:
    @staticmethod
    def _main(monkeypatch, scan):
        monkeypatch.setattr(sys, "argv", ["agent-scan", "scan", "--push-key", "pk"])
        monkeypatch.setattr(cli, "print_scan_inspect", AsyncMock(side_effect=scan))
        with pytest.raises(SystemExit) as excinfo:
            cli.main()
        return excinfo.value.code

    def test_recorded_fatal_sets_the_exit_code(self, monkeypatch, capsys):
        def scan(args):
            record_degraded(48, "Remote discovery failed (http_503)")
            record_fatal(28, "Could not reach analysis server: 503")

        assert self._main(monkeypatch, scan) == 28
        err = " ".join(capsys.readouterr().err.split())
        # The analysis failure printed its own message when it happened.
        assert "Could not reach analysis server" not in err
        assert "Exit code 28" in err

    def test_degraded_alone_sets_the_exit_code(self, monkeypatch, capsys):
        assert self._main(monkeypatch, lambda args: record_degraded(48, "Remote discovery failed")) == 48
        err = " ".join(capsys.readouterr().err.split())
        assert "Error: Remote discovery failed" in err
        assert "Exit code 48" in err

    def test_clean_scan_exits_0(self, monkeypatch):
        assert self._main(monkeypatch, None) == 0

    def test_no_auth_exits_100(self, monkeypatch):
        assert self._main(monkeypatch, SnykTokenError("not set")) == 100

    def test_tokens_file_error_exits_2(self, monkeypatch):
        assert self._main(monkeypatch, cli.TokensFileError("Could not read")) == 2

    def test_machine_auth_error_exits_with_its_code(self, monkeypatch):
        error = MachineAuthError("rejected", exit_code=route_code(Route.CONFIG, Failure.FORBIDDEN))
        assert self._main(monkeypatch, error) == 13

    def test_missing_identifier_exits_2(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["agent-scan", "scan"])
        monkeypatch.setattr(cli, "parse_control_servers", MagicMock(side_effect=cli.MissingIdentifierError("x")))
        with pytest.raises(SystemExit) as excinfo:
            cli.main()
        assert excinfo.value.code == 2

    @pytest.mark.asyncio
    async def test_unreadable_tokens_file_raises_without_its_content(self, tmp_path):
        path = tmp_path / "tokens.json"
        path.write_text('{"secret-token": 1}')
        args = cli.argparse.Namespace(mcp_oauth_tokens_path=str(path))
        with pytest.raises(cli.TokensFileError) as raised:
            await cli.run_scan(args)
        assert "secret-token" not in str(raised.value)


def _failed_analysis() -> ScanResponse:
    error = ScanError(message="x", is_failure=True, category="analysis_error")
    return ScanResponse(scan_path_responses=[ScanPathResponse(path="/p", error=error)])


class TestCiExit:
    @pytest.mark.asyncio
    async def test_failed_analysis_exits_with_its_code(self):
        start_run()
        record_fatal(38, "server error")
        with pytest.raises(SystemExit) as excinfo:
            cli._handle_ci_exit(_failed_analysis(), json_output=True)
        assert excinfo.value.code == 38

    @pytest.mark.asyncio
    async def test_ignored_analysis_failure_clears_the_code(self):
        outcome = start_run()
        record_fatal(38, "server error")
        cli._handle_ci_exit(_failed_analysis(), json_output=True, ignored_failure_codes={"X007"})
        assert outcome.exit_code() == 0

    @pytest.mark.asyncio
    async def test_ignored_analysis_failure_also_clears_discovery(self):
        # Nothing was uploaded, so the discovery failure is not the scan's result.
        outcome = start_run()
        record_degraded(48, "discovery")
        record_fatal(38, "server error")
        cli._handle_ci_exit(_failed_analysis(), json_output=True, ignored_failure_codes={"X007"})
        assert outcome.exit_code() == 0

    @pytest.mark.asyncio
    async def test_discovery_failure_does_not_fail_a_clean_run(self):
        # It has no failure code, so --ignore-failure-codes could not silence it.
        outcome = start_run()
        record_degraded(48, "discovery")
        cli._handle_ci_exit(ScanResponse(scan_path_responses=[ScanPathResponse(path="/p")]), json_output=True)
        assert outcome.exit_code() == 0

    @pytest.mark.asyncio
    async def test_failed_analysis_without_paths_keeps_its_code(self):
        # Nothing was inspected, so the failed analysis has no X007 entry to gate on.
        outcome = start_run()
        record_degraded(48, "discovery")
        record_fatal(38, "server error")
        cli._handle_ci_exit(ScanResponse(scan_path_responses=[]), json_output=True)
        assert outcome.exit_code() == 38

    @pytest.mark.asyncio
    async def test_discovery_failure_does_not_replace_the_analysis_code(self):
        start_run()
        record_degraded(48, "discovery")
        record_fatal(38, "server error")
        with pytest.raises(SystemExit) as excinfo:
            cli._handle_ci_exit(_failed_analysis(), json_output=True)
        assert excinfo.value.code == 38

    @pytest.mark.asyncio
    async def test_other_failures_exit_1(self):
        start_run()
        error = ScanError(message="x", is_failure=True, category="server_startup")
        response = ScanResponse(scan_path_responses=[ScanPathResponse(path="/p", error=error)])
        with pytest.raises(SystemExit) as excinfo:
            cli._handle_ci_exit(response, json_output=True)
        assert excinfo.value.code == 1


def _doc_table_codes(heading: str) -> set[int]:
    section = _DOC.read_text().split(heading, 1)[1].split("\n#", 1)[0]
    return {int(code) for code in re.findall(r"^\| `(\d+)` \|", section, re.MULTILINE)}


@pytest.mark.parametrize(
    ("heading", "codes"),
    [("### Steps", Route), ("### Failures", Failure), ("## Other codes", ExitCode)],
    ids=["steps", "failures", "other"],
)
def test_docs_list_every_code(heading, codes):
    assert _doc_table_codes(heading) == {int(code) for code in codes}

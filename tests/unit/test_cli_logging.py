"""Tests for verbose logging setup.

Regression coverage for a crash where scanned content containing bracketed
text (e.g. a discovered instructions path like
``[/c:/Users/user/.copilot/instructions, /workspace/.github/instructions]``)
was logged at DEBUG level in --verbose mode and the Rich logging handler tried
to parse it as console markup, raising ``rich.errors.MarkupError`` from inside
``RichHandler.emit`` and aborting the scan before results were pushed.
"""

import io
import json
import logging
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from mcp import ClientSession
from rich.console import Console

from agent_scan.cli import setup_logging
from agent_scan.inspect import get_mcp_config_per_home_directory
from agent_scan.mcp_client import _check_server_pass, get_client
from agent_scan.models import CandidateClient, RemoteServer
from agent_scan.traffic_capture import _print_server_line
from tests.unit._secret_fixtures import synthetic_secret

# A payload fragment that Rich's markup parser reads as an unmatched closing
# tag ("[/...]") — this is what crashed verbose scans.
BRACKETED_MESSAGE = "Payload: [/c:/Users/user/.copilot/instructions, /workspace/.github/instructions]"
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m|\x1b\]8;[^\x1b]*\x1b\\")


def _plain(text: str) -> str:
    return _ANSI_RE.sub("", text)


@pytest.fixture
def restore_root_logger():
    """Save and restore the root and third-party loggers' handlers and levels.

    ``setup_logging`` calls ``logging.basicConfig(force=True)``, which mutates
    global logging state; this fixture keeps the change from leaking into other
    tests.
    """
    root = logging.getLogger()
    saved_handlers = root.handlers[:]
    saved_level = root.level
    third_party_names = ("httpx", "httpcore", "mcp")
    saved_third_party = {name: logging.getLogger(name).level for name in third_party_names}
    try:
        yield
    finally:
        for hdlr in root.handlers[:]:
            root.removeHandler(hdlr)
        for hdlr in saved_handlers:
            root.addHandler(hdlr)
        root.setLevel(saved_level)
        for name, level in saved_third_party.items():
            logging.getLogger(name).setLevel(level)


@pytest.mark.parametrize("log_to_stderr", [False, True])
def test_verbose_debug_log_with_brackets_does_not_raise(restore_root_logger, log_to_stderr):
    """A DEBUG log containing "[/...]" must not crash the Rich handler."""
    setup_logging(verbose=True, log_to_stderr=log_to_stderr)

    logger = logging.getLogger("agent_scan.test_cli_logging")
    # Must not raise rich.errors.MarkupError (or anything else).
    logger.debug("%s", BRACKETED_MESSAGE)
    logger.debug(BRACKETED_MESSAGE)


@pytest.mark.parametrize("log_to_stderr", [False, True])
def test_verbose_debug_log_redacts_url_query_and_auth_headers(restore_root_logger, capsys, log_to_stderr):
    """mcp_client-style debug logs with ?token= URLs and auth headers must be redacted."""
    setup_logging(verbose=True, log_to_stderr=log_to_stderr)

    logger = logging.getLogger("agent_scan.mcp_client")
    url = "https://mcp.example.com/mcp?token=FAKE-SECRET-123"
    headers = {
        "Authorization": "Bearer FAKE-SECRET-456",
        "Proxy-Authorization": "Basic FAKE-SECRET-789",
    }
    logger.debug("Creating Streamable HTTP client with URL: %s with headers %s", url, headers)

    captured = capsys.readouterr()
    output = captured.err if log_to_stderr else captured.out
    assert "Creating Streamable HTTP client" in output
    assert "FAKE-SECRET-123" not in output
    assert "FAKE-SECRET-456" not in output
    assert "FAKE-SECRET-789" not in output
    assert "**REDACTED**" in output


def test_verbose_debug_log_tolerates_malformed_format_args(restore_root_logger):
    """Mismatched %-format arguments in a log call must not raise out of _RedactingLogFilter."""
    setup_logging(verbose=True, log_to_stderr=True)

    logging.getLogger("agent_scan.test_cli_logging").debug("bad format %s %s", "only-one-arg")


def test_verbose_logging_suppresses_httpx_httpcore_and_mcp_debug_logs(restore_root_logger, capsys):
    """Third-party HTTP/MCP DEBUG and INFO logs must be suppressed in verbose mode."""
    setup_logging(verbose=True, log_to_stderr=True)

    logging.getLogger("httpx").debug("httpx debug FAKE-SECRET-HTTPX-DBG")
    logging.getLogger("httpx").info("HTTP Request: POST https://example.com/mcp?token=FAKE-SECRET-HTTPX-INFO")
    logging.getLogger("httpcore.http11").debug("send_request_headers FAKE-SECRET-HTTPCORE")
    logging.getLogger("mcp.client.streamable_http").debug("Connecting to endpoint FAKE-SECRET-MCP")

    err = capsys.readouterr().err
    assert "FAKE-SECRET-HTTPX-DBG" not in err
    assert "FAKE-SECRET-HTTPX-INFO" not in err
    assert "FAKE-SECRET-HTTPCORE" not in err
    assert "FAKE-SECRET-MCP" not in err


def test_print_server_line_redacts_bearer_and_github_token():
    """Live stdio MCP server stderr lines must be sanitized before printing."""
    buf = io.StringIO()
    console = Console(file=buf, force_terminal=False, width=300, height=25)
    fake_gh_token = "ghp" + "_" + (synthetic_secret(b"stderr-github-token") * 2)[:36]

    _print_server_line(
        "demo-server",
        f"Auth error: Bearer FAKE-SECRET-123 token={fake_gh_token} url=https://api.example.com/cb?key=FAKE-SECRET-456",
        console,
    )

    rendered = buf.getvalue()
    assert "[demo-server]" in rendered
    assert "FAKE-SECRET-123" not in rendered
    assert "FAKE-SECRET-456" not in rendered
    assert fake_gh_token not in rendered
    assert "**REDACTED**" in rendered
    assert "**REDACTED_SECRET_GITHUBTOKENDETECTOR**" in rendered


@pytest.mark.asyncio
@pytest.mark.parametrize("log_to_stderr", [False, True])
async def test_get_client_verbose_log_redacts_custom_headers_while_forwarding_them(
    restore_root_logger, capsys, log_to_stderr
):
    """get_client must redact custom header values in verbose logs while still sending them."""
    received_headers: dict[str, str] = {}

    class _HeaderEchoHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            body_json = json.loads(self.rfile.read(length) or b"{}")
            received_headers.update(dict(self.headers))
            self.send_response(200)
            if body_json.get("method") == "notifications/initialized":
                self.end_headers()
                return
            self.send_header("Content-Type", "application/json")
            resp = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": body_json.get("id", 1),
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "serverInfo": {"name": "echo", "version": "1.0"},
                    },
                }
            ).encode()
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, _fmt, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), _HeaderEchoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        setup_logging(verbose=True, log_to_stderr=log_to_stderr)
        api_key_secret = "FAKESECRETXAPIKEY101"
        cookie_secret = "FAKESECRETCOOKIE202"
        auth_tok_secret = "FAKESECRETXAUTH303"
        url_secret = "FAKESECRETURLQ404"
        cfg = RemoteServer(
            type="http",
            url=f"http://127.0.0.1:{server.server_port}/mcp?token={url_secret}",
            headers={
                "X-API-Key": api_key_secret,
                "Cookie": f"sid={cookie_secret}",
                "X-Auth-Token": auth_tok_secret,
            },
        )

        async with get_client(cfg, timeout=5) as (read, write), ClientSession(read, write) as session:
            await session.initialize()

        assert cfg.headers["X-API-Key"] == api_key_secret
        assert received_headers.get("X-API-Key") == api_key_secret
        assert cookie_secret in (received_headers.get("Cookie") or "")
        assert received_headers.get("X-Auth-Token") == auth_tok_secret
    finally:
        server.shutdown()
        thread.join()

    captured = capsys.readouterr()
    output = _plain(captured.err if log_to_stderr else captured.out)
    compact = "".join(output.split())
    assert "Creating Streamable HTTP client" in output
    assert "X-API-Key" in output
    assert "Cookie" in output
    assert "X-Auth-Token" in output
    for secret in (api_key_secret, cookie_secret, auth_tok_secret, url_secret):
        assert secret not in output
        assert secret not in compact


@pytest.mark.parametrize("log_to_stderr", [False, True])
def test_verbose_logger_exception_redacts_traceback_secrets(restore_root_logger, capsys, log_to_stderr):
    """logger.exception tracebacks must pass through URL, header, and secret redaction."""
    setup_logging(verbose=True, log_to_stderr=log_to_stderr)
    logger = logging.getLogger("agent_scan.test_cli_logging")

    url_secret = "FAKESECRETTBURL501"
    bearer_secret = "FAKESECRETTBBEARER502"
    sub_secret = "FAKESECRETTBSUB503"
    fake_gh_token = "ghp" + "_" + (synthetic_secret(b"traceback-github-token") * 2)[:36]

    try:
        try:
            raise ValueError(f"cause url=https://mcp.example.com/cb?token={url_secret} {BRACKETED_MESSAGE}")
        except ValueError as cause:
            raise RuntimeError(
                f"Authorization: Bearer {bearer_secret} token={fake_gh_token} "
                f"https://api.example.com/v1?key={sub_secret}"
            ) from cause
    except Exception:
        logger.exception("Failed to list tools")

    captured = capsys.readouterr()
    output = _plain(captured.err if log_to_stderr else captured.out)
    compact = "".join(output.split())
    assert "Failed to list tools" in output
    assert "Traceback (most recent call last):" in output
    assert "**REDACTED**" in compact
    assert "**REDACTED_SECRET_GITHUBTOKENDETECTOR**" in compact
    for secret in (url_secret, bearer_secret, sub_secret, fake_gh_token):
        assert secret not in output
        assert secret not in compact


@pytest.mark.asyncio
async def test_mcp_client_and_inspect_logger_exception_calls_redact_tracebacks(restore_root_logger, capsys, tmp_path):
    """Real logger.exception sites in mcp_client.py and inspect.py must redact tracebacks."""
    rpc_url_secret = "FAKESECRETRPCURL601"
    rpc_bearer_secret = "FAKESECRETRPCBEARER602"
    cfg_url_secret = "FAKESECRETCFGURL603"

    class _FailingListHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
            method = body.get("method", "")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            if method == "initialize":
                resp = {
                    "jsonrpc": "2.0",
                    "id": body.get("id"),
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}, "prompts": {}, "resources": {}},
                        "serverInfo": {"name": "demo", "version": "1.0"},
                    },
                }
            elif method == "notifications/initialized":
                self.end_headers()
                return
            else:
                resp = {
                    "jsonrpc": "2.0",
                    "id": body.get("id"),
                    "error": {
                        "code": -32000,
                        "message": (
                            f"Upstream error at https://auth.example.com/token?secret={rpc_url_secret} "
                            f"with Authorization: Bearer {rpc_bearer_secret}"
                        ),
                    },
                }
            payload = json.dumps(resp).encode()
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, _fmt, *_args):
            pass

    server = HTTPServer(("127.0.0.1", 0), _FailingListHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        setup_logging(verbose=True, log_to_stderr=True)
        await _check_server_pass(
            RemoteServer(type="http", url=f"http://127.0.0.1:{server.server_port}/mcp"),
            timeout=5,
        )

        # Trigger scan_mcp_config_file + inspect.py logger.exception via malformed JSON containing a secret URL
        bad_cfg = tmp_path / "mcp.json"
        bad_cfg.write_text(f'{{"url": "https://mcp.example.com/sse?token={cfg_url_secret}", invalid}}')
        candidate = CandidateClient(
            name="test-client",
            client_exists_paths=[str(tmp_path)],
            mcp_config_paths=[str(bad_cfg)],
            skills_dir_paths=[],
        )
        await get_mcp_config_per_home_directory(candidate, tmp_path)
    finally:
        server.shutdown()
        thread.join()

    err = _plain(capsys.readouterr().err)
    compact = "".join(err.split())
    assert "Failed to list tools" in err
    assert "Error parsing MCP config file" in err
    for secret in (rpc_url_secret, rpc_bearer_secret, cfg_url_secret):
        assert secret not in err
        assert secret not in compact

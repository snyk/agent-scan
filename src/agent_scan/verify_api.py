import asyncio
import getpass
import gzip
import html
import logging
import os
import ssl
import sys
import traceback
from pathlib import Path
from typing import Any, Literal, get_args
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import aiohttp
import certifi
import rich
from mcp.types import Prompt, Resource, ResourceTemplate, Tool
from pydantic import BaseModel, ValidationError, field_validator
from rich.markup import escape

from agent_scan.exit_codes import (
    ExitCode,
    Failure,
    Route,
    failure_for_exception,
    failure_for_status,
    record_fatal,
    route_code,
)
from agent_scan.machine_auth import SYNC_ANALYSIS_ERROR, AuthRetry, MachineAuthError, MachineCredential
from agent_scan.models.api.common import ScanUserInfo
from agent_scan.models.api.v20260710 import (
    McpEntitySummary,
    McpServerRequest,
    McpServerRiskResponse,
    ScanPathResponse,
    ScanRequest,
    ScanResponse,
    SkillFileSummary,
    SkillRequest,
    SkillRiskResponse,
)
from agent_scan.models.errors import ScanError
from agent_scan.models.inspect import InspectedPath
from agent_scan.models.mcp import Entity
from agent_scan.skills_upload import revision_scan_request, upload_skills
from agent_scan.snyk_token_auth import SnykTokenCredential, resolve_cli_tenant
from agent_scan.utils import get_environment, get_relative_path
from agent_scan.well_known_clients import get_client_from_path

logger = logging.getLogger(__name__)


def build_scan_request(
    inspected_paths: list[InspectedPath],
    scan_user_info: ScanUserInfo | None = None,
    scan_metadata: dict[str, Any] | None = None,
) -> ScanRequest:
    """Convert inspection results into a v2026-07-10 scan request.

    The versioned API models own the structural conversion from inspection-domain
    models to wire models. This transport boundary additionally makes each top-level
    path home-relative. Per-component ``config_path`` and ``installation_path``
    remain absolute because the backend forwards them to Maverick as the asset
    location.

    ``analyze_machine`` sends this request directly to the v2026-07-10 API.
    """
    request = ScanRequest.from_inspected_paths(
        inspected_paths,
        scan_user_info=scan_user_info,
        scan_metadata=scan_metadata,
    )
    for inspected_path, path_request in zip(inspected_paths, request.scan_path_requests, strict=True):
        path_request.client = get_client_from_path(inspected_path.path) or path_request.client or inspected_path.path
        path_request.path = get_relative_path(path_request.path)
    return request


class SnykTokenError(Exception):
    """Raised when SNYK_TOKEN is required but not set. Handled at top level to exit without traceback."""


# Sync push-key endpoint suffix and its async counterpart.
_SYNC_ANALYSIS_PATH = "/hidden/mcp-scan/analysis-machine"
_ASYNC_ANALYSIS_PATH = "/hidden/agent-scan/async/analysis"
_AGENT_SCAN_CONFIG_PATH = "/hidden/agent-scan/config"
_ANALYSIS_API_VERSION = "2026-07-10"
# The same routes under /hidden/tenants/{tenant_id}, for machine auth.
_TENANT_ASYNC_ANALYSIS_PATH = "/agent-scan/async/analysis"
_TENANT_AGENT_SCAN_CONFIG_PATH = "/agent-scan/config"
# SNYK_TOKEN scans under the user's tenant; synchronous.
_TENANT_CLI_ANALYSIS_PATH = "/agent-scan/cli/analysis-machine"
_REVISION_ANALYSIS_API_VERSION = "2026-11-27"


async def _cli_tenant_scan(
    payload: ScanRequest,
    analysis_url: str,
    snyk_token: str,
    trace_configs: list | None,
    skip_ssl_verify: bool,
    home_dirs: list[Path] | None,
) -> tuple[str, BaseModel] | None:
    """URL and v2026-11-27 body for a SNYK_TOKEN scan, or None to use the older CLI route.

    Picks the tenant and uploads skills to a sealed revision in it. The route requires
    the revision even with no skills.
    """
    base_url = discovery_base_url(analysis_url)
    async with backend_client_session(trace_configs, skip_ssl_verify) as session:
        tenant_id = await resolve_cli_tenant(session, base_url, snyk_token)
        if tenant_id is None:
            return None
        credential = SnykTokenCredential(base_url=base_url, tenant_id=tenant_id, token=snyk_token)
        upload = await upload_skills(payload, credential, session, home_dirs, always_create_revision=True)
    if upload.revision_id is None:
        return None
    url = f"{credential.tenant_path(_TENANT_CLI_ANALYSIS_PATH)}?version={_REVISION_ANALYSIS_API_VERSION}"
    return url, revision_scan_request(payload, upload)


def _force_analysis_api_version(analysis_url: str) -> str:
    """Use the API version implemented by this Agent Scan release.

    ``--analysis-url`` selects the server, not the wire contract. Allowing its
    query string to select a legacy version can pair the v2026 request model
    with a v2025 response, which the client cannot deserialize.
    """
    parsed = urlsplit(analysis_url)
    query = [(name, value) for name, value in parse_qsl(parsed.query, keep_blank_values=True) if name != "version"]
    query.append(("version", _ANALYSIS_API_VERSION))
    return urlunsplit(parsed._replace(query=urlencode(query)))


RETRYABLE_TRANSPORT_EXCEPTIONS = (
    TimeoutError,
    # A separate class before Python 3.11; aiohttp raises it on request timeouts.
    asyncio.TimeoutError,
    aiohttp.ClientConnectionError,
    aiohttp.ClientPayloadError,
)

# Sync analysis records usage for every request it runs, so it only retries failures to
# connect, which happen before the request is sent, and timeouts, as it always has.
_SYNC_RETRYABLE_EXCEPTIONS = (TimeoutError, asyncio.TimeoutError, aiohttp.ClientConnectorError)

_CONFIG_REQUEST_TIMEOUT = 5


def _warn_async_results_not_shown(machine_mode: bool = False) -> None:
    """Notify users that async scans return no local results.

    Push-key users can opt into local results. Machine mode has no synchronous route,
    so the hint to re-run with --show-analysis-results is left out there.
    """
    message = (
        "Warning: This scan was submitted for asynchronous analysis, so results are processed on the "
        "Snyk side and will not be shown here."
    )
    if not machine_mode:
        message += " Re-run with --show-analysis-results to run the analysis synchronously and display results locally."
    rich.print(f"[yellow]{message}[/yellow]", file=sys.stderr)


def _print_scan_sent_success(user_info: ScanUserInfo) -> None:
    """Print confirmation that scan was sent with identity details."""
    parts: list[str] = []
    if user_info.identifier:
        parts.append(f"machine id: {escape(user_info.identifier)}")
    if user_info.hostname:
        parts.append(f"hostname: {escape(user_info.hostname)}")
    if user_info.username:
        username = ", ".join(escape(u) for u in user_info.username)
        parts.append(f"user: {username}")
    details = f" ({', '.join(parts)})" if parts else ""
    rich.print(f"[green]Scan sent successfully[/green]{details}")


RemoteDiscoveryMode = Literal["off", "shadow", "on"]


class AgentScanConfig(BaseModel):
    """Per-tenant runtime toggles from ``/hidden/agent-scan/config``. Every toggle defaults to off."""

    async_analysis_enabled: bool = False
    # off: local discovery. shadow: local, plus remote for comparison. on: remote only.
    remote_discovery_mode: RemoteDiscoveryMode = "off"
    # Machine-auth async scans upload skill files to a revision and send v2026-11-27.
    skills_upload_revision_enabled: bool = False

    @field_validator("remote_discovery_mode", mode="before")
    @classmethod
    def _unknown_mode_is_off(cls, value: Any) -> Any:
        # A newer backend may add modes; an old CLI treats them as off.
        return value if value in get_args(RemoteDiscoveryMode) else "off"


def agent_scan_config_url(analysis_url: str) -> str:
    return _force_analysis_api_version(analysis_url).replace(_SYNC_ANALYSIS_PATH, _AGENT_SCAN_CONFIG_PATH)


def discovery_base_url(analysis_url: str) -> str:
    """Scheme and host of the analysis URL; the discovery service lives on the same gateway."""
    parsed = urlsplit(analysis_url)
    return urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))


async def fetch_agent_scan_config(
    analysis_url: str,
    push_key: str | None,
    trace_configs: list | None = None,
    skip_ssl_verify: bool = False,
    max_retries: int = 2,
    machine_auth: MachineCredential | None = None,
) -> AgentScanConfig:
    """Fetch the tenant's runtime config.

    With ``machine_auth`` it reads the tenant route with the machine token,
    otherwise the push-key route on the analysis server. A token refreshed after
    a 401 stays in ``machine_auth`` for the rest of the scan.

    With the push key it returns the all-off default on any error, non-2xx, or after
    exhausting retries, so callers fall back to legacy discovery and synchronous analysis.
    With ``machine_auth`` those failures raise MachineAuthError instead: the defaults would
    send the scan to synchronous analysis with the push key, and machine mode never falls
    back to it. Transient failures (5xx, connection issues, timeouts) are retried with
    exponential backoff; 4xx are not.
    """

    def unavailable(reason: str, failure: Failure) -> AgentScanConfig:
        if machine_auth is not None:
            raise MachineAuthError(
                f"Could not read the Agent Scan config from the tenant route ({reason}).",
                exit_code=route_code(Route.CONFIG, failure),
            )
        # The push-key scan goes on with the defaults, so this does not change the exit code.
        logger.warning("%s; using defaults.", reason)
        return AgentScanConfig()

    if machine_auth is not None:
        config_url = machine_auth.tenant_url(_TENANT_AGENT_SCAN_CONFIG_PATH)
    else:
        config_url = agent_scan_config_url(analysis_url)
    push_headers = {"X-Push-Key": push_key or ""}
    auth_retry = AuthRetry(machine_auth)
    last_failure = Failure.CONNECTION
    attempt = 0
    while attempt < max_retries:
        try:
            async with backend_client_session(trace_configs, skip_ssl_verify) as session:
                async with session.get(
                    config_url,
                    headers=machine_auth.headers if machine_auth is not None else push_headers,
                    timeout=aiohttp.ClientTimeout(total=_CONFIG_REQUEST_TIMEOUT),
                ) as response:
                    if response.status == 200:
                        try:
                            return AgentScanConfig.model_validate(await response.json())
                        except (ValueError, ValidationError) as e:
                            return unavailable(f"Agent Scan config response is invalid ({e})", Failure.INVALID_RESPONSE)
                    if await auth_retry.should_retry(response.status):
                        logger.info("Agent Scan config got 401; retrying with a fresh machine token.")
                        continue
                    if response.status < 500:
                        if error_id := await _firewall_error_id_from_response(response):
                            return unavailable(
                                f"blocked by Snyk's web application firewall; share error ID {error_id} "
                                "with Snyk support",
                                Failure.FIREWALL_BLOCK,
                            )
                        return unavailable(
                            f"Agent Scan config request returned {response.status}",
                            failure_for_status(response.status),
                        )
                    last_failure = Failure.SERVER_ERROR
                    logger.warning(
                        "Agent Scan config request returned %s (attempt %d/%d).",
                        response.status,
                        attempt + 1,
                        max_retries,
                    )
        except RETRYABLE_TRANSPORT_EXCEPTIONS as e:
            last_failure = failure_for_exception(e)
            logger.warning("Agent Scan config request failed (attempt %d/%d): %s", attempt + 1, max_retries, e)
        except aiohttp.ClientError as e:
            # Non-transient error (e.g. malformed URL, or a 200 that is not JSON): retrying will not help.
            return unavailable(f"Agent Scan config request failed ({e})", failure_for_exception(e))

        if attempt < max_retries - 1:
            await asyncio.sleep(2**attempt)  # 1s, 2s, ...
        attempt += 1

    return unavailable(f"Agent Scan config request failed after {max_retries} attempt(s)", last_failure)


async def _response_detail(response: aiohttp.ClientResponse) -> str | None:
    """Return the backend's `detail` error message, if any."""
    try:
        data = await response.json(content_type=None)
    except (aiohttp.ClientError, TimeoutError, ValueError):
        return None
    detail = data.get("detail") if isinstance(data, dict) else None
    return detail if isinstance(detail, str) and detail else None


_FIREWALL_DENIED_MARKER = "<h1>access denied</h1>"
_FIREWALL_REFERENCE_MARKER = "reference&#32;&#35;"


def _firewall_block_error_id(status: int, body: str) -> str | None:
    """Error ID of a web application firewall deny page, "unknown" if missing, None if not a block."""
    lowered = body.lower()
    if status != 403 or _FIREWALL_DENIED_MARKER not in lowered:
        return None
    start = lowered.find(_FIREWALL_REFERENCE_MARKER)
    if start < 0:
        return "unknown"
    raw = body[start + len(_FIREWALL_REFERENCE_MARKER) :].split("<", 1)[0]
    # The page comes from outside the backend, so keep the ID short.
    return html.unescape(raw).strip()[:64] or "unknown"


async def _firewall_error_id_from_response(response: aiohttp.ClientResponse) -> str | None:
    """Error ID if the firewall blocked the request, else None."""
    if response.status != 403:
        return None
    try:
        body = await response.text(errors="replace")
    except (aiohttp.ClientError, TimeoutError):
        return None
    return _firewall_block_error_id(response.status, body) if isinstance(body, str) else None


async def _firewall_block_from_response(response: aiohttp.ClientResponse) -> str | None:
    """If the firewall blocked the request, print why and return a short error, else None."""
    error_id = await _firewall_error_id_from_response(response)
    if error_id is None:
        return None
    rich.print(
        "[bold red]The scan upload was blocked by Snyk's web application firewall. "
        "Content in a scanned skill or MCP server can look like an attack and trigger this. "
        f"Please contact Snyk support and share this error ID: {escape(error_id)}[/bold red]",
        file=sys.stderr,
    )
    return f"Scan upload blocked by Snyk's web application firewall (error ID: {error_id})."


async def _submit_async_analysis(
    async_url: str,
    payload: BaseModel,
    base_headers: dict[str, str],
    identifier: str | None,
    trace_configs: list | None,
    skip_ssl_verify: bool,
    max_retries: int = 3,
    unauthorized_text: str = "Unauthorized. Please check your push key.",
    machine_auth: MachineCredential | None = None,
) -> tuple[bool, str | None, Exception | None, Failure | None]:
    """Stream the gzipped payload to the async accept endpoint.

    Retries transient transport failures and 5xx responses with exponential
    backoff, mirroring the synchronous path. 4xx responses are deterministic
    and are not retried, except a 401 with ``machine_auth``: that is retried
    once with a fresh machine token, when the token command prints a new one.
    A failing token command is returned as an error, not raised.

    Returns:
        (success, error_message, exception, failure) tuple. ``failure`` picks the
        exit code; it is None on success and when the token command failed.
    """
    body = gzip.compress(payload.model_dump_json().encode("utf-8"))
    headers = {
        **base_headers,
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
    }
    if identifier:
        headers["X-Scan-User-Id"] = identifier

    last_error_text: str | None = None
    last_exc: Exception | None = None
    last_failure = Failure.CONNECTION
    auth_retry = AuthRetry(machine_auth)
    attempt = 0

    while attempt < max_retries:
        try:
            async with backend_client_session(trace_configs, skip_ssl_verify) as session:
                async with session.post(
                    async_url,
                    data=body,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=75),
                ) as response:
                    if response.status == 202:
                        logger.info("Scan accepted for asynchronous analysis.")
                        return True, None, None, None
                    if response.status == 401:
                        try:
                            retry = await auth_retry.should_retry(response.status)
                        except MachineAuthError as e:
                            error_text = f"{unauthorized_text} Refreshing the machine token failed: {e}"
                            logger.error(error_text)
                            return False, error_text, e, None
                        if retry and machine_auth is not None:
                            logger.info("Async analysis got 401; retrying with a fresh machine token.")
                            headers.update(machine_auth.headers)
                            continue
                        error_text = unauthorized_text
                        logger.error(error_text)
                        return False, error_text, None, Failure.UNAUTHORIZED
                    if response.status == 413:
                        error_text = (
                            "Analysis scope too large (e.g. too many or very large MCP servers/skills). "
                            "Please consider scanning individual MCP servers or skill directories."
                        )
                        logger.error(error_text)
                        return False, error_text, None, Failure.TOO_LARGE
                    if firewall_block := await _firewall_block_from_response(response):
                        return False, firewall_block, None, Failure.FIREWALL_BLOCK
                    if response.status < 500:
                        # Deterministic client error (e.g. 400/403): retrying won't help.
                        detail = await _response_detail(response) or response.reason
                        error_text = (
                            f"The analysis server returned an error for your request: {response.status} - {detail}"
                        )
                        logger.error("Async analysis returned status %s; not retrying.", response.status)
                        return False, error_text, None, failure_for_status(response.status)

                    detail = await _response_detail(response) or response.reason
                    last_error_text = f"Could not reach analysis server: {response.status} - {detail}"
                    last_failure = Failure.SERVER_ERROR
                    logger.warning(
                        "Async analysis returned status %s (attempt %d/%d).",
                        response.status,
                        attempt + 1,
                        max_retries,
                    )
        except RETRYABLE_TRANSPORT_EXCEPTIONS as e:
            last_exc = e
            last_failure = failure_for_exception(e)
            if isinstance(e, TimeoutError):
                last_error_text = f"API timeout while scanning discovered servers: {e}"
            else:
                last_error_text = f"Could not reach analysis server: {e}"
            logger.warning(
                "Async analysis request failed (attempt %d/%d): %s",
                attempt + 1,
                max_retries,
                e,
            )
        except aiohttp.ClientError as e:
            # Non-transient transport error (e.g. malformed URL): retrying will not help.
            error_text = f"Could not reach analysis server: {e}"
            logger.error("Async analysis request failed: %s", e)
            return False, error_text, e, failure_for_exception(e)

        if attempt < max_retries - 1:
            backoff_time = 2**attempt  # 1s, 2s, 4s
            await asyncio.sleep(backoff_time)
        attempt += 1

    error_text = f"Tried calling verification api {max_retries} times. Could not reach analysis server."
    if last_error_text:
        error_text += f" Last error: {last_error_text}"
    logger.error("Async analysis submission failed after %d attempt(s).", max_retries)
    return False, error_text, last_exc, last_failure


def _entity_summary(entity: Entity) -> McpEntitySummary:
    if isinstance(entity, Tool):
        entity_type = "tool"
    elif isinstance(entity, Prompt):
        entity_type = "prompt"
    elif isinstance(entity, Resource):
        entity_type = "resource"
    elif isinstance(entity, ResourceTemplate):
        entity_type = "resource_template"
    else:
        raise ValueError(f"Unknown entity type: {type(entity)}")
    return McpEntitySummary(name=entity.name, type=entity_type)


def _skill_file_summary(path: str) -> SkillFileSummary:
    lowered = path.lower()
    if lowered.endswith(".md"):
        file_type = "instruction"
    elif lowered.rsplit(".", 1)[-1] in ("py", "js", "ts", "sh"):
        file_type = "script"
    else:
        file_type = "asset"
    return SkillFileSummary(name=path, type=file_type)


def _accepted_server_response(server: McpServerRequest) -> McpServerRiskResponse:
    return McpServerRiskResponse(
        name=server.name,
        entities=[_entity_summary(entity) for entity in server.signature.entities] if server.signature else [],
        error=server.error.model_copy(deep=True) if server.error else None,
    )


def _accepted_skill_response(skill: SkillRequest) -> SkillRiskResponse:
    return SkillRiskResponse(
        name=skill.name,
        files=[_skill_file_summary(file.path) for file in skill.files],
        error=skill.error.model_copy(deep=True) if skill.error else None,
    )


def _accepted_async_response(request: ScanRequest) -> ScanResponse:
    """Represent paths accepted for async analysis without fabricating risks."""

    return ScanResponse(
        scan_path_responses=[
            ScanPathResponse(
                client=path.client,
                path=path.path,
                server_risks=[_accepted_server_response(server) for server in path.servers],
                skill_risks=[_accepted_skill_response(skill) for skill in path.skills],
                error=path.error.model_copy(deep=True) if path.error else None,
            )
            for path in request.scan_path_requests
        ]
    )


def get_hostname() -> str:
    ci_hostname = os.getenv("AGENT_SCAN_CI_HOSTNAME")
    if get_environment() == "ci" and ci_hostname:
        return ci_hostname
    else:
        try:
            return os.uname().nodename
        except Exception:
            return "unknown"


def get_username() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def setup_aiohttp_debug_logging(verbose: bool) -> list[aiohttp.TraceConfig]:
    """Setup detailed aiohttp logging and tracing for debugging purposes."""
    # Enable aiohttp internal logging
    aiohttp_logger = logging.getLogger("aiohttp")
    aiohttp_logger.setLevel(logging.DEBUG)
    aiohttp_client_logger = logging.getLogger("aiohttp.client")
    aiohttp_client_logger.setLevel(logging.DEBUG)

    # Create trace config for detailed aiohttp logging
    trace_config = aiohttp.TraceConfig()

    if verbose:
        return []

    async def on_request_start(session, trace_config_ctx, params):
        logger.debug("aiohttp: Starting request %s %s", params.method, params.url)

    async def on_request_end(session, trace_config_ctx, params):
        logger.debug("aiohttp: Request completed %s %s -> %s", params.method, params.url, params.response.status)

    async def on_connection_create_start(session, trace_config_ctx, params):
        logger.debug("aiohttp: Creating connection")

    async def on_connection_create_end(session, trace_config_ctx, params):
        logger.debug("aiohttp: Connection created")

    async def on_dns_resolvehost_start(session, trace_config_ctx, params):
        logger.debug("aiohttp: Starting DNS resolution for %s", params.host)

    async def on_dns_resolvehost_end(session, trace_config_ctx, params):
        logger.debug("aiohttp: DNS resolution completed for %s", params.host)

    async def on_connection_queued_start(session, trace_config_ctx, params):
        logger.debug("aiohttp: Connection queued")

    async def on_connection_queued_end(session, trace_config_ctx, params):
        logger.debug("aiohttp: Connection dequeued")

    async def on_request_exception(session, trace_config_ctx, params):
        logger.error("aiohttp: Request exception for %s %s: %s", params.method, params.url, params.exception)
        # Check if it's an SSL-related exception
        if hasattr(params.exception, "__class__"):
            exc_name = params.exception.__class__.__name__
            if "ssl" in exc_name.lower() or "certificate" in str(params.exception).lower():
                logger.error("aiohttp: SSL/Certificate error detected: %s", params.exception)

    async def on_request_redirect(session, trace_config_ctx, params):
        logger.debug(
            "aiohttp: Request redirected from %s %s to %s",
            params.method,
            params.url,
            params.response.headers.get("Location", "unknown"),
        )

    trace_config.on_request_start.append(on_request_start)
    trace_config.on_request_end.append(on_request_end)
    trace_config.on_connection_create_start.append(on_connection_create_start)
    trace_config.on_connection_create_end.append(on_connection_create_end)
    trace_config.on_dns_resolvehost_start.append(on_dns_resolvehost_start)
    trace_config.on_dns_resolvehost_end.append(on_dns_resolvehost_end)
    trace_config.on_connection_queued_start.append(on_connection_queued_start)
    trace_config.on_connection_queued_end.append(on_connection_queued_end)
    trace_config.on_request_exception.append(on_request_exception)
    trace_config.on_request_redirect.append(on_request_redirect)

    return [trace_config]


# Environment variables that may point to an additional CA certificate (or bundle)
# to trust. The Snyk CLI runs agent-scan behind a local authenticating reverse proxy
# and exports these variables pointing at the proxy's self-signed certificate. Loading
# them lets proxied TLS calls succeed without requiring --skip-ssl-verify.
_CA_CERT_ENV_VARS = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS")


def load_extra_ca_certs(ssl_context: ssl.SSLContext) -> None:
    """Trust additional CA certificates referenced by environment variables.

    Certificates are added on top of the existing (certifi) trust store rather than
    replacing it, so both public endpoints and the Snyk CLI's proxy are trusted.
    Missing or invalid files are logged and skipped rather than raising.
    """
    loaded: set[str] = set()
    for env_var in _CA_CERT_ENV_VARS:
        cert_path = os.environ.get(env_var)
        if not cert_path:
            continue
        real_path = os.path.realpath(cert_path)
        if real_path in loaded:
            continue
        if not os.path.isfile(real_path):
            logger.warning("Ignoring %s: certificate file not found at %s", env_var, cert_path)
            continue
        try:
            ssl_context.load_verify_locations(cafile=real_path)
            loaded.add(real_path)
            logger.debug("Loaded extra CA certificate from %s (%s)", env_var, cert_path)
        except (ssl.SSLError, OSError) as exc:
            logger.warning("Failed to load CA certificate from %s (%s): %s", env_var, cert_path, exc)


def setup_tcp_connector(skip_ssl_verify: bool = False) -> aiohttp.TCPConnector:
    """
    Setup a TCP connector with SSL settings.

    When skip_ssl_verify is True, disable SSL verification and hostname checking.
    Otherwise, use a secure default SSL context with certifi CA and TLSv1.2+, extended
    with any additional CA certificates referenced by the environment (see
    load_extra_ca_certs) so calls proxied through the Snyk CLI are trusted.
    """
    if skip_ssl_verify:
        # Disable SSL verification at the connector level
        return aiohttp.TCPConnector(ssl=False, enable_cleanup_closed=True)

    ssl_context = ssl.create_default_context(cafile=certifi.where())
    ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
    load_extra_ca_certs(ssl_context)
    connector = aiohttp.TCPConnector(ssl=ssl_context, enable_cleanup_closed=True)
    return connector


def backend_client_session(trace_configs: list | None = None, skip_ssl_verify: bool = False) -> aiohttp.ClientSession:
    """Build a ClientSession with the shared connector, tracing and proxy settings.

    Shared by every outbound call to the Snyk backend (analysis and Agent Guard hook
    events alike) so they all get the same trust posture: certifi plus any CA the
    environment points at via load_extra_ca_certs.
    """
    return aiohttp.ClientSession(
        trace_configs=trace_configs,
        connector=setup_tcp_connector(skip_ssl_verify=skip_ssl_verify),
        trust_env=True,
    )


async def analyze_machine(
    inspected_paths: list[InspectedPath],
    analysis_url: str,
    identifier: str | None,
    additional_headers: dict | None = None,
    verbose: bool = False,
    skip_pushing: bool = False,
    push_key: str | None = None,
    max_retries: int = 3,
    skip_ssl_verify: bool = False,
    raise_on_error: bool = False,
    scan_context: dict | None = None,
    scanned_usernames: list[str] | None = None,
    show_analysis_results: bool = False,
    agent_scan_config: AgentScanConfig | None = None,
    machine_auth: MachineCredential | None = None,
    home_dirs: list[Path] | None = None,
) -> ScanResponse:
    """
    Analyze the scan paths with the analysis server.

    Args:
        inspected_paths: Local MCP server and skill inspection results to analyze
        analysis_url: URL of the analysis server
        identifier: Identifier for the user
        additional_headers: Additional headers to send to the analysis server
        verbose: Whether to enable verbose logging
        skip_pushing: Whether to skip pushing the scan to the backend
        max_retries: Maximum number of retry attempts
        skip_ssl_verify: Whether to skip SSL verification
        scan_context: Optional dict containing scan metadata to include in the request
        show_analysis_results: Force synchronous analysis so results are returned instead of
            submitting asynchronously (push-key tenants default to async)
        agent_scan_config: Config already fetched for this push key; fetched here when omitted
        machine_auth: Machine token for the tenant routes. It replaces the push key for the
            config and async analysis, and the token is refreshed before the async submit.
            A failed async submit raises MachineAuthError with the route's exit code.
            Synchronous analysis (the tenant config disables async, or results are shown) has
            no tenant route, so machine mode always fails it
        home_dirs: Scanned homes. Skill files are uploaded relative to these (default: the
            current user's home) for SNYK_TOKEN scans, and for machine-auth scans when the
            config sets ``skills_upload_revision_enabled``
    """
    analysis_url = _force_analysis_api_version(analysis_url)
    logger.debug(f"Analyzing scan path with URL: {analysis_url}")

    # for analysis server we never push personal information
    user_info = ScanUserInfo(
        hostname=get_hostname(),
        machine_serial=os.getenv("MACHINE_SERIAL", "").strip() or None,
        username=scanned_usernames if scanned_usernames else [get_username()],
        identifier=identifier,
        ip_address=None,
        anonymous_identifier=None,
    )

    payload = build_scan_request(
        inspected_paths,
        scan_user_info=user_info,
        scan_metadata=scan_context if scan_context else None,
    )
    logger.debug("Payload: %s", payload.model_dump_json())
    trace_configs = setup_aiohttp_debug_logging(verbose=verbose)
    headers = {
        "Content-Type": "application/json",
        "X-Environment": os.getenv("AGENT_SCAN_ENVIRONMENT", "production"),
    }

    if additional_headers:
        headers.update(additional_headers)
    if skip_pushing:
        headers["X-Push"] = "skip"

    snyk_token = os.getenv("SNYK_TOKEN")
    if (push_key or machine_auth) and not show_analysis_results:
        # Enterprise MDM mode: the tenant config picks async or sync analysis.
        if agent_scan_config is None:
            agent_scan_config = await fetch_agent_scan_config(
                analysis_url, push_key, trace_configs, skip_ssl_verify, machine_auth=machine_auth
            )
        if agent_scan_config.async_analysis_enabled:
            body: BaseModel = payload
            if machine_auth is not None:
                # The token from the start of the scan may have expired by now.
                await machine_auth.refresh()
                if agent_scan_config.skills_upload_revision_enabled:
                    async with backend_client_session(trace_configs, skip_ssl_verify) as session:
                        upload = await upload_skills(payload, machine_auth, session, home_dirs)
                    body = revision_scan_request(payload, upload)
                    async_url = (
                        f"{machine_auth.tenant_path(_TENANT_ASYNC_ANALYSIS_PATH)}"
                        f"?version={_REVISION_ANALYSIS_API_VERSION}"
                    )
                else:
                    async_url = machine_auth.tenant_url(_TENANT_ASYNC_ANALYSIS_PATH)
                async_headers = {**headers, **machine_auth.headers}
                unauthorized_text = "Unauthorized. Please check the machine credential of this installation."
            else:
                async_url = analysis_url.replace(_SYNC_ANALYSIS_PATH, _ASYNC_ANALYSIS_PATH)
                async_headers = {**headers, "X-Push-Key": push_key or ""}
                unauthorized_text = "Unauthorized. Please check your push key."
            success, error_text, exc, failure = await _submit_async_analysis(
                async_url,
                body,
                async_headers,
                identifier,
                trace_configs,
                skip_ssl_verify,
                max_retries,
                unauthorized_text=unauthorized_text,
                machine_auth=machine_auth,
            )
            if success:
                _warn_async_results_not_shown(machine_mode=machine_auth is not None)
                _print_scan_sent_success(user_info)
                return _accepted_async_response(payload)
            error_text = error_text or "Could not reach analysis server."
            if machine_auth is not None:
                # Installer-scheduled runs read the exit code, so a failed submit fails the scan.
                if failure is None:
                    raise MachineAuthError(error_text)
                raise MachineAuthError(error_text, exit_code=route_code(Route.ASYNC_ANALYSIS, failure))
            if raise_on_error:
                raise RuntimeError(error_text)
            return _analysis_error_response(
                payload,
                error_text,
                exc,
                exit_code=route_code(Route.ASYNC_ANALYSIS, failure or Failure.CONNECTION),
            )

    if machine_auth is not None:
        # Synchronous analysis has no tenant route. Machine mode never uses the push key,
        # SNYK_TOKEN or the Snyk CLI proxy instead. run_scan stops before this; direct
        # callers get an error response.
        error_text = SYNC_ANALYSIS_ERROR
        if raise_on_error:
            raise RuntimeError(error_text)
        return _analysis_error_response(payload, error_text, exit_code=ExitCode.MACHINE_SYNC_ANALYSIS)

    sync_body: BaseModel = payload
    cli_tenant_route = False
    route = Route.SYNC_ANALYSIS
    if push_key:
        # Enterprise MDM mode with push key
        # The analysis_url in this case has authentication through push_key (not on api-gateway)
        headers["X-Push-Key"] = push_key
    elif snyk_token:
        # CLI mode with SNYK_TOKEN environment variable for authentication
        cli_scan = await _cli_tenant_scan(payload, analysis_url, snyk_token, trace_configs, skip_ssl_verify, home_dirs)
        if cli_scan is not None:
            analysis_url, sync_body = cli_scan
            cli_tenant_route = True
        else:
            analysis_url = analysis_url.replace(
                "/hidden/mcp-scan/analysis-machine", "/hidden/mcp-scan/cli/analysis-machine"
            )
        headers["Authorization"] = f"token {snyk_token}"
    elif os.getenv("SNYK_CLI_USE", "false").lower() == "true":
        # Snyk CLI mode with authentication through the proxy
        # Update the analysis_url to use the use the api gateway authenticated endpoint
        analysis_url = analysis_url.replace(
            "/hidden/mcp-scan/analysis-machine", "/hidden/mcp-scan/cli/analysis-machine"
        )
    else:
        rich.print(
            "[bold red]To use Agent Scan, set the SNYK_TOKEN environment variable. "
            "To get a token, go to https://app.snyk.io/account (API Token -> KEY -> click to show).[/bold red]",
            file=sys.stderr,
        )
        raise SnykTokenError("SNYK_TOKEN environment variable not set")

    error_text = "Could not reach analysis server."
    last_failure = Failure.CONNECTION
    for attempt in range(max_retries):
        try:
            async with backend_client_session(trace_configs, skip_ssl_verify) as session:
                async with session.post(
                    analysis_url,
                    data=sync_body.model_dump_json(),
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=180),
                ) as response:
                    if firewall_block := await _firewall_block_from_response(response):
                        return _analysis_error_response(
                            payload, firewall_block, exit_code=route_code(route, Failure.FIREWALL_BLOCK)
                        )
                    response.raise_for_status()
                    if response.status != 200:
                        error_text = f"The analysis server returned an unexpected status: {response.status}"
                        return _analysis_error_response(
                            payload, error_text, exit_code=route_code(route, Failure.INVALID_RESPONSE)
                        )
                    response_data: ScanResponse | None = None
                    try:
                        response_data = ScanResponse.model_validate_json(await response.text())
                    except ValidationError as e:
                        error_text = f"The analysis server returned an invalid response: {e.error_count()} error(s)"
                    except UnicodeDecodeError:
                        error_text = "The analysis server returned an invalid response: the body is not valid text"
                    if response_data is None:
                        # Built outside the except: the error and its traceback quote the response.
                        return _analysis_error_response(
                            payload, error_text, exit_code=route_code(route, Failure.INVALID_RESPONSE)
                        )
                    logger.info("Successfully analyzed scan results.")
                    return response_data

        except _SYNC_RETRYABLE_EXCEPTIONS as e:
            last_failure = failure_for_exception(e)
            if last_failure == Failure.TIMEOUT:
                logger.warning(
                    f"API timeout while scanning discovered servers (attempt {attempt + 1}/{max_retries}): {e}."
                )
                error_text = f"API timeout while scanning discovered servers: {e}"
            else:
                logger.warning(f"Could not reach analysis server (attempt {attempt + 1}/{max_retries}): {e}.")
                error_text = f"Could not reach analysis server: {e}"

        except aiohttp.ClientResponseError as e:
            if e.status == 401:
                error_text = "Unauthorized. Please check your SNYK_TOKEN environment variable or your push key."
            elif e.status == 403 and cli_tenant_route:
                error_text = (
                    "Forbidden. Your SNYK_TOKEN needs the data.upload permission on the tenant, "
                    "and the upload revision must belong to you and that tenant."
                )
            elif e.status == 413:
                error_text = "Analysis scope too large (e.g. too many or very large MCP servers/skills). Please consider scanning individual MCP servers or skill directories."
            elif e.status == 429:
                # A push key puts the scan on the enterprise budget, everything else
                # on the public one. The two exhaust for different reasons and have
                # different remedies, so telling an enterprise caller to buy
                # enterprise sends them looking in the wrong place.
                error_text = (
                    "Daily usage limit reached for the enterprise version of Agent-Scan. "
                    "Please contact support to increase your quota."
                    if push_key
                    else "Daily usage limit reached for the public version of Agent-Scan. "
                    "Unlock higher limits and enterprise features by contacting us at "
                    "https://evo.ai.snyk.io/#contact-us."
                )
            elif 400 <= e.status < 500:
                error_text = f"The analysis server returned an error for your request: {e.status} - {e.message}"
            else:
                error_text = f"Could not reach analysis server: {e.status} - {e.message}"

            logger.warning(error_text)
            return _analysis_error_response(
                payload, error_text, e, exit_code=route_code(route, failure_for_status(e.status))
            )

        except aiohttp.ClientError as e:
            # The request may have reached the backend (e.g. a dropped connection), or retrying
            # will not help (e.g. a malformed URL).
            logger.error(f"Could not reach analysis server: {e}")
            return _analysis_error_response(
                payload, f"Could not reach analysis server: {e}", e, exit_code=route_code(route, Failure.CONNECTION)
            )

        except RuntimeError as e:
            logger.warning(f"Network error while uploading (attempt {attempt + 1}/{max_retries}): {e}")
            raise

        except Exception as e:
            logger.error(f"Unexpected error while uploading scan results (attempt {attempt + 1}/{max_retries}): {e}")
            raise e

        # If not the last attempt, wait before retrying (exponential backoff)
        if attempt < max_retries - 1:
            backoff_time = 2**attempt  # 1s, 2s, 4s
            logger.info(f"Retrying in {backoff_time} seconds...")
            await asyncio.sleep(backoff_time)

    if raise_on_error:
        raise RuntimeError(
            f"Tried calling verification api {max_retries} times. Could not reach analysis server. Last error: {error_text}"
        )
    # Failed even after all retries.
    return _analysis_error_response(
        payload,
        f"Tried calling verification api {max_retries} times. Could not reach analysis server. Last error: {error_text}",
        exit_code=route_code(route, last_failure),
    )


def _analysis_error_response(
    request: ScanRequest,
    message: str,
    exception: Exception | None = None,
    exit_code: int | None = None,
) -> ScanResponse:
    """Return one analysis failure response for every inspected path, and record the exit code if given."""
    if exit_code is not None:
        record_fatal(exit_code, message)
    rich.print(f"[bold red]Scan failed: {escape(message)}[/bold red]", file=sys.stderr)
    return ScanResponse(
        scan_path_responses=[
            ScanPathResponse(
                client=path_request.client,
                path=path_request.path,
                error=ScanError(
                    message=message,
                    exception=exception,
                    traceback=traceback.format_exc(),
                    is_failure=True,
                    category="analysis_error",
                ),
            )
            for path_request in request.scan_path_requests
        ]
    )

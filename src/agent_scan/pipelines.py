import asyncio
import getpass
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import aiohttp
from pydantic import BaseModel, ConfigDict, Field

from agent_scan.agents import DISCOVERERS, DiscoveryScope, find_discoverers
from agent_scan.direct_scanner import direct_scan_to_server_config, is_direct_scan
from agent_scan.exit_codes import Failure, Route, failure_for_exception, failure_for_status, record_degraded, route_code
from agent_scan.inspect import (
    get_mcp_config_per_client,
    inspect_client,
)
from agent_scan.machine_auth import MachineAuthError, MachineCredential
from agent_scan.models import (
    CandidateClient,
    ClientToInspect,
    ControlServer,
    DiscoveredSkill,
    InspectedPath,
    ScanError,
    ScanResponse,
    TokenAndClientInfo,
)
from agent_scan.redact import redact_inspected_path
from agent_scan.remote_discovery.builder import build_clients
from agent_scan.remote_discovery.client import RemoteDiscoveryError, run_remote_discovery
from agent_scan.remote_discovery.parity import LocalPhaseKeys, client_keys, compare, counts, home_counts
from agent_scan.signed_binary import run_signature_checks, signature_verification_run
from agent_scan.utils import get_readable_home_directories
from agent_scan.verify_api import AgentScanConfig, RemoteDiscoveryMode, analyze_machine
from agent_scan.well_known_clients import get_well_known_clients

logger = logging.getLogger(__name__)

DiscoveredClients = tuple[list[ClientToInspect], list[InspectedPath], list[str]]


class InspectArgs(BaseModel):
    timeout: int
    tokens: list[TokenAndClientInfo]
    paths: list[str]
    all_users: bool = False
    scan_skills: bool = False
    discovery_scope: DiscoveryScope = DiscoveryScope.ALL
    target_folders: list[str] = Field(default_factory=list)


class AnalyzeArgs(BaseModel):
    # Lets machine_auth hold the scan's shared credential as is, without a copy.
    model_config = ConfigDict(arbitrary_types_allowed=True)

    analysis_url: str
    identifier: str | None = None
    additional_headers: dict | None = None
    max_retries: int = 3
    skip_ssl_verify: bool = False
    show_analysis_results: bool = False
    agent_scan_config: AgentScanConfig | None = None
    # Extra scan_metadata for the analysis request.
    scan_metadata: dict[str, Any] = Field(default_factory=dict)
    # Machine token for the tenant routes; the push key is used without it.
    machine_auth: MachineCredential | None = None


class PushArgs(BaseModel):
    control_servers: list[ControlServer]
    # Already resolved by the caller (e.g. cli.py's _effective_push_key,
    # which also enforces evo's mint-your-own-key rule). This pipeline does
    # not derive it from control_servers headers itself.
    push_key: str | None = None
    skip_ssl_verify: bool = False
    version: str | None = None


@signature_verification_run()
async def discover_clients_to_inspect(
    inspect_args: InspectArgs,
    phase_keys: LocalPhaseKeys | None = None,
    home_dirs_with_users: list[tuple[Path, str]] | None = None,
) -> tuple[list[ClientToInspect], list[InspectedPath], list[str]]:
    """
    Discover the clients/configs that would be inspected, without actually
    starting any MCP servers.

    ``phase_keys``, if given, collects what each phase found, for shadow comparison.
    ``home_dirs_with_users``, if given, is used instead of looking the homes up again.
    """
    if home_dirs_with_users is None:
        home_dirs_with_users = get_readable_home_directories(all_users=inspect_args.all_users)
    all_usernames: list[str] = [username for _path, username in home_dirs_with_users]

    unresolved_paths: list[InspectedPath] = []
    clients_to_inspect: list[ClientToInspect] = []
    if inspect_args.paths:
        for path in inspect_args.paths:
            ctis = await client_to_inspect_from_path(path, True, home_dirs_with_users, inspect_args.scan_skills)
            if ctis:
                clients_to_inspect.extend(ctis)
            else:
                normalized_path = path.replace("\\", "/")
                unresolved_paths.append(
                    InspectedPath(
                        path=normalized_path,
                        client=normalized_path,
                        error=ScanError(
                            message="File or folder not found", is_failure=False, category="file_not_found"
                        ),
                    )
                )
    else:
        target_folders: list[Path] = []
        seen_target_folders: set[Path] = set()
        for raw_path in inspect_args.target_folders:
            target_path = Path(raw_path).expanduser()
            try:
                key = target_path.resolve()
            except (OSError, RuntimeError, ValueError):
                # Target folders come from untrusted hook-payload JSON, where a NUL byte
                # raises ValueError; fall back to the literal path so one bad entry cannot
                # abort the whole discovery.
                key = target_path
            if key in seen_target_folders:
                continue
            seen_target_folders.add(key)
            try:
                exists = key.exists()
            except (OSError, RuntimeError, ValueError):
                logger.warning("Skipping inaccessible target folder: %s", target_path)
                continue
            if not exists:
                logger.warning("Skipping non-existent target folder: %s", target_path)
                continue
            target_folders.append(target_path)

        # Phase A — legacy path. Runs for EVERY well-known client including Claude Code.
        for client in get_well_known_clients():
            ctis = await get_mcp_config_per_client(client, home_dirs_with_users, scope=inspect_args.discovery_scope)
            if ctis:
                if phase_keys is not None and client.name in DISCOVERERS:
                    phase_keys.well_known.update(k for cti in ctis for k in client_keys(cti))
                clients_to_inspect.extend(ctis)
            else:
                logger.info(f"Client {client.name} does not exist on this machine. {client.client_exists_paths}")

        # Phase B — ABC path. Runs sequentially after Phase A and merges into its output.
        for home_directory, username in home_dirs_with_users:
            for discoverer in find_discoverers(home_directory, target_folders=target_folders):
                try:
                    cti = await run_signature_checks(discoverer.discover, inspect_args.discovery_scope)
                except Exception:
                    logger.exception("Discoverer %s.discover() raised; skipping", type(discoverer).__name__)
                    continue
                if cti is None:
                    continue
                cti.username = username
                if phase_keys is not None:
                    phase_keys.discoverers.update(client_keys(cti))
                _merge_client(clients_to_inspect, cti)

    return clients_to_inspect, unresolved_paths, _scanned_usernames(clients_to_inspect, inspect_args, all_usernames)


def _merge_client(clients_to_inspect: list[ClientToInspect], cti: ClientToInspect) -> None:
    """Add ``cti``, or union it into the entry with the same (name, username)."""
    existing = next(
        (c for c in clients_to_inspect if c.name == cti.name and c.username == cti.username),
        None,
    )
    if existing is None:
        clients_to_inspect.append(cti)
        return
    # Dict union: existing keys first (insertion order), new keys appended.
    # New values win on key collision (e.g., both phases emit a server
    # under ``~/.claude.json``). Distinct keys from each source coexist
    # — same-name servers under different keys are kept as separate
    # registrations (e.g., the same ``github`` server configured in
    # two projects must both reach the inspector).
    existing.mcp_configs = {**existing.mcp_configs, **cti.mcp_configs}
    existing.skills_dirs = {**existing.skills_dirs, **cti.skills_dirs}


async def _merge_local_only(
    clients_to_inspect: list[ClientToInspect],
    home_dirs_with_users: list[tuple[Path, str]],
    scope: DiscoveryScope,
) -> None:
    """Merge in what backend discovery can't read yet (see ``discover_local_only``)."""
    for home_directory, username in home_dirs_with_users:
        for discoverer in find_discoverers(home_directory):
            try:
                cti = await run_signature_checks(discoverer.discover_local_only, scope)
            except Exception:
                logger.exception("Discoverer %s.discover_local_only() raised; skipping", type(discoverer).__name__)
                continue
            if cti is None or not (cti.mcp_configs or cti.skills_dirs):
                continue
            cti.username = username
            _merge_client(clients_to_inspect, cti)


def _scanned_usernames(
    clients_to_inspect: list[ClientToInspect], inspect_args: InspectArgs, all_usernames: list[str]
) -> list[str]:
    # Only report usernames where an agent was detected in their home directory.
    # When no usernames were associated with detected agents:
    #   - Discovery mode with --scan-all-users: fall back to all readable usernames.
    #   - Otherwise (explicit paths or single-user mode): fall back to the current OS user only,
    #     to avoid disclosing unrelated usernames on the machine.
    detected_usernames: list[str] = sorted({cti.username for cti in clients_to_inspect if cti.username is not None})
    if detected_usernames:
        return detected_usernames
    if not inspect_args.paths and inspect_args.all_users:
        return all_usernames
    return [getpass.getuser()]


def supports_remote_discovery(inspect_args: InspectArgs) -> bool:
    """Backend discovery only covers whole-machine discovery, not explicit paths or target folders."""
    return not inspect_args.paths and not inspect_args.target_folders


@dataclass
class RemoteOutcome:
    discovered: DiscoveredClients | None
    # Bounded label, set when ``discovered`` is None.
    failure_reason: str | None = None
    supported_agents: list[str] = field(default_factory=list)
    # The backend hit a limit; ``discovered`` holds what it found before that.
    partial: bool = False
    # Set with ``failure_reason`` when the failure has an exit code.
    exit_code: int | None = None
    exit_message: str | None = None


@signature_verification_run()
async def discover_clients_remotely(
    inspect_args: InspectArgs,
    discovery_url: str,
    push_key: str | None,
    cli_version: str | None = None,
    identifier: str | None = None,
    skip_ssl_verify: bool = False,
    machine_auth: MachineCredential | None = None,
    home_dirs_with_users: list[tuple[Path, str]] | None = None,
    snyk_token: str | None = None,
) -> RemoteOutcome:
    """``discover_clients_to_inspect`` through the coding-agent-discovery service.

    A backend failure leaves ``discovered`` None. Never raises.
    """
    if home_dirs_with_users is None:
        home_dirs_with_users = get_readable_home_directories(all_users=inspect_args.all_users)
    try:
        remote = await run_remote_discovery(
            discovery_url,
            scope=inspect_args.discovery_scope.value,
            push_key=push_key,
            cli_version=cli_version,
            identifier=identifier,
            all_users=inspect_args.all_users,
            skip_ssl_verify=skip_ssl_verify,
            machine_auth=machine_auth,
            home_dirs_with_users=home_dirs_with_users,
            snyk_token=snyk_token,
        )
        clients_to_inspect = await run_signature_checks(build_clients, remote.found)
    except Exception as e:
        logger.warning("Remote discovery failed (%s: %s).", type(e).__name__, e)
        reason = _fallback_reason(e)
        message = f"Remote discovery failed ({reason})"
        if isinstance(e, RemoteDiscoveryError) and e.firewall_error_id:
            message = (
                "Remote discovery was blocked by Snyk's web application firewall. "
                f"Please contact Snyk support and share this error ID: {e.firewall_error_id}"
            )
        return RemoteOutcome(None, reason, exit_code=_discovery_exit_code(e), exit_message=message)
    if remote.partial:
        logger.warning("Remote discovery returned a partial result.")
    logger.info(
        "Remote discovery: %d clients, %d rounds, %d ops, %d retries, %d restarts, %.2fs, partial=%s, run_id=%s",
        len(clients_to_inspect),
        remote.rounds,
        remote.ops,
        remote.retries,
        remote.restarts,
        remote.duration_s,
        remote.partial,
        remote.run_id,
    )
    await _merge_local_only(clients_to_inspect, home_dirs_with_users, inspect_args.discovery_scope)
    all_usernames = [username for _path, username in home_dirs_with_users]
    discovered: DiscoveredClients = (
        clients_to_inspect,
        [],
        _scanned_usernames(clients_to_inspect, inspect_args, all_usernames),
    )
    return RemoteOutcome(discovered, supported_agents=remote.supported_agents, partial=remote.partial)


# Upper bound on what shadow discovery adds to a scan.
SHADOW_TIMEOUT_S = 90.0


@signature_verification_run()
async def discover_clients(
    inspect_args: InspectArgs,
    mode: RemoteDiscoveryMode,
    discovery_url: str = "",
    push_key: str | None = None,
    cli_version: str | None = None,
    identifier: str | None = None,
    skip_ssl_verify: bool = False,
    machine_auth: MachineCredential | None = None,
    home_dirs_with_users: list[tuple[Path, str]] | None = None,
    snyk_token: str | None = None,
) -> tuple[DiscoveredClients, dict[str, Any]]:
    """Discover per ``mode`` and return the clients plus the ``discovery`` scan metadata.

    * off: local discovery.
    * shadow: local discovery is used; remote also runs and is compared against it.
    * on: remote discovery is used, with no local fallback: a failure gives only the
      local-only pieces and a partial result is used as is.

    Remote needs a push key, ``machine_auth`` or ``snyk_token``, and whole-machine
    discovery; otherwise every mode is local. ``machine_auth`` wins, then the push key.

    ``home_dirs_with_users``, if given, is used instead of looking the homes up again.
    """
    # Looked up once: on Windows the lookup can time out, and both sides must see the same homes.
    homes = home_dirs_with_users
    if homes is None:
        homes = get_readable_home_directories(all_users=inspect_args.all_users)
    if mode == "off" or not (push_key or machine_auth or snyk_token) or not supports_remote_discovery(inspect_args):
        discovered = await discover_clients_to_inspect(inspect_args, home_dirs_with_users=homes)
        metadata: dict[str, Any] = {"mode": mode, "source": "local", "local": counts(discovered[0])}
        if mode != "off":
            metadata["remote_skipped"] = "not_eligible"
        return discovered, metadata
    scanned = home_counts(homes)
    run_remote = discover_clients_remotely(
        inspect_args,
        discovery_url,
        push_key,
        cli_version=cli_version,
        identifier=identifier,
        skip_ssl_verify=skip_ssl_verify,
        machine_auth=machine_auth,
        home_dirs_with_users=homes,
        snyk_token=snyk_token,
    )
    if mode == "on":
        outcome = await run_remote
        if outcome.discovered is None:
            if outcome.exit_code is not None:
                # The scan still uploads, with only the local-only pieces.
                record_degraded(
                    outcome.exit_code, outcome.exit_message or f"Remote discovery failed ({outcome.failure_reason})"
                )
            local_only: list[ClientToInspect] = []
            await _merge_local_only(local_only, homes, inspect_args.discovery_scope)
            usernames = _scanned_usernames(local_only, inspect_args, [u for _path, u in homes])
            return (local_only, [], usernames), {
                "mode": "on",
                "source": "remote",
                **scanned,
                "remote": counts(local_only),
                "remote_error_reason": outcome.failure_reason or "error",
            }
        metadata = {"mode": "on", "source": "remote", **scanned, "remote": counts(outcome.discovered[0])}
        if outcome.partial:
            metadata["partial"] = True
        return outcome.discovered, metadata

    phase_keys = LocalPhaseKeys()
    try:
        discovered = await discover_clients_to_inspect(inspect_args, phase_keys=phase_keys, home_dirs_with_users=homes)
    except BaseException:
        run_remote.close()
        raise
    metadata = {"mode": "shadow", "source": "local", **scanned, "local": counts(discovered[0])}
    try:
        outcome = await asyncio.wait_for(run_remote, SHADOW_TIMEOUT_S)
    except asyncio.TimeoutError:
        logger.warning("Shadow remote discovery timed out after %.0fs.", SHADOW_TIMEOUT_S)
        return discovered, {**metadata, "comparison": "failed", "remote_error_reason": "shadow_timeout"}
    if outcome.discovered is None or outcome.partial:
        reason = "partial" if outcome.discovered is not None else outcome.failure_reason
        return discovered, {**metadata, "comparison": "failed", "remote_error_reason": reason}
    remote_clients = outcome.discovered[0]
    try:
        parity = compare(discovered[0], remote_clients, outcome.supported_agents, phase_keys, homes)
    except Exception:
        logger.exception("Shadow discovery comparison failed.")
        parity = {"comparison": "failed", "remote_error_reason": "compare_error"}
    if parity["comparison"] == "different":
        logger.warning("Shadow remote discovery differs from local discovery.")
    return discovered, {**metadata, "remote": counts(remote_clients), **parity}


def _discovery_exit_code(error: Exception) -> int | None:
    """Exit code for a failed remote discovery, or None for an unexpected error."""
    if isinstance(error, MachineAuthError):
        return error.exit_code
    route = Route.DISCOVERY
    if isinstance(error, RemoteDiscoveryError):
        if error.firewall_error_id:
            return route_code(route, Failure.FIREWALL_BLOCK)
        if error.status is not None:
            return route_code(route, failure_for_status(error.status))
        # A reply with a bad shape, or a session that never finished.
        return route_code(route, Failure.INVALID_RESPONSE)
    if isinstance(error, asyncio.TimeoutError | aiohttp.ClientError | KeyError | TypeError | ValueError):
        return route_code(route, failure_for_exception(error))
    return None


def _fallback_reason(error: Exception) -> str:
    if isinstance(error, RemoteDiscoveryError):
        return error.reason
    if isinstance(error, MachineAuthError):
        return "token_command"
    if isinstance(error, asyncio.TimeoutError):
        return "timeout"
    if isinstance(error, aiohttp.ClientError):
        return "connection"
    if isinstance(error, KeyError | TypeError | ValueError):
        return "malformed_response"
    return "error"


async def inspect_pipeline(
    inspect_args: InspectArgs,
    *,
    clients_to_inspect: list[ClientToInspect] | None = None,
    unresolved_paths: list[InspectedPath] | None = None,
    scanned_usernames: list[str] | None = None,
    stream_stderr: bool = False,
    declined_servers: set[tuple[str, str]] | None = None,
    do_stdio_handshake: bool = False,
) -> tuple[list[InspectedPath], list[str]]:
    """Inspect each discovered client and return ``InspectedPath`` results.

    This result is shared by both ``inspect`` and the v2026-07-10 ``scan``
    path.
    Unresolved explicit paths (e.g. file-not-found) already have their error
    represented by an otherwise-empty ``InspectedPath`` and are included directly.
    """
    if clients_to_inspect is None:
        clients_to_inspect, unresolved_paths, scanned_usernames = await discover_clients_to_inspect(inspect_args)
    inspected_paths = list(unresolved_paths or [])
    for client_to_inspect in clients_to_inspect:
        inspected_paths.append(
            await inspect_client(
                client_to_inspect,
                inspect_args.timeout,
                inspect_args.tokens,
                inspect_args.scan_skills,
                stream_stderr=stream_stderr,
                declined_servers=declined_servers,
                do_stdio_handshake=do_stdio_handshake,
            )
        )
    # redact: applied here so every caller of inspect_pipeline (both `mcp-scan
    # scan` and `mcp-scan inspect`) gets sanitized results, since `inspect`
    # prints/dumps them directly without going through the analyze/push
    # pipeline's API-boundary sanitization.
    inspected_paths = [redact_inspected_path(path) for path in inspected_paths]

    return inspected_paths, scanned_usernames or []


async def inspect_analyze_push_pipeline(
    inspect_args: InspectArgs,
    analyze_args: AnalyzeArgs,
    push_args: PushArgs,
    verbose: bool = False,
    *,
    clients_to_inspect: list[ClientToInspect] | None = None,
    unresolved_paths: list[InspectedPath] | None = None,
    scanned_usernames: list[str] | None = None,
    stream_stderr: bool = False,
    declined_servers: set[tuple[str, str]] | None = None,
    do_stdio_handshake: bool = False,
    home_dirs: list[Path] | None = None,
) -> ScanResponse:
    """
    Pipeline the scan and analyze the machine.

    ``home_dirs`` are the homes discovery scanned; skill uploads are relative to them.
    """
    # inspect
    inspected_paths, scanned_usernames = await inspect_pipeline(
        inspect_args,
        clients_to_inspect=clients_to_inspect,
        unresolved_paths=unresolved_paths,
        scanned_usernames=scanned_usernames,
        stream_stderr=stream_stderr,
        declined_servers=declined_servers,
        do_stdio_handshake=do_stdio_handshake,
    )

    scan_context = {"cli_version": push_args.version, **analyze_args.scan_metadata}
    # analyze
    response = await analyze_machine(
        inspected_paths,
        analysis_url=analyze_args.analysis_url,
        identifier=analyze_args.identifier,
        additional_headers=analyze_args.additional_headers,
        verbose=verbose,
        # Machine mode replaces the push key, so it skips pushing like a push-key scan.
        skip_pushing=bool(push_args.control_servers)
        or bool(push_args.push_key)
        or analyze_args.machine_auth is not None,
        push_key=push_args.push_key,
        max_retries=analyze_args.max_retries,
        skip_ssl_verify=analyze_args.skip_ssl_verify,
        scan_context=scan_context,
        scanned_usernames=scanned_usernames,
        show_analysis_results=analyze_args.show_analysis_results,
        agent_scan_config=analyze_args.agent_scan_config,
        machine_auth=analyze_args.machine_auth,
        home_dirs=home_dirs,
    )

    return response


async def client_to_inspect_from_path(
    path: str,
    use_path_as_client_name: bool = False,
    home_dirs: list[tuple[Path, str]] | None = None,
    scan_skills: bool = False,
) -> list[ClientToInspect]:
    if home_dirs is None:
        home_dirs = [(Path.home(), getpass.getuser())]
    if is_direct_scan(path):
        server_name, server_config = direct_scan_to_server_config(path)
        return [
            ClientToInspect(
                name=path if use_path_as_client_name else "not-available",
                client_path=path,
                mcp_configs={
                    path: [(server_name, server_config)],
                },
                skills_dirs={},
            )
        ]
    elif scan_skills and os.path.isdir(os.path.expanduser(path)):
        if os.path.exists(os.path.join(path, "SKILL.md")):
            # split last segment from all other dirs in the path (account for trailing slash)
            last_dir = os.path.basename(os.path.normpath(path))

            path_without_last_dir = os.path.dirname(path)
            return [
                ClientToInspect(
                    name=path if use_path_as_client_name else "not-available",
                    client_path=path_without_last_dir,
                    mcp_configs={},
                    skills_dirs={
                        path_without_last_dir: [DiscoveredSkill(name=last_dir, path=path)],
                    },
                )
            ]
        else:
            candidate_client = CandidateClient(
                name=path if use_path_as_client_name else "not-available",
                client_exists_paths=[path],
                mcp_config_paths=[],
                skills_dir_paths=[path],
            )
            return await get_mcp_config_per_client(
                candidate_client, home_dirs=home_dirs, create_file_not_found_error=True
            )
    elif scan_skills and os.path.basename(os.path.normpath(path)).lower() == "skill.md":
        skill_directory = os.path.basename(os.path.dirname(os.path.normpath(path)))
        parent_of_skill_directory = os.path.dirname(os.path.dirname(os.path.normpath(path)))

        return [
            ClientToInspect(
                name=path if use_path_as_client_name else "not-available",
                client_path=parent_of_skill_directory,
                mcp_configs={},
                skills_dirs={
                    parent_of_skill_directory: [DiscoveredSkill(name=skill_directory, path=os.path.dirname(path))],
                },
            )
        ]
    else:
        candidate_client = CandidateClient(
            name=path if use_path_as_client_name else "not-available",
            client_exists_paths=[path],
            mcp_config_paths=[path],
            skills_dir_paths=[],
        )
        return await get_mcp_config_per_client(candidate_client, home_dirs=home_dirs, create_file_not_found_error=True)

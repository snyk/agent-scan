"""Find which MCP servers, skills or skill files trip the edge WAF.

Each piece is sent alone to the async analysis URL with a dummy push key.
The WAF checks the body before the backend sees it, so a blocked piece gets
the WAF's 403 page, and an allowed one gets the backend's 401. Nothing is
analyzed or pushed.
"""

import asyncio
import gzip
import os
import sys
from dataclasses import dataclass

import aiohttp
import rich
from rich.markup import escape

from agent_scan.models.api.v20260710 import ScanPathRequest, ScanRequest, SkillRequest
from agent_scan.verify_api import backend_client_session

DUMMY_PUSH_KEY = "00000000-0000-0000-0000-000000000000"
DEFAULT_GAP_SECONDS = 2.0


@dataclass
class ProbeResult:
    blocked: bool
    status: int | None
    detail: str


def _gap_seconds() -> float:
    try:
        return max(0.0, float(os.getenv("AGENT_SCAN_WAF_PROBE_GAP", DEFAULT_GAP_SECONDS)))
    except ValueError:
        return DEFAULT_GAP_SECONDS


def _say(message: str) -> None:
    rich.print(message, file=sys.stderr)


def _reference(body: str, headers: dict[str, str]) -> str:
    if "akamai-grn" in headers:
        return headers["akamai-grn"]
    marker = "Reference&#32;&#35;"
    if marker in body:
        return body.split(marker, 1)[1].split("<", 1)[0].strip().replace("&#46;", ".")
    return "-"


async def _send(session: aiohttp.ClientSession, url: str, request: ScanRequest) -> ProbeResult:
    body = gzip.compress(request.model_dump_json().encode("utf-8"))
    headers = {
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
        "X-Push-Key": DUMMY_PUSH_KEY,
    }
    try:
        async with session.post(url, data=body, headers=headers, timeout=aiohttp.ClientTimeout(total=60)) as resp:
            text = (await resp.read()).decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            from_waf = "akamaighost" in resp_headers.get("server", "").lower() or "Access Denied" in text
            if resp.status == 403 and from_waf:
                return ProbeResult(True, resp.status, f"WAF reference {_reference(text, resp_headers)}")
            return ProbeResult(False, resp.status, resp_headers.get("server", ""))
    except (aiohttp.ClientError, TimeoutError) as e:
        return ProbeResult(False, None, f"request failed: {e}")


def _only(request: ScanRequest, path: ScanPathRequest, **parts) -> ScanRequest:
    """The same request with one scan path that holds only the given servers/skills."""
    single = path.model_copy(update={"servers": [], "skills": [], **parts})
    return request.model_copy(update={"scan_path_requests": [single]})


async def run_waf_probe(
    async_url: str,
    payload: ScanRequest,
    trace_configs: list | None,
    skip_ssl_verify: bool,
) -> None:
    gap = _gap_seconds()
    blocked_servers: list[str] = []
    blocked_skills: list[tuple[str, list[str]]] = []

    async with backend_client_session(trace_configs, skip_ssl_verify) as session:

        async def probe(label: str, request: ScanRequest) -> ProbeResult:
            await asyncio.sleep(gap)
            result = await _send(session, async_url, request)
            verdict = "[bold red]BLOCKED[/bold red]" if result.blocked else "[green]ok[/green]"
            _say(f"  {verdict} {escape(label)} (status {result.status}, {escape(result.detail)})")
            return result

        _say(f"[bold]WAF probe[/bold] against {escape(async_url)}, {gap}s between requests. Nothing is analyzed.")
        full = await probe("full payload", payload)
        if not full.blocked:
            _say("[yellow]The full payload is not blocked by the WAF; the 403 has another cause.[/yellow]")
            return

        empty = payload.model_copy(
            update={
                "scan_path_requests": [
                    p.model_copy(update={"servers": [], "skills": []}) for p in payload.scan_path_requests
                ]
            }
        )
        if (await probe("baseline (no servers or skills)", empty)).blocked:
            _say("[bold red]Even an empty request is blocked; this is not caused by a server or skill.[/bold red]")
            return

        for path in payload.scan_path_requests:
            _say(f"[bold]{escape(path.client or '-')}[/bold] {escape(path.path)}")
            for server in path.servers:
                label = f"MCP server '{server.name}' ({server.config_path or path.path})"
                if (await probe(label, _only(payload, path, servers=[server]))).blocked:
                    blocked_servers.append(label)
            for skill in path.skills:
                label = f"skill '{skill.name}' ({skill.installation_path})"
                if not (await probe(label, _only(payload, path, skills=[skill]))).blocked:
                    continue
                files: list[str] = []
                if len(skill.files) > 1:
                    for file in skill.files:
                        one_file = SkillRequest(
                            name=skill.name, installation_path=skill.installation_path, files=[file]
                        )
                        if (await probe(f"    file {file.path}", _only(payload, path, skills=[one_file]))).blocked:
                            files.append(file.path)
                blocked_skills.append((label, files))

        trustworthy = not (await probe("baseline re-check", empty)).blocked

    _say("\n[bold]WAF probe summary[/bold]")
    if not trustworthy:
        _say(
            "[bold red]The baseline is blocked now, likely rate limiting. Re-run with a larger AGENT_SCAN_WAF_PROBE_GAP.[/bold red]"
        )
    if not blocked_servers and not blocked_skills:
        _say("No single server or skill is blocked on its own; the block may need a combination of them.")
    for label in blocked_servers:
        _say(f"  [red]blocked[/red] {escape(label)}")
    for label, files in blocked_skills:
        _say(f"  [red]blocked[/red] {escape(label)}")
        for file_path in files:
            _say(f"      file: {escape(file_path)}")

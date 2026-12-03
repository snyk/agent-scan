import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from agent_scan.models.api.v20260710 import ScanPathRequest, ScanRequest, SkillRequest
from agent_scan.models.skill import SkillFile
from agent_scan.waf_probe import run_waf_probe

DENY_PAGE = "<HTML><BODY><H1>Access Denied</H1>Reference&#32;&#35;18&#46;abc</BODY></HTML>"


async def _fake_edge(request: web.Request) -> web.Response:
    assert request.headers["Content-Encoding"] == "gzip"
    text = await request.text()
    if "EVIL" in text:
        return web.Response(status=403, text=DENY_PAGE, content_type="text/html")
    if "NOT_ENTITLED" in text:
        return web.json_response({"detail": "Access denied for tenant"}, status=403)
    return web.json_response({"detail": "Unauthorized"}, status=401)


def _skill(name: str, *contents: str) -> SkillRequest:
    files = [SkillFile(path=f"f{i}.md", content=c) for i, c in enumerate(contents)]
    return SkillRequest(name=name, installation_path=f"/skills/{name}", files=files)


@pytest.mark.asyncio
async def test_probe_names_blocked_skill(monkeypatch, capsys):
    monkeypatch.setenv("AGENT_SCAN_WAF_PROBE_GAP", "0")
    app = web.Application()
    app.router.add_post("/hidden/agent-scan/async/analysis", _fake_edge)
    payload = ScanRequest(
        scan_path_requests=[
            ScanPathRequest(
                client="cursor",
                path="/home/.cursor",
                skills=[
                    _skill("good", "fine"),
                    _skill("bad", "fine", "EVIL text"),
                    _skill("backend403", "NOT_ENTITLED"),
                ],
            )
        ]
    )

    async with TestServer(app) as server:
        await run_waf_probe(str(server.make_url("/hidden/agent-scan/async/analysis")), payload, None, False)

    err = capsys.readouterr().err
    summary = err.split("WAF probe summary", 1)[1]
    assert "skill 'bad'" in summary
    assert "f1.md" not in err
    assert "skill 'good'" not in summary
    assert "skill 'backend403'" not in summary
    assert "18.abc" in err


@pytest.mark.asyncio
async def test_probe_stops_when_full_payload_passes(monkeypatch, capsys):
    monkeypatch.setenv("AGENT_SCAN_WAF_PROBE_GAP", "0")
    app = web.Application()
    app.router.add_post("/hidden/agent-scan/async/analysis", _fake_edge)
    payload = ScanRequest(scan_path_requests=[ScanPathRequest(path="/p", skills=[_skill("good", "fine")])])

    async with TestServer(app) as server:
        await run_waf_probe(str(server.make_url("/hidden/agent-scan/async/analysis")), payload, None, False)

    assert "not blocked by the WAF" in capsys.readouterr().err

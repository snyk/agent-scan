import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from agent_scan.models.api.v20260710 import ScanPathRequest, ScanRequest, SkillRequest
from agent_scan.models.skill import SkillFile
from agent_scan.waf_probe import run_waf_probe

DENY_PAGE = "<HTML>Access Denied Reference&#32;&#35;18&#46;abc</HTML>"


async def _fake_edge(request: web.Request) -> web.Response:
    assert request.headers["Content-Encoding"] == "gzip"
    if "EVIL" in await request.text():
        headers = {"Server": "AkamaiGHost", "Akamai-GRN": "0.abc"}
        return web.Response(status=403, text=DENY_PAGE, headers=headers, content_type="text/html")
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
                skills=[_skill("good", "fine"), _skill("bad", "fine", "EVIL text")],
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

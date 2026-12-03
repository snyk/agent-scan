import json
import os
from pathlib import Path
from unittest.mock import AsyncMock, patch
from uuid import UUID

import pytest

from agent_scan.machine_auth import MachineAuth, MachineCredential
from agent_scan.models.api.v20260710 import ScanPathRequest, ScanRequest, SkillRequest
from agent_scan.models.errors import ScanError
from agent_scan.models.skill import SkillFile
from agent_scan.skills_upload import plan_upload, revision_scan_request, upload_skills

_REVISION_ID = "abcdef01-abcd-abcd-abcd-abcdef012345"
_BASE = "https://api.example.io/hidden/tenants/tenant-1/upload_revisions"


def _skill(installation_path: str, *paths: str, error: ScanError | None = None) -> SkillRequest:
    return SkillRequest(
        name="s",
        installation_path=installation_path,
        files=[SkillFile(path=p, content=f"content of {p}") for p in paths],
        error=error,
    )


def _request(*skills: SkillRequest) -> ScanRequest:
    return ScanRequest(scan_path_requests=[ScanPathRequest(path="~/.claude", skills=list(skills))])


class _Response:
    def __init__(self, status: int, body: dict | None = None) -> None:
        self.status = status
        self._body = body
        self.reason = "reason"
        self.headers = {"snyk-request-id": "req-1"}

    async def json(self, content_type=None):
        return self._body

    async def text(self):
        return json.dumps(self._body or {"errors": [{"detail": "nope"}]})

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None


class _Session:
    """Answers each upload API call from a list of statuses per (method, url)."""

    def __init__(self, statuses: dict[tuple[str, str], list[int]] | None = None) -> None:
        self.statuses = statuses or {}
        self.calls: list[tuple[str, str, dict]] = []

    def request(self, method: str, url: str, headers: dict, **kwargs):
        self.calls.append((method, url, {"headers": headers, **kwargs}))
        queued = self.statuses.get((method, url))
        if queued:
            status = queued.pop(0)
        elif url.split("?")[0].endswith("/files"):
            status = 204
        else:
            status = {"POST": 201, "PATCH": 200}[method]
        body = {"data": {"id": _REVISION_ID}} if status in (200, 201) else None
        return _Response(status, body)


def _credential(token_command: str = "") -> MachineCredential:
    return MachineCredential(MachineAuth("https://api.example.io", "tenant-1", "tok", token_command=token_command))


def _form_names(call: tuple[str, str, dict]) -> list[str]:
    return [fields[0]["name"] for fields in call[2]["data"]._fields]


class TestPlanUpload:
    def test_directory_skill_points_at_skill_md_under_home(self, tmp_path):
        request = _request(_skill(str(tmp_path / ".claude/skills/x"), "SKILL.md", "scripts/run.py"))

        plan = plan_upload(request, [tmp_path])

        ref = plan.refs[(0, 0)]
        assert (ref.root, ref.skill_file) == (".claude/skills/x", ".claude/skills/x/SKILL.md")
        assert sorted(plan.files) == [".claude/skills/x/SKILL.md", ".claude/skills/x/scripts/run.py"]
        assert plan.files[".claude/skills/x/SKILL.md"] == b"content of SKILL.md"

    def test_command_skill_is_rooted_at_its_parent_directory(self, tmp_path):
        command = tmp_path / ".claude/commands/git/commit.md"
        command.parent.mkdir(parents=True)
        command.write_text("x")

        plan = plan_upload(_request(_skill(str(command), "commit.md")), [tmp_path])

        ref = plan.refs[(0, 0)]
        assert (ref.root, ref.skill_file) == (".claude/commands/git", ".claude/commands/git/commit.md")
        assert list(plan.files) == [".claude/commands/git/commit.md"]

    def test_deepest_home_wins(self, tmp_path):
        nested_home = tmp_path / "Users/u"
        request = _request(_skill(str(nested_home / ".cursor/skills/x"), "SKILL.md"))

        plan = plan_upload(request, [tmp_path, nested_home])

        assert plan.refs[(0, 0)].root == ".cursor/skills/x"

    def test_home_given_through_a_symlink_matches_resolved_skill_paths(self, tmp_path):
        real_home = tmp_path / "real"
        real_home.mkdir()
        linked_home = tmp_path / "link"
        linked_home.symlink_to(real_home, target_is_directory=True)
        request = _request(_skill(str(real_home.resolve() / ".claude/skills/x"), "SKILL.md"))

        plan = plan_upload(request, [linked_home])

        assert plan.refs[(0, 0)].root == ".claude/skills/x"

    def test_home_matching_ignores_case_where_the_os_does(self, tmp_path, monkeypatch):
        monkeypatch.setattr(os.path, "normcase", str.lower)
        request = _request(_skill(str(tmp_path / "home/.claude/skills/X"), "SKILL.md"))

        plan = plan_upload(request, [tmp_path / "HOME"])

        assert plan.refs[(0, 0)].root == ".claude/skills/X"

    @pytest.mark.parametrize(
        "relative, files, reason",
        [
            (None, ("SKILL.md",), "outside_home"),
            (".claude/skills/x", ("README.md",), "no_skill_md"),
            (".claude/skills/" + "x" * 250, ("SKILL.md",), "path_too_long"),
        ],
        ids=["outside_home", "no_skill_md", "path_too_long"],
    )
    def test_skill_that_cannot_be_uploaded_is_sent_inline(self, tmp_path, relative, files, reason):
        path = "/elsewhere/skills/x" if relative is None else str(tmp_path / relative)

        plan = plan_upload(_request(_skill(path, *files)), [tmp_path])

        assert plan.refs == {}
        assert plan.files == {}
        assert plan.skill_errors == {(0, 0): reason}

    def test_same_path_with_other_content_in_another_home_conflicts(self, tmp_path):
        first, second = tmp_path / "a", tmp_path / "b"
        other = _skill(str(second / ".claude/skills/x"), "SKILL.md")
        other.files[0].content = "different"
        request = _request(_skill(str(first / ".claude/skills/x"), "SKILL.md"), other)

        plan = plan_upload(request, [first, second])

        assert list(plan.refs) == [(0, 0)]
        assert plan.skill_errors == {(0, 1): "path_conflict"}

    def test_skills_without_files_are_left_alone(self, tmp_path):
        error_only = _skill(str(tmp_path / ".claude/skills/x"), error=ScanError(message="boom"))

        plan = plan_upload(_request(error_only), [tmp_path])

        assert (plan.refs, plan.files, plan.skill_errors) == ({}, {}, {})


class TestUploadSkills:
    @pytest.mark.asyncio
    async def test_creates_populates_and_seals_one_revision(self, tmp_path):
        request = _request(_skill(str(tmp_path / ".claude/skills/x"), "SKILL.md", "scripts/run.py"))
        session = _Session()

        result = await upload_skills(request, _credential(), session, [tmp_path])

        assert result.status == "uploaded"
        assert result.revision_id == UUID(_REVISION_ID)
        create, files, seal = session.calls
        assert create[:2] == ("POST", f"{_BASE}?version=2024-10-15")
        assert create[2]["json"]["data"]["attributes"] == {"revision_type": "snapshot"}
        assert create[2]["headers"]["Authorization"] == "Bearer tok"
        assert files[:2] == ("POST", f"{_BASE}/{_REVISION_ID}/files?version=2024-10-15")
        assert _form_names(files) == [".claude/skills/x/SKILL.md", ".claude/skills/x/scripts/run.py"]
        assert files[2]["data"]._quote_fields is False
        assert seal[:2] == ("PATCH", f"{_BASE}/{_REVISION_ID}?version=2024-10-15")
        assert seal[2]["json"]["data"] == {
            "id": _REVISION_ID,
            "type": "upload_revision",
            "attributes": {"sealed": True},
        }

    @pytest.mark.asyncio
    async def test_nothing_to_upload_is_skipped_without_calls(self, tmp_path):
        session = _Session()

        result = await upload_skills(_request(), _credential(), session, [tmp_path])

        assert result.status == "skipped"
        assert session.calls == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "statuses, reason",
        [
            ({("POST", f"{_BASE}?version=2024-10-15"): [403]}, "no_scopes"),
            ({("POST", f"{_BASE}?version=2024-10-15"): [413]}, "too_large"),
            ({("POST", f"{_BASE}?version=2024-10-15"): [401]}, "auth_error"),
            ({("POST", f"{_BASE}?version=2024-10-15"): [500, 500, 500]}, "upload_error"),
            ({("PATCH", f"{_BASE}/{_REVISION_ID}?version=2024-10-15"): [400]}, "seal_error"),
        ],
        ids=["forbidden", "too_large", "unauthorized", "server_error", "seal_failed"],
    )
    async def test_failure_sends_every_skill_inline_with_the_reason(self, tmp_path, statuses, reason):
        request = _request(_skill(str(tmp_path / ".claude/skills/x"), "SKILL.md"))

        with patch("agent_scan.skills_upload.asyncio.sleep", new_callable=AsyncMock):
            result = await upload_skills(request, _credential(), _Session(statuses), [tmp_path])

        assert (result.status, result.reason, result.revision_id) == ("failed", reason, None)
        assert result.refs == {}
        assert result.skill_errors == {(0, 0): reason}

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "method, url, reason",
        [
            ("POST", f"{_BASE}?version=2024-10-15", "upload_error"),
            ("PATCH", f"{_BASE}/{_REVISION_ID}?version=2024-10-15", "seal_error"),
        ],
        ids=["create", "seal"],
    )
    async def test_unparseable_success_body_fails_without_raising(self, tmp_path, method, url, reason):
        """For example a proxy's HTML page with a 200."""
        request = _request(_skill(str(tmp_path / ".claude/skills/x"), "SKILL.md"))
        session = _Session()
        respond = session.request

        def request_with_html(m, u, headers, **kwargs):
            response = respond(m, u, headers, **kwargs)
            if (m, u) == (method, url):
                response.json = AsyncMock(side_effect=json.JSONDecodeError("Expecting value", "<html>", 0))
            return response

        session.request = request_with_html

        result = await upload_skills(request, _credential(), session, [tmp_path])

        assert (result.status, result.reason, result.revision_id) == ("failed", reason, None)
        assert result.skill_errors == {(0, 0): reason}
        assert [c[0] for c in session.calls].count(method) == 1

    @pytest.mark.asyncio
    async def test_server_error_is_retried(self, tmp_path):
        request = _request(_skill(str(tmp_path / ".claude/skills/x"), "SKILL.md"))
        session = _Session({("POST", f"{_BASE}?version=2024-10-15"): [503, 201]})

        with patch("agent_scan.skills_upload.asyncio.sleep", new_callable=AsyncMock):
            result = await upload_skills(request, _credential(), session, [tmp_path])

        assert result.status == "uploaded"
        assert len(session.calls) == 4

    @pytest.mark.asyncio
    async def test_401_retries_once_with_a_fresh_token(self, tmp_path):
        request = _request(_skill(str(tmp_path / ".claude/skills/x"), "SKILL.md"))
        session = _Session({("POST", f"{_BASE}?version=2024-10-15"): [401, 201]})

        with patch("agent_scan.machine_auth.fetch_access_token", return_value="new-tok"):
            result = await upload_skills(request, _credential("/opt/ads/x"), session, [tmp_path])

        assert result.status == "uploaded"
        assert session.calls[1][2]["headers"]["Authorization"] == "Bearer new-tok"


class TestRevisionScanRequest:
    @pytest.mark.asyncio
    async def test_body_matches_the_2026_11_27_contract(self, tmp_path):
        uploaded = _skill(str(tmp_path / ".claude/skills/x"), "SKILL.md")
        outside = _skill("/elsewhere/skills/y", "SKILL.md")
        error_only = _skill(str(tmp_path / ".claude/skills/z"), error=ScanError(message="boom"))
        request = _request(uploaded, outside, error_only)

        result = await upload_skills(request, _credential(), _Session(), [tmp_path])
        body = json.loads(revision_scan_request(request, result).model_dump_json())

        assert body["revision_id"] == _REVISION_ID
        assert body["skills_upload"] == {"status": "uploaded", "reason": None}
        first, second, third = body["scan_path_requests"][0]["skills"]
        assert first["workspace_ref"] == {"root": ".claude/skills/x", "skill_file": ".claude/skills/x/SKILL.md"}
        assert first["files"] is None and first["upload_error"] is None
        assert second["workspace_ref"] is None
        assert second["files"] == [{"path": "SKILL.md", "content": "content of SKILL.md"}]
        assert second["upload_error"] == {"reason": "outside_home"}
        assert third["workspace_ref"] is None and third["files"] is None
        assert third["error"]["message"] == "boom"

    def test_failed_upload_has_no_revision(self, tmp_path):
        from agent_scan.skills_upload import SkillsUploadResult

        request = _request(_skill(str(tmp_path / ".claude/skills/x"), "SKILL.md"))
        result = SkillsUploadResult(status="failed", reason="timeout", skill_errors={(0, 0): "timeout"})

        body = revision_scan_request(request, result)

        assert body.revision_id is None
        assert body.skills_upload.model_dump() == {"status": "failed", "reason": "timeout"}
        skill = body.scan_path_requests[0].skills[0]
        assert skill.workspace_ref is None
        assert skill.files is not None and skill.upload_error is not None


@pytest.mark.asyncio
async def test_homes_default_to_the_current_user(tmp_path):
    request = _request(_skill(str(tmp_path / ".claude/skills/x"), "SKILL.md"))

    with patch("agent_scan.skills_upload.Path.home", return_value=Path(tmp_path)):
        result = await upload_skills(request, _credential(), _Session())

    assert result.refs[(0, 0)].root == ".claude/skills/x"

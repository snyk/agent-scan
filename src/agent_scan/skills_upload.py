"""Upload skill files to a tenant upload revision in scm-bundle-store.

The v2026-11-27 analysis body then points each uploaded skill at its files in
the sealed revision (``workspace_ref``). A skill that could not be uploaded is
sent inline with ``upload_error``, as in v2026-07-10.

Revision paths are relative to the home the skill is in, so they carry no
usernames. Files are the already redacted ``SkillFile`` contents.
"""

import asyncio
import json
import logging
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePath
from typing import Literal, Protocol
from uuid import UUID

import aiohttp

from agent_scan.machine_auth import AuthRetry, MachineAuthError, MachineCredential
from agent_scan.models.api import v20260710, v20261127
from agent_scan.models.api.v20261127 import SkillWorkspaceRef, UploadFailureReason


class UploadCredential(Protocol):
    """Auth for a tenant's upload routes: a machine token or SNYK_TOKEN."""

    @property
    def headers(self) -> dict[str, str]: ...

    def tenant_path(self, path: str) -> str: ...


logger = logging.getLogger(__name__)

_REVISIONS_PATH = "/upload_revisions"
# scm-bundle-store's upload API version, independent of the analysis tenant routes.
_UPLOAD_API_VERSION = "2024-10-15"
_JSON_API = "application/vnd.api+json"
# scm-bundle-store filePathLength.
_MAX_PATH_BYTES = 256
# Below scm-bundle-store's 50 MB per request.
_MAX_REQUEST_BYTES = 20_000_000
_REQUEST_TIMEOUT_S = 60
_MAX_ATTEMPTS = 3

SkillKey = tuple[int, int]
_MAX_DETAIL_CHARS = 500


def _say(message: str, style: str = "yellow") -> None:
    level = logging.INFO if style in ("dim", "green") else logging.WARNING
    logger.log(level, "Skill upload: %s", message)


async def _error_detail(response: aiohttp.ClientResponse) -> str:
    """Status, snyk-request-id and the JSON:API error detail (or raw body), for debugging."""
    request_id = response.headers.get("snyk-request-id", "-")
    try:
        text = await response.text()
    except (aiohttp.ClientError, UnicodeDecodeError, TimeoutError):
        text = ""
    try:
        errors = json.loads(text).get("errors") or []
        detail = "; ".join(str(e.get("detail") or e.get("title")) for e in errors if isinstance(e, dict))
    except (ValueError, AttributeError):
        detail = ""
    return f"{response.status} {response.reason} (snyk-request-id={request_id}): {(detail or text)[:_MAX_DETAIL_CHARS]}"


class _UploadFailed(Exception):
    def __init__(self, reason: UploadFailureReason) -> None:
        super().__init__(reason)
        self.reason: UploadFailureReason = reason


@dataclass
class SkillsUploadResult:
    status: Literal["uploaded", "failed", "skipped"]
    reason: UploadFailureReason | None = None
    revision_id: UUID | None = None
    refs: dict[SkillKey, SkillWorkspaceRef] = field(default_factory=dict)
    # Skills sent inline, with why.
    skill_errors: dict[SkillKey, UploadFailureReason] = field(default_factory=dict)


@dataclass
class _Plan:
    files: dict[str, bytes] = field(default_factory=dict)
    refs: dict[SkillKey, SkillWorkspaceRef] = field(default_factory=dict)
    skill_errors: dict[SkillKey, UploadFailureReason] = field(default_factory=dict)


def _home_relative(path: str, homes: Sequence[PurePath]) -> str | None:
    """``path`` relative to the deepest home containing it, as POSIX; None when outside every home.

    Homes must already be resolved. Matching ignores case where the OS does (Windows);
    the returned path keeps the skill path's casing.
    """
    target = os.path.realpath(os.path.expanduser(path))
    parts = PurePath(target).parts
    folded = PurePath(os.path.normcase(target)).parts
    best: tuple[str, ...] = ()
    best_depth = -1
    for home in homes:
        home_folded = PurePath(os.path.normcase(str(home))).parts
        depth = len(home_folded)
        if depth > best_depth and folded[:depth] == home_folded:
            best, best_depth = parts[depth:], depth
    if not best:
        return None
    return PurePath(*best).as_posix()


def _skill_ref(skill: v20260710.SkillRequest, homes: Sequence[PurePath]) -> SkillWorkspaceRef | UploadFailureReason:
    rel = _home_relative(skill.installation_path, homes)
    if rel is None:
        return "outside_home"
    if os.path.isfile(os.path.expanduser(skill.installation_path)):
        # Command skill: one file, uploaded under its parent directory.
        root, _, _ = rel.rpartition("/")
        if not root:
            return "outside_home"
        return SkillWorkspaceRef(root=root, skill_file=rel)
    if not any(file.path == "SKILL.md" for file in skill.files):
        return "no_skill_md"
    return SkillWorkspaceRef(root=rel, skill_file=f"{rel}/SKILL.md")


def plan_upload(request: v20260710.ScanRequest, homes: Sequence[PurePath]) -> _Plan:
    """Which files go to the revision, and the ref or inline reason of each skill with files."""
    # Skill paths come from Path.resolve(); resolve the homes the same way.
    homes = [PurePath(os.path.realpath(str(home))) for home in homes]
    plan = _Plan()
    for i, path in enumerate(request.scan_path_requests):
        for j, skill in enumerate(path.skills):
            if not skill.files:
                continue
            key = (i, j)
            ref = _skill_ref(skill, homes)
            if isinstance(ref, str):
                plan.skill_errors[key] = ref
                continue
            files = {f"{ref.root}/{file.path}": file.content.encode("utf-8") for file in skill.files}
            if any(len(name.encode("utf-8")) > _MAX_PATH_BYTES for name in files):
                plan.skill_errors[key] = "path_too_long"
                continue
            # Two homes can hold the same relative path with different content.
            if any(plan.files.get(name, content) != content for name, content in files.items()):
                plan.skill_errors[key] = "path_conflict"
                continue
            plan.files.update(files)
            plan.refs[key] = ref
    return plan


def _batches(files: dict[str, bytes]) -> list[list[tuple[str, bytes]]]:
    batches: list[list[tuple[str, bytes]]] = [[]]
    size = 0
    for name, content in sorted(files.items()):
        if batches[-1] and size + len(content) > _MAX_REQUEST_BYTES:
            batches.append([])
            size = 0
        batches[-1].append((name, content))
        size += len(content)
    return batches


def _form(batch: list[tuple[str, bytes]]) -> aiohttp.FormData:
    # The field name is the file path. Quoting would percent-encode '/', which
    # scm-bundle-store does not decode.
    form = aiohttp.FormData(quote_fields=False)
    for name, content in batch:
        form.add_field(name, content, content_type="application/octet-stream")
    return form


async def _send(
    session: aiohttp.ClientSession,
    method: str,
    url: str,
    credential: UploadCredential,
    *,
    step: str,
    json_body: dict | None = None,
    batch: list[tuple[str, bytes]] | None = None,
    failure: UploadFailureReason = "upload_error",
) -> dict | None:
    """One upload API call. Retries 5xx and transport errors, and a 401 once with a fresh machine token."""
    auth_retry = AuthRetry(credential if isinstance(credential, MachineCredential) else None)
    reason: UploadFailureReason = failure
    attempt = 0
    while attempt < _MAX_ATTEMPTS:
        tag = f"{step} [{method} {url}] attempt {attempt + 1}/{_MAX_ATTEMPTS}"
        headers = dict(credential.headers)
        kwargs: dict = {"timeout": aiohttp.ClientTimeout(total=_REQUEST_TIMEOUT_S)}
        if json_body is not None:
            headers["Content-Type"] = _JSON_API
            kwargs["json"] = json_body
        if batch is not None:
            kwargs["data"] = _form(batch)
        try:
            async with session.request(method, url, headers=headers, **kwargs) as response:
                if response.status < 300:
                    _say(
                        f"{step}: {response.status} (snyk-request-id={response.headers.get('snyk-request-id', '-')})",
                        "dim",
                    )
                    if response.status == 204:
                        return None
                    try:
                        return await response.json(content_type=None)
                    except ValueError as e:
                        _say(f"{step}: unparseable response body", "red")
                        raise _UploadFailed(failure) from e
                _say(f"{tag} failed: {await _error_detail(response)}")
                try:
                    if await auth_retry.should_retry(response.status):
                        _say(f"{step}: retrying with a fresh machine token")
                        continue
                except MachineAuthError as e:
                    _say(f"{step}: refreshing the machine token failed: {e}", "red")
                    raise _UploadFailed("auth_error") from e
                if response.status == 401:
                    raise _UploadFailed("auth_error")
                if response.status == 403:
                    raise _UploadFailed("no_scopes")
                if response.status == 413:
                    raise _UploadFailed("too_large")
                if response.status < 500:
                    raise _UploadFailed(failure)
                reason = failure
        except (TimeoutError, asyncio.TimeoutError):
            reason = "timeout"
            _say(f"{tag} timed out after {_REQUEST_TIMEOUT_S}s")
        except (aiohttp.ClientConnectionError, aiohttp.ClientPayloadError) as e:
            reason = failure
            _say(f"{tag} failed: {type(e).__name__}: {e}")
        except aiohttp.ClientError as e:
            _say(f"{tag} failed, not retrying: {type(e).__name__}: {e}", "red")
            raise _UploadFailed(failure) from e
        attempt += 1
        if attempt < _MAX_ATTEMPTS:
            await asyncio.sleep(2 ** (attempt - 1))
    raise _UploadFailed(reason)


def _upload_url(credential: UploadCredential, path: str) -> str:
    return f"{credential.tenant_path(path)}?version={_UPLOAD_API_VERSION}"


async def _upload(session: aiohttp.ClientSession, credential: UploadCredential, files: dict[str, bytes]) -> UUID:
    created = await _send(
        session,
        "POST",
        _upload_url(credential, _REVISIONS_PATH),
        credential,
        step="create revision",
        json_body={"data": {"type": "upload_revision", "attributes": {"revision_type": "snapshot"}}},
    )
    try:
        revision_id = UUID(str((created or {})["data"]["id"]))
    except (KeyError, TypeError, ValueError) as e:
        _say(f"create revision: unexpected response body: {str(created)[:_MAX_DETAIL_CHARS]}", "red")
        raise _UploadFailed("upload_error") from e
    _say(f"created upload revision {revision_id}", "dim")

    files_url = _upload_url(credential, f"{_REVISIONS_PATH}/{revision_id}/files")
    batches = _batches(files) if files else []
    for n, batch in enumerate(batches, 1):
        size = sum(len(content) for _name, content in batch)
        await _send(
            session,
            "POST",
            files_url,
            credential,
            step=f"upload files batch {n}/{len(batches)} ({len(batch)} file(s), {size} bytes)",
            batch=batch,
        )

    await _send(
        session,
        "PATCH",
        _upload_url(credential, f"{_REVISIONS_PATH}/{revision_id}"),
        credential,
        step="seal revision",
        json_body={"data": {"id": str(revision_id), "type": "upload_revision", "attributes": {"sealed": True}}},
        failure="seal_error",
    )
    return revision_id


async def upload_skills(
    request: v20260710.ScanRequest,
    credential: UploadCredential,
    session: aiohttp.ClientSession,
    homes: Sequence[Path] | None = None,
    *,
    always_create_revision: bool = False,
) -> SkillsUploadResult:
    """Upload every skill's files to one sealed revision. Never raises for upload failures.

    With ``always_create_revision``, an empty revision is sealed when there is nothing to
    upload, and ``revision_id`` is None only when the revision could not be created and sealed.
    """
    home_paths = [PurePath(home) for home in (homes or [Path.home()])]
    plan = plan_upload(request, home_paths)
    _say(
        f"{len(plan.refs)} skill(s) to upload ({len(plan.files)} file(s), "
        f"{sum(len(c) for c in plan.files.values())} bytes), {len(plan.skill_errors)} sent inline; "
        f"homes: {', '.join(str(h) for h in home_paths)}",
        "dim",
    )
    for i, j in sorted(plan.skill_errors):
        skill = request.scan_path_requests[i].skills[j]
        _say(f"inline ({plan.skill_errors[(i, j)]}): {skill.name} at {skill.installation_path}")
    if not plan.files:
        _say("nothing to upload; skills_upload=skipped", "dim")
        if not always_create_revision:
            return SkillsUploadResult(status="skipped", skill_errors=plan.skill_errors)
        try:
            revision_id = await _upload(session, credential, {})
        except _UploadFailed as e:
            _say(f"creating an empty revision failed ({e.reason})", "red")
            return SkillsUploadResult(status="failed", reason=e.reason, skill_errors=plan.skill_errors)
        return SkillsUploadResult(status="skipped", revision_id=revision_id, skill_errors=plan.skill_errors)
    try:
        revision_id = await _upload(session, credential, plan.files)
    except _UploadFailed as e:
        _say(f"failed ({e.reason}); sending {len(plan.refs)} skill(s) inline instead", "red")
        skill_errors = dict.fromkeys(plan.refs, e.reason) | plan.skill_errors
        return SkillsUploadResult(status="failed", reason=e.reason, skill_errors=skill_errors)
    _say(
        f"uploaded {len(plan.files)} file(s) of {len(plan.refs)} skill(s) to sealed upload revision {revision_id}",
        "green",
    )
    return SkillsUploadResult(
        status="uploaded", revision_id=revision_id, refs=plan.refs, skill_errors=plan.skill_errors
    )


def revision_scan_request(request: v20260710.ScanRequest, result: SkillsUploadResult) -> v20261127.ScanRequest:
    """The v2026-11-27 body: uploaded skills by ref, the rest as in v2026-07-10."""
    paths = []
    for i, path in enumerate(request.scan_path_requests):
        skills = []
        for j, skill in enumerate(path.skills):
            ref = result.refs.get((i, j))
            reason = result.skill_errors.get((i, j))
            skills.append(
                v20261127.SkillRequest(
                    name=skill.name,
                    installation_path=skill.installation_path,
                    workspace_ref=ref,
                    files=None if ref is not None or not skill.files else skill.files,
                    upload_error=v20261127.SkillUploadError(reason=reason) if reason else None,
                    error=skill.error,
                )
            )
        paths.append(
            v20261127.ScanPathRequest(
                client=path.client, path=path.path, servers=path.servers, skills=skills, error=path.error
            )
        )
    return v20261127.ScanRequest(
        scan_path_requests=paths,
        scan_user_info=request.scan_user_info,
        scan_metadata=request.scan_metadata,
        revision_id=result.revision_id,
        skills_upload=v20261127.SkillsUpload(status=result.status, reason=result.reason),
    )

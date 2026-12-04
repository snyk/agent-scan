"""Request models for the v2026-11-27 tenant async analysis contract.

Same as v2026-07-10, except a skill points at its files in a sealed upload
revision (``workspace_ref``) instead of carrying them inline. A skill whose
upload failed carries ``upload_error`` and its files inline.
"""

from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

from agent_scan.models.api.common import ScanUserInfo
from agent_scan.models.api.v20260710 import ScanPathRequest as ScanPathRequestV20260710
from agent_scan.models.errors import ScanError
from agent_scan.models.skill import SkillFile

# Bounded reason, `^[a-z_]{1,32}$` on the backend.
UploadFailureReason = Literal[
    "no_scopes",
    "auth_error",
    "too_large",
    "upload_error",
    "seal_error",
    "timeout",
    "outside_home",
    "path_too_long",
    "path_conflict",
    "no_skill_md",
]


class SkillWorkspaceRef(BaseModel):
    # Home-relative POSIX paths; skill_file is directly under root.
    root: str
    skill_file: str


class SkillUploadError(BaseModel):
    reason: UploadFailureReason


class SkillRequest(BaseModel):
    name: str
    installation_path: str
    workspace_ref: SkillWorkspaceRef | None = None
    files: list[SkillFile] | None = None
    upload_error: SkillUploadError | None = None
    error: ScanError | None = None


class ScanPathRequest(ScanPathRequestV20260710):
    skills: list[SkillRequest] = Field(default_factory=list)  # type: ignore[assignment]


class SkillsUpload(BaseModel):
    status: Literal["uploaded", "failed", "skipped"]
    reason: UploadFailureReason | None = None


class ScanRequest(BaseModel):
    scan_path_requests: list[ScanPathRequest]
    scan_user_info: ScanUserInfo | None = None
    scan_metadata: dict[str, Any] | None = None
    revision_id: UUID | None = None
    skills_upload: SkillsUpload

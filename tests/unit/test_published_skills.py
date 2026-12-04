"""Checks for the agent skills this repo publishes under ``skills/``.

Customers copy these folders into their agent's skills folder by following
``skills/README.md``, so each skill must be valid for every agent that reads
the Agent Skills format, and every download URL in the guide must point at a
file that exists.
"""

import re
from pathlib import Path

import pytest

from agent_scan.skill_client import parse_skill_frontmatter

REPO_ROOT = Path(__file__).resolve().parents[2]
SKILLS_DIR = REPO_ROOT / "skills"
SKILLS_README = SKILLS_DIR / "README.md"
PUBLISHED_SKILLS = sorted(SKILLS_DIR.glob("*/SKILL.md"))

# Agent Skills specification, https://agentskills.io/specification: `name` is 1-64
# lowercase letters, digits and hyphens, without a leading, trailing or doubled
# hyphen, and matches the parent folder; `description` is 1-1024 characters.
SKILL_NAME_PATTERN = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
MAX_NAME_LENGTH = 64
MAX_DESCRIPTION_LENGTH = 1024

RAW_URL_PATTERN = re.compile(r"https://raw\.githubusercontent\.com/snyk/agent-scan/main/([^\s\"'`)<>]+)")


def test_repo_ships_skills():
    assert PUBLISHED_SKILLS, f"no skills/*/SKILL.md under {SKILLS_DIR}"


@pytest.mark.parametrize("skill_md", PUBLISHED_SKILLS, ids=lambda path: path.parent.name)
def test_published_skill_follows_the_agent_skills_spec(skill_md: Path):
    frontmatter = parse_skill_frontmatter(skill_md.read_text(encoding="utf-8"), str(skill_md.parent))

    assert frontmatter.name == skill_md.parent.name
    assert SKILL_NAME_PATTERN.fullmatch(frontmatter.name)
    assert len(frontmatter.name) <= MAX_NAME_LENGTH
    assert len(frontmatter.description) <= MAX_DESCRIPTION_LENGTH


def test_install_urls_point_at_repo_files():
    paths = RAW_URL_PATTERN.findall(SKILLS_README.read_text(encoding="utf-8"))

    assert paths, f"no raw.githubusercontent.com download URL in {SKILLS_README}"
    missing = sorted({path for path in paths if not (REPO_ROOT / path).is_file()})
    assert not missing, f"download URLs in {SKILLS_README.name} name files that don't exist: {missing}"

"""End-to-end tests for printing the installed version."""

import subprocess
from importlib.metadata import version

import pytest


@pytest.mark.parametrize("agent_scan_cmd", ["uv", "binary"], indirect=True)
@pytest.mark.parametrize("argv", [["version"], ["--version"]])
def test_version_prints_the_package_version(agent_scan_cmd, argv):
    """The ADS installer reads this to detect downgrades, so the binary must bundle the package metadata."""
    result = subprocess.run([*agent_scan_cmd, *argv], capture_output=True, text=True, timeout=60)

    assert result.returncode == 0, result.stderr
    assert result.stdout == f"{version('snyk-agent-scan')}\n"

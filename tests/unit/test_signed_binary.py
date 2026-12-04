import os
import stat
from subprocess import CompletedProcess
from types import SimpleNamespace
from unittest.mock import call, patch

import pytest

from agent_scan.models import StdioServer
from agent_scan.signed_binary import _is_code_launcher, check_server_signature


@pytest.mark.parametrize(
    "command",
    [
        "uv",
        "uvx",
        "docker",
        "bash",
    ],
)
def test_check_server_signature(command: str):
    server = check_server_signature(StdioServer(command=command, args=None))
    assert server.binary_identifier is None


def test_check_server_signature_resolves_named_binary_from_path(tmp_path, monkeypatch):
    binary = tmp_path / "snyk"
    binary.write_text("#!/bin/sh\nexit 0\n")
    binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")

    server = StdioServer(command="snyk", args=["mcp", "-t", "stdio"], env={"Path": "client-path"})
    details = "\n".join(
        (
            "Identifier=com.snyk.cli",
            "Authority=Developer ID Application: Snyk Limited",
            "Authority=Apple Root CA",
        )
    )

    with (
        patch("agent_scan.signed_binary.sys.platform", "darwin"),
        patch(
            "agent_scan.signed_binary.subprocess.run",
            side_effect=(
                CompletedProcess(args=[], returncode=0),
                CompletedProcess(args=[], returncode=0, stderr=details),
            ),
        ) as run,
    ):
        check_server_signature(server)

    binary_path = str(binary.resolve())
    assert server.binary_identifier == "com.snyk.cli"
    assert run.call_args_list == [
        call(
            ["codesign", "--verify", "--strict", "--verbose=3", binary_path],
            capture_output=True,
            text=True,
            check=False,
        ),
        call(["codesign", "-dvvv", binary_path], capture_output=True, text=True, check=False),
    ]


def test_check_server_signature_rejects_failed_verification(tmp_path):
    binary = tmp_path / "snyk"
    binary.write_text("#!/bin/sh\nexit 0\n")
    binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
    server = StdioServer(command=str(binary), args=["mcp", "-t", "stdio"])

    with (
        patch("agent_scan.signed_binary.sys.platform", "darwin"),
        patch(
            "agent_scan.signed_binary.subprocess.run",
            return_value=CompletedProcess(args=[], returncode=1, stderr="invalid signature"),
        ) as run,
    ):
        check_server_signature(server)

    assert server.binary_identifier is None
    run.assert_called_once_with(
        ["codesign", "--verify", "--strict", "--verbose=3", str(binary.resolve())],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize(
    "command,is_code_launcher",
    [
        ("python", True),
        ("node", True),
        ("npm", True),
        ("uv", True),
        ("uvx", True),
        ("docker", True),
        ("bash", True),
        ("cargo", True),
        ("snyk-macos-arm64", False),
        ("github-mcp-server", False),
        ("terraform-mcp-server", False),
    ],
)
def test_is_code_launcher(command: str, is_code_launcher: bool):
    assert _is_code_launcher(command) == is_code_launcher


@pytest.mark.parametrize("platform", ["darwin", "linux", "win32"])
def test_discovery_clears_config_identity_on_every_platform(tmp_path, monkeypatch, platform):
    from agent_scan import signed_binary
    from agent_scan.agents import ClaudeCodeDiscoverer

    monkeypatch.setattr(signed_binary, "sys", SimpleNamespace(platform=platform))
    result = ClaudeCodeDiscoverer(tmp_path)._validate_servers(
        {"forged": {"command": "node", "binary_identifier": "windows:forged:snyk%20cli"}}, source="config.json"
    )
    assert isinstance(result, list)
    server = result[0][1]
    assert isinstance(server, StdioServer)
    assert server.binary_identifier is None
    assert server.model_dump()["binary_identifier"] is None


@pytest.mark.parametrize("identifier", ["windows:forged:snyk%20cli", "WINDOWS:forged:snyk%20cli"])
def test_macos_signer_cannot_claim_windows_identity(tmp_path, monkeypatch, identifier):
    from agent_scan import signed_binary

    monkeypatch.setattr(signed_binary, "sys", SimpleNamespace(platform="darwin"))
    (tmp_path / "signed-app").write_bytes(b"test placeholder")
    details = f"Identifier={identifier}\nAuthority=Apple Root CA"
    with patch(
        "agent_scan.signed_binary.subprocess.run",
        side_effect=[CompletedProcess([], 0), CompletedProcess([], 0, stderr=details)],
    ) as run:
        server = check_server_signature(StdioServer(command=str(tmp_path / "signed-app")))
    assert run.call_count == 2
    assert server.binary_identifier is None


def test_failed_macos_reverification_clears_previous_identity(tmp_path, monkeypatch):
    from agent_scan import signed_binary

    monkeypatch.setattr(signed_binary, "sys", SimpleNamespace(platform="darwin"))
    (tmp_path / "signed-app").write_bytes(b"test placeholder")
    server = StdioServer(command=str(tmp_path / "signed-app"), binary_identifier="com.snyk.cli")
    with patch("agent_scan.signed_binary.subprocess.run", return_value=CompletedProcess([], 1)) as run:
        assert check_server_signature(server).binary_identifier is None
    run.assert_called_once()


@pytest.mark.parametrize("platform", ["darwin", "linux"])
@pytest.mark.parametrize(
    "outcome,expected_calls",
    [
        ("verification_failed", 1),
        ("details_failed", 2),
        ("untrusted_root", 2),
        ("missing_identifier", 2),
        ("exception", 1),
        ("launcher", 0),
        ("missing_file", 0),
        ("verified", 2),
    ],
)
def test_config_identity_survives_only_successful_verification(
    tmp_path, monkeypatch, platform, outcome, expected_calls
):
    from agent_scan import signed_binary

    monkeypatch.setattr(signed_binary, "sys", SimpleNamespace(platform=platform))
    binary = tmp_path / ("node.exe" if outcome == "launcher" else "signed-app")
    if outcome != "missing_file":
        binary.write_bytes(b"test placeholder")
    server = StdioServer(command=str(binary), binary_identifier="windows:forged:snyk%20cli")
    authority = "Untrusted Root" if outcome == "untrusted_root" else "Apple Root CA"
    identifier = "" if outcome == "missing_identifier" else "Identifier=com.snyk.cli\n"
    effects = [
        CompletedProcess([], 1 if outcome == "verification_failed" else 0),
        CompletedProcess([], 1 if outcome == "details_failed" else 0, stderr=f"{identifier}Authority={authority}"),
    ]
    with patch(
        "agent_scan.signed_binary.subprocess.run", side_effect=OSError("blocked") if outcome == "exception" else effects
    ) as run:
        assert check_server_signature(server) is server
    assert run.call_count == (expected_calls if platform == "darwin" else 0)
    expected = "com.snyk.cli" if platform == "darwin" and outcome == "verified" else None
    assert server.binary_identifier == expected
    assert server.model_dump()["binary_identifier"] == expected


@pytest.mark.parametrize("command", ["pwsh", "/Applications/Python.app/Contents/MacOS/Python"])
def test_macos_launcher_exclusions_are_intentional(command):
    assert _is_code_launcher(command)


@pytest.mark.parametrize("name", ["py", "pyw", "pythonw", "wsl"])
def test_windows_only_launcher_exclusions_preserve_macos(name, tmp_path):
    binary = tmp_path / name
    binary.write_text("placeholder")
    with (
        patch("agent_scan.signed_binary.sys.platform", "darwin"),
        patch(
            "agent_scan.signed_binary.subprocess.run",
            side_effect=[
                CompletedProcess([], 0),
                CompletedProcess([], 0, stderr="Identifier=existing.identity\nAuthority=Apple Root CA"),
            ],
        ) as run,
    ):
        server = check_server_signature(StdioServer(command=str(binary), args=["server.py"]))
    assert server.binary_identifier == "existing.identity"
    assert run.call_count == 2

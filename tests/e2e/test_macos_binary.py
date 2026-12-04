"""Native macOS codesign validation against built-in Apple-signed binaries."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from agent_scan.models import StdioServer
from agent_scan.signed_binary import check_server_signature

pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="requires macOS codesign")

_SIGNED_SYSTEM_BINARY = Path("/usr/bin/true")
_SIGNED_LAUNCHER_BINARY = Path("/bin/sh")


def test_apple_signed_binary_is_identified_after_rename_but_not_after_tampering(tmp_path: Path) -> None:
    binary = tmp_path / "renamed-apple-tool"
    shutil.copyfile(_SIGNED_SYSTEM_BINARY, binary)

    identified = check_server_signature(StdioServer(command=str(binary), binary_identifier="forged"))
    assert identified.binary_identifier == "com.apple.true"

    payload = bytearray(binary.read_bytes())
    payload[len(payload) // 2] ^= 0xFF
    binary.write_bytes(bytes(payload))

    tampered = check_server_signature(StdioServer(command=str(binary), binary_identifier="forged"))
    assert tampered.binary_identifier is None


def test_adhoc_resigned_binary_without_apple_root_ca_is_rejected(tmp_path: Path) -> None:
    binary = tmp_path / "adhoc-tool"
    shutil.copyfile(_SIGNED_SYSTEM_BINARY, binary)

    resign = subprocess.run(
        ["codesign", "--force", "-s", "-", "-i", "com.example.adhoc", str(binary)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert resign.returncode == 0, resign.stderr

    # Confirm the binary has a structurally valid ad-hoc signature so this tests the Apple Root CA gate.
    verify = subprocess.run(
        ["codesign", "--verify", "--strict", str(binary)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify.returncode == 0, verify.stderr

    result = check_server_signature(StdioServer(command=str(binary), binary_identifier="forged"))
    assert result.binary_identifier is None


def test_apple_signed_code_launcher_is_rejected_and_clears_forged_identity() -> None:
    result = check_server_signature(
        StdioServer(command=str(_SIGNED_LAUNCHER_BINARY), args=["-c", "echo hi"], binary_identifier="forged")
    )
    assert result.binary_identifier is None


def test_unsigned_script_is_rejected_and_clears_forged_identity(tmp_path: Path) -> None:
    script = tmp_path / "unsigned-server.sh"
    script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    script.chmod(0o755)

    result = check_server_signature(StdioServer(command=str(script), binary_identifier="forged"))
    assert result.binary_identifier is None


def test_dyld_insert_libraries_disables_apple_signed_binary_identity(caplog: pytest.LogCaptureFixture) -> None:
    server = StdioServer(command=str(_SIGNED_SYSTEM_BINARY), env={"DYLD_INSERT_LIBRARIES": "/tmp/example.dylib"})
    with caplog.at_level("DEBUG", logger="agent_scan.signed_binary"):
        assert check_server_signature(server).binary_identifier is None
    assert "env_runtime_override" in caplog.text

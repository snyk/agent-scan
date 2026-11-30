"""Native Windows trust validation against a pinned, never-executed public release."""

import hashlib
import os
import shutil
import struct
import subprocess
import sys
import urllib.request
from pathlib import Path

import pytest

from agent_scan.models import StdioServer
from agent_scan.signed_binary import check_server_signature

pytestmark = pytest.mark.skipif(os.name != "nt", reason="requires Windows Authenticode")

_URL = "https://static.snyk.io/cli/v1.1309.0/snyk-win.exe"
_SHA256 = "659f2bb5e86a2f72e0ec880eab57b841b251fe58ef18a50733ed86c705f14cf1"
_IDENTITY = "windows:873a08bbe267cf21a7fd892a2cf4565e903cbc3b68ed8505facc13baed6a4546:snyk%20cli"


@pytest.fixture(scope="module")
def signed_release(tmp_path_factory):
    cache_dir = os.environ.get("AGENT_SCAN_WINDOWS_TEST_CACHE")
    directory = Path(cache_dir) if cache_dir else tmp_path_factory.mktemp("signed-release")
    directory.mkdir(parents=True, exist_ok=True)
    binary = directory / "snyk-win-1.1309.0.exe"
    if not binary.exists():
        download = binary.with_suffix(".download")
        size = 0
        with urllib.request.urlopen(_URL, timeout=60) as response, download.open("wb") as target:
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                assert size <= 256 * 1024 * 1024, "signed test release exceeds the download limit"
                target.write(chunk)
        download.replace(binary)
    assert binary.stat().st_size <= 256 * 1024 * 1024
    digest = hashlib.sha256()
    with binary.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    assert digest.hexdigest() == _SHA256, "downloaded or cached fixture does not match the pinned release"
    return binary


def test_signed_windows_release_is_identified_after_rename_but_not_after_tampering(tmp_path, signed_release):
    binary = tmp_path / "snyk-win.exe"
    shutil.copyfile(signed_release, binary)
    server = StdioServer(command=str(binary), args=["mcp", "-t", "stdio"])
    assert check_server_signature(server).binary_identifier == _IDENTITY

    renamed = binary.rename(tmp_path / "renamed [signed] release.exe")
    server.command = str(renamed)
    assert check_server_signature(server).binary_identifier == _IDENTITY

    # Change a covered byte in the PE image, not its checksum or certificate table.
    with renamed.open("r+b") as target:
        target.seek(4096)
        original = target.read(1)
        assert original
        target.seek(4096)
        target.write(bytes([original[0] ^ 1]))
    assert check_server_signature(server).binary_identifier is None


def _certificate_directory(binary):
    with binary.open("rb") as source:
        source.seek(60)
        pe = struct.unpack("<I", source.read(4))[0]
        source.seek(pe + 24)
        magic = struct.unpack("<H", source.read(2))[0]
        assert magic in {0x10B, 0x20B}
        directory = pe + 24 + (112 if magic == 0x20B else 96) + 32
        source.seek(directory)
        offset, size = struct.unpack("<II", source.read(8))
    return directory, offset, size


def test_unsigned_pe_is_rejected(tmp_path, signed_release, caplog):
    binary = tmp_path / "unsigned.exe"
    shutil.copyfile(signed_release, binary)
    directory, offset, size = _certificate_directory(binary)
    assert offset and size
    with binary.open("r+b") as target:
        target.seek(directory)
        target.write(b"\0" * 8)
        target.truncate(offset)
    with caplog.at_level("DEBUG"):
        assert check_server_signature(StdioServer(command=str(binary))).binary_identifier is None
    # Prove we reached the native PE check, rather than failing to start the verifier.
    assert "no_embedded_signature" in caplog.text


def test_catalog_only_windows_binary_is_rejected(caplog):
    binary = Path(os.environ["SYSTEMROOT"]) / "System32" / "notepad.exe"
    _, offset, size = _certificate_directory(binary)
    if offset or size:
        pytest.skip("this Windows image has embedded-signed notepad, not a catalog-only fixture")
    with caplog.at_level("DEBUG"):
        assert check_server_signature(StdioServer(command=str(binary))).binary_identifier is None
    assert "no_embedded_signature" in caplog.text


def test_command_shim_is_rejected_without_starting_powershell(tmp_path, monkeypatch):
    def unexpected_verifier(*args, **kwargs):
        pytest.fail("a command shim should not start PowerShell")

    binary = tmp_path / "custom-server.cmd"
    binary.write_text("@echo off\r\nnode server.js\r\n")
    monkeypatch.setattr("agent_scan.windows_binary.subprocess.run", unexpected_verifier)
    assert check_server_signature(StdioServer(command=str(binary))).binary_identifier is None


def test_node_is_rejected_without_starting_powershell(monkeypatch):
    def unexpected_verifier(*args, **kwargs):
        pytest.fail("a code launcher should not start PowerShell")

    node = shutil.which("node.exe")
    assert node, "Windows CI must supply Node for the launcher regression"
    monkeypatch.setattr("agent_scan.windows_binary.subprocess.run", unexpected_verifier)
    assert check_server_signature(StdioServer(command=node)).binary_identifier is None


def test_verification_finishes_while_parent_stdin_stays_open(signed_release):
    script = (
        "import sys; from agent_scan.models import StdioServer; "
        "from agent_scan.signed_binary import check_server_signature; "
        "print(check_server_signature(StdioServer(command=sys.argv[1])).binary_identifier)"
    )
    with subprocess.Popen(
        [sys.executable, "-c", script, str(signed_release)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as child:
        try:
            # communicate() would close stdin and hide the inherited-pipe regression.
            assert child.wait(timeout=40) == 0
            assert child.stdout is not None
            assert child.stdout.read().decode().strip() == _IDENTITY
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()


def test_renamed_node_is_rejected_by_verified_original_filename(tmp_path, caplog):
    node = shutil.which("node.exe")
    assert node, "Windows CI must supply Node for the launcher regression"
    renamed = tmp_path / "custom-server.exe"
    shutil.copyfile(node, renamed)
    with caplog.at_level("DEBUG"):
        server = check_server_signature(StdioServer(command=str(renamed), binary_identifier="forged"))
    assert server.binary_identifier is None
    # Require successful native verification followed by original-filename rejection.
    # A timeout, missing verifier or untrusted signature must not pass this test.
    assert "Windows binary identification rejected: code_launcher" in caplog.text

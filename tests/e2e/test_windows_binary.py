"""Native Windows trust validation against a pinned, never-executed public release."""

import hashlib
import http.client
import json
import logging
import os
import shutil
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import pytest

from agent_scan import windows_binary
from agent_scan.models import StdioServer
from agent_scan.signed_binary import check_server_signature

pytestmark = pytest.mark.skipif(os.name != "nt", reason="requires Windows Authenticode")

_URL = "https://static.snyk.io/cli/v1.1309.0/snyk-win.exe"
_SHA256 = "659f2bb5e86a2f72e0ec880eab57b841b251fe58ef18a50733ed86c705f14cf1"
_MAX_RELEASE_BYTES = 256 * 1024 * 1024
_DOWNLOAD_ATTEMPTS = 3
_DOWNLOAD_TIMEOUT_SECONDS = 60
_IDENTITY = "windows:5c80d53b7da13229b0271eeb67eddd4a1f9c893ebc987228a1096c098b9432f6:snyk%20cli"

_MICROSOFT_PUBLISHER = "219855b35dddeff05012fc692d2f6f4401f04620d0fbce27af72fed415d321bc"
_AZURE_MCP_RELEASE = {
    "filename": "azmcp-3.0.1.exe",
    "url": "https://github.com/microsoft/mcp/releases/download/Azure.Mcp.Server-3.0.1/Azure.Mcp.Server-win-x64.zip",
    "archive_sha256": "96ed3cc144b3d895e7d07a759e408c75650dcf25514bc915a0b62d23b823120e",
    "member": "azmcp.exe",
    "binary_sha256": "f0e06575d530ff0b65612abffe6ad45e9cea5af0c58462b9dd0786b0b05868f7",
    "identity": f"windows:{_MICROSOFT_PUBLISHER}:microsoft:azmcp.dll",
}
_FABRIC_MCP_RELEASE = {
    "filename": "fabmcp-1.9.0.exe",
    "url": "https://github.com/microsoft/mcp/releases/download/Fabric.Mcp.Server-1.9.0/Fabric.Mcp.Server-win-x64.zip",
    "archive_sha256": "8cbdfb9b346a39c4b5885a0bef485724489402d29ed796abdc7a85d9d5081565",
    "member": "fabmcp.exe",
    "binary_sha256": "52f90c40e557557a5825eef78defeb8f72b83fa91916bda65429f0528be854cd",
    "identity": f"windows:{_MICROSOFT_PUBLISHER}:microsoft:fabmcp.dll",
}


def _verify_file(binary: Path, expected_sha256: str) -> None:
    assert binary.stat().st_size <= _MAX_RELEASE_BYTES
    digest = hashlib.sha256()
    with binary.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    assert digest.hexdigest() == expected_sha256, "downloaded or cached fixture does not match the pinned release"


def _download_verified_file(url: str, destination: Path, expected_sha256: str) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        _verify_file(destination, expected_sha256)
        return destination
    download = destination.with_suffix(".download")
    try:
        for attempt in range(_DOWNLOAD_ATTEMPTS):
            try:
                size = 0
                with (
                    urllib.request.urlopen(url, timeout=_DOWNLOAD_TIMEOUT_SECONDS) as response,
                    download.open("wb") as target,
                ):
                    while chunk := response.read(1024 * 1024):
                        size += len(chunk)
                        assert size <= _MAX_RELEASE_BYTES, "signed test release exceeds the download limit"
                        target.write(chunk)
                break
            except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.IncompleteRead):
                if attempt == _DOWNLOAD_ATTEMPTS - 1:
                    raise
                time.sleep(attempt + 1)
        # An integrity failure is not retried or published to the cache.
        _verify_file(download, expected_sha256)
        download.replace(destination)
    finally:
        download.unlink(missing_ok=True)
    return destination


def _cached_signed_release(directory):
    return _download_verified_file(_URL, directory / "snyk-win-1.1309.0.exe", _SHA256)


def _cached_zipped_release(directory: Path, release: dict[str, str]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    binary = directory / release["filename"]
    if binary.exists():
        _verify_file(binary, release["binary_sha256"])
        return binary
    archive = binary.with_suffix(".zip")
    extracted = binary.with_suffix(".extract")
    try:
        _download_verified_file(release["url"], archive, release["archive_sha256"])
        size = 0
        with (
            zipfile.ZipFile(archive) as bundle,
            bundle.open(release["member"]) as source,
            extracted.open("wb") as target,
        ):
            while chunk := source.read(1024 * 1024):
                size += len(chunk)
                assert size <= _MAX_RELEASE_BYTES, "signed test release exceeds the download limit"
                target.write(chunk)
        _verify_file(extracted, release["binary_sha256"])
        extracted.replace(binary)
    finally:
        archive.unlink(missing_ok=True)
        extracted.unlink(missing_ok=True)
    return binary


def _fixture_cache_dir(tmp_path_factory, name: str) -> Path:
    cache_dir = os.environ.get("AGENT_SCAN_WINDOWS_TEST_CACHE")
    return Path(cache_dir) if cache_dir else tmp_path_factory.mktemp(name)


@pytest.fixture(scope="module")
def signed_release(tmp_path_factory):
    return _cached_signed_release(_fixture_cache_dir(tmp_path_factory, "signed-release"))


@pytest.fixture(scope="module")
def microsoft_signed_releases(tmp_path_factory):
    directory = _fixture_cache_dir(tmp_path_factory, "microsoft-signed-releases")
    return (
        _cached_zipped_release(directory, _AZURE_MCP_RELEASE),
        _cached_zipped_release(directory, _FABRIC_MCP_RELEASE),
    )


def _check_with_diagnostics(server, caplog):
    caplog.clear()
    started = time.perf_counter()
    with caplog.at_level("DEBUG"):
        result = check_server_signature(server)
    return result, f"elapsed={time.perf_counter() - started:.3f}s; logs={caplog.text}"


def test_signed_windows_release_is_identified_after_rename_but_not_after_tampering(tmp_path, signed_release, caplog):
    binary = tmp_path / "snyk-win.exe"
    shutil.copyfile(signed_release, binary)
    server = StdioServer(command=str(binary), args=["mcp", "-t", "stdio"])
    result, evidence = _check_with_diagnostics(server, caplog)
    assert result.binary_identifier == _IDENTITY, evidence

    renamed = binary.rename(tmp_path / "renamed [signed] release.exe")
    server.command = str(renamed)
    result, evidence = _check_with_diagnostics(server, caplog)
    assert result.binary_identifier == _IDENTITY, evidence

    # Change a covered byte in the PE image, not its checksum or certificate table.
    with renamed.open("r+b") as target:
        target.seek(4096)
        original = target.read(1)
        assert original
        target.seek(4096)
        target.write(bytes([original[0] ^ 1]))
    result, evidence = _check_with_diagnostics(server, caplog)
    assert result.binary_identifier is None, evidence
    assert "signature_not_valid" in caplog.text, evidence


def test_same_program_name_microsoft_binaries_are_disambiguated_by_original_filename(
    tmp_path, microsoft_signed_releases, caplog
):
    azure_source, fabric_source = microsoft_signed_releases
    azure_copy = tmp_path / "azmcp.exe"
    fabric_copy = tmp_path / "fabmcp.exe"
    shutil.copyfile(azure_source, azure_copy)
    shutil.copyfile(fabric_source, fabric_copy)

    azure_result, azure_evidence = _check_with_diagnostics(StdioServer(command=str(azure_copy)), caplog)
    fabric_result, fabric_evidence = _check_with_diagnostics(StdioServer(command=str(fabric_copy)), caplog)

    assert azure_result.binary_identifier == _AZURE_MCP_RELEASE["identity"], azure_evidence
    assert fabric_result.binary_identifier == _FABRIC_MCP_RELEASE["identity"], fabric_evidence
    assert azure_result.binary_identifier != fabric_result.binary_identifier

    renamed = azure_copy.rename(tmp_path / "renamed-microsoft-mcp.exe")
    renamed_result, renamed_evidence = _check_with_diagnostics(StdioServer(command=str(renamed)), caplog)
    assert renamed_result.binary_identifier == _AZURE_MCP_RELEASE["identity"], renamed_evidence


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


def test_command_shim_is_rejected_without_verification(tmp_path, monkeypatch):
    def unexpected_verifier(*args, **kwargs):
        pytest.fail("a command shim should not reach WinVerifyTrust")

    binary = tmp_path / "custom-server.cmd"
    binary.write_text("@echo off\r\nnode server.js\r\n")
    monkeypatch.setattr("agent_scan.windows_binary._verify_with_windows", unexpected_verifier)
    assert check_server_signature(StdioServer(command=str(binary))).binary_identifier is None


def test_node_is_rejected_without_verification(monkeypatch):
    def unexpected_verifier(*args, **kwargs):
        pytest.fail("a code launcher should not reach WinVerifyTrust")

    node = shutil.which("node.exe")
    assert node, "Windows CI must supply Node for the launcher regression"
    monkeypatch.setattr("agent_scan.windows_binary._verify_with_windows", unexpected_verifier)
    assert check_server_signature(StdioServer(command=node)).binary_identifier is None


def test_verification_finishes_while_parent_stdin_stays_open(signed_release, caplog):
    script = """
import io, json, logging, sys, time
from agent_scan.models import StdioServer
from agent_scan.signed_binary import check_server_signature
logs = io.StringIO()
logging.basicConfig(level=logging.DEBUG, stream=logs)
started = time.perf_counter()
identifier = check_server_signature(StdioServer(command=sys.argv[1])).binary_identifier
print(json.dumps({"identifier": identifier, "elapsed_seconds": time.perf_counter() - started, "logs": logs.getvalue()}))
"""
    started = time.perf_counter()
    with subprocess.Popen(
        [sys.executable, "-c", script, str(signed_release)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as child:
        try:
            # communicate() would close stdin and hide the inherited-pipe regression.
            try:
                code = child.wait(timeout=40)
            except subprocess.TimeoutExpired:
                pytest.fail(f"child_timeout; elapsed={time.perf_counter() - started:.3f}s")
            assert child.stdout is not None and child.stderr is not None
            stdout, stderr = child.stdout.read(), child.stderr.read()
            assert code == 0, f"elapsed={time.perf_counter() - started:.3f}s; stderr={stderr!r}"
            report = json.loads(stdout)
            with caplog.at_level("DEBUG"):
                logging.getLogger(__name__).debug("Child verifier: %s", report["logs"])
            assert report["identifier"] == _IDENTITY, f"elapsed={report['elapsed_seconds']:.3f}s; logs={caplog.text}"
        finally:
            if child.poll() is None:
                child.kill()
            child.wait()


def test_renamed_node_is_rejected_by_verified_original_filename(tmp_path, caplog):
    node = shutil.which("node.exe")
    assert node, "Windows CI must supply Node for the launcher regression"
    renamed = tmp_path / "custom-server.exe"
    shutil.copyfile(node, renamed)
    server, evidence = _check_with_diagnostics(StdioServer(command=str(renamed), binary_identifier="forged"), caplog)
    assert server.binary_identifier is None, evidence
    # Require successful native verification followed by original-filename rejection.
    # A timeout, missing verifier or untrusted signature must not pass this test.
    assert "Windows binary identification rejected: code_launcher" in caplog.text, evidence


def test_poisoned_system_root_fails_closed(tmp_path, signed_release, monkeypatch, caplog):
    # WinVerifyTrust runs in this process, and Windows resolves some of its own crypto
    # components through %SystemRoot%. A poisoned SYSTEMROOT must leave the file
    # unidentified rather than crash or attribute it. Our own DLLs still load from
    # System32; test_planted_libraries_are_not_loaded covers that separately.
    fake_root = tmp_path / "untrusted-windows"
    (fake_root / "System32").mkdir(parents=True)
    for name in ("wintrust.dll", "version.dll", "kernel32.dll", "crypt32.dll"):
        (fake_root / "System32" / name).write_bytes(b"not a Windows library")
    server = StdioServer(command=str(signed_release))
    with monkeypatch.context() as poisoned:
        poisoned.setenv("SYSTEMROOT", str(fake_root))
        poisoned.setenv("WINDIR", str(fake_root))
        windows_binary._native.cache_clear()
        result, evidence = _check_with_diagnostics(server, caplog)
        assert result.binary_identifier in {None, _IDENTITY}, evidence
        assert "verification_exception" not in caplog.text, evidence
    result, evidence = _check_with_diagnostics(server, caplog)
    assert result.binary_identifier == _IDENTITY, evidence


def test_planted_libraries_are_not_loaded(tmp_path, signed_release):
    # A fresh process, so wintrust.dll and version.dll are not already loaded from System32.
    planted = tmp_path / "planted"
    planted.mkdir()
    for name in ("wintrust.dll", "version.dll"):
        (planted / name).write_bytes(b"not a Windows library")
    script = """
import json, sys
from agent_scan.models import StdioServer
from agent_scan.signed_binary import check_server_signature
print(json.dumps(check_server_signature(StdioServer(command=sys.argv[1])).binary_identifier))
"""
    env = {**os.environ, "PATH": f"{planted}{os.pathsep}{os.environ.get('PATH', '')}"}
    result = subprocess.run(
        [sys.executable, "-c", script, str(signed_release)],
        cwd=planted,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == _IDENTITY, result.stderr


def test_nonzero_bytes_after_the_signature_are_rejected(tmp_path, signed_release, caplog):
    # CVE-2013-3900: Windows ignores these bytes unless EnableCertPaddingCheck is set.
    binary = tmp_path / "padded.exe"
    shutil.copyfile(signed_release, binary)
    directory, offset, size = _certificate_directory(binary)
    assert offset + size == binary.stat().st_size, "fixture must end with its certificate table"
    with binary.open("r+b") as target:
        target.seek(directory)
        target.write(struct.pack("<II", offset, size + 8))
        target.seek(offset)
        target.write(struct.pack("<I", size + 8))
        target.seek(0, os.SEEK_END)
        target.write(b"\x01" * 8)
    server, evidence = _check_with_diagnostics(StdioServer(command=str(binary)), caplog)
    assert server.binary_identifier is None, evidence
    # Without the machine policy Windows accepts the file and our check must reject it.
    assert "certificate_padding" in caplog.text or "signature_not_valid" in caplog.text, evidence


def test_mui_enabled_system_binaries_are_detected(tmp_path, signed_release):
    system = Path(os.environ["SYSTEMROOT"]) / "System32"
    if not (system / "en-US" / "cmd.exe.mui").exists():
        pytest.skip("this Windows image has no en-US cmd.exe.mui")
    copied = tmp_path / "custom-server.exe"
    shutil.copyfile(system / "cmd.exe", copied)
    native = windows_binary._native()
    assert windows_binary._has_mui_configuration(native, str(copied))
    assert not windows_binary._has_mui_configuration(native, str(signed_release))


def test_clean_runner_cache_only_trust(signed_release, caplog):
    """Run first in the Windows job: do not warm AuthRoot with an online verifier.

    A failure is evidence for the documented fallback decision, not permission
    for the test or production code to retry with network access enabled.
    """
    server, evidence = _check_with_diagnostics(StdioServer(command=str(signed_release)), caplog)
    print(f"Cache-only first verification: {evidence}")
    assert server.binary_identifier == _IDENTITY, evidence


def test_locally_trusted_signer_cannot_claim_a_public_publisher(tmp_path, caplog):
    # Disposable CI machine only: install our own self-signed certificate as an
    # admin-added HKLM Root, verify that ordinary Windows trust succeeds, then require
    # the provenance gate to reject it. Always remove our certificate and private key.
    # HKCU Root is not used: adding to it opens a modal confirmation dialog, which
    # hangs a non-interactive runner. The gate treats both stores the same way.
    binary = tmp_path / "local-publisher.exe"
    thumbprint = tmp_path / "test-certificate-thumbprint.txt"
    progress = tmp_path / "fixture-progress.txt"
    powershell = Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    environment = {
        **os.environ,
        # CI shells are PowerShell 7; Windows PowerShell 5.1 needs its own modules for the Cert: drive.
        "PSModulePath": str(powershell.parent / "Modules"),
        "TEST_PE_PATH": str(binary),
        "TEST_CERT_THUMBPRINT": str(thumbprint),
        "TEST_PROGRESS": str(progress),
    }
    create = r"""
$ErrorActionPreference = 'Stop'
function Mark($step) { Add-Content -LiteralPath $env:TEST_PROGRESS -Value "$([DateTime]::UtcNow.ToString('o')) $step" }
Mark 'compile'
Add-Type -TypeDefinition 'public class LocalPublisher { public static void Main() {} }' -OutputAssembly $env:TEST_PE_PATH -OutputType ConsoleApplication
Mark 'create-certificate'
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Agent Scan isolated test,O=Snyk Limited,C=GB' -CertStoreLocation 'Cert:\CurrentUser\My' -HashAlgorithm SHA256
[IO.File]::WriteAllText($env:TEST_CERT_THUMBPRINT, $cert.Thumbprint)
Mark 'add-root'
$store = [Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
try { $store.Open('ReadWrite'); $store.Add($cert) } finally { $store.Close() }
Mark 'sign'
$result = Set-AuthenticodeSignature -LiteralPath $env:TEST_PE_PATH -Certificate $cert -HashAlgorithm SHA256
if ($result.Status -ne 'Valid') { throw "Local fixture must be trusted before provenance rejection: $($result.Status)" }
Mark 'done'
"""
    cleanup = r"""
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $env:TEST_CERT_THUMBPRINT) {
  $thumbprint = [IO.File]::ReadAllText($env:TEST_CERT_THUMBPRINT)
  $root = "Cert:\LocalMachine\Root\$thumbprint"
  if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Force }
  $personal = "Cert:\CurrentUser\My\$thumbprint"
  if (Test-Path -LiteralPath $personal) { Remove-Item -LiteralPath $personal -DeleteKey -Force }
}
"""

    def run(script):
        try:
            return subprocess.run(
                [str(powershell), "-NoProfile", "-NonInteractive", "-Command", script],
                env=environment,
                stdin=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        except subprocess.TimeoutExpired:
            steps = progress.read_text() if progress.exists() else "no step started"
            pytest.fail(f"Windows PowerShell fixture timed out after 120 s. Steps reached:\n{steps}")

    try:
        result = run(create)
        assert result.returncode == 0, result.stderr
        server, evidence = _check_with_diagnostics(StdioServer(command=str(binary)), caplog)
        assert server.binary_identifier is None, evidence
        assert "untrusted_root_provenance" in caplog.text, evidence
        assert "trust_pass=chain status=0x00000000" in caplog.text, evidence
    finally:
        result = run(cleanup)
        assert result.returncode == 0, f"Temporary root certificate cleanup failed: {result.stderr}"


def test_native_trust_structure_sizes():
    import ctypes

    from agent_scan import windows_trust as t

    # LLP64 on x64/ARM64; Win32 on x86. CI runs this on x64 and native ARM64.
    wide = ctypes.sizeof(ctypes.c_void_p) == 8
    for structure, x64, x86 in [
        (t._CERT_CONTEXT, 40, 20),
        (t._CERT_CHAIN_ELEMENT, 24, 16),
        (t._CERT_SIMPLE_CHAIN, 24, 20),
        (t._CERT_CHAIN_CONTEXT, 24, 20),
        (t._CTL_CONTEXT, 64, 32),
        (t._CTL_INFO, 128, 72),
        (t._CERT_CHAIN_PARA, 32, 16),
        (t._CRYPT_ATTRIBUTE, 24, 12),
    ]:
        assert ctypes.sizeof(structure) == (x64 if wide else x86), structure.__name__

"""Native Windows trust validation against a pinned, never-executed public release."""

import hashlib
import json
import logging
import os
import shutil
import struct
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

from agent_scan import windows_binary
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


# TEMPORARY PR #578 diagnostic: remove after the Windows timing investigation.
# The normal-suite diagnostic stays last. A separate temporary CI step explicitly
# opts into the first-call measurement before native tests.
_TEMPORARY_TIMING_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$stream = $null
$stage = 'open'
$watch = [Diagnostics.Stopwatch]::StartNew()
try {
    $stream = [IO.File]::Open($env:AGENT_SCAN_VERIFY_BINARY, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $stage = 'import'
    [Console]::Out.WriteLine('stage=import started')
    $watch.Restart()
    Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1"
    [Console]::Out.WriteLine('stage=import seconds=' + $watch.Elapsed.TotalSeconds.ToString('F3', [Globalization.CultureInfo]::InvariantCulture))
    $stage = 'authenticode'
    [Console]::Out.WriteLine('stage=authenticode started')
    $watch.Restart()
    $verified = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:AGENT_SCAN_VERIFY_BINARY
    [Console]::Out.WriteLine('stage=authenticode seconds=' + $watch.Elapsed.TotalSeconds.ToString('F3', [Globalization.CultureInfo]::InvariantCulture) + ' status=' + $verified.Status + ' signature_type=' + $verified.SignatureType)
} catch {
    [Console]::Out.WriteLine('stage=' + $stage + ' error=' + $_.Exception.GetType().Name + ' seconds=' + $watch.Elapsed.TotalSeconds.ToString('F3', [Globalization.CultureInfo]::InvariantCulture))
} finally { if ($null -ne $stream) { $stream.Dispose() } }
"""


def _temporary_full_verifier_script(*, legacy_autoload=False):
    # Profile the full production script too: the isolated trust check may finish
    # quickly while metadata extraction, JSON serialization or output still stalls.
    script = windows_binary._VERIFY_SCRIPT.replace(
        "$stream = $null", "$diagClock = [Diagnostics.Stopwatch]::StartNew()\n$stream = $null", 1
    )

    if legacy_autoload:
        # Reconstruct the pre-fix script only for an A/B timing comparison.
        script = script.replace("$PSModuleAutoLoadingPreference = 'None'\n", "", 1)
        script = script.replace(
            '    Import-Module "$PSHOME\\Modules\\Microsoft.PowerShell.Utility\\Microsoft.PowerShell.Utility.psd1"\n',
            "",
            1,
        )
        script = script.replace("Microsoft.PowerShell.Utility\\ConvertTo-Json", "ConvertTo-Json", 1)

    def marker(stage):
        return (
            f"[Console]::Error.WriteLine('full_stage={stage} elapsed=' + "
            "$diagClock.Elapsed.TotalSeconds.ToString('F3', [Globalization.CultureInfo]::InvariantCulture))\n"
        )

    filename = "[Diagnostics.FileVersionInfo]::GetVersionInfo($path).OriginalFilename"
    script = script.replace("original_filename = " + filename, "original_filename = $diagFilename", 1)
    script = script.replace(
        "[Console]::Out.Write((@{",
        marker("version_info") + "$diagFilename = " + filename + "\n" + marker("json_conversion") + "$diagJson = (@{",
        1,
    )
    script = script.replace(
        " -Compress))", " -Compress)\n" + marker("console_write") + "[Console]::Out.Write($diagJson)", 1
    )
    for anchor, stage in [
        ("$path = $env:AGENT_SCAN_VERIFY_BINARY", "open_and_pe_headers"),
        ("$signature = $reader.ReadBytes($length - 8)", "read_certificate"),
        ('Import-Module "$PSHOME\\Modules\\Microsoft.PowerShell.Security', "import_security"),
        ('Import-Module "$PSHOME\\Modules\\Microsoft.PowerShell.Utility', "import_utility"),
        ("$verified = Microsoft.PowerShell.Security", "authenticode"),
        ("if ($verified.Status -ne 'Valid')", "authenticode_returned"),
        ("} catch { exit 20 }", "output_returned"),
    ]:
        script = script.replace(anchor, marker(stage) + anchor, 1)
    return script


def _run_temporary_windows_verifier_timings(signed_release, capsys, *, cold):
    """Diagnostic only: report timing/errors without a pass/fail trust assertion."""
    system_root = Path(os.environ.get("SYSTEMROOT", ""))
    powershell_home = system_root / "System32" / "WindowsPowerShell" / "v1.0"
    powershell = powershell_home / "powershell.exe"
    timeout = 120 if cold else 60
    phase = "before-tests" if cold else "after-tests"
    if cold:
        # The fixed full verifier must run first; standalone trust probes would warm it.
        probes = [
            ("full_verifier_fixed_first", _temporary_full_verifier_script()),
            ("full_verifier_legacy_autoload", _temporary_full_verifier_script(legacy_autoload=True)),
            ("full_verifier_fixed_repeat", _temporary_full_verifier_script()),
        ]
    else:
        probes = [
            ("startup", "[Console]::Out.WriteLine('startup_ready')"),
            ("import_and_authenticode", _TEMPORARY_TIMING_SCRIPT),
            ("full_verifier_legacy_autoload", _temporary_full_verifier_script(legacy_autoload=True)),
            ("full_verifier_fixed", _temporary_full_verifier_script()),
        ]
    with capsys.disabled():
        print(
            f"TEMPORARY PR578 {phase}: diagnostic_cap={timeout}s; OS image trust caches may already exist.", flush=True
        )
        for label, target in (("snyk", str(signed_release)), ("node", shutil.which("node.exe"))):
            if not system_root.is_absolute() or not powershell.is_file() or target is None:
                print(f"TEMPORARY PR578 {label}: diagnostic_unavailable", flush=True)
                continue
            env = {k: v for k, v in os.environ.items() if k.lower() in {"systemroot", "windir", "temp", "tmp"}}
            env["PSModulePath"] = str(powershell_home / "Modules")
            env["AGENT_SCAN_VERIFY_BINARY"] = target
            for stage, script in probes:
                started = time.perf_counter()
                try:
                    result = subprocess.run(
                        [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
                        env=env,
                        stdin=subprocess.DEVNULL,
                        creationflags=subprocess.CREATE_NO_WINDOW,
                        capture_output=True,
                        # Diagnostic cap only. Production still uses 15 seconds.
                        timeout=timeout,
                        check=False,
                    )
                    outcome = f"exit={result.returncode}"
                    stdout, stderr = result.stdout, result.stderr
                except subprocess.TimeoutExpired as error:
                    outcome = f"diagnostic_timeout_{timeout}s"
                    stdout, stderr = error.output or b"", error.stderr or b""
                except OSError as error:
                    outcome = f"diagnostic_error={type(error).__name__}"
                    stdout, stderr = b"", b""
                print(
                    f"TEMPORARY PR578 {phase} {label} {stage}: process_seconds={time.perf_counter() - started:.3f} {outcome}",
                    flush=True,
                )
                if stage.startswith("full_verifier"):
                    print(f"full_verifier_stdout_bytes={len(stdout)}", flush=True)
                    if stdout:
                        try:
                            fields = json.loads(stdout)
                            print(f"full_verifier_json_fields={sorted(fields)}", flush=True)
                        except (ValueError, TypeError):
                            print("full_verifier_invalid_json", flush=True)
                else:
                    print(stdout[:4096].decode("utf-8", errors="replace"), flush=True)
                if stderr:
                    print(f"diagnostic_stderr={stderr[:1024].decode('utf-8', errors='replace')}", flush=True)


def test_temporary_windows_verifier_timings(signed_release, capsys):
    _run_temporary_windows_verifier_timings(signed_release, capsys, cold=False)


@pytest.mark.skipif(
    os.environ.get("AGENT_SCAN_WINDOWS_COLD_DIAGNOSTIC") != "1",
    reason="temporary first-call diagnostic runs only in its separate CI step",
)
def test_temporary_cold_windows_verifier_timings(signed_release, capsys):
    _run_temporary_windows_verifier_timings(signed_release, capsys, cold=True)

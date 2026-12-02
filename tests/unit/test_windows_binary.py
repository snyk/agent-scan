"""Exercise signature discovery, mocking only the Windows verification process."""

import base64
import hashlib
import json
import os
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from asn1crypto import cms, keys, x509

from agent_scan import signed_binary, windows_binary
from agent_scan.models import StdioServer
from agent_scan.signed_binary import check_server_signature


def certificate(*, publisher="Example Publisher", serial=1):
    """Synthetic ASN.1 fixture: trust is supplied only by the mocked Windows call."""
    subject = x509.Name.build({"country_name": "GB", "organization_name": publisher, "common_name": publisher})
    return x509.Certificate(
        {
            "tbs_certificate": {
                "version": "v3",
                "serial_number": serial,
                "signature": {"algorithm": "sha256_rsa"},
                "issuer": x509.Name.build({"common_name": "Test Issuer"}),
                "validity": {
                    "not_before": x509.Time({"utc_time": datetime(2025, 1, 1, tzinfo=timezone.utc)}),
                    "not_after": x509.Time({"utc_time": datetime(2030, 1, 1, tzinfo=timezone.utc)}),
                },
                "subject": subject,
                "subject_public_key_info": keys.PublicKeyInfo(
                    {"algorithm": {"algorithm": "rsa"}, "public_key": {"modulus": 3233, "public_exponent": 17}}
                ),
            },
            "signature_algorithm": {"algorithm": "sha256_rsa"},
            "signature_value": b"test-signature",
        }
    )


def signed_data(cert, name="Example MCP", *, ascii_name=False, duplicate=False, nested=False, unsigned_name=False):
    opus = windows_binary._SpcSpOpusInfo(
        {"program_name": windows_binary._SpcString(name="ascii" if ascii_name else "unicode", value=name)}
    )
    description = cms.CMSAttribute({"type": windows_binary._OPUS_INFO_OID, "values": [opus]})
    signed_attrs = [] if unsigned_name else [description]
    if duplicate:
        signed_attrs.append(description)
    unsigned_attrs = [description] if unsigned_name else []
    if nested:
        unsigned_attrs.append(
            cms.CMSAttribute(
                {"type": windows_binary._NESTED_SIGNATURE_OID, "values": [cms.ContentInfo({"content_type": "data"})]}
            )
        )
    signer = cms.SignerInfo(
        {
            "version": "v1",
            "sid": {"issuer_and_serial_number": {"issuer": cert.issuer, "serial_number": cert.serial_number}},
            "digest_algorithm": {"algorithm": "sha256"},
            "signed_attrs": signed_attrs,
            "signature_algorithm": {"algorithm": "sha256_rsa"},
            "signature": b"test-signature",
            "unsigned_attrs": unsigned_attrs,
        }
    )
    return cms.ContentInfo(
        {
            "content_type": "signed_data",
            "content": {
                "version": "v1",
                "digest_algorithms": [{"algorithm": "sha256"}],
                "encap_content_info": {"content_type": "data", "content": b"test-content"},
                "certificates": [cert],
                "signer_infos": [signer],
            },
        }
    )


def output(cert=None, signature=None, **fields):
    cert = certificate() if cert is None else cert
    signature = signed_data(cert).dump() if signature is None else signature
    return json.dumps(
        {
            "certificate": base64.b64encode(cert.dump()).decode(),
            "signature": base64.b64encode(signature).decode(),
            "original_filename": None,
            **fields,
        }
    ).encode()


def _directory_api(value):
    def write_directory(buffer, size):
        buffer.value = str(value)
        return len(str(value))

    return Mock(side_effect=write_directory)


@pytest.fixture
def windows(tmp_path, monkeypatch):
    monkeypatch.setattr(signed_binary, "sys", SimpleNamespace(platform="win32"))
    root = tmp_path / "Windows"
    powershell = root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    powershell.parent.mkdir(parents=True)
    powershell.write_bytes(b"test placeholder")
    monkeypatch.setenv("SYSTEMROOT", str(root))
    kernel32 = SimpleNamespace(
        GetSystemDirectoryW=_directory_api(root / "System32"),
        GetSystemWindowsDirectoryW=_directory_api(root),
    )
    monkeypatch.setattr(windows_binary.ctypes, "WinDLL", Mock(return_value=kernel32), raising=False)
    binary = tmp_path / "snyk-cli-windows-x86_64.exe"
    binary.write_bytes(b"MZtest placeholder")
    # Resolution is shared with all platforms and already tested separately.
    monkeypatch.setattr(signed_binary, "resolve_command_and_args", lambda s: (s.command, s.args))
    run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout=output()))
    monkeypatch.setattr(windows_binary.subprocess, "run", run)
    return binary, powershell, run


def identify(windows, *, expect_verification=True, **kwargs):
    binary, _, _ = windows
    kwargs.setdefault("binary_identifier", "windows:forged:snyk%20cli")
    server = StdioServer(command=str(binary), args=["mcp", "-t", "stdio"], **kwargs)
    calls = windows[2].call_count
    assert check_server_signature(server) is server
    assert windows[2].call_count == calls + int(expect_verification)
    return server


def test_verified_description_is_publisher_qualified_and_uploaded(windows):
    server = identify(windows)
    publisher = hashlib.sha256(certificate().subject.dump()).hexdigest()
    assert server.binary_identifier == f"windows:{publisher}:example%20mcp"
    assert server.model_dump()["binary_identifier"] == server.binary_identifier
    assert server.args == ["mcp", "-t", "stdio"]
    windows[2].assert_called_once()


def test_renames_and_certificate_renewal_keep_identity_but_other_publishers_do_not(windows):
    first = identify(windows).binary_identifier
    cert = certificate(serial=2)
    windows[2].return_value.stdout = output(cert)
    renamed_path = windows[0].with_name("renamed.exe")
    renamed_path.write_bytes(windows[0].read_bytes())
    renamed = StdioServer(command=str(renamed_path), args=["mcp"])
    assert check_server_signature(renamed).binary_identifier == first
    windows[2].return_value.stdout = output(certificate(publisher="Different Publisher"))
    assert identify(windows).binary_identifier != first


async def _discover_test_configs(tmp_path, monkeypatch, entries):
    from agent_scan import pipelines

    monkeypatch.setattr(pipelines, "get_readable_home_directories", lambda **kwargs: [(tmp_path, "test")])
    paths = []
    for index, entry in enumerate(entries):
        path = tmp_path / f"client-{index}.json"
        path.write_text(json.dumps({"mcpServers": {"server": entry}}))
        paths.append(str(path))
    (clients, unresolved, _), _ = await pipelines.discover_clients(
        pipelines.InspectArgs(timeout=0, tokens=[], paths=paths), mode="off"
    )
    assert unresolved == []
    assert len(clients) == len(entries)
    servers = []
    for client in clients:
        for config in client.mcp_configs.values():
            assert isinstance(config, list), config
            servers.extend(server for _, server in config)
    assert len(servers) == len(entries)
    return servers


@pytest.mark.asyncio
async def test_two_configurations_discover_the_same_identity_once_per_run(windows, tmp_path, monkeypatch):
    entries = [{"command": str(windows[0]), "args": ["mcp"]}] * 2
    first = await _discover_test_configs(tmp_path, monkeypatch, entries)
    assert first[0].binary_identifier is not None
    assert first[0].binary_identifier == first[1].binary_identifier
    assert windows[2].call_count == 1
    windows[2].return_value.returncode = 1
    second = await _discover_test_configs(tmp_path, monkeypatch, entries)
    assert all(server.binary_identifier is None for server in second)
    assert windows[2].call_count == 2  # No successful verdict survives into the next run.


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["rejected", "timeout"])
async def test_failed_verification_is_deduplicated_but_retried_next_run(windows, tmp_path, monkeypatch, failure):
    if failure == "timeout":
        windows[2].side_effect = subprocess.TimeoutExpired("powershell", 15)
    else:
        windows[2].return_value.returncode = 1
    entries = [{"command": str(windows[0]), "binary_identifier": "forged"}] * 2
    first = await _discover_test_configs(tmp_path, monkeypatch, entries)
    assert all(server.binary_identifier is None for server in first)
    assert windows[2].call_count == 1
    windows[2].side_effect = None
    windows[2].return_value.returncode = 0
    second = await _discover_test_configs(tmp_path, monkeypatch, entries)
    assert all(server.binary_identifier is not None for server in second)
    assert windows[2].call_count == 2


@pytest.mark.asyncio
async def test_different_binaries_get_separate_verdicts(windows, tmp_path, monkeypatch):
    other = tmp_path / "other.exe"
    other.write_bytes(b"MZtest placeholder")
    windows[2].side_effect = [
        subprocess.CompletedProcess([], 0, stdout=output()),
        subprocess.CompletedProcess([], 0, stdout=output(certificate(publisher="Other Publisher"))),
    ]
    servers = await _discover_test_configs(
        tmp_path, monkeypatch, [{"command": str(windows[0])}, {"command": str(other)}]
    )
    assert all(server.binary_identifier is not None for server in servers)
    assert servers[0].binary_identifier != servers[1].binary_identifier
    assert windows[2].call_count == 2


def test_verification_uses_system_powershell_literal_path_and_bounded_execution(windows, monkeypatch):
    monkeypatch.setenv("PSModulePath", "untrusted modules")
    monkeypatch.setenv("SNYK_TOKEN", "must-not-be-forwarded")
    path = str(windows[0].with_name("a'; Write-Output evil; [x].exe"))
    Path(path).write_bytes(b"MZtest placeholder")
    monkeypatch.setattr(subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)
    server = StdioServer(command="configured-name", args=["mcp"], env={"SystemRoot": "untrusted"})
    check_server_signature(server, signature_command=path)
    args, kwargs = windows[2].call_args
    assert args[0][0] == str(windows[1])
    assert args[0][-1] == windows_binary._VERIFY_SCRIPT
    assert path not in windows_binary._VERIFY_SCRIPT
    assert kwargs["env"][windows_binary._PATH_VARIABLE] == os.path.realpath(path)
    assert kwargs["env"]["PSModulePath"] == str(windows[1].parent / "Modules")
    assert "SNYK_TOKEN" not in kwargs["env"]
    assert kwargs["timeout"] == 15
    assert kwargs["stdin"] == subprocess.DEVNULL
    assert kwargs["creationflags"] == 0x08000000
    assert server.command == "configured-name"


@pytest.mark.parametrize(
    "name", ["NODE.EXE", "npx.cmd", "npm.bat", "pwsh.exe", "powershell.exe", "cmd.exe", "python3.exe"]
)
def test_windows_code_launchers_are_not_identified(windows, name):
    assert signed_binary._is_code_launcher(name)
    server = StdioServer(command=str(windows[0].with_name(name)), binary_identifier="untrusted")
    assert check_server_signature(server).binary_identifier is None
    windows[2].assert_not_called()


def test_renamed_interpreter_is_rejected_using_signed_original_filename(windows):
    windows[2].return_value.stdout = output(original_filename="node.exe")
    assert identify(windows).binary_identifier is None
    windows[2].assert_called_once()


@pytest.mark.parametrize("returncode", [1, -1])
def test_rejected_verification_clears_supplied_identity(windows, returncode):
    windows[2].return_value.returncode = returncode
    assert identify(windows, binary_identifier="forged").binary_identifier is None


@pytest.mark.parametrize("error", [FileNotFoundError(), PermissionError(), subprocess.TimeoutExpired("powershell", 15)])
def test_unavailable_verification_does_not_abort_discovery(windows, error):
    windows[2].side_effect = error
    assert identify(windows, binary_identifier="previous").binary_identifier is None


def test_missing_system_powershell_does_not_fall_back_to_path(windows):
    windows[1].unlink()
    assert identify(windows, expect_verification=False).binary_identifier is None
    windows[2].assert_not_called()


@pytest.mark.parametrize(
    "payload",
    [b"not json", b"{}", b"[]", b"x" * (2 * windows_binary._MAX_SIGNATURE_BYTES + 1)],
    ids=["not-json", "empty-object", "array", "oversized"],
)
def test_malformed_or_oversized_output_is_not_an_identity(windows, payload):
    windows[2].return_value.stdout = payload
    assert identify(windows, binary_identifier="previous").binary_identifier is None


@pytest.mark.parametrize("fields", [{"certificate": "!"}, {"signature": "!"}, {"original_filename": []}])
def test_invalid_verification_fields_are_not_an_identity(windows, fields):
    windows[2].return_value.stdout = json.dumps({**json.loads(output()), **fields}).encode()
    assert identify(windows).binary_identifier is None


@pytest.mark.parametrize(
    "name",
    ["", " ", "a\x00b", "a\nb", "a" * 257],
    ids=["empty", "whitespace", "nul", "newline", "too-long"],
)
def test_invalid_signed_name_is_not_an_identity(windows, name):
    cert = certificate()
    windows[2].return_value.stdout = output(cert, signed_data(cert, name).dump())
    assert identify(windows).binary_identifier is None


@pytest.mark.parametrize("options", [{"duplicate": True}, {"nested": True}, {"unsigned_name": True}])
def test_ambiguous_or_unsigned_description_is_rejected(windows, options):
    cert = certificate()
    windows[2].return_value.stdout = output(cert, signed_data(cert, **options).dump())
    assert identify(windows).binary_identifier is None


def test_only_the_certificate_verified_by_windows_can_supply_the_identity(windows):
    windows[2].return_value.stdout = output(certificate(serial=2), signed_data(certificate()).dump())
    assert identify(windows).binary_identifier is None


@pytest.mark.parametrize("variant", ["issuer", "subject-key-id", "missing-description", "not-signed-data", "malformed"])
def test_unbound_or_missing_signer_metadata_is_rejected(windows, variant):
    cert = certificate()
    data = signed_data(cert)
    signer = data["content"]["signer_infos"][0]
    if variant == "issuer":
        signer["sid"].chosen["issuer"] = x509.Name.build({"common_name": "Different Issuer"})
    elif variant == "subject-key-id":
        signer["sid"] = cms.SignerIdentifier(name="subject_key_identifier", value=b"another-key")
    elif variant == "missing-description":
        signer["signed_attrs"] = cms.CMSAttributes([])
    elif variant == "not-signed-data":
        data = cms.ContentInfo({"content_type": "data", "content": b"not a signature"})
    signature = b"not ASN.1" if variant == "malformed" else data.dump(force=True)
    windows[2].return_value.stdout = output(cert, signature)
    assert identify(windows).binary_identifier is None


def test_multiple_signers_are_rejected(windows):
    cert = certificate()
    data = signed_data(cert)
    data["content"]["signer_infos"].append(data["content"]["signer_infos"][0])
    windows[2].return_value.stdout = output(cert, data.dump(force=True))
    assert identify(windows).binary_identifier is None


@pytest.mark.parametrize(
    "padding,accepted", [(b"", True), (b"\0\0", True), (b"\0" * 7, True), (b"\0" * 8, False), (b"x", False)]
)
def test_win_certificate_alignment_padding(windows, padding, accepted):
    cert = certificate()
    windows[2].return_value.stdout = output(cert, signed_data(cert, ascii_name=True).dump() + padding)
    assert (identify(windows).binary_identifier is not None) == accepted


def test_failure_then_recovery_uses_a_fresh_verdict(windows):
    server = StdioServer(command=str(windows[0]), binary_identifier="previous")
    windows[2].return_value.returncode = 1
    assert check_server_signature(server).binary_identifier is None
    windows[2].return_value.returncode = 0
    assert check_server_signature(server).binary_identifier is not None


@pytest.mark.skipif(os.name != "nt", reason="Windows Authenticode integration")
def test_native_windows_identification_of_supplied_signed_release(caplog):
    """Optional real-file test; no executable is downloaded or launched by this test."""
    path = os.environ.get("AGENT_SCAN_TEST_SIGNED_WINDOWS_BINARY")
    expected = os.environ.get("AGENT_SCAN_TEST_WINDOWS_BINARY_ID")
    if not path or not expected:
        pytest.skip("supply a signed PE fixture and its expected publisher-qualified identity")
    server = StdioServer(command=str(Path(path).resolve()), args=["mcp", "-t", "stdio"])
    started = time.perf_counter()
    with caplog.at_level("DEBUG"):
        actual = check_server_signature(server).binary_identifier
    assert actual == expected, f"elapsed={time.perf_counter() - started:.3f}s; logs={caplog.text}"


@pytest.mark.parametrize("root", [None, "", "Windows", ".", "C:Windows", "attacker-absolute"])
def test_system_directories_ignore_parent_environment(windows, monkeypatch, root):
    trusted_root = windows[1].parents[3]
    if root == "attacker-absolute":
        root = str(windows[0].parent / "untrusted")
        planted = Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        planted.parent.mkdir(parents=True)
        planted.write_bytes(b"untrusted verifier")
    for key in ("SYSTEMROOT", "WINDIR", "SystemRoot", "windir"):
        if root is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, root)
    assert identify(windows).binary_identifier is not None
    args, kwargs = windows[2].call_args
    assert args[0][0] == str(windows[1])
    assert kwargs["env"]["SYSTEMROOT"] == str(trusted_root)
    assert kwargs["env"]["WINDIR"] == str(trusted_root)
    assert "SystemRoot" not in kwargs["env"] and "windir" not in kwargs["env"]
    windows_binary.ctypes.WinDLL.assert_called_once_with("kernel32.dll", winmode=0x00000800)


@pytest.mark.parametrize("api", ["GetSystemDirectoryW", "GetSystemWindowsDirectoryW"])
@pytest.mark.parametrize("failure", ["zero", "truncated", "relative", "exception"])
def test_system_directory_lookup_failure_is_closed(windows, api, failure, caplog):
    method = getattr(windows_binary.ctypes.WinDLL.return_value, api)
    if failure == "relative":
        method.side_effect = _directory_api("relative")
    elif failure == "exception":
        method.side_effect = OSError("untrusted error text")
    else:
        method.side_effect = None
        method.return_value = 0 if failure == "zero" else windows_binary._WINDOWS_DIRECTORY_BUFFER_SIZE
    with caplog.at_level("DEBUG"):
        assert identify(windows, expect_verification=False).binary_identifier is None
    windows[2].assert_not_called()
    assert "system_directory_unavailable" in caplog.text
    assert "untrusted error text" not in caplog.text


@pytest.mark.parametrize("failure", ["missing", "exception"])
def test_system_directory_dll_failure_is_closed(windows, monkeypatch, caplog, failure):
    if failure == "missing":
        monkeypatch.delattr(windows_binary.ctypes, "WinDLL")
    else:
        windows_binary.ctypes.WinDLL.side_effect = OSError("missing library")
    with caplog.at_level("DEBUG"):
        assert identify(windows, expect_verification=False).binary_identifier is None
    windows[2].assert_not_called()
    assert "system_directory_unavailable" in caplog.text


@pytest.mark.parametrize("kind", ["missing", "directory", "cmd", "empty"])
def test_non_pe_inputs_do_not_start_powershell(windows, kind):
    binary = windows[0]
    if kind in {"missing", "directory"}:
        binary.unlink()
        if kind == "directory":
            binary.mkdir()
    else:
        binary.write_bytes(b"@echo off" if kind == "cmd" else b"")
    assert identify(windows, expect_verification=False).binary_identifier is None
    windows[2].assert_not_called()


@pytest.mark.parametrize(
    "code,reason",
    [
        (10, "no_embedded_signature"),
        (11, "signature_not_valid"),
        (12, "catalog_signature"),
        (20, "verifier_error"),
        (1, "invalid_pe_or_signature"),
        (-1, "verifier_failed"),
    ],
)
def test_failure_reason_is_logged_without_verifier_output(windows, caplog, code, reason):
    windows[2].return_value.returncode = code
    windows[2].return_value.stderr = b"untrusted stderr must not be logged"
    with caplog.at_level("DEBUG"):
        assert identify(windows).binary_identifier is None
    assert reason in caplog.text
    assert "untrusted stderr" not in caplog.text


def test_timeout_does_not_log_powershell_script(windows, caplog):
    windows[2].side_effect = subprocess.TimeoutExpired(["powershell", windows_binary._VERIFY_SCRIPT], 15)
    with caplog.at_level("DEBUG"):
        assert identify(windows, binary_identifier="previous").binary_identifier is None
    assert "verifier_timeout" in caplog.text
    assert windows_binary._VERIFY_SCRIPT not in caplog.text


def test_unicode_original_filename_is_decoded_as_utf8(windows):
    windows[2].return_value.stdout = json.dumps(
        json.loads(output(original_filename="工具.exe")), ensure_ascii=False
    ).encode("utf-8")
    assert identify(windows).binary_identifier is not None
    assert "[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)" in windows[2].call_args.args[0][-1]


@pytest.mark.parametrize("key", ["Path", "PATH", "pathext"])
def test_search_path_environment_overrides_skip_windows_identification(windows, monkeypatch, caplog, key):
    # Even a resolver fallback to an absolute path must not hide a bare configured command.
    monkeypatch.setattr(signed_binary, "resolve_command_and_args", lambda server: (str(windows[0]), []))
    with caplog.at_level("DEBUG"):
        server = check_server_signature(StdioServer(command="snyk", env={key: "override"}, binary_identifier="forged"))
    assert server.binary_identifier is None
    assert "env_overrides_search_path" in caplog.text
    windows[2].assert_not_called()


@pytest.mark.parametrize("kind", ["absolute", "signature_command", "other_env"])
def test_unambiguous_windows_commands_still_verify(windows, monkeypatch, kind):
    if kind == "absolute":
        server = StdioServer(command=str(windows[0]), env={"PATH": "override"})
        check_server_signature(server)
    elif kind == "signature_command":
        server = StdioServer(command="snyk", env={"PATHEXT": "override"})
        check_server_signature(server, signature_command=str(windows[0]))
    else:
        monkeypatch.setattr(signed_binary.shutil, "which", lambda command: str(windows[0]))
        server = StdioServer(command="snyk", env={"SNYK_API": "https://example.test"})
        check_server_signature(server)
    assert server.binary_identifier is not None
    windows[2].assert_called_once()


@pytest.mark.asyncio
async def test_environment_exclusion_is_checked_before_cached_verdict(windows, tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(signed_binary.shutil, "which", lambda command: str(windows[0]))
    with caplog.at_level("DEBUG"):
        servers = await _discover_test_configs(
            tmp_path,
            monkeypatch,
            [
                {"command": str(windows[0])},
                {"command": "snyk", "env": {"Path": "override"}, "binary_identifier": "forged"},
            ],
        )
    assert servers[0].binary_identifier is not None
    assert servers[1].binary_identifier is None
    assert windows[2].call_count == 1
    assert "env_overrides_search_path" in caplog.text


@pytest.mark.parametrize(
    "name",
    ["a\u200bb", "a\u202eb", "a\nb", "a\ue000b", "a\u0378b", "a\u2028b", "a\u2029b"],
    ids=["zero-width", "bidi", "newline", "private-use", "unassigned", "line-separator", "paragraph-separator"],
)
def test_unsafe_unicode_program_names_are_rejected(windows, caplog, name):
    cert = certificate()
    windows[2].return_value.stdout = output(cert, signed_data(cert, name).dump())
    with caplog.at_level("DEBUG"):
        assert identify(windows).binary_identifier is None
    assert "unsafe_program_name" in caplog.text


@pytest.mark.parametrize("name,encoded", [("工具", "%E5%B7%A5%E5%85%B7"), ("é", "%C3%A9"), ("e\u0301", "e%CC%81")])
def test_safe_unicode_program_names_keep_their_signed_form(windows, name, encoded):
    cert = certificate()
    windows[2].return_value.stdout = output(cert, signed_data(cert, name).dump())
    assert identify(windows).binary_identifier == f"windows:{hashlib.sha256(cert.subject.dump()).hexdigest()}:{encoded}"


@pytest.mark.asyncio
async def test_discovery_exception_discards_windows_verdicts(windows, tmp_path, monkeypatch):
    from agent_scan import pipelines

    original = pipelines.client_to_inspect_from_path

    async def fail_after_verification(*args, **kwargs):
        await original(*args, **kwargs)
        raise RuntimeError("discovery aborted")

    monkeypatch.setattr(pipelines, "client_to_inspect_from_path", fail_after_verification)
    entries = [{"command": str(windows[0])}]
    with pytest.raises(RuntimeError, match="discovery aborted"):
        await _discover_test_configs(tmp_path, monkeypatch, entries)
    assert windows[2].call_count == 1
    monkeypatch.setattr(pipelines, "client_to_inspect_from_path", original)
    servers = await _discover_test_configs(tmp_path, monkeypatch, entries)
    assert servers[0].binary_identifier is not None
    assert windows[2].call_count == 2


def test_verifier_disables_autoload_and_pins_security_and_utility_modules(windows, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", "untrusted module cache")
    monkeypatch.setenv("APPDATA", "untrusted profile")
    monkeypatch.setenv("USERPROFILE", "untrusted home")
    assert identify(windows).binary_identifier is not None
    args, kwargs = windows[2].call_args
    script = args[0][-1]
    autoload = "$PSModuleAutoLoadingPreference = 'None'"
    security = 'Import-Module "$PSHOME\\Modules\\Microsoft.PowerShell.Security\\Microsoft.PowerShell.Security.psd1"'
    utility = 'Import-Module "$PSHOME\\Modules\\Microsoft.PowerShell.Utility\\Microsoft.PowerShell.Utility.psd1"'
    conversion = "Microsoft.PowerShell.Utility\\ConvertTo-Json -Compress"
    assert script.index(autoload) < script.index(security) < script.index(utility) < script.index(conversion)
    assert "| ConvertTo-Json" not in script
    assert {key.casefold() for key in kwargs["env"]} <= {
        "systemroot",
        "windir",
        "temp",
        "tmp",
        "psmodulepath",
        "agent_scan_verify_binary",
    }
    assert kwargs["timeout"] == 15


@pytest.mark.parametrize(
    "name", ["py.exe", "PY.EXE", "pyw.exe", "PYW.EXE", "pythonw.exe", "PYTHONW.EXE", "wsl.exe", "WSL.EXE"]
)
@pytest.mark.parametrize("renamed", [False, True])
def test_windows_script_hosts_cannot_identify_their_scripts(windows, name, renamed, caplog):
    path = windows[0] if renamed else windows[0].with_name(name)
    path.write_bytes(b"MZtest placeholder")
    windows[2].return_value.stdout = output(original_filename=name)
    with caplog.at_level("DEBUG"):
        for script in ("server_a.py", "server_b.py"):
            server = StdioServer(command=str(path), args=[script], binary_identifier="forged")
            assert check_server_signature(server).binary_identifier is None
    if renamed:
        assert windows[2].call_count == 2
        assert "code_launcher" in caplog.text
    else:
        windows[2].assert_not_called()


@pytest.mark.parametrize(
    "payload,error_type", [(b"not json", "JSONDecodeError"), (b'{"certificate":"!","signature":"!"}', "Error")]
)
def test_malformed_metadata_logs_type_without_payload(windows, caplog, payload, error_type):
    windows[2].return_value.stdout = payload
    with caplog.at_level("DEBUG"):
        assert identify(windows).binary_identifier is None
    assert f"verification_exception ({error_type})" in caplog.text
    assert payload.decode() not in caplog.text

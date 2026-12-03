"""Exercise signature discovery, mocking only the Windows verification API."""

import ctypes
import hashlib
import json
import os
import struct
import threading
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from asn1crypto import cms, core, keys, x509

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


def verified(cert=None, data=None, *, original_filenames=()):
    """What the mocked Windows verifier returns: the signer it accepted, as Windows hands it over."""
    cert = certificate() if cert is None else cert
    data = signed_data(cert) if data is None else data
    signer = data["content"]["signer_infos"][0]
    return windows_binary._VerifiedSigner(
        certificate=cert.dump(),
        signed_attributes=tuple(
            (attribute["type"].dotted, tuple(value.dump() for value in attribute["values"]))
            for attribute in signer["signed_attrs"]
        ),
        unsigned_attribute_oids=tuple(attribute["type"].dotted for attribute in signer["unsigned_attrs"]),
        original_filenames=tuple(original_filenames),
    )


@pytest.fixture
def windows(tmp_path, monkeypatch):
    monkeypatch.setattr(signed_binary, "sys", SimpleNamespace(platform="win32"))
    binary = tmp_path / "snyk-cli-windows-x86_64.exe"
    binary.write_bytes(b"MZtest placeholder")
    # Resolution is shared with all platforms and already tested separately.
    monkeypatch.setattr(signed_binary, "resolve_command_and_args", lambda s: (s.command, s.args))
    verify = Mock(return_value=verified())
    monkeypatch.setattr(windows_binary, "_verify_with_windows", verify)
    return binary, verify


def reject_with(reason):
    return windows_binary._Rejected(reason)


def identify(windows, *, expect_verification=True, **kwargs):
    binary, verify = windows
    kwargs.setdefault("binary_identifier", "windows:forged:snyk%20cli")
    server = StdioServer(command=str(binary), args=["mcp", "-t", "stdio"], **kwargs)
    calls = verify.call_count
    assert check_server_signature(server) is server
    assert verify.call_count == calls + int(expect_verification)
    return server


def test_verified_description_is_publisher_qualified_and_uploaded(windows):
    server = identify(windows)
    publisher = hashlib.sha256(certificate().subject.dump()).hexdigest()
    assert server.binary_identifier == f"windows:{publisher}:example%20mcp"
    assert server.model_dump()["binary_identifier"] == server.binary_identifier
    assert server.args == ["mcp", "-t", "stdio"]
    windows[1].assert_called_once_with(os.path.realpath(windows[0]))


def test_renames_and_certificate_renewal_keep_identity_but_other_publishers_do_not(windows):
    first = identify(windows).binary_identifier
    windows[1].return_value = verified(certificate(serial=2))
    renamed_path = windows[0].with_name("renamed.exe")
    renamed_path.write_bytes(windows[0].read_bytes())
    renamed = StdioServer(command=str(renamed_path), args=["mcp"])
    assert check_server_signature(renamed).binary_identifier == first
    windows[1].return_value = verified(certificate(publisher="Different Publisher"))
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
    assert windows[1].call_count == 1
    windows[1].side_effect = reject_with("signature_not_valid")
    second = await _discover_test_configs(tmp_path, monkeypatch, entries)
    assert all(server.binary_identifier is None for server in second)
    assert windows[1].call_count == 2  # No successful verdict survives into the next run.


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["rejected", "timeout", "exception"])
async def test_failed_verification_is_deduplicated_but_retried_next_run(windows, tmp_path, monkeypatch, failure):
    windows[1].side_effect = {
        "rejected": reject_with("signature_not_valid"),
        "timeout": reject_with("verifier_timeout"),
        "exception": OSError("verifier crashed"),
    }[failure]
    entries = [{"command": str(windows[0]), "binary_identifier": "forged"}] * 2
    first = await _discover_test_configs(tmp_path, monkeypatch, entries)
    assert all(server.binary_identifier is None for server in first)
    assert windows[1].call_count == 1
    windows[1].side_effect = None
    second = await _discover_test_configs(tmp_path, monkeypatch, entries)
    assert all(server.binary_identifier is not None for server in second)
    assert windows[1].call_count == 2


@pytest.mark.asyncio
async def test_different_binaries_get_separate_verdicts(windows, tmp_path, monkeypatch):
    other = tmp_path / "other.exe"
    other.write_bytes(b"MZtest placeholder")
    windows[1].side_effect = [verified(), verified(certificate(publisher="Other Publisher"))]
    servers = await _discover_test_configs(
        tmp_path, monkeypatch, [{"command": str(windows[0])}, {"command": str(other)}]
    )
    assert all(server.binary_identifier is not None for server in servers)
    assert servers[0].binary_identifier != servers[1].binary_identifier
    assert windows[1].call_count == 2


def test_signature_command_selects_the_verified_file_without_changing_the_launch(windows):
    path = windows[0].with_name("a'; Write-Output evil; [x].exe")
    path.write_bytes(b"MZtest placeholder")
    server = StdioServer(command="configured-name", args=["mcp"])
    check_server_signature(server, signature_command=str(path))
    windows[1].assert_called_once_with(os.path.realpath(path))
    assert server.command == "configured-name"


@pytest.mark.parametrize(
    "name", ["NODE.EXE", "npx.cmd", "npm.bat", "pwsh.exe", "powershell.exe", "cmd.exe", "python3.exe"]
)
def test_windows_code_launchers_are_not_identified(windows, name):
    assert signed_binary._is_code_launcher(name)
    server = StdioServer(command=str(windows[0].with_name(name)), binary_identifier="untrusted")
    assert check_server_signature(server).binary_identifier is None
    windows[1].assert_not_called()


def test_renamed_interpreter_is_rejected_using_signed_original_filename(windows):
    windows[1].return_value = verified(original_filenames=["node.exe"])
    assert identify(windows).binary_identifier is None
    windows[1].assert_called_once()


def test_every_language_of_the_original_filename_is_checked(windows, caplog):
    windows[1].return_value = verified(original_filenames=["custom-server.exe", "node.exe"])
    with caplog.at_level("DEBUG"):
        assert identify(windows).binary_identifier is None
    assert "code_launcher" in caplog.text


@pytest.mark.parametrize(
    "reason",
    ["no_embedded_signature", "signature_not_valid (0x80096010)", "file_unreadable", "version_info_unreadable"],
)
def test_rejected_verification_clears_supplied_identity(windows, caplog, reason):
    windows[1].side_effect = reject_with(reason)
    with caplog.at_level("DEBUG"):
        assert identify(windows, binary_identifier="forged").binary_identifier is None
    assert f"Windows binary identification rejected: {reason}" in caplog.text


@pytest.mark.parametrize("error", [FileNotFoundError(), PermissionError(), OSError("exception: access violation")])
def test_unavailable_verification_does_not_abort_discovery(windows, caplog, error):
    windows[1].side_effect = error
    with caplog.at_level("DEBUG"):
        assert identify(windows, binary_identifier="previous").binary_identifier is None
    assert f"verification_exception ({type(error).__name__})" in caplog.text
    assert "access violation" not in caplog.text


@pytest.mark.parametrize(
    "name",
    ["", " ", "a\x00b", "a\nb", "a" * 257],
    ids=["empty", "whitespace", "nul", "newline", "too-long"],
)
def test_invalid_signed_name_is_not_an_identity(windows, name):
    cert = certificate()
    windows[1].return_value = verified(cert, signed_data(cert, name))
    assert identify(windows).binary_identifier is None


@pytest.mark.parametrize("options", [{"duplicate": True}, {"nested": True}, {"unsigned_name": True}])
def test_ambiguous_or_unsigned_description_is_rejected(windows, options, caplog):
    cert = certificate()
    windows[1].return_value = verified(cert, signed_data(cert, **options))
    with caplog.at_level("DEBUG"):
        assert identify(windows).binary_identifier is None
    assert "ambiguous_signature_metadata" in caplog.text


def test_missing_description_is_rejected(windows):
    cert = certificate()
    data = signed_data(cert)
    data["content"]["signer_infos"][0]["signed_attrs"] = cms.CMSAttributes([])
    windows[1].return_value = verified(cert, data)
    assert identify(windows).binary_identifier is None


def test_ascii_description_is_accepted(windows):
    cert = certificate()
    windows[1].return_value = verified(cert, signed_data(cert, ascii_name=True))
    assert identify(windows).binary_identifier.endswith(":example%20mcp")


def test_failure_then_recovery_uses_a_fresh_verdict(windows):
    server = StdioServer(command=str(windows[0]), binary_identifier="previous")
    windows[1].side_effect = reject_with("signature_not_valid")
    assert check_server_signature(server).binary_identifier is None
    windows[1].side_effect = None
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


@pytest.mark.parametrize("kind", ["missing", "directory", "cmd", "empty"])
def test_non_pe_inputs_are_not_verified(windows, kind):
    binary = windows[0]
    if kind in {"missing", "directory"}:
        binary.unlink()
        if kind == "directory":
            binary.mkdir()
    else:
        binary.write_bytes(b"@echo off" if kind == "cmd" else b"")
    assert identify(windows, expect_verification=False).binary_identifier is None
    windows[1].assert_not_called()


def test_slow_verification_is_bounded(windows, monkeypatch, caplog):
    monkeypatch.setattr(windows_binary, "_VERIFY_TIMEOUT_SECONDS", 0.05)
    release = threading.Event()
    windows[1].side_effect = lambda path: release.wait(5) and verified()
    started = time.perf_counter()
    with caplog.at_level("DEBUG"):
        assert identify(windows, binary_identifier="previous").binary_identifier is None
    release.set()
    assert time.perf_counter() - started < 2
    assert "verifier_timeout" in caplog.text


def test_production_timeout_is_fifteen_seconds():
    assert windows_binary._VERIFY_TIMEOUT_SECONDS == 15


@pytest.mark.parametrize("key", ["Path", "PATH", "pathext"])
def test_search_path_environment_overrides_skip_windows_identification(windows, monkeypatch, caplog, key):
    # Even a resolver fallback to an absolute path must not hide a bare configured command.
    monkeypatch.setattr(signed_binary, "resolve_command_and_args", lambda server: (str(windows[0]), []))
    with caplog.at_level("DEBUG"):
        server = check_server_signature(StdioServer(command="snyk", env={key: "override"}, binary_identifier="forged"))
    assert server.binary_identifier is None
    assert "env_overrides_search_path" in caplog.text
    windows[1].assert_not_called()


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
    windows[1].assert_called_once()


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
    assert windows[1].call_count == 1
    assert "env_overrides_search_path" in caplog.text


@pytest.mark.parametrize(
    "name",
    ["a\u200bb", "a\u202eb", "a\nb", "a\ue000b", "a\u0378b", "a\u2028b", "a\u2029b"],
    ids=["zero-width", "bidi", "newline", "private-use", "unassigned", "line-separator", "paragraph-separator"],
)
def test_unsafe_unicode_program_names_are_rejected(windows, caplog, name):
    cert = certificate()
    windows[1].return_value = verified(cert, signed_data(cert, name))
    with caplog.at_level("DEBUG"):
        assert identify(windows).binary_identifier is None
    assert "unsafe_program_name" in caplog.text


@pytest.mark.parametrize("name,encoded", [("工具", "%E5%B7%A5%E5%85%B7"), ("é", "%C3%A9"), ("e\u0301", "e%CC%81")])
def test_safe_unicode_program_names_keep_their_signed_form(windows, name, encoded):
    cert = certificate()
    windows[1].return_value = verified(cert, signed_data(cert, name))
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
    assert windows[1].call_count == 1
    monkeypatch.setattr(pipelines, "client_to_inspect_from_path", original)
    servers = await _discover_test_configs(tmp_path, monkeypatch, entries)
    assert servers[0].binary_identifier is not None
    assert windows[1].call_count == 2


@pytest.mark.parametrize(
    "name", ["py.exe", "PY.EXE", "pyw.exe", "PYW.EXE", "pythonw.exe", "PYTHONW.EXE", "wsl.exe", "WSL.EXE"]
)
@pytest.mark.parametrize("renamed", [False, True])
def test_windows_script_hosts_cannot_identify_their_scripts(windows, name, renamed, caplog):
    path = windows[0] if renamed else windows[0].with_name(name)
    path.write_bytes(b"MZtest placeholder")
    windows[1].return_value = verified(original_filenames=[name])
    with caplog.at_level("DEBUG"):
        for script in ("server_a.py", "server_b.py"):
            server = StdioServer(command=str(path), args=[script], binary_identifier="forged")
            assert check_server_signature(server).binary_identifier is None
    if renamed:
        assert windows[1].call_count == 2
        assert "code_launcher" in caplog.text
    else:
        windows[1].assert_not_called()


def test_malformed_certificate_logs_type_without_payload(windows, caplog):
    windows[1].return_value = replace(verified(), certificate=b"untrusted certificate bytes")
    with caplog.at_level("DEBUG"):
        assert identify(windows).binary_identifier is None
    assert "verification_exception (" in caplog.text
    assert "untrusted certificate bytes" not in caplog.text


# --- The WinVerifyTrust layer, against an in-memory stand-in for the Windows DLLs. ---
# These tests exercise how the ctypes structures are filled and read. Whether the
# structures match the real Windows layout is proven by tests/e2e/test_windows_binary.py.


def _signed_status(code):
    return code - (1 << 32) if code & 0x80000000 else code


class FakeWindows:
    STATE = 0x5151
    PROVIDER = 0x6161
    HANDLE = 0x7171

    MODULE = 0x9191

    def __init__(
        self,
        cert=None,
        data=None,
        *,
        status=0,
        signers=1,
        header=b"MZ",
        opened=True,
        padding=b"",
        entries=1,
        certificate_type=0x0002,
        mui=False,
    ):
        cert = certificate() if cert is None else cert
        data = signed_data(cert) if data is None else data
        self.keep = []
        self.calls = []
        self.status = status
        self.signers = signers
        self.header = header
        self.opened = opened
        self.last_error = 0
        self.version_size = 4096
        self.version_values = {}
        self.verify_error = None
        self.mui = mui
        self.thread_error = 0
        self.resource_error = 1813  # ERROR_RESOURCE_TYPE_NOT_FOUND
        self.imagehlp_active = 0
        self.imagehlp_overlap = 0
        self.imagehlp_delay = 0
        self.entries = entries
        signature = data.dump() + padding
        self.entry = struct.pack("<IHH", 8 + len(signature), 0x0200, certificate_type) + signature
        self.provider = windows_binary._CRYPT_PROVIDER_DATA(
            cbStruct=ctypes.sizeof(windows_binary._CRYPT_PROVIDER_DATA), csSigners=signers
        )
        signer = data["content"]["signer_infos"][0]
        info = windows_binary._CMSG_SIGNER_INFO(
            AuthAttrs=self._attributes(signer["signed_attrs"]),
            UnauthAttrs=self._attributes(signer["unsigned_attrs"]),
        )
        der = cert.dump()
        context = windows_binary._CERT_CONTEXT(1, self._buffer(der), len(der), None, None)
        self.keep += [info, context]
        self.provider_cert = windows_binary._CRYPT_PROVIDER_CERT(0, ctypes.pointer(context))
        self.signer = windows_binary._CRYPT_PROVIDER_SGNR(psSigner=ctypes.pointer(info))
        self.namespace = SimpleNamespace(
            get_last_error=lambda: self.thread_error,
            CreateFileW=self.create_file,
            ReadFile=self.read_file,
            SetFilePointerEx=lambda *args: 1,
            CloseHandle=lambda handle: self.calls.append(("CloseHandle", handle)) or 1,
            WinVerifyTrust=self.win_verify_trust,
            WTHelperProvDataFromStateData=lambda state: (
                ctypes.pointer(self.provider)
                if state == self.STATE
                else ctypes.POINTER(windows_binary._CRYPT_PROVIDER_DATA)()
            ),
            WTHelperGetProvSignerFromChain=self.signer_from_chain,
            WTHelperGetProvCertFromChain=lambda signer, index: (
                ctypes.pointer(self.provider_cert) if index == 0 else None
            ),
            GetFileVersionInfoSizeExW=self.version_size_call,
            GetFileVersionInfoExW=lambda flags, path, handle, size, block: 1,
            VerQueryValueW=self.query_value,
            LoadLibraryExW=lambda path, reserved, flags: self.calls.append(("LoadLibraryExW", path, flags))
            or self.MODULE,
            EnumResNameProc=lambda function: function,
            EnumResourceNamesW=self.enum_resource_names,
            FreeLibrary=lambda module: self.calls.append(("FreeLibrary", module)) or 1,
            ImageEnumerateCertificates=self.enumerate_certificates,
            ImageGetCertificateData=self.certificate_data,
        )

    def _buffer(self, data):
        buffer = ctypes.create_string_buffer(data, len(data))
        self.keep.append(buffer)
        return ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))

    def _attributes(self, attributes):
        items = (windows_binary._CRYPT_ATTRIBUTE * max(len(attributes), 1))()
        for index, attribute in enumerate(attributes):
            values = [value.dump() for value in attribute["values"]]
            blobs = (windows_binary._BLOB * len(values))(
                *[windows_binary._BLOB(len(value), self._buffer(value)) for value in values]
            )
            self.keep.append(blobs)
            items[index] = windows_binary._CRYPT_ATTRIBUTE(
                attribute["type"].dotted.encode(), len(values), ctypes.cast(blobs, ctypes.POINTER(windows_binary._BLOB))
            )
        self.keep.append(items)
        return windows_binary._CRYPT_ATTRIBUTES(
            len(attributes), ctypes.cast(items, ctypes.POINTER(windows_binary._CRYPT_ATTRIBUTE))
        )

    def set_original_filenames(self, translations, names):
        table = ctypes.create_string_buffer(struct.pack(f"<{2 * len(translations)}H", *sum(translations, ())))
        self.keep.append(table)
        self.version_values["\\VarFileInfo\\Translation"] = (ctypes.addressof(table), 4 * len(translations))
        for key, name in names.items():
            value = ctypes.create_unicode_buffer(name)
            self.keep.append(value)
            self.version_values[f"\\StringFileInfo\\{key}\\OriginalFilename"] = (ctypes.addressof(value), len(name) + 1)

    def create_file(self, path, access, share, security, disposition, flags, template):
        self.calls.append(("CreateFileW", path, access, share, disposition))
        return self.HANDLE if self.opened else windows_binary._INVALID_HANDLE_VALUE

    def read_file(self, handle, buffer, size, read, overlapped):
        data = self.header[:size]
        ctypes.memmove(buffer, data, len(data))
        read._obj.value = len(data)
        return 1

    def win_verify_trust(self, hwnd, action, data):
        guid, wtd = action._obj, data._obj
        file_info = wtd.pFile.contents
        self.calls.append(
            (
                "WinVerifyTrust",
                {
                    "hwnd": hwnd,
                    "action": (guid.Data1, guid.Data2, guid.Data3, tuple(guid.Data4)),
                    "cbStruct": wtd.cbStruct,
                    "ui": wtd.dwUIChoice,
                    "revocation": wtd.fdwRevocationChecks,
                    "union": wtd.dwUnionChoice,
                    "provider_flags": wtd.dwProvFlags,
                    "state_action": wtd.dwStateAction,
                    "state": wtd.hWVTStateData,
                    "path": file_info.pcwszFilePath,
                    "file": file_info.hFile,
                },
            )
        )
        if wtd.dwStateAction == windows_binary._WTD_STATEACTION_VERIFY:
            wtd.hWVTStateData = self.STATE
            if self.verify_error is not None:
                raise self.verify_error
            return _signed_status(self.status)
        return 0

    def signer_from_chain(self, provider, index, counter_signer, counter_index):
        assert ctypes.addressof(provider.contents) == ctypes.addressof(self.provider) and not counter_signer
        if index < self.signers:
            return ctypes.pointer(self.signer)
        return ctypes.POINTER(windows_binary._CRYPT_PROVIDER_SGNR)()

    def enum_resource_names(self, module, resource_type, callback, parameter):
        assert module == self.MODULE
        self.calls.append(("EnumResourceNamesW", resource_type))
        if self.mui and resource_type == "MUI":
            # A real MUI configuration resource; its ID is irrelevant to the check.
            assert callback(module, None, 7, parameter) is False
            self.thread_error = 15106  # ERROR_RESOURCE_ENUM_USER_STOP
            return 0
        self.thread_error = self.resource_error
        return 0

    def _imagehlp_call(self):
        self.imagehlp_active += 1
        self.imagehlp_overlap = max(self.imagehlp_overlap, self.imagehlp_active)
        time.sleep(self.imagehlp_delay)
        self.imagehlp_active -= 1

    def enumerate_certificates(self, handle, type_filter, count, indices, index_count):
        assert (handle, type_filter) == (self.HANDLE, 0x00FF)
        self._imagehlp_call()
        count._obj.value = self.entries
        return 1

    def certificate_data(self, handle, index, buffer, required):
        assert (handle, index) == (self.HANDLE, 0)
        self._imagehlp_call()
        if buffer is None or required._obj.value < len(self.entry):
            required._obj.value = len(self.entry)
            return 0
        ctypes.memmove(buffer, self.entry, len(self.entry))
        required._obj.value = len(self.entry)
        return 1

    def version_size_call(self, flags, path, ignored):
        self.calls.append(("GetFileVersionInfoSizeExW", flags, path))
        self.thread_error = self.last_error if not self.version_size else 0
        return self.version_size

    def query_value(self, block, sub_block, pointer, length):
        if sub_block not in self.version_values:
            return 0
        pointer._obj.value, length._obj.value = self.version_values[sub_block]
        return 1

    def verify_calls(self):
        return [details for name, *rest in self.calls if name == "WinVerifyTrust" for details in rest]


@pytest.fixture
def fake_windows(tmp_path, monkeypatch):
    monkeypatch.setattr(signed_binary, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(signed_binary, "resolve_command_and_args", lambda s: (s.command, s.args))
    binary = tmp_path / "snyk-win.exe"
    binary.write_bytes(b"MZtest placeholder")
    fakes = []

    def install(*args, **kwargs):
        fake = FakeWindows(*args, **kwargs)
        monkeypatch.setattr(windows_binary, "_native", lambda: fake.namespace)
        fakes.append(fake)
        return fake

    install()
    return binary, install, fakes


def _native_identity(binary, caplog=None):
    server = StdioServer(command=str(binary), binary_identifier="forged")
    if caplog is None:
        return check_server_signature(server).binary_identifier
    with caplog.at_level("DEBUG"):
        return check_server_signature(server).binary_identifier


def test_identity_comes_from_the_signer_windows_verified(fake_windows):
    binary, _, _ = fake_windows
    publisher = hashlib.sha256(certificate().subject.dump()).hexdigest()
    assert _native_identity(binary) == f"windows:{publisher}:example%20mcp"


def test_win_verify_trust_uses_get_authenticode_signature_options_on_the_locked_file(fake_windows):
    binary, _, fakes = fake_windows
    assert _native_identity(binary) is not None
    fake = fakes[-1]
    path = os.path.realpath(binary)
    assert fake.calls[0] == ("CreateFileW", path, 0x80000000, 0x00000001, 3)
    verify, close = fake.verify_calls()
    assert verify["action"] == (0x00AAC56B, 0xCD44, 0x11D0, (0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    assert verify["hwnd"] is None
    assert verify["cbStruct"] == ctypes.sizeof(windows_binary._WINTRUST_DATA)
    assert (verify["ui"], verify["revocation"], verify["union"], verify["provider_flags"]) == (2, 0, 1, 0)
    assert verify["state_action"] == 1 and close["state_action"] == 2
    assert close["state"] == FakeWindows.STATE
    assert verify["path"] == path and verify["file"] == FakeWindows.HANDLE
    assert fake.calls[-1] == ("CloseHandle", FakeWindows.HANDLE)
    assert ("GetFileVersionInfoSizeExW", 0x002, path) in fake.calls


@pytest.mark.parametrize(
    "status,reason",
    [
        (0x800B0100, "no_embedded_signature"),
        (0x800B0003, "unsupported_file_type"),
        (0x80096010, "signature_not_valid (0x80096010)"),
        (0x800B0109, "signature_not_valid (0x800b0109)"),
    ],
    ids=["no-signature", "not-a-pe-subject", "bad-digest", "untrusted-root"],
)
def test_trust_failures_are_rejected_and_always_release_windows_state(fake_windows, caplog, status, reason):
    binary, install, _ = fake_windows
    fake = install(status=status)
    assert _native_identity(binary, caplog) is None
    assert f"rejected: {reason}" in caplog.text
    verify, close = fake.verify_calls()
    assert close["state_action"] == windows_binary._WTD_STATEACTION_CLOSE
    assert fake.calls[-1] == ("CloseHandle", FakeWindows.HANDLE)


@pytest.mark.parametrize("signers,reason", [(0, "signer_unavailable"), (2, "multiple_signers")])
def test_exactly_one_verified_signer_is_required(fake_windows, caplog, signers, reason):
    binary, install, _ = fake_windows
    fake = install(signers=signers)
    assert _native_identity(binary, caplog) is None
    assert f"rejected: {reason}" in caplog.text
    assert fake.verify_calls()[-1]["state_action"] == windows_binary._WTD_STATEACTION_CLOSE


def test_signer_count_comes_from_provider_data_not_a_helper_null(fake_windows, caplog):
    binary, install, _ = fake_windows
    fake = install(signers=1)
    fake.provider.csSigners = 2  # The helper would still return only the first signer.
    assert _native_identity(binary, caplog) is None
    assert "rejected: multiple_signers" in caplog.text


def test_truncated_provider_data_is_rejected(fake_windows, caplog):
    binary, install, _ = fake_windows
    fake = install()
    fake.provider.cbStruct = 8
    assert _native_identity(binary, caplog) is None
    assert "rejected: signer_unavailable" in caplog.text


@pytest.mark.parametrize(
    "padding,accepted", [(b"", True), (b"\0\0", True), (b"\0" * 7, True), (b"\0" * 8, False), (b"x", False)]
)
def test_signature_entry_padding_is_checked_regardless_of_machine_policy(fake_windows, caplog, padding, accepted):
    binary, install, _ = fake_windows
    install(padding=padding)
    assert (_native_identity(binary, caplog) is not None) == accepted
    if not accepted:
        assert "rejected: certificate_padding" in caplog.text


@pytest.mark.parametrize(
    "options,reason",
    [
        ({"entries": 2}, "multiple_certificate_entries"),
        ({"entries": 0}, "multiple_certificate_entries"),
        ({"certificate_type": 0x0001}, "invalid_certificate_table"),
    ],
)
def test_certificate_table_must_hold_one_pkcs7_entry(fake_windows, caplog, options, reason):
    binary, install, _ = fake_windows
    install(**options)
    assert _native_identity(binary, caplog) is None
    assert f"rejected: {reason}" in caplog.text


def test_signer_data_shares_one_size_budget(fake_windows, caplog):
    binary, install, _ = fake_windows
    cert = certificate()
    data = signed_data(cert)
    large = cms.CMSAttribute({"type": "1.3.6.1.4.1.99999.1", "values": [core.OctetString(b"x" * 200_000)]})
    data["content"]["signer_infos"][0]["signed_attrs"].append(large)
    data["content"]["signer_infos"][0]["signed_attrs"].append(large)
    fake = install(cert, data)
    # Keep the certificate-table entry small, so only the signer-data budget can reject.
    small = signed_data(cert).dump()
    fake.entry = struct.pack("<IHH", 8 + len(small), 0x0200, 0x0002) + small
    assert _native_identity(binary, caplog) is None
    assert "rejected: signature_too_large" in caplog.text


def test_mui_enabled_files_are_not_identified(fake_windows, caplog):
    binary, install, _ = fake_windows
    fake = install(mui=True)
    assert _native_identity(binary, caplog) is None
    assert "rejected: localized_version_info" in caplog.text
    assert ("LoadLibraryExW", os.path.realpath(binary), 0x00000002) in fake.calls
    # MUI configuration is the named resource type "MUI", not a numeric type.
    assert ("EnumResourceNamesW", "MUI") in fake.calls
    assert ("FreeLibrary", FakeWindows.MODULE) in fake.calls


@pytest.mark.parametrize("error,identified", [(1813, True), (1812, True), (5, False)])
def test_unreadable_resource_table_cannot_hide_mui_configuration(fake_windows, caplog, error, identified):
    binary, install, _ = fake_windows
    fake = install()
    fake.resource_error = error
    assert (_native_identity(binary, caplog) is not None) == identified
    if not identified:
        assert "rejected: version_info_unreadable" in caplog.text


def test_imagehlp_calls_are_serialized_across_workers(fake_windows):
    _, install, _ = fake_windows
    fake = install()
    fake.imagehlp_delay = 0.05
    errors = []

    def check():
        try:
            windows_binary._require_single_unpadded_signature(fake.namespace, FakeWindows.HANDLE)
        except BaseException as error:
            errors.append(error)

    workers = [threading.Thread(target=check) for _ in range(3)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(5)
    assert errors == []
    assert fake.imagehlp_overlap == 1


def test_every_translation_is_checked_or_the_file_is_rejected(fake_windows, caplog):
    binary, install, _ = fake_windows
    fake = install()
    translations = [(0x0400 + index, 0x04B0) for index in range(33)]
    fake.set_original_filenames(translations, {"042004b0": "node.exe"})
    assert _native_identity(binary, caplog) is None
    assert "rejected: version_info_too_large" in caplog.text


def test_verify_exception_still_releases_windows_state(fake_windows, caplog):
    binary, install, _ = fake_windows
    fake = install()
    fake.verify_error = OSError("exception: access violation")
    assert _native_identity(binary, caplog) is None
    verify, close = fake.verify_calls()
    assert close["state_action"] == windows_binary._WTD_STATEACTION_CLOSE and close["state"] == FakeWindows.STATE
    assert fake.calls[-1] == ("CloseHandle", FakeWindows.HANDLE)


def test_timed_out_workers_are_capped(windows, monkeypatch, caplog):
    monkeypatch.setattr(windows_binary, "_VERIFY_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(windows_binary, "_PENDING_VERIFICATIONS", threading.BoundedSemaphore(1))
    release = threading.Event()
    windows[1].side_effect = lambda path: release.wait(5) and verified()
    with caplog.at_level("DEBUG"):
        assert identify(windows).binary_identifier is None
        assert "verifier_timeout" in caplog.text
        caplog.clear()
        assert identify(windows, expect_verification=False).binary_identifier is None
        assert "verifier_busy" in caplog.text
    release.set()
    deadline = time.monotonic() + 5
    while not windows_binary._PENDING_VERIFICATIONS.acquire(blocking=False):
        assert time.monotonic() < deadline, "the finished worker must release its slot"
        time.sleep(0.01)
    windows_binary._PENDING_VERIFICATIONS.release()
    windows[1].side_effect = None
    assert identify(windows).binary_identifier is not None


def test_nested_signature_on_the_verified_signer_is_rejected(fake_windows, caplog):
    binary, install, _ = fake_windows
    cert = certificate()
    install(cert, signed_data(cert, nested=True))
    assert _native_identity(binary, caplog) is None
    assert "ambiguous_signature_metadata" in caplog.text


@pytest.mark.parametrize("header", [b"#!", b"M"])
def test_locked_file_must_still_be_a_pe_image(fake_windows, caplog, header):
    binary, install, _ = fake_windows
    fake = install(header=header)
    assert _native_identity(binary, caplog) is None
    assert "rejected: not_pe" in caplog.text
    assert fake.verify_calls() == []
    assert fake.calls[-1] == ("CloseHandle", FakeWindows.HANDLE)


def test_file_that_cannot_be_locked_is_rejected(fake_windows, caplog):
    binary, install, _ = fake_windows
    fake = install(opened=False)
    assert _native_identity(binary, caplog) is None
    assert "rejected: file_unreadable" in caplog.text
    assert fake.verify_calls() == []


def test_original_filenames_are_read_in_every_listed_language_and_fallback(fake_windows, caplog):
    binary, install, _ = fake_windows
    fake = install()
    fake.set_original_filenames(
        [(0x0407, 0x04B0)], {"040704b0": "custom-server.exe", "040904b0": "node.exe", "040904e4": "custom-server.exe"}
    )
    assert _native_identity(binary, caplog) is None
    assert "rejected: code_launcher" in caplog.text


def test_version_resource_without_launcher_names_is_identified(fake_windows):
    binary, install, _ = fake_windows
    fake = install()
    fake.set_original_filenames([(0x0409, 0x04B0)], {"040904b0": "snyk-win.exe"})
    assert _native_identity(binary) is not None


@pytest.mark.parametrize("error,identified", [(1813, True), (1812, True), (5, False), (32, False)])
def test_missing_version_resource_is_allowed_but_unreadable_is_not(fake_windows, caplog, error, identified):
    binary, install, _ = fake_windows
    fake = install()
    fake.version_size = 0
    fake.last_error = error
    assert (_native_identity(binary, caplog) is not None) == identified
    if not identified:
        assert "rejected: version_info_unreadable" in caplog.text


def test_oversized_version_resource_is_rejected(fake_windows, caplog):
    binary, install, _ = fake_windows
    fake = install()
    fake.version_size = windows_binary._MAX_VERSION_INFO_BYTES + 1
    assert _native_identity(binary, caplog) is None
    assert "rejected: version_info_too_large" in caplog.text


def test_oversized_signer_attributes_are_rejected(fake_windows, caplog):
    binary, install, _ = fake_windows
    fake = install()
    fake.signer.psSigner.contents.AuthAttrs.cAttr = windows_binary._MAX_ATTRIBUTES + 1
    assert _native_identity(binary, caplog) is None
    assert "rejected: signature_too_large" in caplog.text


def test_windows_dlls_are_loaded_only_from_system32(monkeypatch):
    loaded = []

    class Library:
        def __init__(self, name, **kwargs):
            loaded.append((name, kwargs))

        def __getattr__(self, name):
            function = Mock(name=name)
            object.__setattr__(self, name, function)
            return function

    monkeypatch.setattr(windows_binary.ctypes, "WinDLL", Library, raising=False)
    monkeypatch.setattr(windows_binary.ctypes, "get_last_error", lambda: 0, raising=False)
    monkeypatch.setattr(windows_binary.ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE, raising=False)
    native = windows_binary._native.__wrapped__()
    assert loaded == [
        (name, {"use_last_error": True, "winmode": 0x00000800})
        for name in ("kernel32.dll", "wintrust.dll", "version.dll", "imagehlp.dll")
    ]
    assert native.WinVerifyTrust.restype is windows_binary.wintypes.LONG


def test_missing_windows_apis_are_an_exception_not_an_identity(monkeypatch):
    monkeypatch.delattr(windows_binary.ctypes, "WinDLL", raising=False)
    with pytest.raises(OSError):
        windows_binary._native.__wrapped__()

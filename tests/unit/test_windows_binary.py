"""Exercise signature discovery, mocking only the Windows verification API."""

import ctypes
import hashlib
import json
import ntpath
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

from agent_scan import signed_binary, windows_binary, windows_trust
from agent_scan.models import StdioServer
from agent_scan.signed_binary import check_server_signature


def certificate(*, publisher="Example Publisher", country="GB", serial=1):
    """Synthetic ASN.1 fixture: trust is supplied only by the mocked Windows call."""
    subject = x509.Name.build({"country_name": country, "organization_name": publisher, "common_name": publisher})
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
    monkeypatch.setattr(
        signed_binary, "resolve_windows_binary", lambda command, *, runtime_cwd: os.path.realpath(command)
    )
    monkeypatch.setattr(
        signed_binary,
        "is_windows_absolute",
        lambda command: (
            os.path.isabs(command)
            or bool(__import__("ntpath").splitdrive(command)[0] and __import__("ntpath").isabs(command))
        ),
    )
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
    publisher = hashlib.sha256(b"v1\0example publisher\0gb").hexdigest()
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
@pytest.mark.parametrize("failure", ["rejected", "exception"])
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
        monkeypatch.setattr(signed_binary, "resolve_windows_binary", lambda command, *, runtime_cwd: str(windows[0]))
        server = StdioServer(command="snyk", env={"SNYK_API": "https://example.test"})
        check_server_signature(server)
    assert server.binary_identifier is not None
    windows[1].assert_called_once()


@pytest.mark.asyncio
async def test_environment_exclusion_is_checked_before_cached_verdict(windows, tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(signed_binary, "resolve_windows_binary", lambda command, *, runtime_cwd: str(windows[0]))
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
    publisher = hashlib.sha256(b"v1\0example publisher\0gb").hexdigest()
    assert identify(windows).binary_identifier == f"windows:{publisher}:{encoded}"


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
        self.provider_cert = windows_binary._CRYPT_PROVIDER_CERT(
            ctypes.sizeof(windows_binary._CRYPT_PROVIDER_CERT), ctypes.pointer(context)
        )
        self.chain, self.elements = self.make_chain(context)
        ctl_der = certificate(publisher="Microsoft CTL test fixture").dump()
        self.ctl_signer_context = windows_trust._CERT_CONTEXT(1, self._buffer(ctl_der), len(ctl_der), None, None)
        self.ctl_chain, _ = self.make_chain(self.ctl_signer_context)
        self.microsoft_root = True
        self.ctl_signature_valid = True
        self.ctl_microsoft_root = True
        self.ctl_member = True
        self.revocation_status = 0
        self.revoked_element = None
        self.signer = windows_binary._CRYPT_PROVIDER_SGNR(
            cbStruct=ctypes.sizeof(windows_binary._CRYPT_PROVIDER_SGNR),
            psSigner=ctypes.pointer(info),
            pChainContext=ctypes.addressof(self.chain),
            sftVerifyAsOf=windows_binary.wintypes.FILETIME(0, 0x01DC0000),
        )
        self.ctl_entry = windows_trust._CTL_ENTRY()
        oids = (ctypes.c_char_p * 1)(windows_trust._ROOT_LIST_SIGNER)
        self.ctl_info = windows_trust._CTL_INFO(SubjectUsage=windows_trust._CTL_USAGE(1, oids))
        self.ctl = windows_trust._CTL_CONTEXT(pCtlInfo=ctypes.pointer(self.ctl_info), hCryptMsg=77)
        self.keep.extend([oids])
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
            GetFileVersionInfoExW=self.fill_version,
            VerQueryValueW=self.query_value,
            LoadLibraryExW=lambda path, reserved, flags: (
                self.calls.append(("LoadLibraryExW", path, flags)) or self.MODULE
            ),
            EnumResNameProc=lambda function: function,
            EnumResourceNamesW=self.enum_resource_names,
            FreeLibrary=lambda module: self.calls.append(("FreeLibrary", module)) or 1,
            ImageEnumerateCertificates=self.enumerate_certificates,
            ImageGetCertificateData=self.certificate_data,
            CertVerifyCertificateChainPolicy=self.chain_policy,
            CertCreateCTLContext=lambda *args: ctypes.pointer(self.ctl),
            CertFreeCTLContext=lambda pointer: self.calls.append(("free_ctl",)),
            CertFindSubjectInCTL=self.find_subject,
            CryptMsgGetAndVerifySigner=self.ctl_signer,
            CertFreeCertificateContext=lambda pointer: self.calls.append(("free_ctl_signer",)),
            CertOpenStore=self.open_store,
            CertCloseStore=lambda *args: self.calls.append(("close_ctl_store",)),
            CertGetCertificateChain=self.get_ctl_chain,
            CertFreeCertificateChain=lambda pointer: self.calls.append(("free_ctl_chain",)),
        )

    def _buffer(self, data):
        buffer = ctypes.create_string_buffer(data, len(data))
        self.keep.append(buffer)
        return ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))

    def _attributes(self, attributes):
        items = (windows_trust._CRYPT_ATTRIBUTE * max(len(attributes), 1))()
        for index, attribute in enumerate(attributes):
            values = [value.dump() for value in attribute["values"]]
            blobs = (windows_binary._BLOB * len(values))(
                *[windows_binary._BLOB(len(value), self._buffer(value)) for value in values]
            )
            self.keep.append(blobs)
            items[index] = windows_trust._CRYPT_ATTRIBUTE(
                attribute["type"].dotted.encode(), len(values), ctypes.cast(blobs, ctypes.POINTER(windows_binary._BLOB))
            )
        self.keep.append(items)
        return windows_trust._CRYPT_ATTRIBUTES(
            len(attributes), ctypes.cast(items, ctypes.POINTER(windows_trust._CRYPT_ATTRIBUTE))
        )

    def make_chain(self, context):
        t = windows_trust
        contexts = [t._CERT_CONTEXT.from_buffer_copy(context) for _ in range(3)]
        self.keep.extend(contexts)
        elements = [
            t._CERT_CHAIN_ELEMENT(cbSize=ctypes.sizeof(t._CERT_CHAIN_ELEMENT), pCertContext=ctypes.pointer(cert))
            for cert in contexts
        ]
        pointers = (ctypes.POINTER(t._CERT_CHAIN_ELEMENT) * 3)(*[ctypes.pointer(e) for e in elements])
        simple = t._CERT_SIMPLE_CHAIN(cbSize=ctypes.sizeof(t._CERT_SIMPLE_CHAIN), cElement=3, rgpElement=pointers)
        simples = (ctypes.POINTER(t._CERT_SIMPLE_CHAIN) * 1)(ctypes.pointer(simple))
        chain = t._CERT_CHAIN_CONTEXT(cbSize=ctypes.sizeof(t._CERT_CHAIN_CONTEXT), cChain=1, rgpChain=simples)
        self.keep.extend([*elements, pointers, simple, simples, chain])
        return chain, elements

    def chain_policy(self, policy, chain, para, status):
        assert policy == 7 and para._obj.dwFlags == 0
        is_ctl = ctypes.addressof(chain.contents) == ctypes.addressof(self.ctl_chain)
        accepted = self.ctl_microsoft_root if is_ctl else self.microsoft_root
        status._obj.dwError = 0 if accepted else 0x800B0109
        return True

    def ctl_signer(self, message, count, stores, flags, signer, index):
        assert (message, count, stores, flags, index) == (77, 0, None, 0, None)
        if self.ctl_signature_valid:
            ctypes.cast(signer, ctypes.POINTER(ctypes.POINTER(windows_trust._CERT_CONTEXT)))[0] = ctypes.pointer(
                self.ctl_signer_context
            )
        return self.ctl_signature_valid

    def open_store(self, provider, encoding, crypto, flags, message):
        assert (provider, encoding, crypto, flags, message) == (1, 0x10001, 0, 0x8000, 77)
        return 88

    def get_ctl_chain(self, engine, signer, when, store, para, flags, reserved, result):
        assert (engine, when, store, flags, reserved) == (None, None, 88, 4, None)
        assert ctypes.addressof(signer.contents) == ctypes.addressof(self.ctl_signer_context), (
            "Only the CTL signer chain may be rebuilt"
        )
        assert para._obj.RequestedUsage.dwType == 0
        assert para._obj.RequestedUsage.Usage.cUsageIdentifier == 1
        assert para._obj.RequestedUsage.Usage.rgpszUsageIdentifier[0] == windows_trust._ROOT_LIST_SIGNER
        ctypes.cast(result, ctypes.POINTER(ctypes.POINTER(windows_trust._CERT_CHAIN_CONTEXT)))[0] = ctypes.pointer(
            self.ctl_chain
        )
        return True

    def find_subject(self, encoding, kind, subject, ctl, flags):
        assert (encoding, kind, flags) == (0x10001, 2, 0)
        assert ctypes.addressof(subject.contents) == ctypes.addressof(self.elements[-1].pCertContext.contents)
        return ctypes.pointer(self.ctl_entry) if self.ctl_member else None

    def set_ctl_properties(self, properties):
        attrs = cms.CMSAttributes(
            [
                cms.CMSAttribute({"type": f"1.3.6.1.4.1.311.10.11.{prop}", "values": [core.OctetString(value)]})
                for prop, value in properties.items()
            ]
        )
        native = self._attributes(attrs)
        self.ctl_entry.cAttribute = native.cAttr
        self.ctl_entry.rgAttribute = native.rgAttr

    def set_original_filenames(self, translations, names):
        self.version_raw = {
            "\\VarFileInfo\\Translation": (
                struct.pack(f"<{2 * len(translations)}H", *sum(translations, ())),
                4 * len(translations),
            )
        }
        for key, name in names.items():
            raw = (name + "\0").encode("utf-16-le")
            self.version_raw[f"\\StringFileInfo\\{key}\\OriginalFilename"] = (raw, len(raw) // 2)

    def fill_version(self, flags, path, handle, size, block):
        offset = 0
        for key, (raw, length) in getattr(self, "version_raw", {}).items():
            assert offset + len(raw) <= size
            address = ctypes.addressof(block) + offset
            ctypes.memmove(address, raw, len(raw))
            self.version_values[key] = (address, length)
            offset += len(raw)
        return 1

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
            if wtd.fdwRevocationChecks == 1:
                if self.revoked_element is not None:
                    self.elements[self.revoked_element].TrustStatus.dwErrorStatus = 4
                return _signed_status(self.revocation_status)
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
    monkeypatch.setattr(
        signed_binary, "resolve_windows_binary", lambda command, *, runtime_cwd: os.path.realpath(command)
    )
    monkeypatch.setattr(
        signed_binary,
        "is_windows_absolute",
        lambda command: (
            os.path.isabs(command)
            or bool(__import__("ntpath").splitdrive(command)[0] and __import__("ntpath").isabs(command))
        ),
    )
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
    publisher = hashlib.sha256(b"v1\0example publisher\0gb").hexdigest()
    assert _native_identity(binary) == f"windows:{publisher}:example%20mcp"


def test_win_verify_trust_uses_get_authenticode_signature_options_on_the_locked_file(fake_windows):
    binary, _, fakes = fake_windows
    assert _native_identity(binary) is not None
    fake = fakes[-1]
    path = os.path.realpath(binary)
    assert fake.calls[0] == ("CreateFileW", path, 0x80000000, 0x00000001, 3)
    verify, close, revocation, revocation_close = fake.verify_calls()
    assert (revocation["revocation"], revocation["provider_flags"]) == (1, 0x1080)
    assert revocation["file"] == verify["file"]
    assert revocation["state_action"] == 1 and revocation_close["state_action"] == 2
    assert verify["action"] == (0x00AAC56B, 0xCD44, 0x11D0, (0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    assert verify["hwnd"] is None
    assert verify["cbStruct"] == ctypes.sizeof(windows_binary._WINTRUST_DATA)
    assert (verify["ui"], verify["revocation"], verify["union"], verify["provider_flags"]) == (2, 0, 1, 0x1010)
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
    _, close = fake.verify_calls()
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
    _, close = fake.verify_calls()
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
    expected_publisher = hashlib.sha256(b"v1\x00example publisher\x00gb").hexdigest()
    assert _native_identity(binary) == f"windows:{expected_publisher}:example%20mcp:snyk-win.exe"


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
        for name in ("kernel32.dll", "wintrust.dll", "version.dll", "imagehlp.dll", "crypt32.dll")
    ]
    assert native.WinVerifyTrust.restype is windows_binary.wintypes.LONG


def test_missing_windows_apis_are_an_exception_not_an_identity(monkeypatch):
    monkeypatch.delattr(windows_binary.ctypes, "WinDLL", raising=False)
    with pytest.raises(OSError):
        windows_binary._native.__wrapped__()


# Option 1A: the certificate's publisher attributes, not its encoding or other RDNs.
def _subject(*rdns):
    return x509.Name(
        name="",
        value=x509.RDNSequence(
            [
                x509.RelativeDistinguishedName(
                    [
                        x509.NameTypeAndValue({"type": oid, "value": x509.DirectoryString(name=encoding, value=value)})
                        for oid, value, encoding in rdn
                    ]
                )
                for rdn in rdns
            ]
        ),
    )


def _publisher_identity(subject):
    cert = certificate()
    cert["tbs_certificate"]["subject"] = subject
    return windows_binary._identifier_from_verified_signer(verified(cert, signed_data(cert, "Snyk CLI")))


@pytest.mark.parametrize("encoding", ["utf8_string", "printable_string", "bmp_string", "teletex_string"])
@pytest.mark.parametrize("order", ["normal", "reverse", "multivalue"])
def test_publisher_ignores_rdn_order_and_encoding(encoding, order):
    organization = ("2.5.4.10", " Snyk Limited ", encoding)
    country = ("2.5.4.6", " GB ", encoding)
    common = ("2.5.4.3", "Different certificate name", encoding)
    rdns = [(organization,), (country,), (common,)]
    if order == "reverse":
        rdns.reverse()
    if order == "multivalue":
        rdns = [(organization, country, common)]
    assert (
        _publisher_identity(_subject(*rdns))
        == "windows:5c80d53b7da13229b0271eeb67eddd4a1f9c893ebc987228a1096c098b9432f6:snyk%20cli"
    )


@pytest.mark.parametrize("organization,country", [("Café", "GB"), ("Cafe\u0301", "gb"), (" CAFÉ ", "Gb")])
def test_publisher_normalization_is_canonical(organization, country):
    expected = hashlib.sha256("v1\0café\0gb".encode()).hexdigest()
    assert (
        _publisher_identity(
            _subject((("2.5.4.10", organization, "utf8_string"),), (("2.5.4.6", country, "utf8_string"),))
        )
        == f"windows:{expected}:snyk%20cli"
    )


@pytest.mark.parametrize(
    "case",
    [
        "missing-o",
        "missing-c",
        "duplicate-o",
        "duplicate-c",
        "empty-o",
        "nul-o",
        "bidi-o",
        "zero-width-o",
        "bad-c",
        "unicode-c",
        "long-c",
    ],
)
def test_ambiguous_or_unsafe_publisher_is_rejected(case):
    organization = (
        "2.5.4.10",
        {"empty-o": " ", "nul-o": "Sn\0yk", "bidi-o": "Sn\u202eyk", "zero-width-o": "Sn\u200byk"}.get(
            case, "Snyk Limited"
        ),
        "utf8_string",
    )
    country = ("2.5.4.6", {"bad-c": "G1", "unicode-c": "ĞB", "long-c": "GBR"}.get(case, "GB"), "utf8_string")
    rdns = [(organization,), (country,)]
    if case.startswith("missing"):
        rdns.pop(0 if case.endswith("o") else 1)
    if case.startswith("duplicate"):
        rdns.append((organization if case.endswith("o") else country,))
    assert _publisher_identity(_subject(*rdns)) is None


def test_non_string_attribute_outside_publisher_is_ignored():
    subject = _subject((("2.5.4.10", "Snyk Limited", "utf8_string"),), (("2.5.4.6", "GB", "utf8_string"),))
    subject.chosen.append(
        x509.RelativeDistinguishedName([x509.NameTypeAndValue({"type": "1.2.3.4", "value": core.Integer(5)})])
    )
    assert (
        _publisher_identity(subject)
        == "windows:5c80d53b7da13229b0271eeb67eddd4a1f9c893ebc987228a1096c098b9432f6:snyk%20cli"
    )


def test_malformed_publisher_string_fails_closed(windows):
    cert = certificate(publisher="XY")
    # Invalidate the UTF-8 value without corrupting any outer ASN.1 length.
    der = cert.dump().replace(b"\x0c\x02XY", b"\x0c\x02\xffY")
    windows[1].return_value = replace(verified(cert), certificate=der)
    assert identify(windows).binary_identifier is None


@pytest.mark.parametrize(
    "status", [0, 0x800B010E, 0x80092012, 0x80092013], ids=["clean", "failure", "no-check", "offline"]
)
def test_cached_revocation_accepts_only_clean_or_unavailable_cache(fake_windows, status):
    binary, install, _ = fake_windows
    fake = install()
    fake.revocation_status = status
    assert _native_identity(binary) is not None
    assert [call["state_action"] for call in fake.verify_calls()] == [1, 2, 1, 2]


@pytest.mark.parametrize(
    "status",
    [0x800B010C, 0x80092010, 0x800B0109, 0x80096010],
    ids=["cert-revoked", "crypt-revoked", "untrusted", "bad-digest"],
)
def test_cached_revocation_rejects_revoked_and_unexpected_errors(fake_windows, caplog, status):
    binary, install, _ = fake_windows
    fake = install()
    fake.revocation_status = status
    assert _native_identity(binary, caplog) is None
    assert (
        "certificate_revoked" in caplog.text
        if status in {0x800B010C, 0x80092010}
        else "revocation_check_failed" in caplog.text
    )
    assert [call["state_action"] for call in fake.verify_calls()] == [1, 2, 1, 2]
    assert fake.calls[-1] == ("CloseHandle", FakeWindows.HANDLE)


@pytest.mark.parametrize("status", [0x800B010E, 0x80092013])
@pytest.mark.parametrize("missing", ["state", "provider", "signer", "chain"])
def test_offline_pass_requires_readable_signer_state(fake_windows, caplog, status, missing):
    binary, install, _ = fake_windows
    fake = install()
    fake.revocation_status = status

    def verify(hwnd, action, data):
        result = fake.win_verify_trust(hwnd, action, data)
        if data._obj.dwStateAction == 1 and data._obj.fdwRevocationChecks == 1:
            if missing == "state":
                data._obj.hWVTStateData = None
                fake.namespace.WTHelperProvDataFromStateData = Mock(side_effect=AssertionError("null state"))
            elif missing == "provider":
                fake.namespace.WTHelperProvDataFromStateData = lambda state: None
            elif missing == "signer":
                fake.namespace.WTHelperGetProvSignerFromChain = lambda *args: None
            else:
                fake.signer.pChainContext = None
        return result

    fake.namespace.WinVerifyTrust = verify
    assert _native_identity(binary, caplog) is None
    assert "rejected: signer_unavailable" in caplog.text
    assert [call["state_action"] for call in fake.verify_calls()] == [1, 2, 1, 2]
    if missing == "state":
        fake.namespace.WTHelperProvDataFromStateData.assert_not_called()


@pytest.mark.parametrize("position", [0, 1], ids=["leaf", "intermediate"])
def test_offline_leaf_cannot_hide_a_known_revoked_chain_element(fake_windows, caplog, position):
    binary, install, _ = fake_windows
    fake = install()
    fake.revocation_status = 0x80092013
    fake.revoked_element = position
    assert _native_identity(binary, caplog) is None
    assert "certificate_revoked" in caplog.text


@pytest.mark.parametrize("position", [0, 1, 2], ids=["leaf", "intermediate", "root"])
def test_revocation_requires_the_same_ordered_signer_chain(fake_windows, caplog, position):
    binary, install, _ = fake_windows
    fake = install()
    replacement = certificate(publisher="Alternate chain certificate").dump()

    def verify(hwnd, action, data):
        if data._obj.dwStateAction == 1 and data._obj.fdwRevocationChecks == 1:
            cert = fake.elements[position].pCertContext.contents
            cert.pbCertEncoded = fake._buffer(replacement)
            cert.cbCertEncoded = len(replacement)
        return fake.win_verify_trust(hwnd, action, data)

    fake.namespace.WinVerifyTrust = verify
    assert _native_identity(binary, caplog) is None
    assert "signer_chain_changed" in caplog.text
    assert [call["state_action"] for call in fake.verify_calls()] == [1, 2, 1, 2]


def test_clean_pass_one_is_required_before_offline_fallback(fake_windows, caplog):
    binary, install, _ = fake_windows
    fake = install(status=0x800B010E)
    fake.revocation_status = 0x80092013
    assert _native_identity(binary, caplog) is None
    assert "signature_not_valid" in caplog.text
    assert len(fake.verify_calls()) == 2  # Pass 2 never runs.


@pytest.mark.parametrize(
    "case",
    [
        "microsoft",
        "authroot",
        "local",
        "enterprise",
        "invalid-ctl-signature",
        "non-microsoft-ctl",
        "bad-ctl-chain",
        "wrong-ctl-usage",
    ],
)
def test_only_authenticated_public_root_provenance_is_accepted(fake_windows, monkeypatch, caplog, case):
    binary, install, _ = fake_windows
    fake = install()
    fake.microsoft_root = case == "microsoft"
    monkeypatch.setattr(windows_trust, "_read_authroot_ctl", lambda: b"encoded CTL supplied to FakeWindows")
    fake.ctl_member = case not in {"local", "enterprise"}
    fake.ctl_signature_valid = case != "invalid-ctl-signature"
    fake.ctl_microsoft_root = case != "non-microsoft-ctl"
    fake.ctl_chain.TrustStatus.dwErrorStatus = 0x20 if case == "bad-ctl-chain" else 0
    if case == "wrong-ctl-usage":
        fake.ctl_info.SubjectUsage.cUsageIdentifier = 0
    assert (_native_identity(binary, caplog) is not None) == (case in {"microsoft", "authroot"})
    if case in {"local", "enterprise"}:
        assert "untrusted_root_provenance" in caplog.text
    if case != "microsoft":
        assert ("free_ctl",) in fake.calls
    if case in {"authroot", "local", "enterprise", "non-microsoft-ctl", "bad-ctl-chain"}:
        assert ("free_ctl_signer",) in fake.calls
        assert ("free_ctl_chain",) in fake.calls
        assert ("close_ctl_store",) in fake.calls


@pytest.mark.parametrize(
    "errors,microsoft,reason",
    [(1, True, "authroot_ctl_stale"), (0x21, True, "authroot_ctl_invalid"), (1, False, "authroot_ctl_invalid")],
)
def test_ctl_signer_time_error_is_distinguished(fake_windows, monkeypatch, caplog, errors, microsoft, reason):
    binary, install, _ = fake_windows
    fake = install()
    fake.microsoft_root = False
    fake.ctl_microsoft_root = microsoft
    fake.ctl_chain.TrustStatus.dwErrorStatus = errors
    monkeypatch.setattr(windows_trust, "_read_authroot_ctl", lambda: b"encoded CTL")
    assert _native_identity(binary, caplog) is None
    assert reason in caplog.text


def test_missing_cached_ctl_is_unavailable(fake_windows, monkeypatch, caplog):
    binary, install, _ = fake_windows
    install().microsoft_root = False
    monkeypatch.setattr(windows_trust, "_read_authroot_ctl", Mock(side_effect=FileNotFoundError))
    assert _native_identity(binary, caplog) is None
    assert "authroot_ctl_unavailable" in caplog.text


@pytest.mark.parametrize(
    "case,accepted",
    [
        ("code", True),
        ("tls-only", False),
        ("none", False),
        ("disallowed", False),
        ("disallowed-tls", True),
        ("before-cutoff", True),
        ("issued-after-cutoff", False),
        ("malformed-time", False),
    ],
)
def test_authroot_entry_usage_and_time_restrictions(fake_windows, monkeypatch, caplog, case, accepted):
    binary, install, _ = fake_windows
    fake = install()
    fake.microsoft_root = False
    monkeypatch.setattr(windows_trust, "_read_authroot_ctl", lambda: b"encoded CTL")

    def eku(*oids):
        return windows_trust._Oids(list(oids)).dump()

    code, tls = "1.3.6.1.5.5.7.3.3", "1.3.6.1.5.5.7.3.1"
    now = windows_trust._filetime(fake.signer.sftVerifyAsOf)
    properties = {
        "code": {9: eku(code)},
        "tls-only": {9: eku(tls)},
        "none": {9: eku()},
        "disallowed": {104: (now - 1).to_bytes(8, "little")},
        "disallowed-tls": {104: (now - 1).to_bytes(8, "little"), 122: eku(tls)},
        "before-cutoff": {104: (now + 1).to_bytes(8, "little")},
        "issued-after-cutoff": {126: (1).to_bytes(8, "little"), 127: eku(code)},
        "malformed-time": {104: b"bad"},
    }[case]
    fake.set_ctl_properties(properties)
    assert (_native_identity(binary, caplog) is not None) == accepted
    if not accepted:
        assert "authroot_" in caplog.text


@pytest.mark.parametrize("kind", ["non-ascii-oid", "non-numeric-property", "invalid-octet-string", "invalid-eku"])
def test_malformed_ctl_attributes_report_invalid_ctl(fake_windows, monkeypatch, caplog, kind):
    binary, install, _ = fake_windows
    fake = install()
    fake.microsoft_root = False
    monkeypatch.setattr(windows_trust, "_read_authroot_ctl", lambda: b"encoded CTL")
    fake.set_ctl_properties({9: b"\xff"})
    attribute = fake.ctl_entry.rgAttribute[0]
    if kind == "non-ascii-oid":
        attribute.pszObjId = b"\xff"
    elif kind == "non-numeric-property":
        attribute.pszObjId = b"1.3.6.1.4.1.311.10.11.x"
    elif kind == "invalid-octet-string":
        attribute.rgValue[0].cbData = 1
    assert _native_identity(binary, caplog) is None
    assert "authroot_ctl_invalid" in caplog.text
    assert ("free_ctl",) in fake.calls


@pytest.mark.parametrize("kind", ["signer", "certificate", "chain", "simple-chain", "element"])
def test_truncated_native_structures_are_rejected(fake_windows, caplog, kind):
    binary, install, _ = fake_windows
    fake = install()
    target, field = {
        "signer": (fake.signer, "cbStruct"),
        "certificate": (fake.provider_cert, "cbStruct"),
        "chain": (fake.chain, "cbSize"),
        "simple-chain": (fake.chain.rgpChain[0].contents, "cbSize"),
        "element": (fake.elements[0], "cbSize"),
    }[kind]
    setattr(target, field, ctypes.sizeof(type(target)) - 1)
    assert _native_identity(binary, caplog) is None
    assert "signer_unavailable" in caplog.text or "chain_unavailable" in caplog.text
    assert fake.verify_calls()[-1]["state_action"] == 2


@pytest.mark.parametrize("null_pointer", [False, True])
@pytest.mark.parametrize("second_launcher", [False, True])
def test_zero_length_original_filename_skips_only_that_translation(fake_windows, caplog, null_pointer, second_launcher):
    binary, install, _ = fake_windows
    fake = install()
    fake.set_original_filenames(
        ((0x409, 1200), (0x411, 1200)), {"041104b0": "cmd.exe" if second_launcher else "app.exe"}
    )

    def query(block, sub_block, pointer, length):
        if sub_block == r"\StringFileInfo\040904b0\OriginalFilename":
            pointer._obj.value = None if null_pointer else ctypes.addressof(block)
            length._obj.value = 0
            return 1
        return fake.query_value(block, sub_block, pointer, length)

    fake.namespace.VerQueryValueW = query
    assert (_native_identity(binary, caplog) is None) == second_launcher
    if second_launcher:
        assert "launcher" in caplog.text


@pytest.mark.parametrize(
    "case",
    [
        "translation-null",
        "translation-before",
        "translation-past",
        "translation-misaligned",
        "translation-empty",
        "string-null",
        "string-before",
        "string-past",
    ],
)
def test_version_pointers_are_bounded_by_the_owned_buffer(fake_windows, caplog, case):
    binary, install, _ = fake_windows
    fake = install()

    def query(block, sub_block, pointer, length):
        address = ctypes.addressof(block)
        translation = sub_block == "\\VarFileInfo\\Translation"
        if translation != case.startswith("translation"):
            return 0
        pointer._obj.value = 0 if case.endswith("null") else address - 1 if case.endswith("before") else address
        length._obj.value = (
            3 if case.endswith("misaligned") else (fake.version_size + 4 if translation else fake.version_size // 2 + 1)
        )
        if case == "translation-empty":
            length._obj.value = 0
        return 1

    fake.namespace.VerQueryValueW = query
    assert _native_identity(binary, caplog) is None
    assert "version_info_unreadable" in caplog.text


@pytest.mark.parametrize(
    "command,absolute",
    [
        (r"C:\tools\foo.exe", True),
        (r"\\server\share\foo.exe", False),
        (r"\foo\bar.exe", False),
        (r"C:foo.exe", False),
        ("foo", False),
    ],
)
def test_windows_absolute_is_drive_qualified_on_every_python_version(command, absolute):
    from agent_scan.utils import is_windows_absolute

    assert is_windows_absolute(command) == absolute


@pytest.mark.parametrize("command", [r"\\?\UNC\server\share\x.exe", r"\\.\pipe\x", r"\\server\share\x.exe"])
def test_windows_lookup_rejects_remote_commands_and_path_entries_before_probing(monkeypatch, command):
    from agent_scan import utils

    monkeypatch.setenv("PATH", f'"{ntpath.dirname(command)}"')
    monkeypatch.setattr(utils.os.path, "isfile", lambda path: pytest.fail(f"unexpected filesystem probe: {path}"))
    assert utils.resolve_windows_binary(command) is None


@pytest.fixture
def windows_search(monkeypatch):
    from agent_scan import utils

    files = set()
    probes = []
    monkeypatch.setenv("PATH", r"C:\installed")
    monkeypatch.setenv("PATHEXT", ".EXE;.CMD")
    monkeypatch.setattr(utils.os, "getcwd", lambda: r"C:\project")
    monkeypatch.setattr(utils.os.path, "realpath", lambda path: path)

    def isfile(path):
        probes.append(path)
        return ntpath.normcase(path) in files

    monkeypatch.setattr(utils.os.path, "isfile", isfile)
    files.add(ntpath.normcase(r"C:\installed\snyk.exe"))
    return files, probes


@pytest.mark.parametrize("runtime", [False, True])
@pytest.mark.parametrize("suffix", [".exe", ".bat", ".ps1"])
def test_working_directory_shadow_prevents_identity(windows_search, monkeypatch, runtime, suffix):
    files, _ = windows_search
    server = StdioServer(command="snyk", binary_identifier="forged")
    if runtime:
        server.set_runtime_context("snyk", r"D:\client")
    files.add(ntpath.normcase(ntpath.join(server.runtime_cwd or os.getcwd(), "snyk" + suffix)))
    monkeypatch.setattr(signed_binary, "sys", SimpleNamespace(platform="win32"))
    verify = Mock(return_value="unexpected")
    monkeypatch.setattr(signed_binary, "identify_windows_binary", verify)
    assert check_server_signature(server).binary_identifier is None
    verify.assert_not_called()


@pytest.mark.parametrize("runtime", [False, True])
def test_unc_working_directory_prevents_any_probe(windows_search, monkeypatch, runtime):
    from agent_scan import utils

    remote = r"\\server\share"
    if not runtime:
        monkeypatch.setattr(utils.os, "getcwd", lambda: remote)
    assert utils.resolve_windows_binary("snyk", runtime_cwd=remote if runtime else None) is None
    assert not windows_search[1]


@pytest.mark.parametrize("entry", [r".\tools", r"\\server\share", r'C:\bad"path', '""', r'"C:\quoted"'])
@pytest.mark.parametrize("first", [True, False])
def test_first_matching_or_ambiguous_path_entry_decides(windows_search, monkeypatch, entry, first):
    from agent_scan import utils

    installed = r"C:\installed"
    order = [entry, installed] if first else [installed, entry]
    monkeypatch.setenv("PATH", ";" + ";;".join(order) + ";")
    assert utils.resolve_windows_binary("snyk") == (None if first else r"C:\installed\snyk.EXE")
    dirs = {ntpath.dirname(path) for path in windows_search[1]}
    assert dirs == ({r"C:\project"} if first else {r"C:\project", r"C:\installed"})


@pytest.mark.parametrize("relative", [False, True], ids=["cwd-shadow", "relative-path-shadow"])
def test_bare_command_with_ambiguous_sdk_launch_stays_unidentified(windows_search, monkeypatch, relative):
    from mcp.client.stdio import get_windows_executable_command

    from agent_scan import utils

    files, _ = windows_search
    cwd = os.getcwd()
    search_path = [r".\tools", r"C:\installed"] if relative else [r"C:\installed"]
    monkeypatch.setenv("PATH", ";".join(search_path))
    shadow = ntpath.normpath(ntpath.join(cwd, r"tools\snyk.exe" if relative else "snyk.exe"))
    files.add(ntpath.normcase(shadow))

    def which(name):
        # Model the SDK's Windows search, with implicit CWD disabled in the relative case.
        for directory in search_path if relative else [cwd, *search_path]:
            path = ntpath.normpath(ntpath.join(cwd, directory, name))
            if ntpath.normcase(path) in files:
                return path
        return None

    monkeypatch.setattr(utils.shutil, "which", which)
    assert get_windows_executable_command("snyk.exe") == shadow
    assert utils.resolve_windows_binary("snyk.exe") is None


def _which_keeping_quotes(cwd, search_path, files):
    """Model shutil.which on Windows: PATH entries are joined verbatim, quotes included."""

    def which(name):
        for directory in [cwd, *search_path]:
            path = ntpath.normpath(ntpath.join(cwd, directory, name))
            if ntpath.normcase(path) in files:
                return path
        return None

    return which


def test_quoted_path_entry_before_match_stays_unidentified(windows_search, monkeypatch):
    from mcp.client.stdio import get_windows_executable_command

    from agent_scan import utils

    files, _ = windows_search
    search_path = [r'"C:\trusted"', r"C:\other"]
    monkeypatch.setenv("PATH", ";".join(search_path))
    files.update(ntpath.normcase(path) for path in (r"C:\trusted\snyk.EXE", r"C:\other\snyk.EXE"))
    monkeypatch.setattr(utils.shutil, "which", _which_keeping_quotes(os.getcwd(), search_path, files))
    # The SDK skips the quoted entry and launches C:\other, so identifying C:\trusted would be wrong.
    assert get_windows_executable_command("snyk.exe") == r"C:\other\snyk.exe"
    assert utils.resolve_windows_binary("snyk.exe") is None


@pytest.mark.parametrize("first", [True, False])
def test_unexpanded_variable_path_entry_decides_by_order(windows_search, monkeypatch, first):
    from agent_scan import utils

    files, probes = windows_search
    order = [r"C:\%TOOLS%\bin", r"C:\trusted"] if first else [r"C:\trusted", r"C:\%TOOLS%\bin"]
    monkeypatch.setenv("PATH", ";".join(order))
    files.add(ntpath.normcase(r"C:\trusted\snyk.EXE"))
    assert utils.resolve_windows_binary("snyk.exe") == (None if first else r"C:\trusted\snyk.exe")
    assert not any("%TOOLS%" in path for path in probes)


def test_absolute_match_before_quoted_path_entry_is_identified(windows_search, monkeypatch):
    from agent_scan import utils

    files, _ = windows_search
    monkeypatch.setenv("PATH", r'C:\trusted;"C:\later"')
    files.update(ntpath.normcase(path) for path in (r"C:\trusted\snyk.EXE", r"C:\later\snyk.EXE"))
    assert utils.resolve_windows_binary("snyk.exe") == r"C:\trusted\snyk.exe"


@pytest.mark.parametrize("name,expected", [("my.tool", "my.tool.ExE"), ("my.tool.eXe", "my.tool.eXe")])
def test_windows_lookup_expands_only_unrecognized_suffixes(monkeypatch, name, expected):
    from agent_scan import utils

    monkeypatch.setenv("PATHEXT", ".ExE;.CMD")
    command = ntpath.join(r"C:\tools", name)
    expected = ntpath.join(r"C:\tools", expected)
    monkeypatch.setattr(utils.os.path, "isfile", lambda path: path == expected)
    monkeypatch.setattr(utils.os.path, "realpath", lambda path: path)
    assert utils.resolve_windows_binary(command) == expected


@pytest.mark.parametrize("command", [r"\foo\bar.exe", r"C:foo.exe", r"C:\tools\foo", r"C:\tools\my.tool"])
def test_ambiguous_paths_with_pathext_are_rejected(windows, monkeypatch, caplog, command):
    from agent_scan.utils import is_windows_absolute

    monkeypatch.setattr(signed_binary, "is_windows_absolute", is_windows_absolute)
    with caplog.at_level("DEBUG"):
        assert check_server_signature(StdioServer(command=command, env={"pathext": ".EXE"})).binary_identifier is None
    assert "env_overrides_search_path" in caplog.text
    windows[1].assert_not_called()


@pytest.mark.parametrize(
    "source",
    [
        r"\\wsl.localhost\Ubuntu\home\a\.mcp.json",
        r"\\wsl$\Ubuntu\home\a\.mcp.json",
        r"\\?\UNC\wsl.localhost\Ubuntu\home\a\.mcp.json",
        r"\\?\UNC\wsl$\Ubuntu\home\a\.mcp.json",
        "//WSL.LOCALHOST/Ubuntu/home/a/.mcp.json",
        "global mcpServers in //wsl.localhost/Ubuntu/home/a/.claude.json",
        "mcp.servers in //wsl$/Ubuntu/home/a/settings.json",
    ],
)
def test_wsl_source_skips_windows_identity(windows, source, caplog):
    with caplog.at_level("DEBUG"):
        assert check_server_signature(StdioServer(command=str(windows[0])), source=source).binary_identifier is None
    assert "wsl_config" in caplog.text
    windows[1].assert_not_called()


@pytest.mark.parametrize(
    "name",
    [
        "ELECTRON_RUN_AS_NODE",
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "RUBYOPT",
        "PERL5OPT",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "DOTNET_STARTUP_HOOKS",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
    ],
)
def test_runtime_environment_is_checked_before_verification(windows, caplog, name):
    with caplog.at_level("DEBUG"):
        assert identify(windows, env={name.lower(): "value"}, expect_verification=False).binary_identifier is None
    assert "env_runtime_override" in caplog.text


@pytest.mark.parametrize(
    "name",
    [
        "pythonw3.exe",
        "pythonw3.13.exe",
        "py3.exe",
        "py3.12.exe",
        "python3.13t.exe",
        "bunx.cmd",
        "pnpm.cmd",
        "yarn.cmd",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "msiexec.exe",
        "forfiles.exe",
        "pcalua.exe",
        "node.com",
        "node.scr",
    ],
)
def test_additional_windows_code_launchers(windows, name):
    assert signed_binary._is_code_launcher(name.upper())
    windows[1].return_value = verified(original_filenames=[name])
    assert identify(windows).binary_identifier is None


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", ["verifier_busy", "verifier_timeout"])
async def test_transient_failure_is_retried_in_the_same_discovery(windows, tmp_path, monkeypatch, reason):
    windows[1].side_effect = [reject_with(reason), verified()]
    entries = [{"command": str(windows[0])}] * 3
    servers = await _discover_test_configs(tmp_path, monkeypatch, entries)
    assert servers[0].binary_identifier is None
    assert servers[1].binary_identifier is not None
    assert servers[2].binary_identifier == servers[1].binary_identifier
    assert windows[1].call_count == 2


@pytest.mark.asyncio
async def test_async_discovery_remains_responsive_and_deduplicates(windows, tmp_path, monkeypatch):
    import asyncio

    entered, release = threading.Event(), threading.Event()

    def verify(path):
        entered.set()
        assert release.wait(2), "event loop must be able to release verification"
        return verified()

    windows[1].side_effect = verify
    task = asyncio.create_task(_discover_test_configs(tmp_path, monkeypatch, [{"command": str(windows[0])}] * 2))
    try:
        for _ in range(100):
            if entered.is_set():
                break
            await asyncio.sleep(0.01)
        assert entered.is_set()
        release.set()
        servers = await task
        assert all(server.binary_identifier for server in servers)
        assert windows[1].call_count == 1
    finally:
        release.set()
        await task


@pytest.mark.parametrize("path", ["base", "remote"])
def test_discoverers_preserve_wsl_source_for_signature_checks(windows, tmp_path, path):
    from agent_scan.agents import ClaudeCodeDiscoverer
    from agent_scan.remote_discovery.builder import mcp_value

    source = r"\\wsl.localhost\Ubuntu\home\user\.mcp.json"
    raw = {"server": {"command": str(windows[0]), "binary_identifier": "forged"}}
    if path == "base":
        result = ClaudeCodeDiscoverer(tmp_path)._validate_servers(raw, source)
    else:
        result = mcp_value({"key": source, "candidates": [{"maps": [raw]}]})
    assert result[0][1].binary_identifier is None
    windows[1].assert_not_called()


@pytest.mark.asyncio
async def test_concurrent_same_path_verifications_share_one_deterministic_verdict(windows):
    import asyncio

    windows[1].side_effect = lambda path: time.sleep(0.05) or verified()
    async with signed_binary.signature_verification_run():
        servers = await asyncio.gather(
            *[
                signed_binary.run_signature_checks(check_server_signature, StdioServer(command=str(windows[0])))
                for _ in range(3)
            ]
        )
    assert all(server.binary_identifier for server in servers)
    assert windows[1].call_count == 1


@pytest.mark.asyncio
async def test_merge_local_only_runs_signature_checks_off_event_loop(windows, tmp_path, monkeypatch):
    import asyncio

    from agent_scan import pipelines
    from agent_scan.agents import DiscoveryScope
    from agent_scan.models import ClientToInspect

    entered, release = threading.Event(), threading.Event()

    def verify(path):
        entered.set()
        assert release.wait(2), "event loop must be able to release local-only verification"
        return verified()

    class LocalOnlyDiscoverer:
        def discover_local_only(self, scope: DiscoveryScope) -> ClientToInspect:
            servers = [
                ("one", check_server_signature(StdioServer(command=str(windows[0])))),
                ("two", check_server_signature(StdioServer(command=str(windows[0])))),
            ]
            return ClientToInspect(
                name="opencode",
                client_path=str(tmp_path),
                mcp_configs={str(tmp_path / "opencode.json"): servers},
                skills_dirs={},
            )

    windows[1].side_effect = verify
    monkeypatch.setattr(pipelines, "find_discoverers", lambda _home: [LocalOnlyDiscoverer()])
    clients: list[ClientToInspect] = []

    async def merge():
        async with signed_binary.signature_verification_run():
            await pipelines._merge_local_only(clients, [(tmp_path, "alice")], DiscoveryScope.ALL)

    task = asyncio.create_task(merge())
    try:
        for _ in range(100):
            if entered.is_set():
                break
            await asyncio.sleep(0.01)
        assert entered.is_set()
        release.set()
        await task
        merged = clients[0].mcp_configs[str(tmp_path / "opencode.json")]
        assert isinstance(merged, list)
        assert all(server.binary_identifier for _, server in merged)
        assert windows[1].call_count == 1
    finally:
        release.set()
        await task


def test_shared_program_name_is_disambiguated_by_original_filename(windows):
    ms_cert = certificate(publisher="Microsoft Corporation", country="US")
    ms_data = signed_data(ms_cert, "Microsoft")
    ms_publisher = hashlib.sha256(b"v1\x00microsoft corporation\x00us").hexdigest()

    identities = {}
    for ofn in ("azmcp.dll", "fabmcp.dll", "powerbi-modeling-mcp.dll"):
        windows[1].return_value = verified(ms_cert, ms_data, original_filenames=(ofn,))
        identities[ofn] = identify(windows).binary_identifier

    assert identities == {
        "azmcp.dll": f"windows:{ms_publisher}:microsoft:azmcp.dll",
        "fabmcp.dll": f"windows:{ms_publisher}:microsoft:fabmcp.dll",
        "powerbi-modeling-mcp.dll": f"windows:{ms_publisher}:microsoft:powerbi-modeling-mcp.dll",
    }
    assert len(set(identities.values())) == 3


def test_missing_original_filename_preserves_three_segment_snyk_identity(windows):
    snyk_cert = certificate(publisher="Snyk Limited", country="GB")
    snyk_data = signed_data(snyk_cert, "Snyk CLI")
    windows[1].return_value = verified(snyk_cert, snyk_data, original_filenames=())
    assert (
        identify(windows).binary_identifier
        == "windows:5c80d53b7da13229b0271eeb67eddd4a1f9c893ebc987228a1096c098b9432f6:snyk%20cli"
    )


def test_original_filename_normalization_encoding_and_whitespace_translations(windows):
    publisher = hashlib.sha256(b"v1\x00example publisher\x00gb").hexdigest()

    windows[1].return_value = verified(original_filenames=("AzMCP.dll", "  azmcp.dll  ", "   "))
    assert identify(windows).binary_identifier == f"windows:{publisher}:example%20mcp:azmcp.dll"

    windows[1].return_value = verified(original_filenames=("   ", ""))
    assert identify(windows).binary_identifier == f"windows:{publisher}:example%20mcp"

    windows[1].return_value = verified(original_filenames=("My:Tool%20 1.exe",))
    assert identify(windows).binary_identifier == f"windows:{publisher}:example%20mcp:my%3Atool%2520%201.exe"


def test_disagreeing_original_filenames_fail_closed(windows, caplog):
    windows[1].return_value = verified(original_filenames=("azmcp.dll", "fabmcp.dll"))
    with caplog.at_level("DEBUG"):
        assert identify(windows).binary_identifier is None
    assert "ambiguous_original_filename" in caplog.text


@pytest.mark.parametrize(
    "filenames,reason",
    [
        (("azmcp.dll\x00evil",), "unsafe_original_filename"),
        (("azmcp\u202e.dll",), "unsafe_original_filename"),
        (("azmcp\t.dll",), "unsafe_original_filename"),
        (("azmcp.dll", "bad\u202e.dll"), "unsafe_original_filename"),
        ((" " * 250 + "azmcp.dll",), "invalid_original_filename"),
        (("a" * 257,), "invalid_original_filename"),
        (("azmcp.dll", "a" * 257), "invalid_original_filename"),
    ],
)
def test_unsafe_or_overlong_original_filename_fails_closed(windows, caplog, filenames, reason):
    windows[1].return_value = verified(original_filenames=filenames)
    with caplog.at_level("DEBUG"):
        assert identify(windows).binary_identifier is None
    assert reason in caplog.text


@pytest.mark.parametrize("filenames", [("  node.exe  ",), ("a" * 257, "  node.exe  ")])
def test_whitespace_padded_launcher_original_filename_is_rejected_before_identity_checks(windows, caplog, filenames):
    windows[1].return_value = verified(original_filenames=filenames)
    with caplog.at_level("DEBUG"):
        assert identify(windows).binary_identifier is None
    assert "rejected: code_launcher" in caplog.text


def test_version_resource_nul_padding_and_embedded_nul_handling(fake_windows, caplog):
    binary, install, _ = fake_windows
    publisher = hashlib.sha256(b"v1\x00example publisher\x00gb").hexdigest()

    fake = install()
    fake.set_original_filenames([(0x0409, 0x04B0)], {"040904b0": "azmcp.dll\x00"})
    assert _native_identity(binary, caplog) == f"windows:{publisher}:example%20mcp:azmcp.dll"

    caplog.clear()
    fake = install()
    fake.set_original_filenames([(0x0409, 0x04B0)], {"040904b0": "azmcp.dll\x00evil"})
    assert _native_identity(binary, caplog) is None
    assert "unsafe_original_filename" in caplog.text


def test_invalid_utf16_original_filename_fails_closed(fake_windows, caplog):
    binary, install, _ = fake_windows
    fake = install()
    fake.set_original_filenames([(0x0409, 0x04B0)], {})
    bad_utf16 = b"\x00\xd8\x00\x00"  # Unpaired UTF-16 surrogate + NUL
    fake.version_raw[r"\StringFileInfo\040904b0\OriginalFilename"] = (bad_utf16, len(bad_utf16) // 2)
    assert _native_identity(binary, caplog) is None
    assert "version_info_unreadable" in caplog.text

"""Identify a PE executable by its verified publisher and signed program name."""

import base64
import ctypes
import hashlib
import json
import logging
import os
import subprocess
import unicodedata
from collections.abc import Callable
from ctypes import wintypes
from pathlib import Path
from typing import ClassVar
from urllib.parse import quote

from asn1crypto import cms, core, x509

_MAX_SIGNATURE_BYTES = 256 * 1024
_VERIFY_TIMEOUT_SECONDS = 15
_MAX_PROGRAM_NAME_LENGTH = 256
_WINDOWS_DIRECTORY_BUFFER_SIZE = 32768
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
_OPUS_INFO_OID = "1.3.6.1.4.1.311.2.1.12"
_NESTED_SIGNATURE_OID = "1.3.6.1.4.1.311.2.4.1"
_PATH_VARIABLE = "AGENT_SCAN_VERIFY_BINARY"
logger = logging.getLogger(__name__)

# The executable is opened read-only without write/delete sharing. Keep that handle
# open while Windows verifies it and we read its embedded signature. The path is
# data passed through the environment, never interpolated into PowerShell source.
_VERIFY_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSModuleAutoLoadingPreference = 'None'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$stream = $null
try {
    $path = $env:AGENT_SCAN_VERIFY_BINARY
    $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $reader = [IO.BinaryReader]::new($stream)
    if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5a4d) { exit 1 }
    $stream.Position = 60
    $pe = $reader.ReadUInt32()
    if ($pe -gt $stream.Length - 24) { exit 1 }
    $stream.Position = $pe
    if ($reader.ReadUInt32() -ne 0x4550) { exit 1 }
    $stream.Position = $pe + 20
    $optionalSize = $reader.ReadUInt16()
    $stream.Position = $pe + 24
    $magic = $reader.ReadUInt16()
    if ($magic -eq 0x20b) { $directoryOffset = 112 }
    elseif ($magic -eq 0x10b) { $directoryOffset = 96 }
    else { exit 1 }
    if ($optionalSize -lt $directoryOffset + 40) { exit 1 }
    if ($pe + 24 + $optionalSize -gt $stream.Length) { exit 1 }
    $stream.Position = $pe + 24 + $directoryOffset - 4
    if ($reader.ReadUInt32() -lt 5) { exit 1 }
    $stream.Position = $pe + 24 + $directoryOffset + 32
    $offset = $reader.ReadUInt32()
    $size = $reader.ReadUInt32()
    if ($size -eq 0 -and $offset -eq 0) { exit 10 }
    if ($size -lt 8 -or $size -gt 262144 -or $offset -lt $pe + 24 + $optionalSize) { exit 1 }
    if ([long]$offset + $size -gt $stream.Length) { exit 1 }
    $stream.Position = $offset
    $length = $reader.ReadUInt32()
    # Only one embedded WIN_CERTIFICATE: don't attribute metadata from a different signature.
    if ($length -lt 8 -or $length -gt $size -or (($length + 7) -band (-bnot 7)) -ne $size) { exit 1 }
    if ($reader.ReadUInt16() -ne 0x200 -or $reader.ReadUInt16() -ne 2) { exit 1 }
    $signature = $reader.ReadBytes($length - 8)
    Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1"
    Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1"
    $verified = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $path
    if ($verified.Status -ne 'Valid') { exit 11 }
    if ($verified.SignatureType -ne 'Authenticode') { exit 12 }
    if (-not $verified.SignerCertificate) { exit 1 }
    [Console]::Out.Write((@{
        certificate = [Convert]::ToBase64String($verified.SignerCertificate.RawData)
        signature = [Convert]::ToBase64String($signature)
        original_filename = [Diagnostics.FileVersionInfo]::GetVersionInfo($path).OriginalFilename
    } | Microsoft.PowerShell.Utility\ConvertTo-Json -Compress))
} catch { exit 20 }
finally { if ($null -ne $stream) { $stream.Dispose() } }
"""


class _SpcString(core.Choice):
    _alternatives: ClassVar = [
        ("unicode", core.BMPString, {"implicit": 0}),
        ("ascii", core.IA5String, {"implicit": 1}),
    ]


class _SpcSpOpusInfo(core.Sequence):
    _fields: ClassVar = [
        ("program_name", _SpcString, {"explicit": 0, "optional": True}),
        ("more_info", core.Any, {"explicit": 1, "optional": True}),
    ]


def _identifier_from_verified_signature(certificate_der: bytes, signature_der: bytes) -> str | None:
    """Parse only the signer Windows verified; this function does not establish trust."""
    certificate = x509.Certificate.load(certificate_der, strict=True)
    content = cms.ContentInfo.load(signature_der)
    # WIN_CERTIFICATE may include up to seven zero alignment bytes in dwLength.
    padding = signature_der[len(content.dump()) :]
    if len(padding) > 7 or any(padding):
        return None
    if content["content_type"].native != "signed_data":
        return None
    signed_data = content["content"]
    signers = signed_data["signer_infos"]
    if len(signers) != 1:
        return None
    signer = signers[0]
    sid = signer["sid"]
    if sid.name != "issuer_and_serial_number":
        return None
    if sid.chosen["serial_number"].native != certificate.serial_number:
        return None
    if sid.chosen["issuer"].dump() != certificate.issuer.dump():
        return None
    # Windows may select a nested signature. Until we can bind that exact signer,
    # leave these files unidentified instead of trusting the outer description.
    if any(attr["type"].dotted == _NESTED_SIGNATURE_OID for attr in signer["unsigned_attrs"]):
        return None
    descriptions = [attr for attr in signer["signed_attrs"] if attr["type"].dotted == _OPUS_INFO_OID]
    if len(descriptions) != 1 or len(descriptions[0]["values"]) != 1:
        return None
    opus = _SpcSpOpusInfo.load(descriptions[0]["values"][0].dump(), strict=True)
    name = opus["program_name"].native
    if not isinstance(name, str) or len(name) > _MAX_PROGRAM_NAME_LENGTH:
        return None
    name = name.strip()
    if not name or any(unicodedata.category(char) in {"Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp"} for char in name):
        _reject("unsafe_program_name")
        return None
    # A certificate thumbprint changes on renewal. The publisher's subject and
    # signed product description are stable across versions and file renames.
    publisher = hashlib.sha256(certificate.subject.dump()).hexdigest()
    return f"windows:{publisher}:{quote(name.casefold(), safe='')}"


def _reject(reason: str) -> None:
    logger.debug("Windows binary identification rejected: %s", reason)


def _system_directories() -> tuple[Path, Path] | None:
    """Ask Windows for trusted paths; never derive verifier paths from the environment."""
    try:
        win_dll = getattr(ctypes, "WinDLL", None)
        if win_dll is None:
            return None
        kernel32 = win_dll("kernel32.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        paths = []
        for name in ("GetSystemDirectoryW", "GetSystemWindowsDirectoryW"):
            get_directory = getattr(kernel32, name)
            get_directory.argtypes = [wintypes.LPWSTR, wintypes.UINT]
            get_directory.restype = wintypes.UINT
            buffer = ctypes.create_unicode_buffer(_WINDOWS_DIRECTORY_BUFFER_SIZE)
            length = get_directory(buffer, len(buffer))
            if not 0 < length < len(buffer):
                return None
            path = Path(buffer.value)
            if not path.is_absolute():
                return None
            paths.append(path)
        return paths[0], paths[1]
    except (AttributeError, OSError):
        return None


def identify_windows_binary(binary_path: str, *, is_code_launcher: Callable[[str], bool]) -> str | None:
    """Return a catalog key only after Windows accepts the embedded signature."""
    directories = _system_directories()
    if directories is None:
        _reject("system_directory_unavailable")
        return None
    system_directory, windows_directory = directories
    # Reject scripts, shims, directories and missing files before starting PowerShell.
    # This is only an optimization; PowerShell checks the opened file again.
    try:
        target = Path(binary_path)
        if not target.is_file():
            _reject("not_a_file")
            return None
        with target.open("rb") as stream:
            if stream.read(2) != b"MZ":
                _reject("not_pe")
                return None
    except OSError:
        _reject("file_unreadable")
        return None
    powershell_home = system_directory / "WindowsPowerShell" / "v1.0"
    # No PATH fallback: an untrusted powershell.exe must not supply the verdict.
    powershell = powershell_home / "powershell.exe"
    if not powershell.is_file():
        _reject("verifier_missing")
        return None
    env = {key: value for key, value in os.environ.items() if key.lower() in {"temp", "tmp"}}
    env["SYSTEMROOT"] = str(windows_directory)
    env["WINDIR"] = str(windows_directory)
    env["PSModulePath"] = str(powershell_home / "Modules")
    env[_PATH_VARIABLE] = binary_path
    try:
        result = subprocess.run(
            [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _VERIFY_SCRIPT],
            env=env,
            stdin=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            capture_output=True,
            timeout=_VERIFY_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        _reject("verifier_timeout")
        return None
    except OSError:
        _reject("verifier_unavailable")
        return None
    if result.returncode != 0:
        _reject(
            {
                1: "invalid_pe_or_signature",
                10: "no_embedded_signature",
                11: "signature_not_valid",
                12: "catalog_signature",
                20: "verifier_error",
            }.get(result.returncode, "verifier_failed")
        )
        return None
    if len(result.stdout) > 2 * _MAX_SIGNATURE_BYTES:
        _reject("output_too_large")
        return None
    data = json.loads(result.stdout)
    original_filename = data.get("original_filename")
    if original_filename is not None and not isinstance(original_filename, str):
        _reject("invalid_original_filename")
        return None
    if original_filename and is_code_launcher(original_filename):
        _reject("code_launcher")
        return None
    certificate = base64.b64decode(data["certificate"], validate=True)
    signature = base64.b64decode(data["signature"], validate=True)
    if len(certificate) > _MAX_SIGNATURE_BYTES or len(signature) > _MAX_SIGNATURE_BYTES:
        _reject("signature_too_large")
        return None
    identifier = _identifier_from_verified_signature(certificate, signature)
    if identifier is None:
        _reject("ambiguous_signature_metadata")
        return None
    return identifier

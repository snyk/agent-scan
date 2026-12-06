"""Identify a PE executable by its verified publisher and signed program name.

Windows verifies the embedded Authenticode signature with ``WinVerifyTrust``, the API
behind ``Get-AuthenticodeSignature`` and ``signtool verify``. The publisher certificate
and signed attributes are then read from the signer that Windows verified. Windows
locates the certificate table; this module only decodes the signer certificate, the
signed program description and the outer length of the one signature entry.
"""

import ctypes
import functools
import hashlib
import logging
import re
import threading
import unicodedata
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar
from urllib.parse import quote

from asn1crypto import core, parser, x509

from agent_scan.windows_trust import (
    _BLOB,
    _CERT_CONTEXT,
    _CRYPT_ALGORITHM_IDENTIFIER,
    _CRYPT_ATTRIBUTES,
    TrustRejected,
    bind_trust_api,
    copy_chain_der,
    require_not_revoked,
    require_public_root,
)

_MAX_SIGNATURE_BYTES = 256 * 1024
_MAX_VERSION_INFO_BYTES = 1024 * 1024
_MAX_ATTRIBUTES = 64
_MAX_ATTRIBUTE_VALUES = 16
_MAX_TRANSLATIONS = 32
_VERIFY_TIMEOUT_SECONDS = 15
# Workers that outlive their timeout keep running inside Windows; cap how many can pile up.
_MAX_PENDING_VERIFICATIONS = 4
_MAX_PROGRAM_NAME_LENGTH = 256
_OPUS_INFO_OID = "1.3.6.1.4.1.311.2.1.12"
_NESTED_SIGNATURE_OID = "1.3.6.1.4.1.311.2.4.1"
logger = logging.getLogger(__name__)

# Load system DLLs only from System32, never from the application or current directory.
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
_GENERIC_READ = 0x80000000
# Read sharing only: nobody can write, rename or delete the file while we hold it.
_FILE_SHARE_READ = 0x00000001
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_NORMAL = 0x00000080
_FILE_BEGIN = 0
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

# WINTRUST_DATA values from wintrust.h. Both passes prohibit network retrieval.
_WTD_UI_NONE = 2
_WTD_REVOKE_NONE = 0
_WTD_REVOKE_WHOLECHAIN = 1
_WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000
_WTD_REVOCATION_CHECK_NONE = 0x10
_WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x80
_REVOKED_STATUSES = frozenset({0x800B010C, 0x80092010})
_OFFLINE_REVOCATION_STATUSES = frozenset({0x800B010E, 0x80092012, 0x80092013})
_WTD_CHOICE_FILE = 1
_WTD_STATEACTION_VERIFY = 1
_WTD_STATEACTION_CLOSE = 2
_TRUST_E_NOSIGNATURE = 0x800B0100
_TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003

# WIN_CERTIFICATE: one PKCS#7 entry, and at most alignment padding after the signature.
_CERT_SECTION_TYPE_ANY = 0x00FF
_WIN_CERT_REVISION_2_0 = 0x0200
_WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002
_MAX_CERTIFICATE_PADDING = 7

# Version strings can come from a separate .mui file, which the signature does not cover.
# Files with MUI resource configuration (the named resource type "MUI") are not identified.
_FILE_VER_GET_NEUTRAL = 0x002
_LOAD_LIBRARY_AS_DATAFILE = 0x00000002
_MUI_RESOURCE_TYPE = "MUI"
_NO_VERSION_RESOURCE_ERRORS = frozenset({1812, 1813, 1814, 1815})  # ERROR_RESOURCE_*_NOT_FOUND
# FileVersionInfo's fallbacks when the translation table is missing or incomplete.
_FALLBACK_TRANSLATIONS = ((0x0409, 0x04B0), (0x0409, 0x04E4), (0x0409, 0x0000))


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


class _GUID(ctypes.Structure):
    _fields_: ClassVar = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


# WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}: the Authenticode policy.
_GENERIC_VERIFY_V2 = (0x00AAC56B, 0xCD44, 0x11D0, (0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))


class _WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_: ClassVar = [
        ("cbStruct", wintypes.DWORD),
        ("pcwszFilePath", wintypes.LPCWSTR),
        ("hFile", wintypes.HANDLE),
        ("pgKnownSubject", ctypes.POINTER(_GUID)),
    ]


class _WINTRUST_DATA(ctypes.Structure):
    _fields_: ClassVar = [
        ("cbStruct", wintypes.DWORD),
        ("pPolicyCallbackData", ctypes.c_void_p),
        ("pSIPClientData", ctypes.c_void_p),
        ("dwUIChoice", wintypes.DWORD),
        ("fdwRevocationChecks", wintypes.DWORD),
        ("dwUnionChoice", wintypes.DWORD),
        ("pFile", ctypes.POINTER(_WINTRUST_FILE_INFO)),
        ("dwStateAction", wintypes.DWORD),
        ("hWVTStateData", wintypes.HANDLE),
        ("pwszURLReference", wintypes.LPWSTR),
        ("dwProvFlags", wintypes.DWORD),
        ("dwUIContext", wintypes.DWORD),
    ]


class _CMSG_SIGNER_INFO(ctypes.Structure):
    _fields_: ClassVar = [
        ("dwVersion", wintypes.DWORD),
        ("Issuer", _BLOB),
        ("SerialNumber", _BLOB),
        ("HashAlgorithm", _CRYPT_ALGORITHM_IDENTIFIER),
        ("HashEncryptionAlgorithm", _CRYPT_ALGORITHM_IDENTIFIER),
        ("EncryptedHash", _BLOB),
        ("AuthAttrs", _CRYPT_ATTRIBUTES),
        ("UnauthAttrs", _CRYPT_ATTRIBUTES),
    ]


class _WIN_CERTIFICATE(ctypes.Structure):
    # Decoded from bytes Windows returns, so use the on-disk widths on every platform.
    _fields_: ClassVar = [
        ("dwLength", ctypes.c_uint32),
        ("wRevision", ctypes.c_uint16),
        ("wCertificateType", ctypes.c_uint16),
    ]


class _CRYPT_PROVIDER_DATA(ctypes.Structure):
    # Leading fields only, up to the signer array: read through Windows' pointer, never allocated here.
    _fields_: ClassVar = [
        ("cbStruct", wintypes.DWORD),
        ("pWintrustData", ctypes.c_void_p),
        ("fOpenedFile", wintypes.BOOL),
        ("hWndParent", wintypes.HWND),
        ("pgActionID", ctypes.c_void_p),
        ("hProv", ctypes.c_size_t),
        ("dwError", wintypes.DWORD),
        ("dwRegSecuritySettings", wintypes.DWORD),
        ("dwRegPolicySettings", wintypes.DWORD),
        ("psPfns", ctypes.c_void_p),
        ("cdwTrustStepErrors", wintypes.DWORD),
        ("padwTrustStepErrors", ctypes.c_void_p),
        ("chStores", wintypes.DWORD),
        ("pahStores", ctypes.c_void_p),
        ("dwEncoding", wintypes.DWORD),
        ("hMsg", ctypes.c_void_p),
        ("csSigners", wintypes.DWORD),
        ("pasSigners", ctypes.c_void_p),
    ]


class _CRYPT_PROVIDER_CERT(ctypes.Structure):
    # Leading fields only: instances are read through pointers Windows returns, never allocated here.
    _fields_: ClassVar = [("cbStruct", wintypes.DWORD), ("pCert", ctypes.POINTER(_CERT_CONTEXT))]


class _CRYPT_PROVIDER_SGNR(ctypes.Structure):
    _fields_: ClassVar = [
        ("cbStruct", wintypes.DWORD),
        ("sftVerifyAsOf", wintypes.FILETIME),
        ("csCertChain", wintypes.DWORD),
        ("pasCertChain", ctypes.POINTER(_CRYPT_PROVIDER_CERT)),
        ("dwSignerType", wintypes.DWORD),
        ("psSigner", ctypes.POINTER(_CMSG_SIGNER_INFO)),
        ("dwError", wintypes.DWORD),
        ("csCounterSigners", wintypes.DWORD),
        ("pasCounterSigners", ctypes.c_void_p),
        ("pChainContext", ctypes.c_void_p),
    ]


class _Rejected(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class TransientVerificationError(_Rejected):
    """A busy or timed-out worker is not a cacheable verdict about the binary."""


@dataclass(frozen=True)
class _VerifiedSigner:
    """What Windows verified: the signer certificate and that signer's attributes."""

    certificate: bytes
    signed_attributes: tuple[tuple[str, tuple[bytes, ...]], ...]
    unsigned_attribute_oids: tuple[str, ...]
    original_filenames: tuple[str, ...] = ()


@functools.cache
def _native() -> SimpleNamespace:
    win_dll = getattr(ctypes, "WinDLL", None)
    get_last_error = getattr(ctypes, "get_last_error", None)
    win_function_type = getattr(ctypes, "WINFUNCTYPE", None)
    if win_dll is None or get_last_error is None or win_function_type is None:
        raise OSError("Windows APIs are unavailable")
    # Resource names and types may be integer IDs, so they stay untyped pointers.
    enum_resource_name_proc = win_function_type(
        wintypes.BOOL, wintypes.HMODULE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ssize_t
    )

    def load(name: str):
        return win_dll(name, use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)

    def bind(library, name, restype, *argtypes):
        function = getattr(library, name)
        function.restype = restype
        function.argtypes = argtypes
        return function

    kernel32, wintrust, version = load("kernel32.dll"), load("wintrust.dll"), load("version.dll")
    imagehlp = load("imagehlp.dll")
    dword_p = ctypes.POINTER(wintypes.DWORD)
    sgnr_p = ctypes.POINTER(_CRYPT_PROVIDER_SGNR)
    provider_p = ctypes.POINTER(_CRYPT_PROVIDER_DATA)
    return SimpleNamespace(
        **bind_trust_api(bind, load("crypt32.dll")),
        get_last_error=get_last_error,
        CreateFileW=bind(
            kernel32,
            "CreateFileW",
            wintypes.HANDLE,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ),
        ReadFile=bind(
            kernel32,
            "ReadFile",
            wintypes.BOOL,
            wintypes.HANDLE,
            wintypes.LPVOID,
            wintypes.DWORD,
            dword_p,
            wintypes.LPVOID,
        ),
        SetFilePointerEx=bind(
            kernel32,
            "SetFilePointerEx",
            wintypes.BOOL,
            wintypes.HANDLE,
            ctypes.c_longlong,
            ctypes.POINTER(ctypes.c_longlong),
            wintypes.DWORD,
        ),
        CloseHandle=bind(kernel32, "CloseHandle", wintypes.BOOL, wintypes.HANDLE),
        LoadLibraryExW=bind(
            kernel32, "LoadLibraryExW", wintypes.HMODULE, wintypes.LPCWSTR, wintypes.HANDLE, wintypes.DWORD
        ),
        EnumResNameProc=enum_resource_name_proc,
        EnumResourceNamesW=bind(
            kernel32,
            "EnumResourceNamesW",
            wintypes.BOOL,
            wintypes.HMODULE,
            wintypes.LPCWSTR,
            enum_resource_name_proc,
            ctypes.c_ssize_t,
        ),
        FreeLibrary=bind(kernel32, "FreeLibrary", wintypes.BOOL, wintypes.HMODULE),
        ImageEnumerateCertificates=bind(
            imagehlp,
            "ImageEnumerateCertificates",
            wintypes.BOOL,
            wintypes.HANDLE,
            wintypes.WORD,
            dword_p,
            dword_p,
            wintypes.DWORD,
        ),
        ImageGetCertificateData=bind(
            imagehlp,
            "ImageGetCertificateData",
            wintypes.BOOL,
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPVOID,
            dword_p,
        ),
        WinVerifyTrust=bind(
            wintrust,
            "WinVerifyTrust",
            wintypes.LONG,
            wintypes.HWND,
            ctypes.POINTER(_GUID),
            ctypes.POINTER(_WINTRUST_DATA),
        ),
        WTHelperProvDataFromStateData=bind(wintrust, "WTHelperProvDataFromStateData", provider_p, wintypes.HANDLE),
        WTHelperGetProvSignerFromChain=bind(
            wintrust,
            "WTHelperGetProvSignerFromChain",
            sgnr_p,
            provider_p,
            wintypes.DWORD,
            wintypes.BOOL,
            wintypes.DWORD,
        ),
        WTHelperGetProvCertFromChain=bind(
            wintrust, "WTHelperGetProvCertFromChain", ctypes.POINTER(_CRYPT_PROVIDER_CERT), sgnr_p, wintypes.DWORD
        ),
        GetFileVersionInfoSizeExW=bind(
            version, "GetFileVersionInfoSizeExW", wintypes.DWORD, wintypes.DWORD, wintypes.LPCWSTR, dword_p
        ),
        GetFileVersionInfoExW=bind(
            version,
            "GetFileVersionInfoExW",
            wintypes.BOOL,
            wintypes.DWORD,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
        ),
        VerQueryValueW=bind(
            version,
            "VerQueryValueW",
            wintypes.BOOL,
            wintypes.LPCVOID,
            wintypes.LPCWSTR,
            ctypes.POINTER(wintypes.LPVOID),
            ctypes.POINTER(wintypes.UINT),
        ),
    )


class _Budget:
    """One allowance for everything copied out of a signer, not one per value."""

    def __init__(self, limit: int = _MAX_SIGNATURE_BYTES):
        self.remaining = limit

    def take(self, size: int) -> None:
        if size > self.remaining:
            raise _Rejected("signature_too_large")
        self.remaining -= size


def _copy(pointer, size: int, budget: _Budget) -> bytes:
    budget.take(size)
    if size and not pointer:
        raise _Rejected("signer_unavailable")
    return ctypes.string_at(pointer, size) if size else b""


def _attributes(
    attributes: _CRYPT_ATTRIBUTES, budget: _Budget, *, values: bool = True
) -> tuple[tuple[str, tuple[bytes, ...]], ...]:
    if attributes.cAttr > _MAX_ATTRIBUTES:
        raise _Rejected("signature_too_large")
    if attributes.cAttr and not attributes.rgAttr:
        raise _Rejected("signer_unavailable")
    result = []
    for index in range(attributes.cAttr):
        attribute = attributes.rgAttr[index]
        if not attribute.pszObjId or attribute.cValue > _MAX_ATTRIBUTE_VALUES:
            raise _Rejected("signer_unavailable")
        if attribute.cValue and not attribute.rgValue:
            raise _Rejected("signer_unavailable")
        copied = tuple(
            _copy(attribute.rgValue[position].pbData, attribute.rgValue[position].cbData, budget)
            for position in range(attribute.cValue if values else 0)
        )
        result.append((attribute.pszObjId.decode("ascii"), copied))
    return tuple(result)


def _state_signer(native: SimpleNamespace, state):
    """The one primary signer from this VERIFY state, before CLOSE."""
    if not state:
        raise _Rejected("signer_unavailable")
    provider = native.WTHelperProvDataFromStateData(state)
    if not provider or provider.contents.cbStruct < ctypes.sizeof(_CRYPT_PROVIDER_DATA):
        raise _Rejected("signer_unavailable")
    # Count the signers directly: a NULL from the helper cannot tell absence from failure.
    if provider.contents.csSigners != 1:
        raise _Rejected("multiple_signers" if provider.contents.csSigners else "signer_unavailable")
    signer = native.WTHelperGetProvSignerFromChain(provider, 0, False, 0)
    if not signer or signer.contents.cbStruct < ctypes.sizeof(_CRYPT_PROVIDER_SGNR):
        raise _Rejected("signer_unavailable")
    if not signer.contents.pChainContext:
        raise _Rejected("signer_unavailable")
    return signer


def _read_verified_signer(native: SimpleNamespace, signer) -> _VerifiedSigner:
    require_public_root(native, signer.contents.pChainContext, signer.contents.sftVerifyAsOf)
    certificate = native.WTHelperGetProvCertFromChain(signer, 0)
    if (
        not certificate
        or certificate.contents.cbStruct < ctypes.sizeof(_CRYPT_PROVIDER_CERT)
        or not certificate.contents.pCert
        or not signer.contents.psSigner
    ):
        raise _Rejected("signer_unavailable")
    context = certificate.contents.pCert.contents
    info = signer.contents.psSigner.contents
    budget = _Budget()
    return _VerifiedSigner(
        certificate=_copy(context.pbCertEncoded, context.cbCertEncoded, budget),
        signed_attributes=_attributes(info.AuthAttrs, budget),
        # Only the types: the timestamp and any nested signature stay inside Windows.
        unsigned_attribute_oids=tuple(oid for oid, _ in _attributes(info.UnauthAttrs, budget, values=False)),
    )


# ImageHlp functions are single-threaded; Microsoft requires callers to serialize them.
_IMAGEHLP_LOCK = threading.Lock()


def _require_single_unpadded_signature(native: SimpleNamespace, handle) -> None:
    """Windows ignores bytes after the signature unless EnableCertPaddingCheck is set (CVE-2013-3900)."""
    with _IMAGEHLP_LOCK:
        raw = _read_certificate_entry(native, handle)
    header_size = ctypes.sizeof(_WIN_CERTIFICATE)
    header = _WIN_CERTIFICATE.from_buffer_copy(raw[:header_size])
    if (
        header.wRevision != _WIN_CERT_REVISION_2_0
        or header.wCertificateType != _WIN_CERT_TYPE_PKCS_SIGNED_DATA
        or not header_size < header.dwLength <= len(raw)
    ):
        raise _Rejected("invalid_certificate_table")
    signature = raw[header_size : header.dwLength]
    try:
        _, _, _, prefix, contents, trailer = parser.parse(signature)
    except ValueError:
        raise _Rejected("invalid_certificate_table") from None
    padding = signature[len(prefix) + len(contents) + len(trailer) :]
    if len(padding) > _MAX_CERTIFICATE_PADDING or any(padding):
        raise _Rejected("certificate_padding")


def _read_certificate_entry(native: SimpleNamespace, handle) -> bytes:
    """The one WIN_CERTIFICATE entry, header included. Callers hold _IMAGEHLP_LOCK."""
    count = wintypes.DWORD()
    if not native.ImageEnumerateCertificates(handle, _CERT_SECTION_TYPE_ANY, ctypes.byref(count), None, 0):
        raise _Rejected("invalid_certificate_table")
    if count.value != 1:
        raise _Rejected("multiple_certificate_entries")
    required = wintypes.DWORD(0)
    native.ImageGetCertificateData(handle, 0, None, ctypes.byref(required))
    header_size = ctypes.sizeof(_WIN_CERTIFICATE)
    if required.value <= header_size:
        raise _Rejected("invalid_certificate_table")
    if required.value > header_size + _MAX_SIGNATURE_BYTES:
        raise _Rejected("signature_too_large")
    entry = ctypes.create_string_buffer(required.value)
    if not native.ImageGetCertificateData(handle, 0, entry, ctypes.byref(required)):
        raise _Rejected("invalid_certificate_table")
    return entry.raw[: required.value]


def _has_mui_configuration(native: SimpleNamespace, path: str) -> bool:
    """Whether the file has any resource of the named type "MUI", whatever its ID."""
    module = native.LoadLibraryExW(path, None, _LOAD_LIBRARY_AS_DATAFILE)
    if not module:
        raise _Rejected("version_info_unreadable")
    found = []

    def stop_at_first(module_handle, resource_type, name, parameter):
        found.append(name)
        return False

    callback = native.EnumResNameProc(stop_at_first)
    try:
        if native.EnumResourceNamesW(module, _MUI_RESOURCE_TYPE, callback, 0) or found:
            return True
        error = native.get_last_error()
        if error in _NO_VERSION_RESOURCE_ERRORS:
            return False
        # Any other failure could hide MUI configuration.
        raise _Rejected("version_info_unreadable")
    finally:
        native.FreeLibrary(module)


def _query_version(
    native: SimpleNamespace, block, sub_block: str, *, allow_empty: bool = False
) -> tuple[int, int] | None:
    pointer, length = wintypes.LPVOID(), wintypes.UINT()
    if not native.VerQueryValueW(block, sub_block, ctypes.byref(pointer), ctypes.byref(length)):
        return None
    if not length.value and allow_empty:
        return None
    if not length.value or not pointer.value:
        raise _Rejected("version_info_unreadable")
    return pointer.value, length.value


def _original_filenames(native: SimpleNamespace, path: str) -> tuple[str, ...]:
    """Every OriginalFilename in the file's version resource, in every listed language."""
    if _has_mui_configuration(native, path):
        # Its strings may come from an unsigned .mui file, so they cannot clear a launcher.
        raise _Rejected("localized_version_info")
    ignored = wintypes.DWORD()
    size = native.GetFileVersionInfoSizeExW(_FILE_VER_GET_NEUTRAL, path, ctypes.byref(ignored))
    if not size:
        if native.get_last_error() in _NO_VERSION_RESOURCE_ERRORS:
            return ()
        # An unreadable resource must not hide a renamed interpreter.
        raise _Rejected("version_info_unreadable")
    if size > _MAX_VERSION_INFO_BYTES:
        raise _Rejected("version_info_too_large")
    block = ctypes.create_string_buffer(size)
    if not native.GetFileVersionInfoExW(_FILE_VER_GET_NEUTRAL, path, 0, size, block):
        raise _Rejected("version_info_unreadable")
    block_addr = ctypes.addressof(block)
    block_end = block_addr + size
    translations = []
    if table := _query_version(native, block, "\\VarFileInfo\\Translation"):
        pointer, length = table
        if length % 4 or not block_addr <= pointer <= pointer + length <= block_end:
            raise _Rejected("version_info_unreadable")
        words = ctypes.cast(pointer, ctypes.POINTER(wintypes.WORD))
        count = length // 4
        if count > _MAX_TRANSLATIONS:
            # Truncating could skip the one language that names a launcher.
            raise _Rejected("version_info_too_large")
        translations = [(words[2 * index], words[2 * index + 1]) for index in range(count)]
    names = []
    for language, code_page in dict.fromkeys([*translations, *_FALLBACK_TRANSLATIONS]):
        value = _query_version(
            native, block, f"\\StringFileInfo\\{language:04x}{code_page:04x}\\OriginalFilename", allow_empty=True
        )
        if value is None:
            continue
        pointer, length = value
        if not block_addr <= pointer <= pointer + length * 2 <= block_end:
            raise _Rejected("version_info_unreadable")
        try:
            name = ctypes.string_at(pointer, length * 2).decode("utf-16-le").rstrip("\0")
        except UnicodeDecodeError:
            raise _Rejected("version_info_unreadable") from None
        if name:
            names.append(name)
    return tuple(dict.fromkeys(names))


def _require_pe(native: SimpleNamespace, handle) -> None:
    header, read = (ctypes.c_ubyte * 2)(), wintypes.DWORD()
    if not native.ReadFile(handle, header, 2, ctypes.byref(read), None) or read.value != 2 or bytes(header) != b"MZ":
        raise _Rejected("not_pe")
    if not native.SetFilePointerEx(handle, 0, None, _FILE_BEGIN):
        raise _Rejected("file_unreadable")


def _verify_with_windows(binary_path: str) -> _VerifiedSigner:
    """Verify the open, locked file with WinVerifyTrust and read the signer it verified."""
    native = _native()
    handle = native.CreateFileW(
        binary_path, _GENERIC_READ, _FILE_SHARE_READ, None, _OPEN_EXISTING, _FILE_ATTRIBUTE_NORMAL, None
    )
    if handle in (None, _INVALID_HANDLE_VALUE):
        raise _Rejected("file_unreadable")
    try:
        # Signed scripts and catalogs are not PE images; their signer says nothing about this program.
        _require_pe(native, handle)
        file_info = _WINTRUST_FILE_INFO(ctypes.sizeof(_WINTRUST_FILE_INFO), binary_path, handle, None)
        action = _GUID(*_GENERIC_VERIFY_V2[:3], (ctypes.c_ubyte * 8)(*_GENERIC_VERIFY_V2[3]))
        for revocation in (False, True):
            data = _WINTRUST_DATA(
                cbStruct=ctypes.sizeof(_WINTRUST_DATA),
                dwUIChoice=_WTD_UI_NONE,
                fdwRevocationChecks=_WTD_REVOKE_WHOLECHAIN if revocation else _WTD_REVOKE_NONE,
                dwUnionChoice=_WTD_CHOICE_FILE,
                pFile=ctypes.pointer(file_info),
                dwStateAction=_WTD_STATEACTION_VERIFY,
                dwProvFlags=_WTD_CACHE_ONLY_URL_RETRIEVAL
                | (_WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT if revocation else _WTD_REVOCATION_CHECK_NONE),
            )
            try:
                status = native.WinVerifyTrust(None, ctypes.byref(action), ctypes.byref(data)) & 0xFFFFFFFF
                logger.debug("Windows trust_pass=%s status=0x%08x", "revocation" if revocation else "chain", status)
                if not revocation:
                    if status == _TRUST_E_NOSIGNATURE:
                        raise _Rejected("no_embedded_signature")
                    if status == _TRUST_E_SUBJECT_FORM_UNKNOWN:
                        raise _Rejected("unsupported_file_type")
                    if status:
                        raise _Rejected(f"signature_not_valid (0x{status:08x})")
                    primary = _state_signer(native, data.hWVTStateData)
                    signer = _read_verified_signer(native, primary)
                    verified_chain = copy_chain_der(primary.contents.pChainContext)
                else:
                    if status in _REVOKED_STATUSES:
                        raise _Rejected("certificate_revoked")
                    if status != 0 and status not in _OFFLINE_REVOCATION_STATUSES:
                        raise _Rejected(f"revocation_check_failed (0x{status:08x})")
                    checked_signer = _state_signer(native, data.hWVTStateData)
                    if copy_chain_der(checked_signer.contents.pChainContext) != verified_chain:
                        raise _Rejected("signer_chain_changed")
                    require_not_revoked(checked_signer.contents.pChainContext)
            finally:
                data.dwStateAction = _WTD_STATEACTION_CLOSE
                native.WinVerifyTrust(None, ctypes.byref(action), ctypes.byref(data))
        _require_single_unpadded_signature(native, handle)
        # All state-dependent data was copied before CLOSE; the file stays locked.
        return replace(signer, original_filenames=_original_filenames(native, binary_path))
    except TrustRejected as rejection:
        raise _Rejected(str(rejection)) from None
    finally:
        native.CloseHandle(handle)


_PENDING_VERIFICATIONS = threading.BoundedSemaphore(_MAX_PENDING_VERIFICATIONS)


def _run_bounded(function: Callable[[str], _VerifiedSigner], binary_path: str) -> _VerifiedSigner:
    """Bound how long discovery waits; Windows calls themselves cannot be cancelled.

    Chain building and revocation can wait on the network. After a timeout the worker
    keeps running, and keeps the file locked, until Windows returns; then it releases
    its state, handle and slot. At most _MAX_PENDING_VERIFICATIONS workers can exist.
    """
    if not _PENDING_VERIFICATIONS.acquire(blocking=False):
        raise _Rejected("verifier_busy")
    outcome: dict[str, object] = {}

    def run() -> None:
        try:
            outcome["signer"] = function(binary_path)
        except BaseException as error:
            outcome["error"] = error
        finally:
            _PENDING_VERIFICATIONS.release()

    worker = threading.Thread(target=run, name="agent-scan-authenticode", daemon=True)
    try:
        worker.start()
    except BaseException:
        _PENDING_VERIFICATIONS.release()
        raise
    worker.join(_VERIFY_TIMEOUT_SECONDS)
    if worker.is_alive():
        raise _Rejected("verifier_timeout")
    if "error" in outcome:
        raise outcome["error"]  # type: ignore[misc]
    return outcome["signer"]  # type: ignore[return-value]


_UNSAFE_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp"})


def _has_unsafe_unicode(value: str) -> bool:
    return any(unicodedata.category(char) in _UNSAFE_UNICODE_CATEGORIES for char in value)


def _identifier_from_verified_signer(signer: _VerifiedSigner) -> str | None:
    """Build the identity from the signer Windows verified; this function does not establish trust."""
    certificate = x509.Certificate.load(signer.certificate, strict=True)
    # Keep dual-signed files unidentified until we decide which signature should name them.
    if _NESTED_SIGNATURE_OID in signer.unsigned_attribute_oids:
        return None
    descriptions = [values for oid, values in signer.signed_attributes if oid == _OPUS_INFO_OID]
    if len(descriptions) != 1 or len(descriptions[0]) != 1:
        return None
    opus = _SpcSpOpusInfo.load(descriptions[0][0], strict=True)
    name = opus["program_name"].native
    if not isinstance(name, str) or len(name) > _MAX_PROGRAM_NAME_LENGTH:
        return None
    name = name.strip()
    if not name or _has_unsafe_unicode(name):
        _reject("unsafe_program_name")
        return None
    # A certificate thumbprint changes on renewal. The publisher's subject and
    # signed product description are stable across versions and file renames.
    values: dict[str, list[str]] = {"2.5.4.10": [], "2.5.4.6": []}
    try:
        for rdn in certificate.subject.chosen:
            for attribute in rdn:
                oid = attribute["type"].dotted
                if oid not in values:
                    continue  # Other subject attributes do not affect the publisher.
                value = attribute["value"].native
                if not isinstance(value, str):
                    return None
                values[oid].append(value)
    except (ValueError, UnicodeError):
        return None
    if any(len(items) != 1 for items in values.values()):
        return None
    organization, country = (values[oid][0].strip() for oid in ("2.5.4.10", "2.5.4.6"))
    if not organization or _has_unsafe_unicode(organization):
        return None
    if re.fullmatch(r"[A-Za-z]{2}", country) is None:
        return None
    organization, country = (
        unicodedata.normalize("NFC", unicodedata.normalize("NFC", value).casefold())
        for value in (organization, country)
    )
    normalized_filenames: set[str] = set()
    for raw_filename in signer.original_filenames:
        if not isinstance(raw_filename, str) or len(raw_filename) > _MAX_PROGRAM_NAME_LENGTH:
            _reject("invalid_original_filename")
            return None
        if _has_unsafe_unicode(raw_filename):
            _reject("unsafe_original_filename")
            return None
        stripped = raw_filename.strip()
        if stripped:
            normalized_filenames.add(stripped.casefold())
    if len(normalized_filenames) > 1:
        _reject("ambiguous_original_filename")
        return None
    publisher = hashlib.sha256(f"v1\0{organization}\0{country}".encode()).hexdigest()
    base = f"windows:{publisher}:{quote(name.casefold(), safe='')}"
    if not normalized_filenames:
        return base
    return f"{base}:{quote(next(iter(normalized_filenames)), safe='')}"


def _reject(reason: str) -> None:
    logger.debug("Windows binary identification rejected: %s", reason)


def identify_windows_binary(binary_path: str, *, is_code_launcher: Callable[[str], bool]) -> str | None:
    """Return a catalog key only after Windows accepts the embedded signature."""
    # Reject scripts, shims, directories and missing files before calling Windows.
    # This is only an optimization; the verifier checks the locked file again.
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
    try:
        signer = _run_bounded(_verify_with_windows, binary_path)
    except _Rejected as rejection:
        _reject(rejection.reason)
        if rejection.reason in {"verifier_busy", "verifier_timeout"}:
            raise TransientVerificationError(rejection.reason) from None
        return None
    if any(is_code_launcher(name.strip()) for name in signer.original_filenames):
        _reject("code_launcher")
        return None
    identifier = _identifier_from_verified_signer(signer)
    if identifier is None:
        _reject("ambiguous_signature_metadata")
    return identifier

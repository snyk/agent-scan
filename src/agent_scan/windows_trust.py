"""Public-root provenance for the exact chain returned by WinVerifyTrust.

The registry CTL is only an input: authenticate its signature and Microsoft root
before trusting its entries. No binary chain is rebuilt here. Only the separate
CTL signer's chain is built, with network retrieval disabled.
"""

import ctypes
import sys
from ctypes import wintypes
from datetime import datetime, timezone
from typing import ClassVar

from asn1crypto import core, x509

_ENCODING = 0x00010001  # X509_ASN_ENCODING | PKCS_7_ASN_ENCODING
_ROOT_LIST_SIGNER = b"1.3.6.1.4.1.311.10.3.9"
_CODE_SIGNING = "1.3.6.1.5.5.7.3.3"
_ANY_USAGE = "2.5.29.37.0"
_PROPERTY_PREFIX = "1.3.6.1.4.1.311.10.11."
_MAX_CTL_BYTES = 4 * 1024 * 1024
_MAX_CHAIN_ELEMENTS = 64
_CERT_TRUST_IS_NOT_TIME_VALID = 0x1


class TrustRejected(Exception):
    pass


class _BLOB(ctypes.Structure):
    _fields_: ClassVar = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


class _CRYPT_ALGORITHM_IDENTIFIER(ctypes.Structure):
    _fields_: ClassVar = [("pszObjId", ctypes.c_char_p), ("Parameters", _BLOB)]


class _CRYPT_ATTRIBUTE(ctypes.Structure):
    _fields_: ClassVar = [("pszObjId", ctypes.c_char_p), ("cValue", wintypes.DWORD), ("rgValue", ctypes.POINTER(_BLOB))]


class _CRYPT_ATTRIBUTES(ctypes.Structure):
    _fields_: ClassVar = [("cAttr", wintypes.DWORD), ("rgAttr", ctypes.POINTER(_CRYPT_ATTRIBUTE))]


class _CERT_CONTEXT(ctypes.Structure):
    _fields_: ClassVar = [
        ("dwCertEncodingType", wintypes.DWORD),
        ("pbCertEncoded", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCertEncoded", wintypes.DWORD),
        ("pCertInfo", ctypes.c_void_p),
        ("hCertStore", ctypes.c_void_p),
    ]


class _CERT_TRUST_STATUS(ctypes.Structure):
    _fields_: ClassVar = [("dwErrorStatus", wintypes.DWORD), ("dwInfoStatus", wintypes.DWORD)]


class _CERT_CHAIN_ELEMENT(ctypes.Structure):
    # Prefixes from wincrypt.h, validated through the last field accessed.
    _fields_: ClassVar = [
        ("cbSize", wintypes.DWORD),
        ("pCertContext", ctypes.POINTER(_CERT_CONTEXT)),
        ("TrustStatus", _CERT_TRUST_STATUS),
    ]


class _CERT_SIMPLE_CHAIN(ctypes.Structure):
    _fields_: ClassVar = [
        ("cbSize", wintypes.DWORD),
        ("TrustStatus", _CERT_TRUST_STATUS),
        ("cElement", wintypes.DWORD),
        ("rgpElement", ctypes.POINTER(ctypes.POINTER(_CERT_CHAIN_ELEMENT))),
    ]


class _CERT_CHAIN_CONTEXT(ctypes.Structure):
    _fields_: ClassVar = [
        ("cbSize", wintypes.DWORD),
        ("TrustStatus", _CERT_TRUST_STATUS),
        ("cChain", wintypes.DWORD),
        ("rgpChain", ctypes.POINTER(ctypes.POINTER(_CERT_SIMPLE_CHAIN))),
    ]


class _CERT_CHAIN_POLICY_PARA(ctypes.Structure):
    _fields_: ClassVar = [
        ("cbSize", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("pvExtraPolicyPara", ctypes.c_void_p),
    ]


class _CERT_CHAIN_POLICY_STATUS(ctypes.Structure):
    _fields_: ClassVar = [
        ("cbSize", wintypes.DWORD),
        ("dwError", wintypes.DWORD),
        ("lChainIndex", wintypes.LONG),
        ("lElementIndex", wintypes.LONG),
        ("pvExtraPolicyStatus", ctypes.c_void_p),
    ]


class _CTL_USAGE(ctypes.Structure):
    _fields_: ClassVar = [
        ("cUsageIdentifier", wintypes.DWORD),
        ("rgpszUsageIdentifier", ctypes.POINTER(ctypes.c_char_p)),
    ]


class _CERT_USAGE_MATCH(ctypes.Structure):
    _fields_: ClassVar = [("dwType", wintypes.DWORD), ("Usage", _CTL_USAGE)]


class _CERT_CHAIN_PARA(ctypes.Structure):
    _fields_: ClassVar = [("cbSize", wintypes.DWORD), ("RequestedUsage", _CERT_USAGE_MATCH)]


class _CTL_ENTRY(ctypes.Structure):
    _fields_: ClassVar = [
        ("SubjectIdentifier", _BLOB),
        ("cAttribute", wintypes.DWORD),
        ("rgAttribute", ctypes.POINTER(_CRYPT_ATTRIBUTE)),
    ]


class _CTL_INFO(ctypes.Structure):
    _fields_: ClassVar = [
        ("dwVersion", wintypes.DWORD),
        ("SubjectUsage", _CTL_USAGE),
        ("ListIdentifier", _BLOB),
        ("SequenceNumber", _BLOB),
        ("ThisUpdate", wintypes.FILETIME),
        ("NextUpdate", wintypes.FILETIME),
        ("SubjectAlgorithm", _CRYPT_ALGORITHM_IDENTIFIER),
        ("cCTLEntry", wintypes.DWORD),
        ("rgCTLEntry", ctypes.POINTER(_CTL_ENTRY)),
        ("cExtension", wintypes.DWORD),
        ("rgExtension", ctypes.c_void_p),
    ]


class _CTL_CONTEXT(ctypes.Structure):
    _fields_: ClassVar = [
        ("dwMsgAndCertEncodingType", wintypes.DWORD),
        ("pbCtlEncoded", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCtlEncoded", wintypes.DWORD),
        ("pCtlInfo", ctypes.POINTER(_CTL_INFO)),
        ("hCertStore", ctypes.c_void_p),
        ("hCryptMsg", ctypes.c_void_p),
        ("pbCtlContent", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbCtlContent", wintypes.DWORD),
    ]


def bind_trust_api(bind, library) -> dict:
    """Prototypes from wincrypt.h; pointer-sized handles on x86/x64/ARM64."""
    cert_p, ctl_p, chain_p = (
        ctypes.POINTER(_CERT_CONTEXT),
        ctypes.POINTER(_CTL_CONTEXT),
        ctypes.POINTER(_CERT_CHAIN_CONTEXT),
    )
    return {
        "CertVerifyCertificateChainPolicy": bind(
            library,
            "CertVerifyCertificateChainPolicy",
            wintypes.BOOL,
            ctypes.c_void_p,
            chain_p,
            ctypes.POINTER(_CERT_CHAIN_POLICY_PARA),
            ctypes.POINTER(_CERT_CHAIN_POLICY_STATUS),
        ),
        "CertCreateCTLContext": bind(
            library, "CertCreateCTLContext", ctl_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD
        ),
        "CertFreeCTLContext": bind(library, "CertFreeCTLContext", wintypes.BOOL, ctl_p),
        "CertFindSubjectInCTL": bind(
            library,
            "CertFindSubjectInCTL",
            ctypes.POINTER(_CTL_ENTRY),
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctl_p,
            wintypes.DWORD,
        ),
        "CryptMsgGetAndVerifySigner": bind(
            library,
            "CryptMsgGetAndVerifySigner",
            wintypes.BOOL,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            wintypes.DWORD,
            ctypes.POINTER(cert_p),
            ctypes.POINTER(wintypes.DWORD),
        ),
        "CertFreeCertificateContext": bind(library, "CertFreeCertificateContext", wintypes.BOOL, cert_p),
        "CertOpenStore": bind(
            library,
            "CertOpenStore",
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.c_size_t,
            wintypes.DWORD,
            ctypes.c_void_p,
        ),
        "CertCloseStore": bind(library, "CertCloseStore", wintypes.BOOL, ctypes.c_void_p, wintypes.DWORD),
        "CertGetCertificateChain": bind(
            library,
            "CertGetCertificateChain",
            wintypes.BOOL,
            ctypes.c_void_p,
            cert_p,
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.c_void_p,
            ctypes.POINTER(_CERT_CHAIN_PARA),
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.POINTER(chain_p),
        ),
        "CertFreeCertificateChain": bind(library, "CertFreeCertificateChain", None, chain_p),
    }


def chain_elements(pointer) -> list[list[_CERT_CHAIN_ELEMENT]]:
    if not pointer:
        raise TrustRejected("chain_unavailable")
    chain = ctypes.cast(pointer, ctypes.POINTER(_CERT_CHAIN_CONTEXT)).contents
    if chain.cbSize < ctypes.sizeof(_CERT_CHAIN_CONTEXT) or not 1 <= chain.cChain <= 16 or not chain.rgpChain:
        raise TrustRejected("chain_unavailable")
    result = []
    for index in range(chain.cChain):
        simple_p = chain.rgpChain[index]
        if not simple_p:
            raise TrustRejected("chain_unavailable")
        simple = simple_p.contents
        if (
            simple.cbSize < ctypes.sizeof(_CERT_SIMPLE_CHAIN)
            or not 1 <= simple.cElement <= _MAX_CHAIN_ELEMENTS
            or not simple.rgpElement
        ):
            raise TrustRejected("chain_unavailable")
        elements = []
        for position in range(simple.cElement):
            element_p = simple.rgpElement[position]
            if (
                not element_p
                or element_p.contents.cbSize < ctypes.sizeof(_CERT_CHAIN_ELEMENT)
                or not element_p.contents.pCertContext
            ):
                raise TrustRejected("chain_unavailable")
            elements.append(element_p.contents)
        result.append(elements)
    return result


def copy_chain_der(pointer) -> tuple[tuple[bytes, ...], ...]:
    """Own the ordered certificate bytes before WinVerifyTrust closes this state."""
    chains = []
    remaining = 4 * 1024 * 1024
    for elements in chain_elements(pointer):
        certificates = []
        for element in elements:
            context = element.pCertContext.contents
            if not context.pbCertEncoded or not 0 < context.cbCertEncoded <= remaining:
                raise TrustRejected("chain_unavailable")
            certificates.append(ctypes.string_at(context.pbCertEncoded, context.cbCertEncoded))
            remaining -= context.cbCertEncoded
        chains.append(tuple(certificates))
    return tuple(chains)


def _microsoft_root(native, chain) -> bool:
    para = _CERT_CHAIN_POLICY_PARA(cbSize=ctypes.sizeof(_CERT_CHAIN_POLICY_PARA), dwFlags=0)
    status = _CERT_CHAIN_POLICY_STATUS(cbSize=ctypes.sizeof(_CERT_CHAIN_POLICY_STATUS), dwError=0xFFFFFFFF)
    return (
        bool(native.CertVerifyCertificateChainPolicy(7, chain, ctypes.byref(para), ctypes.byref(status)))
        and status.dwError == 0
    )


def _read_authroot_ctl() -> bytes:
    if sys.platform != "win32":
        raise TrustRejected("authroot_ctl_unavailable")
    import winreg  # Only Windows calls this function.

    with winreg.OpenKey(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate",
        0,
        winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
    ) as key:
        encoded, kind = winreg.QueryValueEx(key, "EncodedCtl")
    if kind != winreg.REG_BINARY or not isinstance(encoded, bytes) or not 0 < len(encoded) <= _MAX_CTL_BYTES:
        raise TrustRejected("authroot_ctl_unavailable")
    return encoded


def _authenticate_ctl(native, ctl) -> None:
    info = ctl.contents.pCtlInfo
    if (
        not info
        or info.contents.SubjectUsage.cUsageIdentifier != 1
        or not info.contents.SubjectUsage.rgpszUsageIdentifier
        or info.contents.SubjectUsage.rgpszUsageIdentifier[0] != _ROOT_LIST_SIGNER
    ):
        raise TrustRejected("authroot_ctl_invalid")
    signer = ctypes.POINTER(_CERT_CONTEXT)()
    chain = ctypes.POINTER(_CERT_CHAIN_CONTEXT)()
    store = None
    try:
        # flags=0 verifies the signed message; SIGNER_ONLY would skip verification.
        if (
            not native.CryptMsgGetAndVerifySigner(ctl.contents.hCryptMsg, 0, None, 0, ctypes.byref(signer), None)
            or not signer
        ):
            raise TrustRejected("authroot_ctl_invalid")
        # Include the message's intermediate certificates, never treat them as roots.
        store = native.CertOpenStore(1, _ENCODING, 0, 0x00008000, ctl.contents.hCryptMsg)  # MSG, READONLY
        if not store:
            raise TrustRejected("authroot_ctl_invalid")
        oids = (ctypes.c_char_p * 1)(_ROOT_LIST_SIGNER)
        para = _CERT_CHAIN_PARA(ctypes.sizeof(_CERT_CHAIN_PARA), _CERT_USAGE_MATCH(0, _CTL_USAGE(1, oids)))
        if not native.CertGetCertificateChain(
            None, signer, None, store, ctypes.byref(para), 0x4, None, ctypes.byref(chain)
        ):
            raise TrustRejected("authroot_ctl_invalid")
        chain_elements(chain)
        errors = chain.contents.TrustStatus.dwErrorStatus
        if errors & ~_CERT_TRUST_IS_NOT_TIME_VALID or not _microsoft_root(native, chain):
            raise TrustRejected("authroot_ctl_invalid")
        if errors & _CERT_TRUST_IS_NOT_TIME_VALID:
            raise TrustRejected("authroot_ctl_stale")
    finally:
        if chain:
            native.CertFreeCertificateChain(chain)
        if store:
            native.CertCloseStore(store, 0)
        if signer:
            native.CertFreeCertificateContext(signer)


class _Oids(core.SequenceOf):
    _child_spec = core.ObjectIdentifier


def _entry_properties(entry: _CTL_ENTRY) -> dict[int, bytes]:
    if entry.cAttribute > 64 or (entry.cAttribute and not entry.rgAttribute):
        raise TrustRejected("authroot_ctl_invalid")
    properties = {}
    remaining = 256 * 1024
    for index in range(entry.cAttribute):
        attribute = entry.rgAttribute[index]
        if not attribute.pszObjId or attribute.cValue != 1 or not attribute.rgValue:
            raise TrustRejected("authroot_ctl_invalid")
        oid = attribute.pszObjId.decode("ascii")
        if not oid.startswith(_PROPERTY_PREFIX):
            raise TrustRejected("authroot_ctl_invalid")
        suffix = oid.removeprefix(_PROPERTY_PREFIX)
        if not suffix.isdecimal():
            raise TrustRejected("authroot_ctl_invalid")
        prop = int(suffix)
        blob = attribute.rgValue[0]
        remaining -= blob.cbData
        if remaining < 0 or not blob.pbData or prop in properties:
            raise TrustRejected("authroot_ctl_invalid")
        properties[prop] = core.OctetString.load(ctypes.string_at(blob.pbData, blob.cbData), strict=True).native
    return properties


def _filetime(value: wintypes.FILETIME) -> int:
    return (value.dwHighDateTime << 32) | value.dwLowDateTime


def _code_usage(encoded: bytes) -> bool:
    oids = {value.dotted for value in _Oids.load(encoded, strict=True)}
    return bool(oids & {_CODE_SIGNING, _ANY_USAGE})


def _enforce_entry(entry, verified_at: int, leaf: _CERT_CONTEXT) -> None:
    properties = _entry_properties(entry)
    if 9 in properties and not _code_usage(properties[9]):
        raise TrustRejected("authroot_usage_restricted")
    # Restrictions may be scoped to an EKU (122/127), or apply to all uses.
    for time_property, usage_property in ((104, 122), (126, 127), (128, None)):
        if usage_property in properties:
            disabled = {value.dotted for value in _Oids.load(properties[usage_property], strict=True)}
            # Empty restrictions cannot be interpreted as permission for code signing.
            if disabled and not disabled & {_CODE_SIGNING, _ANY_USAGE}:
                continue
        if time_property not in properties:
            if usage_property in properties:
                raise TrustRejected("authroot_time_restricted")
            continue
        raw = properties[time_property]
        if len(raw) != 8:
            raise TrustRejected("authroot_ctl_invalid")
        cutoff = int.from_bytes(raw, "little")
        comparison = verified_at
        if time_property == 126:
            if not leaf.pbCertEncoded or not 0 < leaf.cbCertEncoded <= 256 * 1024:
                raise TrustRejected("authroot_ctl_invalid")
            certificate = x509.Certificate.load(ctypes.string_at(leaf.pbCertEncoded, leaf.cbCertEncoded), strict=True)
            issued = certificate["tbs_certificate"]["validity"]["not_before"].native
            elapsed = issued - datetime(1601, 1, 1, tzinfo=timezone.utc)
            comparison = (elapsed.days * 86400 + elapsed.seconds) * 10_000_000 + elapsed.microseconds * 10
        # CA-issuance restrictions require more policy context; do not identify them.
        if time_property == 128 or comparison <= 0 or comparison >= cutoff:
            raise TrustRejected("authroot_time_restricted")


def require_public_root(native, pointer, verified_time: wintypes.FILETIME) -> None:
    elements = chain_elements(pointer)[0]
    chain = ctypes.cast(pointer, ctypes.POINTER(_CERT_CHAIN_CONTEXT))
    if _microsoft_root(native, chain):
        return
    try:
        encoded = _read_authroot_ctl()
    except FileNotFoundError:
        raise TrustRejected("authroot_ctl_unavailable") from None
    except OSError:
        raise TrustRejected("untrusted_root_provenance") from None
    ctl = native.CertCreateCTLContext(_ENCODING, encoded, len(encoded))
    if not ctl:
        raise TrustRejected("authroot_ctl_invalid")
    try:
        _authenticate_ctl(native, ctl)
        entry = native.CertFindSubjectInCTL(_ENCODING, 2, elements[-1].pCertContext, ctl, 0)
        if not entry:
            raise TrustRejected("untrusted_root_provenance")
        try:
            _enforce_entry(entry.contents, _filetime(verified_time), elements[0].pCertContext.contents)
        except (ValueError, TypeError, OverflowError, IndexError, KeyError) as error:
            raise TrustRejected("authroot_ctl_invalid") from error
    finally:
        native.CertFreeCTLContext(ctl)


def require_not_revoked(pointer) -> None:
    # Every non-root element, including intermediates, even when the aggregate
    # status only says the leaf's revocation cache is unavailable.
    if any(element.TrustStatus.dwErrorStatus & 0x4 for chain in chain_elements(pointer) for element in chain[:-1]):
        raise TrustRejected("certificate_revoked")

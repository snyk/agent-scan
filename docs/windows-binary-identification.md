# Windows executable identification

Agent Scan can identify a directly launched Windows PE executable from its
Authenticode signature without executing the server. It verifies the signature
with [`WinVerifyTrust`](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust),
the API behind `Get-AuthenticodeSignature`, then reads the publisher and the signed
program description (`SpcSpOpusInfo`) from the signer Windows verified. Windows
locates the certificate table; Agent Scan does not walk PE headers. It decodes only
the signer certificate, the signed description and the outer length of the single
signature entry. The executable's filename is not proof of identity.

This covers Snyk CLI releases whose top-level PE file has no version resource:
their signed description is `Snyk CLI`. Reading `FileVersionInfo.ProductName`
alone does not identify those releases.

## Identity and catalog matching

The existing `binary_identifier` field carries:

```text
windows:<SHA-256 of the signer's DER-encoded subject>:<URL-encoded lowercase signed program name>
```

The backend already converts this to `stdio:binary:<binary_identifier>` and a
stable server object ID. File renames, installation paths, machines and config
paths do not affect this identity. Certificate renewal preserves it when the
encoded publisher subject and program description stay the same. A change to
either requires a new catalog identity.

An identity does **not** make a server official. The catalog must separately
contain the exact binary identity with verified publisher attribution and its
`official` label. Until that entry is published and consumed, Windows servers
can have a stable binary identity while still showing as unofficial. Existing
unidentified records also need a new scan; this change does not rewrite history
or fix failures to launch an MCP server.

For Snyk CLI `1.1309.0` (`https://static.snyk.io/cli/v1.1309.0/snyk-win.exe`),
the observed identity is:

```text
windows:873a08bbe267cf21a7fd892a2cf4565e903cbc3b68ed8505facc13baed6a4546:snyk%20cli
```

This observation comes from parsing the release's embedded signature. Acceptance
on a particular machine still depends on Windows successfully validating it.

## Verification boundaries

- Call `WinVerifyTrust` in-process with the Authenticode policy
  (`WINTRUST_ACTION_GENERIC_VERIFY_V2`) and the same options
  `Get-AuthenticodeSignature` uses: no UI, no extra revocation or provider flags,
  and a file input. Accept only a zero (trusted) result for the embedded signature;
  Windows catalog signatures are not consulted and leave the file unidentified.
- Load `kernel32.dll`, `wintrust.dll` and `version.dll` only from System32
  (`LOAD_LIBRARY_SEARCH_SYSTEM32`), never from the current directory, `PATH` or a
  parent `SYSTEMROOT`. Nothing is launched and no environment is forwarded.
  `WinVerifyTrust` runs in Agent Scan's process, and Windows resolves some of its
  own crypto components through `%SystemRoot%`; a poisoned `SYSTEMROOT` makes
  verification fail closed. Agent Scan's own environment is trusted: whoever can
  set it can already run code in the process (for example through `PYTHONPATH`).
- Open the file once with read access and read sharing only, so it cannot be
  written, renamed or deleted, and pass that handle to `WinVerifyTrust`. Read the
  signer certificate and its signed attributes from the verification state with
  `WTHelperProvDataFromStateData`, `WTHelperGetProvSignerFromChain` and
  `WTHelperGetProvCertFromChain`, so the metadata always belongs to the signature
  Windows accepted. Release that state with `WTD_STATEACTION_CLOSE` on every
  path, including an exception from the verification call itself.
- Require exactly one signer, counted from the provider data's `csSigners`, and
  exactly one signed description. Files whose verified signer carries a nested
  signature remain unidentified until we decide which signature should name them.
  Copy at most 256 KiB of signer data in total (certificate plus attribute values)
  and at most 64 attributes; bound the version resource to 1 MiB.
- Require exactly one `WIN_CERTIFICATE` entry, of type PKCS#7, read through the
  locked handle with `ImageEnumerateCertificates` and `ImageGetCertificateData`.
  At most seven zero bytes may follow the signature inside it. Windows enforces
  this (CVE-2013-3900) only when `EnableCertPaddingCheck` is set on the machine;
  Agent Scan enforces it everywhere. ImageHlp functions are single-threaded, so
  these calls are serialized across verification workers.
- Wait at most 15 seconds for verification, because chain building and revocation
  can wait on the network. Windows calls cannot be cancelled: after a timeout the
  worker thread keeps running, and keeps the file locked, until Windows returns,
  then releases its state and handle. At most four such workers can be pending;
  further verifications are rejected with `verifier_busy` until one finishes.
  Trust failures, malformed metadata, unavailable APIs and timeouts leave the
  binary unidentified without aborting discovery.
- Exclude known code launchers such as Node, Python and PowerShell, including
  Windows executable suffixes. Also check the verified original filename when
  present, so renaming `node.exe` does not identify the script it launches. Every
  listed language is checked, plus the usual US-English fallbacks; any launcher
  name rejects the file, and more than 32 languages rejects it rather than skipping
  some. Version strings of MUI-enabled files can come from a separate `.mui` file
  that the signature does not cover, so files with MUI resource configuration
  (a resource of the named type `"MUI"`, whatever its ID) are not identified at all. A missing version resource is allowed; an
  unreadable one is not.
  Windows also excludes `py`, `pyw`, `pythonw` and `wsl`, including renamed copies
  whose verified original filename names one of these hosts. These additional
  exclusions do not change macOS behavior.
- Clear supplied or previous identifiers on every platform before verification.
  macOS uses `codesign` but rejects the reserved `windows:` identifier prefix;
  Linux remains unsupported. The upload field remains compatible.
- Reject missing files, directories and non-`MZ` files before calling Windows, and
  check `MZ` again through the locked handle so signed scripts never qualify.
  Within a discovery run, reuse the verdict for the same resolved path across
  client configurations and nested local/remote phases. Failures remain failures.
  Discard all verdicts when that run exits, including on an exception. The next
  run verifies again; there is no mtime-based or persistent cache. Files replaced
  during one run may still receive that run's earlier verdict.
- On Windows, a command that needs search-path resolution is unidentified with
  `env_overrides_search_path` if its config overrides `PATH` or `PATHEXT`, matched
  case-insensitively. An absolute command or an explicitly supplied
  `signature_command` still verifies. Apply this rule before reusing a verdict.
  macOS search-path handling is unchanged.
- After trimming whitespace, reject empty program names or characters in Unicode
  categories `Cc`, `Cf`, `Co`, `Cs`, `Cn`, `Zl` or `Zp` as `unsafe_program_name`.
  Ordinary non-ASCII names are supported. No NFC/NFKC normalization is applied;
  the existing case-folding and URL encoding still form the identity.
- Trust uses the machine's configured roots, including enterprise roots.
  Revocation and expiry follow the same Windows policy as `Get-AuthenticodeSignature`.
  A valid RFC 3161 timestamp can keep a signature valid after the signing
  certificate expires; it does not bypass other trust checks. See
  [Microsoft's Authenticode timestamp guidance](https://learn.microsoft.com/en-us/windows/win32/seccrypto/time-stamping-authenticode-signatures).
- Debug logs include fixed rejection reasons (for example `verifier_timeout`,
  `no_embedded_signature`, `signature_not_valid (0x80096010)` with the Windows
  error code, `multiple_signers` or `code_launcher`). Exception text and signature
  contents are not logged.

## Validation

`tests/unit/test_windows_binary.py` exercises the public signature-check entry
point with synthetic ASN.1 data and a mocked native verifier. An in-memory
stand-in for the Windows DLLs exercises how the ctypes structures are filled and
read: the `WinVerifyTrust` options, the locked handle, state release on every
path, signer counts, nested signatures, certificate-entry padding, the shared size
budget, MUI detection, version-resource languages and limits, and the cap on pending
workers. Only the native Windows tests prove the structures match Windows. It also exercises
configuration discovery and serialization. Pipeline tests cover one verification
per path per run, separate paths, failure/recovery across runs, and cleanup after
a discovery exception. Mocked tests cover environment exclusions and Unicode
rejections. Existing macOS tests remain in
`tests/unit/test_signed_binary.py`.

On Windows, `tests/e2e/test_windows_binary.py` downloads Snyk CLI `1.1309.0`
from the official release URL (or the GitHub Actions fixture cache), always
verifies its pinned SHA-256, and checks native
identification before and after a rename. Network download failures get at most
three attempts; partial downloads are discarded and only a hash-verified file
enters the cache. Digest mismatches and size-limit failures are not retried. It then modifies a covered byte and
requires verification to reject it. The test never launches the downloaded
executable. Additional native tests cover an unsigned PE, a command shim, Node,
a renamed Node, a catalog-only Notepad when present, and verification with an open
parent stdin pipe. Native regressions plant fake `wintrust.dll` and `version.dll`
in a child process's current directory and `PATH`, where identification must still
succeed, and poison `SYSTEMROOT` and `WINDIR`, where it must fail closed without an
exception and recover once they are restored. Others append non-zero bytes after
the release's signature, which must be rejected, and check that a copied, MUI-enabled
`cmd.exe` is detected while the Snyk CLI is not. Tests copy the
cached release before changing it. They run in the existing
Windows CI job and skip on other platforms. Assertions on the native verified
path include DEBUG rejection reasons and verification duration, including logs
from the child used by the open-stdin test.

An earlier version verified through a Windows PowerShell child process, which took
1.4–4.5 seconds per binary (and 18–26 seconds before module auto-loading was
disabled). Calling `WinVerifyTrust` directly removes that process; the 15-second
bound remains for network-dependent chain and revocation checks.

For a real Windows check, supply a trusted, independently obtained Snyk release:

```powershell
$env:AGENT_SCAN_TEST_SIGNED_WINDOWS_BINARY = 'C:\path\to\snyk-win.exe'
$env:AGENT_SCAN_TEST_WINDOWS_BINARY_ID = 'windows:873a08bbe267cf21a7fd892a2cf4565e903cbc3b68ed8505facc13baed6a4546:snyk%20cli'
uv run --extra test python -m pytest tests/unit/test_windows_binary.py -k native_windows -o addopts=""
```

The test reads and verifies the file; it never launches it. Without the two
environment variables, this native test is skipped. A passing mocked test suite
does not establish that the native verification path has passed on Windows.


On 2026-12-01, the official signed macOS ARM64 Snyk CLI 1.1309.0 was probed in
an isolated directory using only `--version`. Both the baseline and
`NODE_OPTIONS=--require <marker.js>` returned `1.1309.0` with exit code zero;
the marker was not created. No runtime-variable exclusion was added from this
negative probe. This result does not establish Windows or MCP-launch behavior.
The permanent Windows tests still never launch their downloaded executable.

# Windows executable identification

Agent Scan can identify a directly launched Windows PE executable from its
Authenticode signature without executing the server. It verifies the signature
with Windows PowerShell, then reads the publisher and the signed program
description (`SpcSpOpusInfo`). The executable's filename is not proof of identity.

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

- Use the system Windows PowerShell executable and system module directory;
  require a nonempty absolute `SYSTEMROOT`, never resolve the verifier through
  `PATH`, and never load a user profile. Close verifier stdin and suppress its
  console window so hook hosts cannot leave it waiting for input. Disable module
  auto-loading, explicitly import Security and Utility from `$PSHOME`, and call
  their cmdlets by module-qualified names. Keep profile/cache variables such as
  `LOCALAPPDATA`, `APPDATA` and `USERPROFILE` out of the verifier environment.
- Pass the target path as environment data, with `-LiteralPath`, not script text.
  Server environment variables are not forwarded.
- Keep a read handle open that denies writing and deletion while extracting
  metadata and calling the verifier. `Get-AuthenticodeSignature` still reopens
  the path; this is not verification through the same handle. Accept only a
  `Valid` embedded Authenticode signature.
- Bound the certificate table to 256 KiB and the verifier to 15 seconds. Missing
  PowerShell, trust failures, malformed metadata and timeouts leave the binary
  unidentified without aborting discovery.
- Require exactly one embedded certificate record, one signer and one signed
  description, bound to the certificate Windows verified. Nested signatures and
  Windows catalog-file signatures are currently unsupported and fail closed.
- Exclude known code launchers such as Node, Python and PowerShell, including
  Windows executable suffixes. Also check the verified original filename when
  present, so renaming `node.exe` does not identify the script it launches.
- Clear supplied or previous identifiers on every platform before verification.
  macOS uses `codesign` but rejects the reserved `windows:` identifier prefix;
  Linux remains unsupported. The upload field remains compatible.
- Reject missing files, directories and non-`MZ` files before starting PowerShell.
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
  Revocation and expiry follow `Get-AuthenticodeSignature`'s Windows policy.
  A valid RFC 3161 timestamp can keep a signature valid after the signing
  certificate expires; it does not bypass other trust checks. See
  [Microsoft's Authenticode timestamp guidance](https://learn.microsoft.com/en-us/windows/win32/seccrypto/time-stamping-authenticode-signatures).
- Planned follow-up: in-process `WinVerifyTrust`, verifying and reading metadata
  through one file handle without PowerShell, to reduce startup cost, timeouts
  and the separate-reads gap.
- Debug logs include fixed rejection reasons (for example `verifier_timeout`,
  `verifier_unavailable`, `no_embedded_signature` or `signature_not_valid`).
  Verifier stdout, stderr and the script are not included in error logs.
  PowerShell emits UTF-8 so non-ASCII metadata can be decoded.

## Validation

`tests/unit/test_windows_binary.py` exercises the public signature-check entry
point with synthetic ASN.1 data and a mocked native verifier. It also exercises
configuration discovery and serialization. Pipeline tests cover one verification
per path per run, separate paths, failure/recovery across runs, and cleanup after
a discovery exception. Mocked tests cover environment exclusions and Unicode
rejections. Existing macOS tests remain in
`tests/unit/test_signed_binary.py`.

On Windows, `tests/e2e/test_windows_binary.py` downloads Snyk CLI `1.1309.0`
from the official release URL (or the GitHub Actions fixture cache), always
verifies its pinned SHA-256, and checks native
identification before and after a rename. It then modifies a covered byte and
requires verification to reject it. The test never launches the downloaded
executable. Additional native tests cover an unsigned PE, a command shim, Node,
a catalog-only Notepad when present, and verification with an open parent stdin
pipe. Tests copy the cached release before changing it. They run in the existing
Windows CI job and skip on other platforms. Assertions on the native verified
path include DEBUG rejection reasons and verification duration, including logs
from the child used by the open-stdin test.

Temporary PR #578 diagnostics compare the fixed full verifier with a test-only
reconstruction of the old module auto-loading behavior. Stage markers separate
module imports, Authenticode, version metadata, JSON conversion, console writing
and completion. Each process prints its whole-process duration and output size.

A Windows-only step before the native tests opts in with
`AGENT_SCAN_WINDOWS_COLD_DIAGNOSTIC=1` and a 120-second diagnostic cap. It measures
the fixed full verifier first, then the legacy variant, then a fixed repeat, for
Snyk CLI and Node. This measures the first verification in our job; OS-image trust
caches may already exist. The normal suite skips that first-call test and retains
the after-tests comparison with a 60-second diagnostic cap. Both diagnostics
print even when passing and never launch the target executables.

Production remains at 15 seconds. If measured cold and warm full-verifier times
are comfortably below that, the proposed timeout is to keep 15, subject to Xujia's
confirmation and Guard's 60-second discovery budget. The expected 1–2 second
fixed-verifier time is a hypothesis until Windows CI measures it. Keep this PR in
draft until Windows CI passes. Remove the temporary Windows timing diagnostic
(including its early CI step) before merge.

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

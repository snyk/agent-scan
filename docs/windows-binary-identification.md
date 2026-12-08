# Windows binary identification

A signed executable can be matched to the catalog even after a file rename.
We identify the signed publisher and product, not the executable filename.
Interpreters and launchers remain unidentified: their signature says nothing
about the code their arguments ask them to run.

## Identity contract

The format is `windows:<publisher hash>:<signed program name>` when no PE
`OriginalFilename` is present, and
`windows:<publisher hash>:<signed program name>:<original filename>` when it is:

- Read exactly one Organization (`O`) and Country (`C`) from the verified leaf
  certificate, walking every attribute in every RDN. Reject missing, duplicate,
  undecodable or unsafe values. Country must be two ASCII letters.
- Strip whitespace and normalize each value with `NFC(NFC(value).casefold())`.
  The publisher hash is SHA-256 of UTF-8 `v1\0<organization>\0<country>`.
- Read the single signed `SpcSpOpusInfo.program_name`, strip whitespace,
  case-fold and URL-encode it. Reject unsafe Unicode, empty names and names over
  256 characters. Product names are not Unicode-normalized.
- Read every `OriginalFilename` translation from the signed PE version resource
  (stripping trailing NULs, rejecting embedded NULs, unsafe Unicode, or values
  over 256 characters before stripping in any translation). Ignore empty or
  space-only translations, strip and case-fold the rest, and URL-encode with
  `safe=""`. More than one distinct value fails closed; one value is appended as
  the fourth segment; none omits the fourth segment.

Distinct publicly trusted signers with the same normalized organization, country,
signed program name, and (when present) `OriginalFilename` produce the same
identity. The `v1` prefix separates this publisher hash input from future formats.

For Snyk CLI 1.1309.0 (`O=Snyk Limited`, `C=GB`, `program_name=Snyk CLI`, no
`OriginalFilename`):

```text
binary_identifier: windows:5c80d53b7da13229b0271eeb67eddd4a1f9c893ebc987228a1096c098b9432f6:snyk%20cli
identity: stdio:binary:windows:5c80d53b7da13229b0271eeb67eddd4a1f9c893ebc987228a1096c098b9432f6:snyk%20cli
object_id: 5bcbe59a-cb0b-5c40-99e9-a8c2963276c3
```

That release has no top-level PE `OriginalFilename`, which is why the signed
program description supplies the product name. Where present, every
`OriginalFilename` translation is checked (after trimming) to reject renamed
launchers, and the single verified `OriginalFilename` disambiguates products
that share a generic signing description (for example Microsoft-signed MCP
binaries that all set `program_name=Microsoft`).
`windows:` is intentionally architecture-neutral: x64 and ARM64 share product
identity when their normalized signed metadata matches (an architecture-specific
`OriginalFilename` produces a distinct identity).

## Trust boundary

The verifier uses `ctypes` to call system DLLs loaded from System32. It holds a
read-only file handle that denies writes, renames and deletion, and runs two
`WinVerifyTrust` checks on that same handle. Every VERIFY is paired with CLOSE.

1. Chain and signature validation must succeed with cache-only URL retrieval.
   Read the signer and its exact verified chain before closing the state.
   Require a Microsoft root policy match, or root membership in the cached
   Microsoft AuthRoot CTL. Authenticate that CTL's signature and Microsoft
   signer chain before enforcing its code-signing and time restrictions.
   A local or enterprise root alone cannot establish publisher identity.
2. Require the same ordered certificates as the first pass and check cached
   revocation, excluding the root. Reject a revoked status or any
   revoked non-root chain element, including intermediates. Accept an offline
   or unavailable-cache status only after the first pass succeeded and no
   element is marked revoked. Other errors fail closed.

There is no online retry. The first Windows CI verification runs before the
other native tests. If it proves that cache-only retrieval prevents obtaining
AuthRoot or intermediates on a clean runner, record that evidence before
changing Pass 1. Pass 2 remains cache-only; any fallback to no revocation check
requires a separate decision.

Windows handles certificate expiry and verified timestamps. AuthRoot's
Disallowed restriction uses the verification time; NotBefore restrictions use
leaf issuance time. Unsupported CA-issuance restrictions fail closed.
One PKCS#7 certificate entry is required, with at most seven zero padding bytes.
Version-resource pointers are bounded by their owned buffer before reading.

## Discovery boundaries

- Config-supplied identities are cleared on every platform.
- Windows identification skips WSL configs, UNC and device paths, and
  drive-relative paths. Lookup uses only explicit drive-qualified PATH entries
  in order. A bare command stays unidentified if a matching executable exists
  in the scanner or runtime working directory, either working directory is
  ambiguous, or a quoted, relative, UNC, or malformed PATH entry precedes the
  match. Python's `shutil.which`, which the MCP SDK uses, keeps quotes in PATH
  entries while `cmd.exe` strips them, so a quoted entry is ambiguous.
  A PATHEXT override prevents identification when suffix expansion
  is needed, including for dotted names such as `my.tool`.
- Configured runtime-injection variables disable identification, including
  `NODE_OPTIONS`, `ELECTRON_RUN_AS_NODE`, Python/Ruby/Perl/Java startup options,
  `DOTNET_STARTUP_HOOKS`, `LD_PRELOAD` and `DYLD_INSERT_LIBRARIES`. Windows names
  are case-insensitive. On macOS, a configured override also suppresses the
  signed bundle identity, so policies may see a fallback object ID.
- Async discovery runs blocking Windows work off-loop. Deterministic verdicts
  are shared by resolved path within one discovery only. Busy/timeout failures
  are retried on subsequent occurrences; no verdict survives to the next run.
- Each verification has a 15-second wait limit and at most four workers may
  remain active. A timed-out worker releases its handle and state when Windows
  returns. ImageHlp calls remain serialized.

## Limitations

- **Offline or GPO-locked AuthRoot CTL:** On disconnected machines or fleets
  where Group Policy disables AuthRoot updates, non-Microsoft-root binaries fail
  closed if the cached CTL is missing (`authroot_ctl_unavailable`) or its
  Microsoft signer chain has expired at current time (`authroot_ctl_stale`).
- **Windows ARM64 runs natively in CI, not the release binary:** `sys.platform`
  is `"win32"` on ARM64 and `windows:` is architecture-neutral. The
  `test (windows-11-arm)` job runs the identification tests on native ARM64
  Python. The released binary in `mcp-scan-release` is built for `windows-amd64`
  only, so on ARM64 it runs under x64 emulation, which CI does not test.
- **OriginalFilename stability and generic names:** Adding, removing, or
  changing a binary's embedded `OriginalFilename` across releases changes its
  identity (requiring a matching catalog entry). Conversely, distinct binaries
  that share a generic signing `program_name` and have no `OriginalFilename`
  still share an identity.
- **Unsupported binary shapes:** Nested or dual Authenticode signatures and MUI
  version resources are not identified.
- **Fail-closed lookup cases:** SYSTEM PATH under `--scan-all-users`, executable
  shims, shell quoting, and `%VAR%` expansion remain unidentified.
- **Catalog and trust scope:** The Windows catalog entry is a separate
  `mcp-catalog` change. A binary identity is a catalog correlation key, not
  proof that all invocations of a signed program are safe.

## Validation

Unit tests cover publisher normalization, CTL provenance/restrictions, both
trust passes, native buffer bounds, path/environment exclusions, and discovery
concurrency through a FakeWindows API boundary. Native Windows CI checks the
pinned Snyk identity, rename/tamper rejection, renamed Node, DLL search safety,
LocalMachine-root rejection and cache-only behavior. The pinned release is
hash-checked and never executed by these tests. The root test uses
`LocalMachine\Root` because adding to `CurrentUser\Root` opens a modal
confirmation dialog that blocks unattended CI; the provenance gate treats both
stores the same.

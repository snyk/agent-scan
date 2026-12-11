# Documentation

This is the documentation for [Agent Scan](https://github.com/snyk/agent-scan). For an overview of the project, quick start guide, and features, see the [project README](../README.md).

## Agent Scan v0.5.x

> [!IMPORTANT]
> Agent Scan v0.5.x is planned for deprecation. These sections remain the correct reference for current v0.5.x users.

- **[CLI flags and behavior](cli-reference.md#agent-scan-v05x)** — Includes `--ignore-issues-codes` and the v0.5.x CI behavior.
- **[Scanning guide](scanning.md#agent-scan-v05x)** — Discovery and issue-based analysis behavior.
- **[JSON output](json-output.md#agent-scan-v05x)** — The path-keyed `ScanPathResult` schema.
- **[Issue codes](issue-codes.md)** — `E*` and `W*` security findings produced by the v0.5.x analysis API.
- **[Failure codes](failure-codes.md#agent-scan-v05x)** — `X001`–`X009` operational conditions in v0.5.x.

## Agent Scan v0.6 and later

- **[CLI flags and behavior](cli-reference.md#agent-scan-v06-and-later)** — Commands, flags, options, environment variables, and exit codes.
- **[Exit codes](exit-codes.md)** — What each `scan` exit code means, with the failing route and likely root cause.
- **[Scanning guide](scanning.md#agent-scan-v06-and-later)** — Risk-based scanning behavior and usage examples.
- **[JSON output](json-output.md#agent-scan-v06-and-later)** — The `2026-07-10` response schema and programmatic parsing.
- **[Risk reference](risks.md)** — Security risk indicators, scores, and evidence fields for MCP servers and skills.
- **[Failure codes](failure-codes.md)** — Operational discovery, inspection, and analysis failures.
- **[Windows binary identification](windows-binary-identification.md)** — Authenticode verification, catalog identity, and validation.

# Exit code reference

The `scan` command's exit code says why a run failed, so schedulers and installers that only read the exit code can tell the causes apart. Earlier versions exited `1` for all of these.

When a backend step or credential failure ends the scan, the error message is printed to stderr, followed by `Exit code N.`. Usage errors and `--ci` exits print their own messages instead. Automation should read the process exit status, not stderr.

## How a code is built

A failed backend call exits with **step + failure**. The step gives the tens digit and the failure gives the ones digit.

For example, `23` is a `403` (not a firewall block) from the async analysis submit, and `48` is a `5xx` from remote discovery.

The code does not say which credential the scan used (push key, machine identity, `SNYK_TOKEN` or the Snyk CLI proxy). The caller chose it, and the stderr message names the endpoint.

### Steps

| Code | Step | When it fails the run |
| --- | --- | --- |
| `10` | Tenant config | Machine identity only. With a push key, the scan falls back to the default config and continues. |
| `20` | Async analysis | The scan could not be submitted. |
| `30` | Sync analysis | The scan could not be analyzed. |
| `40` | Remote discovery | Only with remote discovery `on`, which `SNYK_TOKEN` scans always use. The scan falls back to local-only discovery and still uploads, then exits with this code. Shadow mode never sets a code, and neither does `--ci`. |

Codes `50` to `99` are free for future steps.

### Endpoints per step

The API version is the one the CLI sends today. When an endpoint moves to a new version, its step keeps its code and only this table changes.

| Step | Credential | Endpoint | API version |
| --- | --- | --- | --- |
| Tenant config | Push key | `GET /hidden/agent-scan/config` | `2026-07-10` |
| Tenant config | Machine identity | `GET /hidden/tenants/{id}/agent-scan/config` | `2024-10-15` |
| Async analysis | Push key | `POST /hidden/agent-scan/async/analysis` | `2026-07-10` |
| Async analysis | Machine identity | `POST /hidden/tenants/{id}/agent-scan/async/analysis` | `2024-10-15`, or `2026-11-27` with skills upload revisions |
| Sync analysis | Push key | `POST /hidden/mcp-scan/analysis-machine` | `2026-07-10` |
| Sync analysis | `SNYK_TOKEN`, tenant resolved | `POST /hidden/tenants/{id}/agent-scan/cli/analysis-machine` | `2026-11-27` |
| Sync analysis | `SNYK_TOKEN` without a tenant, or `SNYK_CLI_USE` | `POST /hidden/mcp-scan/cli/analysis-machine` | `2026-07-10` |
| Remote discovery | Push key | `POST /hidden/coding-agent-discovery/sessions[/{id}/steps]` | `2025-09-02` |
| Remote discovery | Machine identity | `POST /hidden/tenants/{id}/coding-agent-discovery/sessions[/{id}/steps]` | `2024-10-15` |
| Remote discovery | `SNYK_TOKEN` | `POST /hidden/coding-agent-discovery/cli/sessions[/{id}/steps]` | `2025-09-02` |

### Failures

| Code | Failure | Likely root cause | What to check |
| --- | --- | --- | --- |
| `0` | Connection error | DNS, TLS, proxy or network failure, or the connection dropped. | Network path and proxy settings, custom CA certificates, `--skip-ssl-verify`. |
| `1` | Timeout | The backend did not answer in time. | Backend health, slow networks, payload size. |
| `2` | `401` Unauthorized | The push key, machine token or `SNYK_TOKEN` is invalid or expired. | Credential value, token command output, tenant ID. |
| `3` | `403` Forbidden | The credential lacks permission, or the tenant is not entitled. | Token permissions (for example `data.upload`), tenant entitlement. |
| `4` | Firewall block | The web application firewall blocked the request, usually because scanned content looks like an attack. The error ID is printed. | Share the error ID with Snyk support. |
| `5` | `413` Too large | The scan payload is over the size limit. | Scan fewer servers or skills per run. |
| `6` | `429` Rate limited | Usage or rate limit reached. | Usage limits, scan frequency. |
| `7` | Other `4xx` | The backend rejected the request, for example `400` or `404`. | CLI and backend versions, request shape, endpoint availability. |
| `8` | `5xx` | Backend error. | Backend health. |
| `9` | Invalid response | The backend answered with an unexpected status or a body the CLI could not parse, for example a proxy's HTML page. | Proxies that intercept traffic, CLI and backend version compatibility. |

### Retries

A code is only set after the step's retries run out.

| Step | Retried |
| --- | --- |
| Tenant config, async analysis | Connection errors, timeouts and `5xx`. Not `429`. |
| Sync analysis | Failures to connect and timeouts. No status is retried, and a connection that drops after the request was sent is not retried, so the scan is never counted twice. |
| Remote discovery | Connection errors, timeouts, `429` and `5xx`. |

With machine identity, a `401` is retried once with a fresh token.

## Other codes

| Code | Meaning | Root cause |
| --- | --- | --- |
| `0` | Success | The scan reached the backend. Risks found do not change this outside `--ci`. |
| `1` | Unexpected error | An unhandled exception, or `--ci` found risks or failures (see below). |
| `2` | Usage error | Invalid arguments or config file, a control server without an identifier, an unreadable `--mcp-oauth-tokens-path`, or a token command that is not an absolute path. |
| `100` | No credentials | No push key, machine identity, `SNYK_TOKEN` or `SNYK_CLI_USE`. |
| `101` | Token command failed | The machine identity token command failed, timed out, or printed no usable token. |
| `102` | Sync analysis in machine mode | Machine mode only supports async analysis, but the tenant config disables it or `--show-analysis-results` was set. |

Codes `103` to `125` are reserved. Codes above `125` are never used, because shells reserve them for signals and launch errors.

## Precedence

One run can hit more than one failure. The exit code is picked in this order:

1. A usage error exits `2` before the scan starts.
2. A failure that stopped the scan from reaching the backend. The first one wins.
3. A remote discovery failure in `on` mode, when the scan still reached the backend.
4. Otherwise `0`.

## `--ci`

`--ci` always uses sync analysis, so with machine identity it exits `102`.

- Risks found: `1`.
- No risks, and analysis failed (`X007`): the sync analysis code, `30` to `39`, even if other failure codes remain.
- Other unignored [failure codes](failure-codes.md) with a successful analysis: `1`.
- No risks or unignored failure codes: `0`. A remote discovery failure (`40` to `49`) never fails `--ci`.
- `inspect --ci` never analyzes, so its failures exit `1`.
- `--ignore-failure-codes X007` ignores a failed analysis, so it does not set the exit code either.

## Machine-identity runs

Installer-scheduled runs report the exit code in their run telemetry. These runs only use machine identity, so `10` to `49` there always mean the machine identity endpoints. `101`, `102` and step codes ending in `2` or `3` point at the installation's credentials or tenant setup. Step codes ending in `0`, `1` or `8` usually point at the network or the backend.

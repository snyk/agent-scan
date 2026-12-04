# Agent Guard system details

`guard install` captures the OS family, process architecture, installation source, and installation mode in `snyk-agent-guard.conf` next to the hook scripts. Reinstalling refreshes the snapshot. Regular hooks and discovery include available values in `X-User` alongside a CLI version.

## Reported fields

| Field | Source |
| --- | --- |
| `os` | `sys.platform`, normalized to `Linux`, `Darwin`, or `Windows`. |
| `arch` | Architecture of the Agent Scan process running `guard install`, normalized to `x64` or `arm64`. |
| `install_source` | `ads` when `SNYK_GUARD_INSTALL_SOURCE=ads` at installation. Otherwise `manual`. |
| `install_mode` | Effective installation scope, `managed` or `user`, independent of source. |
| `cli_version` | Regular hooks use the release stamped into the installed script. Discovery uses the version of the Agent Scan process that sends the request. |

## Architecture detection

[The collector](../src/agent_scan/guard_platform.py) checks pointer width with `struct.calcsize("P")`. For 64-bit processes, Windows reads `sysconfig.get_platform()`. Linux prefers the architecture in Python's build target (`sys.implementation._multiarch`). Linux without that value and macOS use `os.uname().machine`.

Guard maps `amd64` and `x86_64` to `x64`, and `aarch64` and `arm64` to `arm64`. It omits `arch` for 32-bit or unsupported processes and reports a recognized OS independently. The [Linux test](../tests/unit/test_guard_platform.py) expects `x64` when Python targets `x86_64-linux-gnu` and `uname` reports `aarch64`.

From a source checkout with Agent Scan's dependencies available, this probe reads the collector directly. The output shown is from macOS on ARM64.

```console
$ PYTHONPATH=src python -c 'from agent_scan.guard_platform import collect_platform; print(collect_platform())'
{'os': 'Darwin', 'arch': 'arm64'}
```

## Hook and discovery behavior

Bash and PowerShell forwarders read the snapshot from the adjacent file. Install-time discovery reads the same file directly, and session-start discovery receives its path from the hook script. With `--no-config-file`, events omit the four snapshot fields and still report the CLI version.

Agent Monitor uses the snapshot for fleet telemetry and removes those four fields from the identity forwarded to the Platform API. Runtime surface labels are detected separately. [Guard CLI reference](cli-reference.md#where-the-hooks-get-their-values) · [Hook surface detection](agent-surfaces.md)

The installed-hook tests exercise both forwarders and discovery against a local HTTP receiver. They check that reinstalling refreshes the snapshot, inherited runtime values leave it intact, and native Windows reports the architecture of the Agent Scan executable. [Installed-hook tests](../tests/e2e/test_guard_install.py)

#!/usr/bin/env bash
set -euo pipefail
[[ -n "${MACHINE_ID:-}" ]] || exit 0
[[ -n "${AGENT_SCAN_COMMAND:-}" ]] || exit 0
# Machine identity (ADS_TOKEN_COMMAND and TENANT_ID) wins over a push key, as in snyk-agent-guard.sh.
if [[ -n "${ADS_TOKEN_COMMAND:-}" && -n "${TENANT_ID:-}" ]]; then
  unset PUSH_KEY PUSHKEY
fi
if [[ -x "$AGENT_SCAN_COMMAND" ]]; then
  "$AGENT_SCAN_COMMAND" guard discover "$@" >/dev/null 2>&1 || true
else
  eval "$AGENT_SCAN_COMMAND guard discover \"\$@\"" >/dev/null 2>&1 || true
fi
exit 0

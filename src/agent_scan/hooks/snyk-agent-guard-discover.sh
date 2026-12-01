#!/usr/bin/env bash
set -euo pipefail
[[ -n "${MACHINE_ID:-}" ]] || exit 0
[[ -n "${AGENT_SCAN_COMMAND:-}" ]] || exit 0
# Machine identity wins over a push key, as in snyk-agent-guard.sh.
[[ -z "${ADS_TOKEN_COMMAND:-}" ]] || unset PUSH_KEY PUSHKEY
if [[ -x "$AGENT_SCAN_COMMAND" ]]; then
  "$AGENT_SCAN_COMMAND" guard discover "$@" >/dev/null 2>&1 || true
else
  eval "$AGENT_SCAN_COMMAND guard discover \"\$@\"" >/dev/null 2>&1 || true
fi
exit 0

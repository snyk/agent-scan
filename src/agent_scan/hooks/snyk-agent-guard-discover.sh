#!/usr/bin/env bash
set -euo pipefail

# Session-start discovery trampoline for Snyk Agent Guard.
#
# Usage:
#   bash snyk-agent-guard-discover.sh --client claude-code --scope servers
#   PUSH_KEY=... MACHINE_ID=... AGENT_SCAN_COMMAND=/path/to/snyk-agent-scan \
#     bash snyk-agent-guard-discover.sh --client claude-code --scope servers
#
# Values are read from snyk-agent-guard.conf next to this script, written by
# `snyk-agent-scan guard install`, with the same rule as snyk-agent-guard.sh: a key the file
# contains wins even when empty, and only an absent one comes from the environment. Such a
# REMOTE_HOOKS_BASE_URL must be an https Snyk host, and such an ADS_TOKEN_COMMAND the absolute
# path of an executable file. A file that can't be read ends discovery quietly.
#
# AGENT_SCAN_COMMAND must be the absolute path of an executable file, wherever it comes from.
# It is run as that file and never evaluated; a relative path would resolve against the agent's
# working directory, which is the repository. Any other value skips discovery with one line on
# stderr.

# The hook arguments are passed on to `guard discover`, so only --client and --scope are
# accepted: anything else, such as --url, would apply to the push key read below.
FORWARD_ARGS=()
only_client_and_scope() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --client | --scope)
        [[ $# -ge 2 && "$2" != -* ]] || return 1
        FORWARD_ARGS+=("$1" "$2")
        shift 2
        ;;
      *) return 1 ;;
    esac
  done
}
only_client_and_scope "$@" || exit 0
set -- ${FORWARD_ARGS[@]+"${FORWARD_ARGS[@]}"}

CONFIG_FILE="$(dirname "${BASH_SOURCE[0]}")/snyk-agent-guard.conf"
# Same rule as snyk-agent-guard.sh.
ENV_URL_RE='^https://([A-Za-z0-9-]+\.)*snyk\.io(:[0-9]+)?(/.*)?$'

present=" "
if [[ -e "$CONFIG_FILE" ]]; then
  # Session-start discovery is best-effort: a file that can't be read ends it quietly.
  [[ -f "$CONFIG_FILE" && -r "$CONFIG_FILE" ]] || exit 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" == *=* ]] || continue
    key="${line%%=*}"
    value="${line#*=}"
    case "$key" in
      PUSH_KEY) FILE_PUSH_KEY="$value" ;;
      ADS_TOKEN_COMMAND) FILE_ADS_TOKEN_COMMAND="$value" ;;
      TENANT_ID) FILE_TENANT_ID="$value" ;;
      REMOTE_HOOKS_BASE_URL) FILE_REMOTE_HOOKS_BASE_URL="$value" ;;
      MACHINE_ID) FILE_MACHINE_ID="$value" ;;
      MACHINE_SERIAL) FILE_MACHINE_SERIAL="$value" ;;
      AGENT_SCAN_COMMAND) FILE_AGENT_SCAN_COMMAND="$value" ;;
      *) continue ;;
    esac
    present+="${key} "
  done < "$CONFIG_FILE"
fi
in_file() { [[ "$present" == *" $1 "* ]]; }

# A key in the file wins even when empty; only an absent one comes from the environment.
# PUSHKEY stands in only for an unset PUSH_KEY, as in snyk-agent-guard.sh.
if in_file PUSH_KEY; then PUSH_KEY="$FILE_PUSH_KEY"; else PUSH_KEY="${PUSH_KEY-${PUSHKEY:-}}"; fi
if in_file REMOTE_HOOKS_BASE_URL; then
  REMOTE_HOOKS_BASE_URL="$FILE_REMOTE_HOOKS_BASE_URL"
else
  # Not from the file, so it must be a Snyk host, as in snyk-agent-guard.sh.
  REMOTE_HOOKS_BASE_URL="${REMOTE_HOOKS_BASE_URL:-}"
  [[ -z "$REMOTE_HOOKS_BASE_URL" || "$REMOTE_HOOKS_BASE_URL" =~ $ENV_URL_RE ]] || exit 0
fi
# A missing or empty URL, from any source, would make `guard discover` fall back to its
# default API, so it ends here, as the forwarder fails open.
[[ -n "$REMOTE_HOOKS_BASE_URL" ]] || exit 0
if in_file MACHINE_ID; then MACHINE_ID="$FILE_MACHINE_ID"; else MACHINE_ID="${MACHINE_ID:-}"; fi
if in_file MACHINE_SERIAL; then MACHINE_SERIAL="$FILE_MACHINE_SERIAL"; else MACHINE_SERIAL="${MACHINE_SERIAL:-}"; fi
if in_file AGENT_SCAN_COMMAND; then
  AGENT_SCAN_COMMAND="$FILE_AGENT_SCAN_COMMAND"
else
  AGENT_SCAN_COMMAND="${AGENT_SCAN_COMMAND:-}"
fi
if in_file ADS_TOKEN_COMMAND; then
  ADS_TOKEN_COMMAND="$FILE_ADS_TOKEN_COMMAND"
else
  ADS_TOKEN_COMMAND="${ADS_TOKEN_COMMAND:-}"
  # As in snyk-agent-guard.sh, a token command from the environment that would be used (no
  # push key) must be the absolute path of an executable file, because it gets run.
  if [[ -z "$PUSH_KEY" && -n "$ADS_TOKEN_COMMAND" ]] \
    && [[ "$ADS_TOKEN_COMMAND" != /* || ! -f "$ADS_TOKEN_COMMAND" || ! -x "$ADS_TOKEN_COMMAND" ]]; then
    exit 0
  fi
fi
if in_file TENANT_ID; then TENANT_ID="$FILE_TENANT_ID"; else TENANT_ID="${TENANT_ID:-}"; fi
# Without a push key from the file, the environment must supply a push key or a machine
# identity, or there is nothing to authenticate with.
if ! in_file PUSH_KEY && [[ -z "$PUSH_KEY" && -z "$ADS_TOKEN_COMMAND" ]]; then
  exit 0
fi
# A push key wins (see snyk-agent-guard.sh), so only the auth in use is handed on.
if [[ -n "$PUSH_KEY" ]]; then
  ADS_TOKEN_COMMAND=""
  TENANT_ID=""
fi

# Every value is exported, even when empty: an inherited one must not stand in for the one
# resolved above. `guard discover` uses the push key when PUSH_KEY is set, and machine
# identity (ADS_TOKEN_COMMAND, TENANT_ID) otherwise, as snyk-agent-guard.sh does.
export PUSH_KEY ADS_TOKEN_COMMAND TENANT_ID REMOTE_HOOKS_BASE_URL MACHINE_ID MACHINE_SERIAL

# The child reads installed observations from the adjacent file. Replace any inherited path.
[[ "$CONFIG_FILE" == /* ]] || CONFIG_FILE="$PWD/$CONFIG_FILE"
export SNYK_GUARD_INSTALL_CONFIG="$CONFIG_FILE"

[[ -n "$MACHINE_ID" ]] || exit 0
[[ -n "$AGENT_SCAN_COMMAND" ]] || exit 0
if [[ "$AGENT_SCAN_COMMAND" != /* || ! -f "$AGENT_SCAN_COMMAND" || ! -x "$AGENT_SCAN_COMMAND" ]]; then
  echo "snyk-agent-guard: AGENT_SCAN_COMMAND must be the absolute path of an executable file; session-start discovery skipped" 1>&2
  exit 0
fi
"$AGENT_SCAN_COMMAND" guard discover "$@" >/dev/null 2>&1 || true
exit 0

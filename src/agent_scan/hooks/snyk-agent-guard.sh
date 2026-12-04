#!/usr/bin/env bash
#
# Thin-client hook handler for forwarding agent hook events to Evo Agent Guard.
# Supports Claude Code, Cursor, Codex, and GitHub Copilot via the --client argument.
#
# Usage:
#   bash snyk-agent-guard.sh --client claude-code
#   bash snyk-agent-guard.sh --client cursor
#   bash snyk-agent-guard.sh --client codex
#   bash snyk-agent-guard.sh --client github-copilot
#   PUSH_KEY=... REMOTE_HOOKS_BASE_URL=... MACHINE_ID=... bash snyk-agent-guard.sh --client cursor
#   PUSH_KEY= PUSHKEY= ADS_TOKEN_COMMAND=... REMOTE_HOOKS_BASE_URL=... TENANT_ID=... \
#     MACHINE_ID=... bash snyk-agent-guard.sh --client cursor
#
# Values are read from snyk-agent-guard.conf next to this script, written by
# `snyk-agent-scan guard install`, and the file wins: a key it contains is used even when
# empty, and guard install writes every key, so an installed file pins all values. Only a key
# the file does not contain, or every key when there is no file, comes from the environment
# instead: PUSH_KEY (PUSHKEY stands in only for an unset PUSH_KEY), REMOTE_HOOKS_BASE_URL,
# MACHINE_ID, MACHINE_SERIAL, ADS_TOKEN_COMMAND, TENANT_ID. Such a REMOTE_HOOKS_BASE_URL must
# be https to snyk.io or a subdomain, and such an ADS_TOKEN_COMMAND the absolute path of an
# executable file.
# A file that exists but can't be read fails open, and so does a missing, empty or invalid
# required value (see below), so a lost or broken configuration does not block the agent.
#
# Reads a JSON payload from stdin and POSTs it (base64-encoded) to the Agent Guard endpoint.
#
# Two auth modes, chosen by guard install and never mixed:
#   push key          PUSH_KEY and REMOTE_HOOKS_BASE_URL: the push-key route with X-Client-Id.
#   machine identity  ADS_TOKEN_COMMAND, REMOTE_HOOKS_BASE_URL and TENANT_ID (written by guard
#                     install for an ADS installer user-mode install on an enrolled machine):
#                     every run calls `<ADS_TOKEN_COMMAND> token --base-url <REMOTE_HOOKS_BASE_URL>`
#                     and POSTs to the tenant route on REMOTE_HOOKS_BASE_URL with the token as a
#                     bearer token. The token command refuses any API other than the enrolled one.
#                     The token is never logged and never put on a command line.
# A push key wins: when PUSH_KEY is set, the hook uses it and ignores ADS_TOKEN_COMMAND. Machine
# identity applies when no push key is set and ADS_TOKEN_COMMAND is; a missing value then fails
# open. guard install writes only one of the two into the configuration file, with the
# other key empty, so the environment can't add the other. A token command that fails, times
# out or prints anything other than one token fails open like an unreachable API; there is no
# fallback to the push key.
#
# The request is bounded by TIMEOUT_SECONDS below. Transport and HTTP failures, that timeout
# included, fail open: exit 0, one line on stderr, and on stdout a systemMessage JSON object
# for the clients whose hook output defines one (Claude Code, Codex) so the user is told
# that Agent Guard did not validate the action; nothing on stdout for the others. A missing,
# unreadable or incomplete configuration fails open the same way. Errors in the hook command
# itself exit 1.
#
# Requirements: bash, curl, base64, tr
#
set -euo pipefail

# Agent-scan CLI version (replaced by the release pipeline).
AGENT_SCAN_VERSION="__AGENT_SCAN_VERSION__"

# Hook API version. agent-monitor publishes both hook routes (push key and tenant) under it.
VERSION="2025-11-11"

# Timeout, in seconds, for the whole request; with machine identity the token command's time
# comes out of it too. agent-monitor may legitimately take ~50 s to
# answer: it holds a PreToolUse for up to 25 s until the session's discovery arrives, then
# evaluates within its 25 s policy budget. Every synchronous hook the CLI installs is capped
# by the agent at 65 s, so 60 s is late enough for a slow verdict and early enough that the
# agent sees a clean fail-open exit instead of killing the hook.
TIMEOUT_SECONDS=60

# What the user is told when the hook fails open. Embedded in JSON verbatim, so it must stay
# free of double quotes, backslashes and control characters (pinned by a test).
FAIL_OPEN_MESSAGE="Unable to reach Snyk Evo to validate agent behavior. Please check your network and configuration and try again."

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

die() {
  echo "Error: $*" 1>&2
  exit 1
}

# Clients whose hook output schema defines systemMessage, a warning the agent shows the
# user. Cursor has no such field and its permission hooks block on stdout that does not
# match their schema; Copilot documents no such field and its preToolUse fails closed on
# hook errors. Both therefore get nothing on stdout.
supports_system_message() {
  case "${1:-}" in
    claude-code|codex) return 0 ;;
    *) return 1 ;;
  esac
}

# Usage: fail_open <client> [<reason>]
#
# Transport and HTTP failures, and a configuration that can't be used, must not block the agent: Copilot denies the tool call on any
# non-zero exit, Cursor blocks on non-JSON stdout but allows on no output, and Claude Code
# and Codex ignore exit 0 with empty stdout. So: exit 0, the user-facing sentence plus the
# technical reason on stderr, and the sentence as a systemMessage on stdout only where the
# client renders it. Errors in the hook command itself (a missing or unknown --client, no
# payload, a missing curl or base64) still go through die().
fail_open() {
  local client=$1 reason=${2:-}
  echo "snyk-agent-guard: ${FAIL_OPEN_MESSAGE} (${reason:+${reason}; }failing open)" 1>&2
  if supports_system_message "$client"; then
    printf '{"systemMessage":"%s"}\n' "$FAIL_OPEN_MESSAGE"
  fi
  exit 0
}

# Installation configuration, written by `snyk-agent-scan guard install` next to this
# script.
CONFIG_FILE="$(dirname "${BASH_SOURCE[0]}")/snyk-agent-guard.conf"
CFG_PUSH_KEY=""
CFG_ADS_TOKEN_COMMAND=""
CFG_TENANT_ID=""
CFG_REMOTE_HOOKS_BASE_URL=""
CFG_MACHINE_ID=""
CFG_MACHINE_SERIAL=""
CFG_TOKEN_COMMAND_FROM_ENV=0
CFG_INSTALL_SOURCE=""
CFG_INSTALL_MODE=""
CFG_OS=""
CFG_ARCH=""

# The endpoint an environment may name: https to snyk.io or a subdomain. The
# configuration file is trusted and not checked, so a local endpoint goes there.
ENV_URL_RE='^https://([A-Za-z0-9-]+\.)*snyk\.io(:[0-9]+)?(/.*)?$'

# Reads the configuration file, then takes each key it does not contain from the environment.
# Usage: load_config <client>
load_config() {
  local client="$1" present=" " line key value
  if [[ -e "$CONFIG_FILE" ]]; then
    # The file's values can't be known, so nothing falls back to the environment. Fails open
    # like an unreachable API: exiting 1 would block the agent (Copilot denies the tool call).
    if [[ ! -f "$CONFIG_FILE" || ! -r "$CONFIG_FILE" ]]; then
      fail_open "$client"
    fi
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line%$'\r'}"
      [[ "$line" == *=* ]] || continue
      key="${line%%=*}"
      value="${line#*=}"
      case "$key" in
        PUSH_KEY) CFG_PUSH_KEY="$value" ;;
        ADS_TOKEN_COMMAND) CFG_ADS_TOKEN_COMMAND="$value" ;;
        TENANT_ID) CFG_TENANT_ID="$value" ;;
        REMOTE_HOOKS_BASE_URL) CFG_REMOTE_HOOKS_BASE_URL="$value" ;;
        MACHINE_ID) CFG_MACHINE_ID="$value" ;;
        MACHINE_SERIAL) CFG_MACHINE_SERIAL="$value" ;;
        INSTALL_SOURCE) CFG_INSTALL_SOURCE="$value" ;;
        INSTALL_MODE) CFG_INSTALL_MODE="$value" ;;
        OS) CFG_OS="$value" ;;
        ARCH) CFG_ARCH="$value" ;;
        *) continue ;;
      esac
      present+="${key} "
    done < "$CONFIG_FILE"
  fi
  # A key in the file wins even when empty; only an absent one comes from the environment.
  # PUSHKEY stands in only for an unset PUSH_KEY, not for a placeholder that expanded to nothing.
  [[ "$present" == *" PUSH_KEY "* ]] || CFG_PUSH_KEY="${PUSH_KEY-${PUSHKEY:-}}"
  if [[ "$present" != *" REMOTE_HOOKS_BASE_URL "* ]]; then
    CFG_REMOTE_HOOKS_BASE_URL="${REMOTE_HOOKS_BASE_URL:-}"
    if [[ -n "$CFG_REMOTE_HOOKS_BASE_URL" && ! "$CFG_REMOTE_HOOKS_BASE_URL" =~ $ENV_URL_RE ]]; then
      fail_open "$client"
    fi
  fi
  [[ "$present" == *" MACHINE_ID "* ]] || CFG_MACHINE_ID="${MACHINE_ID:-}"
  [[ "$present" == *" MACHINE_SERIAL "* ]] || CFG_MACHINE_SERIAL="${MACHINE_SERIAL:-}"
  # Machine identity falls back too, so main's commands, which carry it in the environment,
  # keep working without a file. A token command from the environment is checked harder (see
  # main), because the hook runs it on every call.
  if [[ "$present" != *" ADS_TOKEN_COMMAND "* ]]; then
    CFG_ADS_TOKEN_COMMAND="${ADS_TOKEN_COMMAND:-}"
    CFG_TOKEN_COMMAND_FROM_ENV=1
  fi
  [[ "$present" == *" TENANT_ID "* ]] || CFG_TENANT_ID="${TENANT_ID:-}"
}


json_escape() {
  local s="${1-}"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\t'/\\t}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\n'/\\n}"
  # JSON strings cannot contain any literal C0 control character. NUL cannot occur in a shell variable.
  local code char escaped
  for (( code=1; code<32; code++ )); do
    printf -v char '\\%03o' "$code"
    printf -v char '%b' "$char"
    printf -v escaped '\\u%04x' "$code"
    s="${s//$char/$escaped}"
  done
  printf '%s' "$s"
}

json_quote() {
  printf '"%s"' "$(json_escape "${1:-}")"
}

get_hostname() {
  if [[ -n "${HOSTNAME:-}" ]]; then
    printf '%s' "$HOSTNAME"
    return
  fi
  if command -v uname >/dev/null 2>&1; then
    uname -n 2>/dev/null && return
  fi
  if command -v hostname >/dev/null 2>&1; then
    hostname 2>/dev/null && return
  fi
  printf '%s' "unknown"
}

get_username() {
  if command -v id >/dev/null 2>&1; then
    id -un 2>/dev/null && return
  fi
  if command -v whoami >/dev/null 2>&1; then
    whoami 2>/dev/null && return
  fi
  printf '%s' "unknown"
}

# Classify only the invoking client's environment. Print a fixed label or nothing.
get_agent_surface() {
  local surface=""
  case "$1" in
    claude-code)
      [[ -n "${CLAUDE_CODE_ENTRYPOINT+x}" ]] || return 0
      case "$CLAUDE_CODE_ENTRYPOINT" in
        cli|sdk-cli) surface=cli ;;
        claude-desktop) surface=desktop ;;
        claude-vscode) surface=vscode ;;
      esac ;;
    codex)
      [[ -n "${CODEX_INTERNAL_ORIGINATOR_OVERRIDE+x}" ]] || return 0
      case "$CODEX_INTERNAL_ORIGINATOR_OVERRIDE" in
        'Codex Desktop') surface=desktop ;;
        codex_vscode) surface=vscode ;;
      esac ;;
    cursor)
      if [[ -n "${CURSOR_AGENT_SOCKET:-}" ]]; then
        surface=cloud
      elif [[ "${CURSOR_INVOKED_AS-}" == agent || "${CURSOR_INVOKED_AS-}" == cursor-agent ]]; then
        surface=cli
      elif [[ -z "${CURSOR_INVOKED_AS+x}" && "${CURSOR_CLI_MODE-}" == local ]]; then
        surface=desktop
      elif [[ -z "${CURSOR_INVOKED_AS+x}${CURSOR_CLI_MODE+x}${CURSOR_CLI+x}" ]]; then
        return 0
      fi ;;
    github-copilot)
      if [[ "${AI_AGENT-}" == github_copilot_vscode_agent ]]; then
        surface=vscode
      elif [[ "${AI_AGENT-}" == github_copilot_app_agent ]]; then
        surface=desktop
      elif [[ -z "${AI_AGENT+x}" && "${COPILOT_CLI-}" == 1 ]]; then
        surface=cli
      elif [[ "${AI_AGENT-}" == github_copilot_* || -n "${COPILOT_CLI:-}" ]]; then
        surface=copilot
      elif [[ -z "${AI_AGENT+x}${COPILOT_CLI+x}" ]]; then
        return 0
      fi ;;
    *) return 0 ;;
  esac
  printf '%s' "${surface:-unrecognized}"
}

# Usage: fetch_access_token <deadline>
#
# Runs `"$CFG_ADS_TOKEN_COMMAND" token --base-url "$CFG_REMOTE_HOOKS_BASE_URL"` and sets ACCESS_TOKEN to the token
# it prints. On failure ACCESS_TOKEN is empty, TOKEN_ERROR holds a fixed reason and the function
# returns 1. Called directly, not in $(...), so both variables reach the caller.
#
# Neither macOS nor every Linux has timeout(1), so the command runs behind a pipe that is read
# with `read -t` until <deadline> (a value of $SECONDS): a hung command, or a descendant still
# holding its stdout, cannot hold the hook past it. The command's stderr is discarded, so nothing
# it prints reaches the agent, and its stdout (the token) is never echoed.
fetch_access_token() {
  local deadline=$1
  local pid_marker="__SNYK_AGENT_GUARD_TOKEN_PID__=" exit_marker="__SNYK_AGENT_GUARD_TOKEN_EXIT__="
  local remaining line pid="" status="" token="" lines=0
  ACCESS_TOKEN=""
  TOKEN_ERROR=""
  exec 3< <(
    exec </dev/null 2>/dev/null
    # The child prints its own PID before it execs the token command, so the marker cannot land
    # inside the token (bash 3.2 has no BASHPID; exec keeps the PID).
    "$BASH" -c 'printf "\n%s%d\n" "$1" "$$"; shift; exec "$@"' bash "$pid_marker" \
      "$CFG_ADS_TOKEN_COMMAND" token --base-url "$CFG_REMOTE_HOOKS_BASE_URL" &
    child=$!
    child_status=0
    wait "$child" || child_status=$?
    printf '\n%s%d\n' "$exit_marker" "$child_status"
  )
  while :; do
    remaining=$(( deadline - SECONDS ))
    (( remaining > 0 )) || break
    IFS= read -r -t "$remaining" -u 3 line || break
    line="${line%$'\r'}"
    case "$line" in
      "$pid_marker"*) pid="${line#"$pid_marker"}" ;;
      "$exit_marker"*) status="${line#"$exit_marker"}"; break ;;
      "") ;;
      *) token="$line"; lines=$(( lines + 1 )) ;;
    esac
  done
  exec 3<&-
  if [[ -z "$status" ]]; then
    [[ -z "$pid" ]] || kill -TERM "$pid" 2>/dev/null || true
    TOKEN_ERROR="token command did not finish in time"
    return 1
  fi
  if [[ "$status" != "0" ]]; then
    TOKEN_ERROR="token command failed (exit ${status})"
    return 1
  fi
  # The token goes into a curl config line in double quotes, so anything that would need
  # escaping there is refused rather than escaped.
  if (( lines != 1 )) || [[ "$token" == *[[:space:][:cntrl:]\"\\]* ]]; then
    TOKEN_ERROR="token command printed no single access token"
    return 1
  fi
  ACCESS_TOKEN="$token"
}

# ---------------------------------------------------------------------------
# Main hook logic
# ---------------------------------------------------------------------------

hook_main() {
  local client=""

  # Parse arguments
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --client) client="${2:-}"; shift 2 ;;
      *) shift ;;
    esac
  done

  [[ -n "$client" ]] || die "Missing required argument: --client <claude-code|cursor|codex|github-copilot>"

  load_config "$client"
  local machine_identity=0 pushkey="$CFG_PUSH_KEY"
  # A push key wins over ADS_TOKEN_COMMAND (see the header).
  if [[ -z "$pushkey" && -n "$CFG_ADS_TOKEN_COMMAND" ]]; then
    machine_identity=1
    # Machine identity needs ADS_TOKEN_COMMAND, REMOTE_HOOKS_BASE_URL and TENANT_ID.
    [[ -n "$CFG_REMOTE_HOOKS_BASE_URL" && -n "$CFG_TENANT_ID" ]] || fail_open "$client"
    # A bare name would be looked up in the agent's PATH.
    [[ "$CFG_ADS_TOKEN_COMMAND" == /* ]] || fail_open "$client"
    # One from the environment must also be an existing executable file. The file is trusted.
    if (( CFG_TOKEN_COMMAND_FROM_ENV )); then
      [[ -f "$CFG_ADS_TOKEN_COMMAND" && -x "$CFG_ADS_TOKEN_COMMAND" ]] || fail_open "$client"
    fi
    # Tenant ids are UUIDs; one that would need escaping in the URL path is refused.
    [[ "$CFG_TENANT_ID" =~ ^[A-Za-z0-9._~-]+$ ]] || fail_open "$client"
  else
    [[ -n "$CFG_REMOTE_HOOKS_BASE_URL" && -n "$pushkey" ]] || fail_open "$client"
  fi
  [[ -n "$CFG_MACHINE_ID" ]] || fail_open "$client"

  local cli_version user_agent
  cli_version="$AGENT_SCAN_VERSION"
  # Only a copy install never filled in still holds the placeholder, and the literal must
  # not reach the wire. This sits outside the variables section on purpose: substituting
  # over it would rewrite the very literal it tests for.
  if [[ "$cli_version" == "__AGENT_SCAN_VERSION__" ]]; then
    cli_version="unknown"
  fi
  user_agent="snyk/snyk-agent-guard.sh Agent Scan v${cli_version}"

  # Determine endpoint based on client
  local endpoint
  case "$client" in
    claude-code) endpoint="/hidden/agent-monitor/hooks/claude-code" ;;
    cursor) endpoint="/hidden/agent-monitor/hooks/cursor" ;;
    codex) endpoint="/hidden/agent-monitor/hooks/codex" ;;
    github-copilot) endpoint="/hidden/agent-monitor/hooks/github-copilot" ;;
    *) die "Unknown client: ${client}. Expected claude-code, cursor, codex, or github-copilot." ;;
  esac

  local url
  if (( machine_identity )); then
    url="${CFG_REMOTE_HOOKS_BASE_URL%/}/hidden/tenants/${CFG_TENANT_ID}${endpoint#/hidden}?version=${VERSION}"
  else
    url="${CFG_REMOTE_HOOKS_BASE_URL}${endpoint}?version=${VERSION}"
  fi

  # Read payload from stdin
  local payload
  payload="$(cat)"
  [[ -n "$payload" ]] || die "Expected JSON payload on stdin"

  command -v base64 >/dev/null 2>&1 || die "Missing required dependency: base64"
  command -v curl >/dev/null 2>&1 || die "Missing required dependency: curl"

  # Base64 encode
  local encoded_body
  encoded_body="base64:$(printf '%s' "$payload" | base64 | tr -d '\n')"

  # Build X-User header
  local hostname username x_user machine_serial
  hostname="$(get_hostname)"
  username="$(get_username)"
  machine_serial=null
  if [[ -n "$CFG_MACHINE_SERIAL" ]]; then
    machine_serial="$(json_quote "$CFG_MACHINE_SERIAL")"
  fi

  x_user="$(printf '{"hostname":%s,"machine_serial":%s,"username":%s,"identifier":%s,"cli_version":%s' \
    "$(json_quote "$hostname")" "$machine_serial" "$(json_quote "$username")" \
    "$(json_quote "$CFG_MACHINE_ID")" "$(json_quote "$cli_version")")"
  if [[ -n "$CFG_INSTALL_SOURCE" ]]; then x_user+=",\"install_source\":$(json_quote "$CFG_INSTALL_SOURCE")"; fi
  if [[ -n "$CFG_INSTALL_MODE" ]]; then x_user+=",\"install_mode\":$(json_quote "$CFG_INSTALL_MODE")"; fi
  if [[ -n "$CFG_OS" ]]; then x_user+=",\"os\":$(json_quote "$CFG_OS")"; fi
  if [[ -n "$CFG_ARCH" ]]; then x_user+=",\"arch\":$(json_quote "$CFG_ARCH")"; fi
  x_user+='}'

  # Execute request
  local resp body http_code marker
  marker="__SNYK_AGENT_SCAN_HOOK_HTTP_CODE__="

  # With machine identity the token command runs first, on every invocation, and its time
  # comes out of TIMEOUT_SECONDS, so the hook as a whole stays within the budget.
  local max_time=$TIMEOUT_SECONDS
  if (( machine_identity )); then
    local started=$SECONDS
    fetch_access_token $(( started + TIMEOUT_SECONDS )) || fail_open "$client" "$TOKEN_ERROR"
    max_time=$(( TIMEOUT_SECONDS - (SECONDS - started) ))
    (( max_time >= 1 )) || max_time=1
  fi

  local -a curl_args
  curl_args=(
    -sS
    -X POST
    "$url"
    --max-time "$max_time"
    -H "User-Agent: ${user_agent}"
    -H "X-User: ${x_user}"
    -H "Content-Type: text/plain"
  )
  if (( ! machine_identity )); then
    curl_args+=(-H "X-Client-Id: ${pushkey}")
  fi
  curl_args+=(--data-binary @-)
  local surface
  surface="$(get_agent_surface "$client")"
  if [[ -n "$surface" ]]; then
    curl_args+=(-H "X-Agent-Surface: ${surface}")
  fi

  local curl_status=0
  if (( machine_identity )); then
    # The Authorization header comes from a curl config read through a pipe (printf is a
    # builtin), so the token never appears in curl's argv.
    resp="$(printf '%s' "$encoded_body" | curl "${curl_args[@]}" \
      -K <(printf 'header = "Authorization: Bearer %s"\n' "$ACCESS_TOKEN") \
      -w $'\n'"${marker}%{http_code}")" || curl_status=$?
  else
    resp="$(printf '%s' "$encoded_body" | curl "${curl_args[@]}" -w $'\n'"${marker}%{http_code}")" || curl_status=$?
  fi
  # curl writes the -w marker even for a failed transfer (http code 000) and may have
  # streamed part of a body before the timeout fired, so resp is only read on success.
  if (( curl_status == 28 )); then
    fail_open "$client" "request timed out after ${max_time}s"
  elif (( curl_status != 0 )); then
    fail_open "$client" "request failed (curl exit ${curl_status})"
  fi
  http_code="${resp##*$'\n'"${marker}"}"
  body="${resp%$'\n'"${marker}"*}"

  if [[ "$http_code" =~ ^[0-9]{3}$ ]] && (( http_code >= 400 )); then
    fail_open "$client" "HTTP ${http_code}"
  fi

  printf '%s' "$body"
}

hook_main "$@"

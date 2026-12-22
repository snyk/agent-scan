#
# Thin-client hook handler for forwarding agent hook events to Evo Agent Guard.
# Supports Claude Code, Cursor, Codex, and Github Copilot via the -Client argument.
#
# Usage:
#   powershell -NoProfile -File snyk-agent-guard.ps1 -Client claude-code
#   powershell -NoProfile -File snyk-agent-guard.ps1 -Client claude-code -PushKey '...' -RemoteUrl 'https://...' -MachineId '...'
#
# Values are read from snyk-agent-guard.conf next to this script, written by
# `snyk-agent-scan guard install` (see the Configuration section below), and the file wins: a
# key it contains is used even when empty, and guard install writes every key, so an installed
# file pins all values. Only a key the file does not contain, or every key when there is no
# file, comes from the parameter (-PushKey, -RemoteUrl, -MachineId, -MachineSerial,
# -TokenCommand, -TenantId) and then from the environment (PUSH_KEY, or PUSHKEY when PUSH_KEY
# is unset; REMOTE_HOOKS_BASE_URL, MACHINE_ID, MACHINE_SERIAL, ADS_TOKEN_COMMAND, TENANT_ID).
# Such a REMOTE_HOOKS_BASE_URL must be https to snyk.io or a subdomain, and such an
# ADS_TOKEN_COMMAND the fully qualified path of an existing file. A -TokenCommand parameter
# outranks a push key from the environment. A file that exists but can't be read fails open,
# and so does a missing, empty or invalid required value (see below), so a lost or broken
# configuration does not block the agent.
#
# Reads a JSON payload from stdin and POSTs it (base64-encoded) to the Agent Guard endpoint.
#
# Two auth modes, chosen by guard install and never mixed (see snyk-agent-guard.sh): the push key
# (PUSH_KEY, REMOTE_HOOKS_BASE_URL), or machine identity (ADS_TOKEN_COMMAND, REMOTE_HOOKS_BASE_URL
# and TENANT_ID). With machine identity every run calls
# `<token command> token --base-url <remote url>` and POSTs to the tenant route with the token as
# a bearer token. A push key wins: when PUSH_KEY is set, ADS_TOKEN_COMMAND is ignored. Machine
# identity applies when no push key is set and ADS_TOKEN_COMMAND is; a missing value then fails
# open. A token command that fails, times out or prints anything other than one token
# fails open like an unreachable API; there is no fallback to the push key. The token is never
# logged and never put on a command line.
#
# The request is bounded by $TIMEOUT_SECONDS below. Transport and HTTP failures, that timeout
# included, fail open: exit 0, one line on stderr, and on stdout a systemMessage JSON object
# for the clients whose hook output defines one (Claude Code, Codex) so the user is told
# that Agent Guard did not validate the action; nothing on stdout for the others. A missing,
# unreadable or incomplete configuration fails open the same way. Errors in the hook command
# itself exit 1.
#
# Requirements: PowerShell 5.1+ (built-in on Windows 10+)
#
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("claude-code","cursor","codex","github-copilot")]
    [string]$Client,

    # Used for a key the configuration file does not contain (see the header).
    [string]$PushKey,
    [string]$RemoteUrl,
    [string]$MachineId,
    [string]$MachineSerial,

    # Hook commands written by earlier versions pass these for machine identity.
    [string]$TokenCommand,
    [string]$TenantId
)

$ErrorActionPreference = "Stop"

# Agent-scan CLI version (replaced by the release pipeline).
$AGENT_SCAN_VERSION = "__AGENT_SCAN_VERSION__"

# Hook API version. agent-monitor publishes both hook routes (push key and tenant) under it.
$VERSION = "2025-11-11"

# Timeout, in seconds, for the whole request (same reasoning as snyk-agent-guard.sh: the
# agent caps the hook at 65 s and agent-monitor may legitimately take ~50 s to answer). With
# machine identity the token command's time comes out of it too.
$TIMEOUT_SECONDS = 60

# What the user is told when the hook fails open. Embedded in JSON verbatim, so it must stay
# free of double quotes, backslashes and control characters (pinned by a test).
$FAIL_OPEN_MESSAGE = "Unable to reach Snyk Evo to validate agent behavior. Please check your network and configuration and try again."

# Clients whose hook output schema defines systemMessage, a warning the agent shows the
# user (see supports_system_message in snyk-agent-guard.sh for why Cursor and Copilot must
# get nothing on stdout).
$SYSTEM_MESSAGE_CLIENTS = @("claude-code", "codex")

# Transport and HTTP failures, and a configuration that can't be used, must not block the
# agent (see snyk-agent-guard.sh): exit 0, the user-facing sentence plus the technical reason
# on stderr, and the sentence as a systemMessage on stdout only where the client renders it.
# [Console]::Error is used instead of Write-Error, which $ErrorActionPreference = "Stop" would
# turn into a terminating error, a multi-line ErrorRecord and exit code 1. Errors in the hook
# command itself (no payload) keep Write-Error and exit 1.
function FailOpen([string]$reason = "") {
    $detail = if ($reason) { "$reason; " } else { "" }
    [Console]::Error.WriteLine("snyk-agent-guard: $FAIL_OPEN_MESSAGE (${detail}failing open)")
    if ($SYSTEM_MESSAGE_CLIENTS -contains $Client) {
        [Console]::Out.WriteLine('{"systemMessage":"' + $FAIL_OPEN_MESSAGE + '"}')
    }
    exit 0
}

# Windows PowerShell 5.1 (.NET Framework) throws on a path with characters such as " < > |,
# which under "Stop" would end the hook with exit 1 (a deny in Copilot) instead of failing open.
function Test-RootedPath([string]$path) { try { [System.IO.Path]::IsPathRooted($path) } catch { $false } }
# File.Exists returns one bool and never throws: $false for a directory or an invalid path. A
# try/catch around Test-Path was not enough on 5.1: for such a path the check passed (most likely
# Test-Path emitted $false and then raised, and the two values made an array that counts as true).
function Test-ExistingFile([string]$path) { [System.IO.File]::Exists($path) }

# Runs `<command> token --base-url <base url>` for at most $timeoutSeconds and returns the
# access token it prints. Throws with a fixed reason when the command cannot start, fails, does
# not finish in time or prints anything other than one token. The token only ever travels
# through the child's stdout; its stderr is read and dropped so nothing it prints reaches the
# agent.
function Get-AccessToken([string]$command, [string]$baseUrl, [int]$timeoutSeconds) {
    $process = $null
    # The base URL goes into a hand-quoted argument string; guard install refuses one that would
    # need escaping there, and so does this.
    if ($baseUrl -match '["\\\s]') {
        throw "REMOTE_HOOKS_BASE_URL is not a plain URL"
    }
    try {
        $startInfo = New-Object System.Diagnostics.ProcessStartInfo
        $startInfo.FileName = $command
        $startInfo.Arguments = 'token --base-url "' + $baseUrl + '"'
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardInput = $true
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        try {
            $process = [System.Diagnostics.Process]::Start($startInfo)
        } catch {
            throw "token command could not run"
        }
        $process.StandardInput.Close()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $null = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($timeoutSeconds * 1000)) {
            try { $process.Kill() } catch { }
            throw "token command did not finish in time"
        }
        if ($process.ExitCode -ne 0) {
            throw "token command failed (exit $($process.ExitCode))"
        }
        if (-not $stdout.Wait(1000)) {
            throw "token command output did not finish"
        }
        $token = $stdout.Result.Trim()
        if (-not $token -or $token -match '\s') {
            throw "token command printed no single access token"
        }
        return $token
    } finally {
        if ($process) { $process.Dispose() }
    }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Installation configuration, written by `snyk-agent-scan guard install` next to this
# script.
$ConfigFile = Join-Path $PSScriptRoot "snyk-agent-guard.conf"
# The endpoint an environment may name: https to snyk.io or a subdomain. The
# configuration file is trusted and not checked, so a local endpoint goes there.
$EnvUrlPattern = '^https://([A-Za-z0-9-]+\.)*snyk\.io(:[0-9]+)?(/.*)?$'
$Config = @{}
if (Test-Path -LiteralPath $ConfigFile) {
    # The file's values can't be known, so nothing falls back. Fails open like an unreachable
    # API: exiting 1 would block the agent (Copilot denies the tool call).
    if (-not (Test-Path -LiteralPath $ConfigFile -PathType Leaf)) {
        FailOpen
    }
    try {
        $configLines = @(Get-Content -LiteralPath $ConfigFile -Encoding UTF8)
    } catch {
        FailOpen
    }
    foreach ($line in $configLines) {
        $parts = $line.Split([char[]]@('='), 2)
        if ($parts.Count -eq 2) { $Config[$parts[0]] = $parts[1] }
    }
}

# A key in the file wins even when empty; only an absent one comes from the parameter, then
# the environment.
function Resolve-Value([string]$key, [string]$parameter, [string]$fromEnv) {
    if ($Config.ContainsKey($key)) { return $Config[$key] }
    if ($parameter) { return $parameter }
    return $fromEnv
}
# PUSHKEY stands in only for an unset PUSH_KEY. As in earlier versions, a -TokenCommand
# parameter outranks a push key from the environment, so the environment can't switch a
# machine-identity command to the push key.
$tokenCommandParam = $TokenCommand -and -not $Config.ContainsKey("ADS_TOKEN_COMMAND")
$envPushKey = if ($tokenCommandParam) { "" } elseif (Test-Path Env:PUSH_KEY) { $env:PUSH_KEY } else { $env:PUSHKEY }
$PushKey = Resolve-Value "PUSH_KEY" $PushKey $envPushKey
$urlFromFile = $Config.ContainsKey("REMOTE_HOOKS_BASE_URL")
$RemoteUrl = Resolve-Value "REMOTE_HOOKS_BASE_URL" $RemoteUrl $env:REMOTE_HOOKS_BASE_URL
if (-not $urlFromFile -and $RemoteUrl -and $RemoteUrl -cnotmatch $EnvUrlPattern) {
    # Not from the file, which is trusted and never checked.
    FailOpen
}
$MachineId = Resolve-Value "MACHINE_ID" $MachineId $env:MACHINE_ID
$MachineSerial = Resolve-Value "MACHINE_SERIAL" $MachineSerial $env:MACHINE_SERIAL
# Machine identity falls back too, so earlier versions' commands keep working without a file.
# A token command from elsewhere is checked harder (below), because the hook runs it every time.
$tokenCommandFromFile = $Config.ContainsKey("ADS_TOKEN_COMMAND")
$TokenCommand = Resolve-Value "ADS_TOKEN_COMMAND" $TokenCommand $env:ADS_TOKEN_COMMAND
$TenantId = Resolve-Value "TENANT_ID" $TenantId $env:TENANT_ID

# A push key wins over machine identity (see the header).
$machineIdentity = (-not $PushKey) -and [bool]$TokenCommand
# A missing or invalid value fails open, like a lost configuration file (see FailOpen).
if (-not $RemoteUrl) { FailOpen }
if ($machineIdentity) {
    # Machine identity needs ADS_TOKEN_COMMAND, REMOTE_HOOKS_BASE_URL and TENANT_ID.
    if (-not $TenantId) { FailOpen }
    # A bare name would be looked up in PATH and the current directory.
    if (-not (Test-RootedPath $TokenCommand)) { FailOpen }
    # One from a parameter or the environment must also be fully qualified (IsPathRooted accepts a
    # drive-relative C:name, which resolves against the working directory) and an existing file.
    # The file is trusted.
    if (-not $tokenCommandFromFile) {
        $qualified = if ([System.IO.Path]::DirectorySeparatorChar -eq '\') {
            $TokenCommand -match '^([A-Za-z]:[\\/]|[\\/]{2})'
        } else {
            $TokenCommand.StartsWith('/')
        }
        if (-not $qualified -or -not (Test-ExistingFile $TokenCommand)) { FailOpen }
    }
    # Tenant ids are UUIDs; one that would need escaping in the URL path is refused.
    if ($TenantId -notmatch '^[A-Za-z0-9._~-]+$') { FailOpen }
} elseif (-not $PushKey) {
    FailOpen
}
if (-not $MachineId) { FailOpen }

switch ($Client) {
    "claude-code" {
        $endpoint = "/hidden/agent-monitor/hooks/claude-code"
    }
    "cursor" {
        $endpoint = "/hidden/agent-monitor/hooks/cursor"
    }
    "codex" {
        $endpoint = "/hidden/agent-monitor/hooks/codex"
    }
    "github-copilot" {
        $endpoint = "/hidden/agent-monitor/hooks/github-copilot"
    }
}

$cliVersion = $AGENT_SCAN_VERSION
# Only a copy install never filled in still holds the placeholder, and the literal must
# not reach the wire. This sits outside the variables section on purpose: substituting
# over it would rewrite the very literal it tests for.
if ($cliVersion -eq '__AGENT_SCAN_VERSION__') {
    $cliVersion = "unknown"
}
$userAgent = "snyk/snyk-agent-guard.ps1 Agent Scan v$cliVersion"
if ($machineIdentity) {
    $url = "$($RemoteUrl.TrimEnd('/'))/hidden/tenants/${TenantId}$($endpoint.Substring('/hidden'.Length))?version=$VERSION"
} else {
    $url = "${RemoteUrl}${endpoint}?version=$VERSION"
}

# Read payload from stdin as UTF-8 (strips BOM automatically)
$reader = New-Object System.IO.StreamReader([Console]::OpenStandardInput(), [System.Text.Encoding]::UTF8, $true)
$payload = $reader.ReadToEnd().Trim()
if (-not $payload) {
    Write-Error "Expected JSON payload on stdin"
    exit 1
}

# Base64 encode
$bytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
$encoded = [System.Convert]::ToBase64String($bytes)
$body = "base64:$encoded"

# Build X-User header
$hostname = try { [System.Net.Dns]::GetHostName() } catch { "unknown" }
$username = try { [System.Environment]::UserName } catch { "unknown" }

$serial = if ($MachineSerial) { $MachineSerial } else { $null }
$xUser = @{
    hostname = $hostname
    username = $username
    identifier = $MachineId
    cli_version = $cliVersion
    machine_serial = $serial
} | ConvertTo-Json -Compress

# With machine identity the token command runs first, on every invocation, and its time comes
# out of $TIMEOUT_SECONDS, so the hook as a whole stays within the budget.
$requestTimeout = $TIMEOUT_SECONDS
$accessToken = $null
if ($machineIdentity) {
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $accessToken = Get-AccessToken $TokenCommand $RemoteUrl $TIMEOUT_SECONDS
    } catch {
        FailOpen "$($_.Exception.Message)"
    }
    $requestTimeout = [Math]::Max(1, $TIMEOUT_SECONDS - [int][Math]::Ceiling($stopwatch.Elapsed.TotalSeconds))
}

# GetEnvironmentVariables preserves the difference between empty and absent markers.
function Get-AgentSurface([string]$HookClient) {
    $surfaceEnv = [Environment]::GetEnvironmentVariables()
    switch ($HookClient) {
        "claude-code" {
            $entrypoint = $surfaceEnv["CLAUDE_CODE_ENTRYPOINT"]
            if ($null -eq $entrypoint) { return }
            switch -CaseSensitive ($entrypoint) {
                { $_ -cin ("cli", "sdk-cli") } { return "cli" }
                "claude-desktop" { return "desktop" }
                "claude-vscode" { return "vscode" }
            }
        }
        "codex" {
            $originator = $surfaceEnv["CODEX_INTERNAL_ORIGINATOR_OVERRIDE"]
            if ($null -eq $originator) { return }
            switch -CaseSensitive ($originator) {
                "Codex Desktop" { return "desktop" }
                "codex_vscode" { return "vscode" }
            }
        }
        "cursor" {
            $invocation = $surfaceEnv["CURSOR_INVOKED_AS"]
            $mode = $surfaceEnv["CURSOR_CLI_MODE"]
            if ($surfaceEnv["CURSOR_AGENT_SOCKET"]) { return "cloud" }
            if ($invocation -cin ("agent", "cursor-agent")) { return "cli" }
            if ($null -eq $invocation -and $mode -ceq "local") { return "desktop" }
            if ($null -eq $invocation -and $null -eq $mode -and $null -eq $surfaceEnv["CURSOR_CLI"]) { return }
        }
        "github-copilot" {
            $agent = $surfaceEnv["AI_AGENT"]
            $cli = $surfaceEnv["COPILOT_CLI"]
            if ($agent -ceq "github_copilot_vscode_agent") { return "vscode" }
            if ($agent -ceq "github_copilot_app_agent") { return "desktop" }
            if ($null -eq $agent -and $cli -ceq "1") { return "cli" }
            if ($agent -clike "github_copilot_*" -or $cli) { return "copilot" }
            if ($null -eq $agent -and $null -eq $cli) { return }
        }
        default { return }
    }
    return "unrecognized"
}

# Execute request. Any failure past this point fails open; see FailOpen.
try {
    $headers = @{
        "User-Agent"   = $userAgent
        "X-User"       = $xUser
        "Content-Type" = "text/plain"
    }
    if ($machineIdentity) {
        $headers["Authorization"] = "Bearer $accessToken"
    } else {
        $headers["X-Client-Id"] = $PushKey
    }
    $surface = Get-AgentSurface $Client
    if ($surface) {
        $headers["X-Agent-Surface"] = $surface
    }
    $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($body)
    $response = Invoke-WebRequest -Uri $url -Method POST -Body $bodyBytes -Headers $headers `
        -UseBasicParsing -TimeoutSec $requestTimeout
} catch {
    $ex = $_.Exception
    $statusCode = 0
    if ($ex.Response) {
        try { $statusCode = [int]$ex.Response.StatusCode } catch { $statusCode = 0 }
    }
    if ($statusCode -ge 400) {
        FailOpen "HTTP $statusCode"
    }
    # Windows PowerShell 5.1 surfaces -TimeoutSec as a WebException with Status Timeout;
    # PowerShell 7 raises an OperationCanceledException instead. -TimeoutSec bounds the
    # connection and the wait for response headers; a body that stalls afterwards is left
    # to the agent's own hook timeout.
    $timedOut = (
        ($ex -is [System.Net.WebException] -and $ex.Status -eq [System.Net.WebExceptionStatus]::Timeout) -or
        ($ex -is [System.OperationCanceledException])
    )
    if ($timedOut) {
        FailOpen "request timed out after ${requestTimeout}s"
    }
    FailOpen "request failed: $($ex.Message)"
}
Write-Output $response.Content

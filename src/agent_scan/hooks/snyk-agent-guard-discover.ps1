#
# Session-start discovery trampoline for Snyk Agent Guard (Windows).
# Sets the environment expected by `guard discover` and hands it this process's
# stdin, from which it reads the hook payload.
#
# Usage:
#   powershell -NoProfile -File snyk-agent-guard-discover.ps1 -Client claude-code -Scope servers
#
# Values are read from snyk-agent-guard.conf next to this script, written by
# `snyk-agent-scan guard install`, with the same rule as snyk-agent-guard.ps1: a key the file
# contains wins even when empty, and only an absent one comes from the parameter and then the
# environment. Such a REMOTE_HOOKS_BASE_URL must be an https Snyk host, and such an
# ADS_TOKEN_COMMAND the fully qualified path of an existing file. A file that can't be read ends
# discovery quietly.
#
# AGENT_SCAN_COMMAND must be the absolute path of an existing file, wherever it comes from. It
# is run as that file and never evaluated; a relative path would resolve against the agent's
# working directory, which is the repository. Any other value skips discovery with one line on
# stderr.
#
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("claude-code","cursor","codex","github-copilot")]
    [string]$Client,

    [Parameter(Mandatory=$false)]
    [ValidateSet("servers","skills","all")]
    [string]$Scope = "servers",

    # Used for a key the configuration file does not contain (see the header).
    [string]$PushKey,
    [string]$RemoteUrl,
    [string]$MachineId,
    [string]$MachineSerial,
    [string]$AgentScanCommand,

    # Hook commands written by earlier versions pass these for machine identity.
    [string]$TokenCommand,
    [string]$TenantId
)

$ErrorActionPreference = "Stop"

$ConfigFile = Join-Path $PSScriptRoot "snyk-agent-guard.conf"
# Same rule as snyk-agent-guard.ps1.
$EnvUrlPattern = '^https://([A-Za-z0-9-]+\.)*snyk\.io(:[0-9]+)?(/.*)?$'
$Config = @{}
if (Test-Path -LiteralPath $ConfigFile) {
    # Session-start discovery is best-effort: a file that can't be read ends it quietly, as in
    # snyk-agent-guard-discover.sh.
    if (-not (Test-Path -LiteralPath $ConfigFile -PathType Leaf)) { exit 0 }
    try {
        $lines = Get-Content -LiteralPath $ConfigFile -Encoding UTF8
    } catch {
        exit 0
    }
    foreach ($line in $lines) {
        $parts = $line.Split([char[]]@('='), 2)
        if ($parts.Count -eq 2) { $Config[$parts[0]] = $parts[1] }
    }
}

# A key in the file wins even when empty; only an absent one comes from the parameter, then
# the environment (as in snyk-agent-guard.ps1).
function Resolve-Value([string]$key, [string]$parameter, [string]$fromEnv) {
    if ($Config.ContainsKey($key)) { return $Config[$key] }
    if ($parameter) { return $parameter }
    return $fromEnv
}
# As in snyk-agent-guard.ps1, a -TokenCommand parameter outranks a push key from the
# environment.
$tokenCommandParam = $TokenCommand -and -not $Config.ContainsKey("ADS_TOKEN_COMMAND")
$envPushKey = if ($tokenCommandParam) { "" } elseif (Test-Path Env:PUSH_KEY) { $env:PUSH_KEY } else { $env:PUSHKEY }
$Values = @{
    PUSH_KEY = Resolve-Value "PUSH_KEY" $PushKey $envPushKey
    REMOTE_HOOKS_BASE_URL = Resolve-Value "REMOTE_HOOKS_BASE_URL" $RemoteUrl $env:REMOTE_HOOKS_BASE_URL
    MACHINE_ID = Resolve-Value "MACHINE_ID" $MachineId $env:MACHINE_ID
    MACHINE_SERIAL = Resolve-Value "MACHINE_SERIAL" $MachineSerial $env:MACHINE_SERIAL
    AGENT_SCAN_COMMAND = Resolve-Value "AGENT_SCAN_COMMAND" $AgentScanCommand $env:AGENT_SCAN_COMMAND
    ADS_TOKEN_COMMAND = Resolve-Value "ADS_TOKEN_COMMAND" $TokenCommand $env:ADS_TOKEN_COMMAND
    TENANT_ID = Resolve-Value "TENANT_ID" $TenantId $env:TENANT_ID
}
# Windows PowerShell 5.1 (.NET Framework) throws on a path with characters such as " < > |,
# which under "Stop" would end discovery with exit 1 instead of skipping it.
# File.Exists returns one bool and never throws: $false for a directory or an invalid path. A
# try/catch around Test-Path was not enough on 5.1: for such a path the check passed (most likely
# Test-Path emitted $false and then raised, and the two values made an array that counts as true).
function Test-ExistingFile([string]$path) { [System.IO.File]::Exists($path) }
# Fully qualified only: IsPathRooted would also accept a drive-relative C:name, which resolves
# against the working directory.
function Test-FullyQualified([string]$path) {
    if ([System.IO.Path]::DirectorySeparatorChar -eq '\') { return $path -match '^([A-Za-z]:[\\/]|[\\/]{2})' }
    return $path.StartsWith('/')
}
# A missing or empty URL, from any source, would make `guard discover` fall back to its
# default API, and one that isn't from the file must be a Snyk host, so either ends here, as
# the forwarder fails open.
$url = $Values["REMOTE_HOOKS_BASE_URL"]
if (-not $url) { exit 0 }
if (-not $Config.ContainsKey("REMOTE_HOOKS_BASE_URL") -and $url -cnotmatch $EnvUrlPattern) { exit 0 }
# Without a push key from the file, a parameter or the environment must supply a push key or a
# machine identity, or there is nothing to authenticate with.
$token = $Values["ADS_TOKEN_COMMAND"]
if (-not $Config.ContainsKey("PUSH_KEY") -and -not $Values["PUSH_KEY"] -and -not $token) { exit 0 }
# As in snyk-agent-guard.ps1, a token command from a parameter or the environment that would be
# used (no push key) must be the fully qualified path of an existing file, because it gets run.
if (-not $Values["PUSH_KEY"] -and $token -and -not $Config.ContainsKey("ADS_TOKEN_COMMAND") -and
    (-not (Test-FullyQualified $token) -or -not (Test-ExistingFile $token))) { exit 0 }
# A push key wins (see snyk-agent-guard.ps1), so only the auth in use is handed on.
if ($Values["PUSH_KEY"]) {
    $Values["ADS_TOKEN_COMMAND"] = ""
    $Values["TENANT_ID"] = ""
}

# Every value is set, even when empty (which removes it): an inherited one must not stand in
# for the one resolved above. `guard discover` uses the push key when PUSH_KEY is set,
# and machine identity (ADS_TOKEN_COMMAND, TENANT_ID) otherwise, as snyk-agent-guard.ps1 does.
$env:PUSH_KEY = $Values["PUSH_KEY"]
$env:ADS_TOKEN_COMMAND = $Values["ADS_TOKEN_COMMAND"]
$env:TENANT_ID = $Values["TENANT_ID"]
$env:REMOTE_HOOKS_BASE_URL = $Values["REMOTE_HOOKS_BASE_URL"]
$env:MACHINE_ID = $Values["MACHINE_ID"]
$env:MACHINE_SERIAL = $Values["MACHINE_SERIAL"]
if (-not $env:MACHINE_ID) { exit 0 }

$cmd = $Values["AGENT_SCAN_COMMAND"]
if (-not $cmd) { exit 0 }
if (-not (Test-FullyQualified $cmd) -or -not (Test-ExistingFile $cmd)) {
    [Console]::Error.WriteLine("snyk-agent-guard: AGENT_SCAN_COMMAND must be the absolute path of an executable file; session-start discovery skipped")
    exit 0
}

$arguments = @("guard", "discover", "--client", $Client, "--scope", $Scope)

# Do not read stdin here. Invoking the binary outside a pipeline lets it inherit this
# process's stdin, so `guard discover` reads the hook payload itself under its own 5s
# cap -- matching snyk-agent-guard-discover.sh, which never touches fd 0. Reading it
# here instead would block forever on an agent that keeps the pipe open.
try {
    # Windows PowerShell 5.1 turns each line a redirected native command writes to stderr into
    # an error record, and under "Stop" the first one aborts the call, and with it discovery,
    # whenever the binary prints a warning. Its output is discarded anyway, so relax that for
    # this call only, in a child scope.
    & { $ErrorActionPreference = "Continue"; & $cmd @arguments *> $null }
} catch {
    # Session-start discovery is best-effort telemetry.
}
exit 0

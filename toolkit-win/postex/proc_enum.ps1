#Requires -Version 5.1
# ATT&CK: T1057 - Process Discovery
# OPSEC: Triggers 4104 (ScriptBlock logging). WMI query generates a WMI activity event (5857).
#        Read-only — no changes made to the system.

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

param(
    [string]$User    = "",
    [string]$Keyword = "",
    [switch]$Env,
    [switch]$Help
)

if ($Help) {
    Get-Help $MyInvocation.MyCommand.Path -Detailed
    exit 1
}

<#
.SYNOPSIS
    Process enumerator via WMI Win32_Process. No Sysinternals or external tools required.

.DESCRIPTION
    Dumps running processes with PID, owner, parent PID, and full command line using
    Get-WmiObject Win32_Process. Optionally filters by owner or keyword in command line.
    With -Env, reads each process's environment block for credential-adjacent variables.
    Color codes by owner: red = SYSTEM/TrustedInstaller, yellow = service accounts, green = users.

.PARAMETER User
    Filter output to processes owned by this username (partial match supported).

.PARAMETER Keyword
    Filter output to processes whose command line contains this string.

.PARAMETER Env
    For each matched process, show the full untruncated command line and executable path,
    and flag if the command line contains credential-adjacent patterns (password, token, etc.).
    Note: reading live env blocks requires P/Invoke — this flag uses CommandLine + ExecutablePath.

.EXAMPLE
    .\proc_enum.ps1
    .\proc_enum.ps1 -User alice
    .\proc_enum.ps1 -Keyword python
    .\proc_enum.ps1 -User SYSTEM -Env
#>

$credPattern = "password|passwd|secret|token|api.?key|credential|pwd|auth"

Write-Host "[*] Enumerating processes via WMI" -ForegroundColor Cyan
Write-Host ("")
Write-Host ("{0,-7} {1,-22} {2,-7} {3}" -f "PID", "OWNER", "PPID", "COMMAND") -ForegroundColor Cyan
Write-Host ("{0,-7} {1,-22} {2,-7} {3}" -f "---", "-----", "----", "-------") -ForegroundColor Cyan

$processes = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue
$count = 0

foreach ($proc in ($processes | Sort-Object ProcessId)) {
    $cmdline = if ($proc.CommandLine) { $proc.CommandLine.Trim() } else { $proc.Name }
    $ppid    = $proc.ParentProcessId
    $pid_    = $proc.ProcessId

    # Resolve owner
    $ownerResult = $proc.GetOwner()
    $owner = if ($ownerResult.ReturnValue -eq 0) {
        "$($ownerResult.Domain)\$($ownerResult.User)"
    } else {
        "SYSTEM"
    }

    # Filters
    if ($User    -ne "" -and $owner   -notmatch [regex]::Escape($User))    { continue }
    if ($Keyword -ne "" -and $cmdline -notmatch [regex]::Escape($Keyword)) { continue }

    $color = switch -Regex ($owner) {
        "SYSTEM|TrustedInstaller|NT AUTHORITY" { "Red"    }
        "LOCAL SERVICE|NETWORK SERVICE"        { "Yellow" }
        default                                { "Green"  }
    }

    $display = if ($cmdline.Length -gt 100) { $cmdline.Substring(0, 100) + "..." } else { $cmdline }
    Write-Host ("{0,-7} {1,-22} {2,-7} {3}" -f $pid_, $owner, $ppid, $display) -ForegroundColor $color
    $count++

    if ($Env) {
        # Full command line (untruncated) + executable path
        if ($proc.ExecutablePath) {
            Write-Host ("        Path: {0}" -f $proc.ExecutablePath) -ForegroundColor White
        }
        if ($proc.CommandLine -and $proc.CommandLine.Length -gt 100) {
            Write-Host ("        Full cmdline: {0}" -f $proc.CommandLine) -ForegroundColor White
        }
        # Flag credential patterns in command line arguments
        if ($proc.CommandLine -match $credPattern) {
            Write-Host "        [!] Credential pattern in command line" -ForegroundColor Red
        }
    }
}

Write-Host ""
Write-Host "[*] $count process(es) listed." -ForegroundColor Cyan

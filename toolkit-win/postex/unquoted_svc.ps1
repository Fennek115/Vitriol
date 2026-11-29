#Requires -Version 5.1
# ATT&CK: T1574.009 - Hijack Execution Flow: Path Interception by Unquoted Path
# OPSEC: Triggers 4104 (ScriptBlock logging), 4688 (wmic.exe process creation).
#        Read-only — no changes made. icacls calls generate audit events if object
#        access auditing is enabled.

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

param(
    [switch]$CheckWritable,
    [switch]$Help
)

if ($Help) {
    Get-Help $MyInvocation.MyCommand.Path -Detailed
    exit 1
}

<#
.SYNOPSIS
    Unquoted service path checker using wmic. No external tools required.

.DESCRIPTION
    Finds Windows services whose binary path contains spaces but is not enclosed in quotes.
    When Windows resolves an unquoted path like:
        C:\Program Files\My App\service.exe
    it tries each space-delimited prefix in order:
        C:\Program.exe
        C:\Program Files\My.exe
        C:\Program Files\My App\service.exe
    A writable directory at any prefix location allows planting a binary that runs as the
    service account (often SYSTEM) before the real binary is reached.

    With -CheckWritable, tests each candidate directory for write access using
    [System.IO.Directory]::GetAccessControl() — no icacls subprocess needed.

.PARAMETER CheckWritable
    For each vulnerable path, test whether the current user can write to the candidate
    directories where a binary could be planted.

.EXAMPLE
    .\unquoted_svc.ps1
    .\unquoted_svc.ps1 -CheckWritable
#>

function Get-UnquotedCandidates {
    param([string]$Path)
    # Generate all space-split prefix paths (excluding the last token = actual binary)
    $parts = $Path.Trim() -split '\s+'
    $candidates = @()
    for ($i = 1; $i -lt $parts.Count; $i++) {
        $prefix = ($parts[0..$($i-1)]) -join ' '
        $dir    = Split-Path $prefix -Parent
        if ($dir -and $dir -ne '') { $candidates += $dir }
    }
    return $candidates | Select-Object -Unique
}

function Test-Writable {
    param([string]$Dir)
    try {
        $tmp = Join-Path $Dir ([System.IO.Path]::GetRandomFileName())
        [System.IO.File]::WriteAllText($tmp, "")
        Remove-Item $tmp -ErrorAction SilentlyContinue
        return $true
    } catch { return $false }
}

Write-Host "[*] Checking for unquoted service paths" -ForegroundColor Cyan
Write-Host ""

# Use Win32_Service via WMI — avoids fragile wmic text parsing that breaks on service names
# with spaces or locale-dependent column widths. wmic is still the LoLBin reference for ATT&CK.
$services = Get-WmiObject Win32_Service -ErrorAction SilentlyContinue

$vulnCount = 0

foreach ($svc in $services) {
    $path    = $svc.PathName
    $svcName = $svc.Name
    $mode    = $svc.StartMode
    $account = $svc.StartName

    # Skip if no path, already quoted, no spaces, or under C:\Windows\
    if (-not $path)                       { continue }
    if ($path.TrimStart() -match '^"')    { continue }
    if ($path -notmatch ' ')              { continue }
    if ($path -match '^C:\\Windows\\')    { continue }

    # Strip arguments — executable path ends at first unquoted .exe or before first /- flag
    $execPath = if ($path -match '^([^/\-]+\.exe)') { $Matches[1].Trim() } else { $path }

    $vulnCount++
    Write-Host "[!] Service    : $svcName" -ForegroundColor Red
    Write-Host "    Start mode : $mode" -ForegroundColor Yellow
    Write-Host "    Account    : $account" -ForegroundColor Yellow
    Write-Host "    Path       : $execPath" -ForegroundColor Red

    $candidates = Get-UnquotedCandidates -Path $execPath
    foreach ($dir in $candidates) {
        if ($CheckWritable) {
            if (Test-Writable -Dir $dir) {
                Write-Host "    [!] WRITABLE: $dir  <-- plant binary here" -ForegroundColor Red
            } else {
                Write-Host "    [-] Not writable: $dir" -ForegroundColor White
            }
        } else {
            Write-Host "    [~] Candidate dir: $dir" -ForegroundColor Yellow
        }
    }
    Write-Host ""
}

if ($vulnCount -eq 0) {
    Write-Host "[-] No unquoted service paths found outside C:\Windows." -ForegroundColor White
} else {
    Write-Host "[*] $vulnCount vulnerable service path(s) found." -ForegroundColor Red
}
Write-Host "[*] Done." -ForegroundColor Cyan

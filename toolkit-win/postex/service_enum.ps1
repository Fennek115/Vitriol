#Requires -Version 5.1
# ATT&CK: T1007 - System Service Discovery
# OPSEC: Triggers 4104 (ScriptBlock logging). sc.exe calls generate 4688 events.
#        Read-only — no services modified. icacls calls generate file system audit events
#        if object access auditing is enabled.

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

param(
    [switch]$WeakAcl,
    [switch]$Help
)

if ($Help) {
    Get-Help $MyInvocation.MyCommand.Path -Detailed
    exit 1
}

<#
.SYNOPSIS
    Service enumerator with optional weak ACL detection. No external tools required.

.DESCRIPTION
    Dumps running and auto-start services with their binary paths and service accounts.
    With -WeakAcl, checks each service binary's ACL for write permissions granted to
    non-privileged groups (Everyone, BUILTIN\Users, Authenticated Users) — a common
    privilege escalation path.

.PARAMETER WeakAcl
    After listing services, check each binary path for write permissions granted to
    low-privileged groups. Adds icacls output parsing per service binary.

.EXAMPLE
    .\service_enum.ps1
    .\service_enum.ps1 -WeakAcl
#>

$weakGroups = @("Everyone", "BUILTIN\\Users", "Authenticated Users", "NT AUTHORITY\\Authenticated Users")

function Test-WeakAcl {
    param([string]$BinaryPath)

    # Extract the executable path (strip arguments)
    $exe = if ($BinaryPath -match '^"([^"]+)"') {
        $Matches[1]
    } elseif ($BinaryPath -match '^([^\s]+)') {
        $Matches[1]
    } else {
        $BinaryPath
    }

    if (-not (Test-Path $exe -ErrorAction SilentlyContinue)) { return $false }

    $acl = & icacls $exe 2>$null
    foreach ($group in $weakGroups) {
        if ($acl -match [regex]::Escape($group) -and $acl -match '\(.*W.*\)|\(.*F.*\)|\(.*M.*\)') {
            return $true
        }
    }
    return $false
}

Write-Host "[*] Enumerating services" -ForegroundColor Cyan
Write-Host ""

$services = Get-WmiObject Win32_Service -ErrorAction SilentlyContinue |
    Sort-Object StartMode, Name

$autoCount    = 0
$manualCount  = 0
$weakAclCount = 0

foreach ($svc in $services) {
    $name      = $svc.Name
    $display   = $svc.DisplayName
    $state     = $svc.State
    $startMode = $svc.StartMode
    $account   = $svc.StartName
    $binPath   = $svc.PathName

    $stateColor = switch ($state) {
        "Running" { "Green"  }
        "Stopped" { "White"  }
        default   { "Yellow" }
    }

    $accountFlag = ""
    if ($account -match "LocalSystem|NT AUTHORITY\\SYSTEM") {
        $accountFlag = " [SYSTEM]"
        $stateColor  = if ($state -eq "Running") { "Red" } else { $stateColor }
    }

    Write-Host ("[{0,-7}] [{1,-8}] {2,-40} Account: {3}{4}" -f $state, $startMode, $name, $account, $accountFlag) -ForegroundColor $stateColor

    if ($startMode -eq "Auto")   { $autoCount++ }
    if ($startMode -eq "Manual") { $manualCount++ }

    if ($WeakAcl -and $binPath) {
        if (Test-WeakAcl -BinaryPath $binPath) {
            Write-Host "    [!] WEAK ACL on binary: $binPath" -ForegroundColor Red
            $weakAclCount++
        }
    }
}

Write-Host ""
Write-Host "[*] Auto-start: $autoCount | Manual: $manualCount | Total: $($services.Count)" -ForegroundColor Cyan
if ($WeakAcl) {
    if ($weakAclCount -gt 0) {
        Write-Host "[!] $weakAclCount service(s) with weak ACL on binary — potential hijack." -ForegroundColor Red
    } else {
        Write-Host "[-] No weak ACLs detected on service binaries." -ForegroundColor White
    }
}
Write-Host "[*] Done." -ForegroundColor Cyan

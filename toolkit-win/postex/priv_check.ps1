#Requires -Version 5.1
# ATT&CK: T1548 - Abuse Elevation Control Mechanism
# OPSEC: Triggers 4104 (ScriptBlock logging), 4688 (whoami.exe process creation).
#        Read-only enumeration — no changes made to the system.

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

param(
    [switch]$Help
)

if ($Help) {
    Get-Help $MyInvocation.MyCommand.Path -Detailed
    exit 1
}

<#
.SYNOPSIS
    Privilege and token enumerator using whoami and native .NET. No external tools required.

.DESCRIPTION
    Enumerates current user identity, group memberships, token privileges, and UAC status.
    Flags high-value privileges that directly enable privilege escalation or lateral movement.
    Also checks if the current process is elevated (high-integrity) or running as SYSTEM.

.EXAMPLE
    .\priv_check.ps1
#>

$highValuePrivs = @(
    "SeDebugPrivilege",          # Attach to any process — direct path to SYSTEM
    "SeImpersonatePrivilege",    # Token impersonation — Potato family exploits
    "SeAssignPrimaryToken",      # Assign primary token — same family as Impersonate
    "SeTakeOwnershipPrivilege",  # Take ownership of any object
    "SeLoadDriverPrivilege",     # Load arbitrary kernel drivers
    "SeRestorePrivilege",        # Write any file ignoring ACLs
    "SeBackupPrivilege",         # Read any file ignoring ACLs
    "SeTcbPrivilege",            # Act as part of OS — near-SYSTEM
    "SeCreateTokenPrivilege",    # Create arbitrary tokens
    "SeRelabelPrivilege"         # Lower integrity label on objects
)

function Get-WhoamiBlock {
    param([string]$Flag)
    & whoami $Flag 2>$null
}

# Identity
Write-Host "`n[*] Identity" -ForegroundColor Cyan
$userLine = Get-WhoamiBlock "/user"
$userLine | Select-Object -Skip 2 | ForEach-Object {
    if ($_ -match '\S') { Write-Host "    $_" -ForegroundColor Green }
}

# Elevation check via .NET WindowsPrincipal
$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$identity
$isAdmin   = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$isSystem  = $identity.IsSystem

if ($isSystem) {
    Write-Host "[!] Running as SYSTEM" -ForegroundColor Red
} elseif ($isAdmin) {
    Write-Host "[!] Elevated (high-integrity token — UAC bypassed or not applicable)" -ForegroundColor Red
} else {
    Write-Host "[-] Standard user token (medium integrity)" -ForegroundColor Yellow
}

# Groups
Write-Host "`n[*] Group memberships" -ForegroundColor Cyan
$groups = Get-WhoamiBlock "/groups"
$groups | Select-Object -Skip 2 | ForEach-Object {
    if ($_ -match '\S') {
        $line = $_.Trim()
        if ($line -match "Administrators|SYSTEM|Domain Admins|Enterprise Admins|Schema Admins|Backup Operators|Account Operators") {
            Write-Host "    [!] $line" -ForegroundColor Red
        } else {
            Write-Host "    $_" -ForegroundColor White
        }
    }
}

# Token privileges
Write-Host "`n[*] Token privileges" -ForegroundColor Cyan
$privs = Get-WhoamiBlock "/priv"
$privs | Select-Object -Skip 2 | ForEach-Object {
    if ($_ -match '\S') {
        $line = $_.Trim()
        $privName = ($line -split '\s+')[0]
        $enabled  = $line -match 'Enabled'

        if ($highValuePrivs -contains $privName) {
            if ($enabled) {
                Write-Host "    [!] $line" -ForegroundColor Red
            } else {
                Write-Host "    [~] $line  (disabled but present — may be enableable)" -ForegroundColor Yellow
            }
        } else {
            Write-Host "    $_" -ForegroundColor White
        }
    }
}

# UAC status from registry
Write-Host "`n[*] UAC configuration" -ForegroundColor Cyan
$uacKey  = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
$uacVal  = (Get-ItemProperty -Path $uacKey -Name "EnableLUA" -ErrorAction SilentlyContinue).EnableLUA
$consent = (Get-ItemProperty -Path $uacKey -Name "ConsentPromptBehaviorAdmin" -ErrorAction SilentlyContinue).ConsentPromptBehaviorAdmin

if ($uacVal -eq 0) {
    Write-Host "    [!] UAC is DISABLED — elevation is automatic for admins" -ForegroundColor Red
} else {
    Write-Host "    [-] UAC is enabled" -ForegroundColor White
    switch ($consent) {
        0 { Write-Host "    [!] Consent prompt: Elevate without prompting (auto-elevate)" -ForegroundColor Red }
        1 { Write-Host "    [-] Consent prompt: Prompt for credentials (secure desktop)" -ForegroundColor White }
        2 { Write-Host "    [-] Consent prompt: Prompt for consent (secure desktop)" -ForegroundColor White }
        5 { Write-Host "    [-] Consent prompt: Prompt for consent (non-secure desktop)" -ForegroundColor White }
        default { Write-Host "    [-] Consent prompt behavior: $consent" -ForegroundColor White }
    }
}

Write-Host "`n[*] Done." -ForegroundColor Cyan

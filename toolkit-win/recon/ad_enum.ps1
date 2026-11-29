#Requires -Version 5.1
# ATT&CK: T1018 - Remote System Discovery / T1087.002 - Account Discovery: Domain Account
#          T1069.002 - Permission Groups Discovery: Domain Groups
# OPSEC: Triggers 4104 (ScriptBlock logging), 4688 (net.exe, multiple invocations),
#        4661 (DS object access) on DC if Directory Service Access auditing is enabled.
#        5156 (Windows Filtering Platform) for LDAP traffic to DC on port 389.
#        Queries are paged at 1000 results to avoid single large LDAP query anomalies.

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

param(
    [string]$Domain  = "",
    [string]$DC      = "",
    [ValidateSet("all","users","groups","computers","trusts","policy","gpo")]
    [string]$Module  = "all",
    [string]$OutFile = "",
    [switch]$Help
)

if ($Help) {
    Get-Help $MyInvocation.MyCommand.Path -Detailed
    exit 1
}

<#
.SYNOPSIS
    Active Directory enumerator without RSAT. Uses net LoLBin + .NET DirectorySearcher.

.DESCRIPTION
    Maps the AD environment: users, groups, computers, domain trusts, password policy, and GPOs.
    Uses two complementary mechanisms — 'net' LoLBin for common queries and
    [System.DirectoryServices.DirectorySearcher] for LDAP queries. No RSAT, no AD module required.
    Results are paged at 1000 objects to avoid LDAP anomaly detection thresholds.

.PARAMETER Domain
    Target domain FQDN. Defaults to the current machine's domain.

.PARAMETER DC
    Domain controller hostname or IP. Auto-discovered if omitted.

.PARAMETER Module
    Which section to run: all | users | groups | computers | trusts | policy | gpo. Default: all.

.PARAMETER OutFile
    Append all output to this file.

.EXAMPLE
    .\ad_enum.ps1
    .\ad_enum.ps1 -Module users -OutFile ad_users.txt
    .\ad_enum.ps1 -Domain corp.local -DC 192.168.1.10 -Module groups
#>

function Write-Out {
    param([string]$Line, [string]$Color = "White")
    Write-Host $Line -ForegroundColor $Color
    if ($OutFile -ne "") { $Line | Out-File -FilePath $OutFile -Append -Encoding utf8 }
}

function Write-Header {
    param([string]$Title)
    Write-Out "`n[*] $Title" "Cyan"
    Write-Out ("─" * 60) "Cyan"
}

# ── LDAP helper ───────────────────────────────────────────────────────────────
function Get-LdapResults {
    param(
        [string]$Filter,
        [string[]]$Properties,
        [string]$SearchRoot = ""
    )

    $root = if ($SearchRoot -ne "") { $SearchRoot } else { $script:ldapRoot }
    $searcher = [System.DirectoryServices.DirectorySearcher]::new(
        [System.DirectoryServices.DirectoryEntry]::new($root)
    )
    $searcher.Filter   = $Filter
    $searcher.PageSize = 1000
    foreach ($prop in $Properties) { [void]$searcher.PropertiesToLoad.Add($prop) }

    try {
        $searcher.FindAll()
    } catch {
        Write-Out "    [-] LDAP query failed: $($_.Exception.Message)" "Red"
        return @()
    }
}

function ConvertFrom-FileTime {
    param([object]$Value)
    if ($null -eq $Value -or $Value -eq 0 -or $Value -eq [long]::MaxValue) { return "Never" }
    try { ([datetime]::FromFileTime($Value)).ToString("yyyy-MM-dd") } catch { "?" }
}

function Get-UacFlags {
    param([int]$Uac)
    $flags = @()
    if ($Uac -band 0x0002)   { $flags += "Disabled" }
    if ($Uac -band 0x0010)   { $flags += "Locked" }
    if ($Uac -band 0x0020)   { $flags += "NoPassword" }
    if ($Uac -band 0x10000)  { $flags += "NoPwdExpiry" }
    if ($Uac -band 0x400000) { $flags += "TrustedForDelegation" }
    if ($flags.Count -eq 0)  { return "" }
    return "[" + ($flags -join ",") + "]"
}

# ── Domain discovery ──────────────────────────────────────────────────────────
Write-Out "════════════════════════════════════════" "Yellow"
Write-Out "  AD ENUM — $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" "Yellow"
Write-Out "════════════════════════════════════════" "Yellow"

if ($Domain -eq "") {
    try {
        $currentDomain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        $Domain = $currentDomain.Name
        if ($DC -eq "") { $DC = $currentDomain.PdcRoleOwner.Name }
    } catch {
        Write-Out "[-] Not domain-joined or domain unreachable: $($_.Exception.Message)" "Red"
        exit 1
    }
}

$script:ldapRoot = if ($DC -ne "") { "LDAP://$DC/$Domain" } else { "LDAP://$Domain" }
$script:ldapDC   = if ($DC -ne "") { $DC } else { $Domain }

Write-Out "[*] Domain  : $Domain" "Yellow"
Write-Out "[*] DC      : $script:ldapDC" "Yellow"
Write-Out "[*] Module  : $Module" "Yellow"

# ── Password policy ───────────────────────────────────────────────────────────
function Get-Policy {
    Write-Header "Password & Lockout Policy"
    $out = & net accounts /domain 2>$null
    if ($LASTEXITCODE -eq 0) {
        $out | Where-Object { $_ -match '\S' } | ForEach-Object {
            $line = $_.Trim()
            if ($line -match "lockout|password|minimum|maximum|length" -and $line -notmatch "^The") {
                Write-Out "    $line" "White"
            }
        }
    } else {
        # LDAP fallback
        $results = Get-LdapResults -Filter "(objectClass=domain)" `
            -Properties @("minPwdLength","maxPwdAge","lockoutThreshold","lockoutDuration","pwdHistoryLength")
        foreach ($r in $results) {
            $p = $r.Properties
            Write-Out ("    Min length       : {0}" -f $p["minpwdlength"][0]) "White"
            $maxAge = [math]::Abs([long]$p["maxpwdage"][0]) / 864000000000
            Write-Out ("    Max age (days)   : {0}" -f [math]::Round($maxAge)) "White"
            Write-Out ("    Lockout threshold: {0}" -f $p["lockoutthreshold"][0]) "White"
            Write-Out ("    History          : {0}" -f $p["pwdhistorylength"][0]) "White"
        }
    }
}

# ── Users ─────────────────────────────────────────────────────────────────────
function Get-DomainUsers {
    Write-Header "Domain Users"

    $results = Get-LdapResults `
        -Filter "(&(objectClass=user)(objectCategory=person))" `
        -Properties @("samAccountName","displayName","userAccountControl","lastLogon","adminCount","memberOf","description")

    $privUsers   = @()
    $normalUsers = @()

    foreach ($r in $results) {
        $p    = $r.Properties
        $sam  = [string]$p["samaccountname"][0]
        $uac  = if ($p["useraccountcontrol"].Count -gt 0) { [int]$p["useraccountcontrol"][0] } else { 0 }
        $adm  = if ($p["admincount"].Count -gt 0) { [int]$p["admincount"][0] } else { 0 }
        $last = if ($p["lastlogon"].Count -gt 0) { ConvertFrom-FileTime $p["lastlogon"][0] } else { "Never" }
        $desc = if ($p["description"].Count -gt 0) { [string]$p["description"][0] } else { "" }
        $flags = Get-UacFlags -Uac $uac

        $obj = [PSCustomObject]@{
            Username    = $sam
            LastLogon   = $last
            AdminCount  = $adm
            Flags       = $flags
            Description = $desc
        }

        if ($adm -eq 1) { $privUsers += $obj } else { $normalUsers += $obj }
    }

    if ($privUsers.Count -gt 0) {
        Write-Out "  [!] Privileged accounts (adminCount=1):" "Red"
        foreach ($u in $privUsers | Sort-Object Username) {
            Write-Out ("    {0,-25} last={1,-12} {2} {3}" -f $u.Username, $u.LastLogon, $u.Flags, $u.Description) "Red"
        }
    }

    Write-Out ""
    Write-Out "  All users ($($normalUsers.Count + $privUsers.Count) total):" "White"
    foreach ($u in $normalUsers | Sort-Object Username) {
        $line = "    {0,-25} last={1,-12} {2}" -f $u.Username, $u.LastLogon, $u.Flags
        $color = if ($u.Flags -match "Disabled") { "DarkGray" } else { "White" }
        Write-Out $line $color
    }
}

# ── Groups ────────────────────────────────────────────────────────────────────
function Get-DomainGroups {
    Write-Header "High-Value Group Members"

    $highValueGroups = @(
        "Domain Admins", "Enterprise Admins", "Schema Admins",
        "Administrators", "Account Operators", "Backup Operators",
        "Group Policy Creator Owners", "DnsAdmins"
    )

    foreach ($grp in $highValueGroups) {
        $out = & net group $grp /domain 2>$null
        if ($LASTEXITCODE -ne 0) { continue }
        $members = $out | Select-Object -Skip 4 | Where-Object { $_ -notmatch "^The|^---" -and $_ -match '\S' }
        if ($members) {
            Write-Out "  [$grp]" "Red"
            $members | ForEach-Object { Write-Out "    $_" "Red" }
        }
    }

    # All groups count via LDAP
    $allGroups = Get-LdapResults -Filter "(objectClass=group)" -Properties @("samAccountName","description")
    Write-Out ""
    Write-Out "  Total domain groups: $($allGroups.Count)" "White"
    foreach ($g in $allGroups | Sort-Object { $_.Properties["samaccountname"][0] } | Select-Object -First 30) {
        $gname = [string]$g.Properties["samaccountname"][0]
        Write-Out ("    {0}" -f $gname) "White"
    }
    if ($allGroups.Count -gt 30) { Write-Out "    ... ($($allGroups.Count - 30) more)" "DarkGray" }
}

# ── Computers ─────────────────────────────────────────────────────────────────
function Get-DomainComputers {
    Write-Header "Domain Computers"

    $results = Get-LdapResults `
        -Filter "(objectClass=computer)" `
        -Properties @("name","operatingSystem","operatingSystemVersion","lastLogon","dNSHostName")

    Write-Out ("  {0,-25} {1,-40} {2,-12} {3}" -f "Name", "OS", "LastLogon", "FQDN") "Cyan"
    Write-Out ("  {0,-25} {1,-40} {2,-12} {3}" -f "----", "--", "---------", "----") "Cyan"

    foreach ($r in $results | Sort-Object { $_.Properties["name"][0] }) {
        $p    = $r.Properties
        $name = [string]$p["name"][0]
        $os   = if ($p["operatingSystem"].Count -gt 0) { [string]$p["operatingSystem"][0] } else { "Unknown" }
        $fqdn = if ($p["dnshostname"].Count -gt 0) { [string]$p["dnshostname"][0] } else { "" }
        $last = if ($p["lastlogon"].Count -gt 0) { ConvertFrom-FileTime $p["lastlogon"][0] } else { "Never" }

        $color = if ($os -match "Server") { "Yellow" } else { "White" }
        if ($last -eq "Never") { $color = "DarkGray" }

        Write-Out ("  {0,-25} {1,-40} {2,-12} {3}" -f $name, $os, $last, $fqdn) $color
    }
    Write-Out "  Total: $($results.Count)" "White"
}

# ── Trusts ────────────────────────────────────────────────────────────────────
function Get-DomainTrusts {
    Write-Header "Domain Trusts"

    $results = Get-LdapResults `
        -Filter "(objectClass=trustedDomain)" `
        -Properties @("name","trustDirection","trustType","trustAttributes")

    if ($results.Count -eq 0) {
        Write-Out "    [-] No domain trusts found (or insufficient permissions)" "White"
        return
    }

    $dirMap  = @{ 1 = "Inbound"; 2 = "Outbound"; 3 = "Bidirectional" }
    $typeMap = @{ 1 = "Downlevel"; 2 = "Uplevel(AD)"; 3 = "MIT"; 4 = "DCE" }

    foreach ($r in $results) {
        $p    = $r.Properties
        $name = [string]$p["name"][0]
        $dir  = [int]$p["trustdirection"][0]
        $type = [int]$p["trusttype"][0]
        $dirStr  = if ($dirMap.ContainsKey($dir))  { $dirMap[$dir]  } else { "$dir" }
        $typeStr = if ($typeMap.ContainsKey($type)) { $typeMap[$type] } else { "$type" }

        $color = if ($dir -eq 3) { "Red" } else { "Yellow" }
        Write-Out ("    [!] {0,-40} Direction={1,-15} Type={2}" -f $name, $dirStr, $typeStr) $color
    }
}

# ── GPOs ──────────────────────────────────────────────────────────────────────
function Get-DomainGPOs {
    Write-Header "Group Policy Objects"

    $results = Get-LdapResults `
        -Filter "(objectClass=groupPolicyContainer)" `
        -Properties @("displayName","gPCFileSysPath","versionNumber")

    Write-Out ("  {0,-50} {1}" -f "GPO Name", "SYSVOL Path") "Cyan"
    Write-Out ("  {0,-50} {1}" -f "--------", "-----------") "Cyan"

    foreach ($r in $results | Sort-Object { $_.Properties["displayname"][0] }) {
        $p    = $r.Properties
        $name = if ($p["displayname"].Count -gt 0) { [string]$p["displayname"][0] } else { "(unnamed)" }
        $path = if ($p["gpcfilesyspath"].Count -gt 0) { [string]$p["gpcfilesyspath"][0] } else { "" }
        Write-Out ("  {0,-50} {1}" -f $name, $path) "White"
    }
    Write-Out "  Total: $($results.Count)" "White"
    Write-Out ""
    Write-Out "  Tip: Search SYSVOL paths for credentials:" "Yellow"
    Write-Out "    .\cred_hunt.ps1 -Paths `"\\$Domain\SYSVOL`" -Include *.xml,*.ini,*.inf" "White"
}

# ── Dispatcher ────────────────────────────────────────────────────────────────
switch ($Module) {
    "policy"    { Get-Policy }
    "users"     { Get-DomainUsers }
    "groups"    { Get-DomainGroups }
    "computers" { Get-DomainComputers }
    "trusts"    { Get-DomainTrusts }
    "gpo"       { Get-DomainGPOs }
    "all" {
        Get-Policy
        Get-DomainUsers
        Get-DomainGroups
        Get-DomainComputers
        Get-DomainTrusts
        Get-DomainGPOs
    }
}

Write-Out "`n[*] Done." "Yellow"
Write-Out "[*] Next: .\local_admin_spray.ps1 / .\wmi_exec.ps1 / .\sam_dump.ps1" "Yellow"

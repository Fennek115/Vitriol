#Requires -Version 5.1
# ATT&CK: T1018 - Remote System Discovery
# OPSEC: Event 4688; DNS queries logged at resolver — use -Server to redirect to attacker-controlled DNS

<#
.SYNOPSIS
    DNS subdomain enumerator using Resolve-DnsName — no dig/host required.
.DESCRIPTION
    Queries A records for each word in a wordlist (built-in 50-entry list or external file) against
    the target domain. Also dumps MX, NS, TXT, and SOA records for the root domain.
.EXAMPLE
    .\dns_enum.ps1 -Domain example.com
    .\dns_enum.ps1 -Domain corp.local -Wordlist .\subdomains.txt -Server 10.0.0.1
    .\dns_enum.ps1 -Domain target.com -SkipRootEnum
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory, HelpMessage = "Target apex domain to enumerate")]
    [string]$Domain,

    [Parameter(HelpMessage = "Path to wordlist file (one subdomain per line); uses built-in list if omitted")]
    [string]$Wordlist = "",

    [Parameter(HelpMessage = "DNS server IP to query (default: system resolver)")]
    [string]$Server = "",

    [Parameter(HelpMessage = "Skip MX/NS/TXT/SOA queries for the root domain")]
    [switch]$SkipRootEnum
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

$builtinWords = @(
    "www","mail","smtp","pop","imap","ftp","ssh","vpn","remote","dev","staging","test","uat",
    "api","admin","portal","dashboard","login","auth","secure","ns1","ns2","mx","mx1","mx2",
    "webmail","owa","autodiscover","cpanel","whm","blog","shop","store","cdn","static","assets",
    "media","files","backup","db","mysql","mssql","ldap","dc","ad","intranet","corp","git",
    "gitlab","jenkins","jira","confluence","wiki","monitor","grafana","kibana","elastic","redis"
)

$words = if ($Wordlist -ne "" -and (Test-Path $Wordlist)) {
    Get-Content $Wordlist
} else {
    if ($Wordlist -ne "") {
        Write-Host "[-] Wordlist '$Wordlist' not found — falling back to built-in list ($($builtinWords.Count) entries)" -ForegroundColor Yellow
    }
    $builtinWords
}

$dnsArgs = @{ ErrorAction = "SilentlyContinue" }
if ($Server -ne "") { $dnsArgs["Server"] = $Server }

Write-Host "[*] Target: $Domain | $($words.Count) words | resolver: $(if ($Server) { $Server } else { 'system' })" -ForegroundColor Cyan

# Root domain record enumeration
if (-not $SkipRootEnum) {
    Write-Host "[*] Root domain records:" -ForegroundColor Cyan
    foreach ($type in @("NS","MX","TXT","SOA")) {
        $records = Resolve-DnsName -Name $Domain -Type $type @dnsArgs
        if ($records) {
            $records | ForEach-Object {
                $val = switch ($_.QueryType) {
                    "NS"  { $_.NameHost }
                    "MX"  { "$($_.NameExchange) [pref=$($_.Preference)]" }
                    "TXT" { $_.Strings -join " " }
                    "SOA" { "mname=$($_.PrimaryServer) rname=$($_.NameAdministrator)" }
                    default { $_.ToString() }
                }
                Write-Host ("    {0,-6} {1}" -f $type, $val) -ForegroundColor Green
            }
        }
    }
}

# Subdomain brute-force
Write-Host "[*] Subdomain brute-force:" -ForegroundColor Cyan
$found = 0
foreach ($word in $words) {
    $fqdn    = "$word.$Domain"
    $records = Resolve-DnsName -Name $fqdn -Type A @dnsArgs
    if ($records) {
        $ips = ($records | Where-Object { $_.QueryType -eq 'A' } | Select-Object -ExpandProperty IPAddress) -join ", "
        if ($ips) {
            Write-Host ("[+] {0,-48}  {1}" -f $fqdn, $ips) -ForegroundColor Green
            $found++
        }
    }
}

Write-Host "[*] $found subdomain(s) resolved." -ForegroundColor Cyan

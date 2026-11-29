#Requires -Version 5.1
# ATT&CK: T1018 - Remote System Discovery
# OPSEC: Default run reads cached ARP table only (no traffic); -Refresh sends ICMP — visible in IDS

<#
.SYNOPSIS
    Maps live hosts on local network segments by reading the ARP/neighbor cache — no arp tool needed.
.DESCRIPTION
    Parses 'arp -a' and Get-NetNeighbor (Windows 8+/Server 2012+) to list discovered neighbors.
    Optional -Refresh pings a subnet first to populate the cache before reading it.
.EXAMPLE
    .\arp_map.ps1
    .\arp_map.ps1 -Refresh -Subnet 192.168.1.0/24
#>

[CmdletBinding()]
param(
    [Parameter()]
    [switch]$Refresh,

    [Parameter(HelpMessage = "CIDR to ping-sweep before reading cache (requires -Refresh)")]
    [string]$Subnet = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

function Expand-CIDR {
    param([string]$CIDR)
    $parts  = $CIDR -split '/'
    $bytes  = [Net.IPAddress]::Parse($parts[0]).GetAddressBytes(); [Array]::Reverse($bytes)
    $base   = [BitConverter]::ToUInt32($bytes, 0)
    $prefix = [int]$parts[1]
    $mask   = if ($prefix -eq 0) { [uint32]0 } else { [uint32](0xFFFFFFFF -shl (32 - $prefix)) }
    $net    = $base -band $mask
    $bcast  = $net -bor (-bnot $mask -band 0xFFFFFFFF)
    for ([uint32]$i = $net + 1; $i -lt $bcast; $i++) {
        $b = [BitConverter]::GetBytes($i); [Array]::Reverse($b)
        [Net.IPAddress]::new($b).ToString()
    }
}

if ($Refresh -and $Subnet -ne "") {
    Write-Host "[*] Ping-sweeping $Subnet to refresh ARP cache..." -ForegroundColor Cyan
    $ping = New-Object Net.NetworkInformation.Ping
    Expand-CIDR $Subnet | ForEach-Object {
        # Fire-and-forget async pings; result not captured — purpose is to populate the cache
        $ping.SendAsync($_, 500) | Out-Null
    }
    Start-Sleep -Seconds 3
    $ping.Dispose()
}

Write-Host "[*] Reading neighbor cache..." -ForegroundColor Cyan
$results = [System.Collections.Generic.List[PSCustomObject]]::new()

# Method 1: parse arp -a (works on all Windows versions)
$currentIface = "unknown"
(& arp -a 2>$null) | ForEach-Object {
    if ($_ -match 'Interface:\s+(\d+\.\d+\.\d+\.\d+)') {
        $currentIface = $Matches[1]
    }
    if ($_ -match '^\s+(\d+\.\d+\.\d+\.\d+)\s+([\da-fA-F\-]{17})\s+(\w+)') {
        $results.Add([PSCustomObject]@{
            IP        = $Matches[1]
            MAC       = $Matches[2].ToUpper()
            State     = $Matches[3]
            Interface = $currentIface
            Source    = "arp"
        })
    }
}

# Method 2: Get-NetNeighbor (Windows 8+ / Server 2012+; more reliable state info)
if (Get-Command Get-NetNeighbor -ErrorAction SilentlyContinue) {
    Get-NetNeighbor -ErrorAction SilentlyContinue |
        Where-Object { $_.State -notin @('Unreachable','Incomplete') -and
                       $_.LinkLayerAddress -ne '00-00-00-00-00-00' } |
        ForEach-Object {
            $results.Add([PSCustomObject]@{
                IP        = $_.IPAddress
                MAC       = $_.LinkLayerAddress.ToUpper()
                State     = $_.State
                Interface = $_.InterfaceAlias
                Source    = "Get-NetNeighbor"
            })
        }
}

if ($results.Count -eq 0) {
    Write-Host "[-] No ARP entries found." -ForegroundColor Red
    exit 0
}

$unique = $results | Sort-Object IP | Group-Object IP | ForEach-Object { $_.Group[0] }
$unique | ForEach-Object {
    Write-Host ("[+] {0,-18}  {1}  [{2,-12}]  iface: {3}" -f $_.IP, $_.MAC, $_.State, $_.Interface) -ForegroundColor Green
}
Write-Host "[*] $($unique.Count) neighbor(s) found." -ForegroundColor Cyan

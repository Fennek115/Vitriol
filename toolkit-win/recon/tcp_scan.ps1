#Requires -Version 5.1
# ATT&CK: T1046 - Network Service Discovery
# OPSEC: Event 4688 (powershell.exe process creation); TCP SYN attempts visible in firewall logs

<#
.SYNOPSIS
    TCP port scanner using native .NET sockets — no nmap required.
.DESCRIPTION
    Parallel port scanner via RunspacePool. Supports single IP, CIDR (x.x.x.x/n),
    or IP range (x.x.x.x-y.y.y.y). Port input accepts single, comma list, range, or 'common'.
.EXAMPLE
    .\tcp_scan.ps1 -Target 192.168.1.1 -Ports 22,80,443
    .\tcp_scan.ps1 -Target 192.168.1.0/24 -Ports 1-1024 -Threads 100 -Timeout 300
    .\tcp_scan.ps1 -Target 10.0.0.1-10.0.0.50 -Ports common
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory, HelpMessage = "Target: single IP, CIDR (x.x.x.x/n), or range (x.x.x.x-y.y.y.y)")]
    [string]$Target,

    [Parameter(Mandatory, HelpMessage = "Ports: single (80), list (80,443), range (1-1024), or 'common'")]
    [string]$Ports,

    [Parameter()]
    [ValidateRange(50, 10000)]
    [int]$Timeout = 500,

    [Parameter()]
    [ValidateRange(1, 200)]
    [int]$Threads = 50
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Expand-Target {
    param([string]$T)
    if ($T -match '^\d+\.\d+\.\d+\.\d+$') { return @($T) }

    if ($T -match '^(\d+\.\d+\.\d+\.\d+)/(\d+)$') {
        $ipBytes = [Net.IPAddress]::Parse($Matches[1]).GetAddressBytes(); [Array]::Reverse($ipBytes)
        $base    = [BitConverter]::ToUInt32($ipBytes, 0)
        $prefix  = [int]$Matches[2]
        $mask    = if ($prefix -eq 0) { [uint32]0 } else { [uint32](0xFFFFFFFF -shl (32 - $prefix)) }
        $net     = $base -band $mask
        $bcast   = $net -bor (-bnot $mask -band 0xFFFFFFFF)
        $hosts   = @()
        for ([uint32]$i = $net + 1; $i -lt $bcast; $i++) {
            $b = [BitConverter]::GetBytes($i); [Array]::Reverse($b)
            $hosts += [Net.IPAddress]::new($b).ToString()
        }
        return $hosts
    }

    if ($T -match '^(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+)$') {
        $sBytes = [Net.IPAddress]::Parse($Matches[1]).GetAddressBytes(); [Array]::Reverse($sBytes)
        $eBytes = [Net.IPAddress]::Parse($Matches[2]).GetAddressBytes(); [Array]::Reverse($eBytes)
        $s = [BitConverter]::ToUInt32($sBytes, 0)
        $e = [BitConverter]::ToUInt32($eBytes, 0)
        $hosts = @()
        for ([uint32]$i = $s; $i -le $e; $i++) {
            $b = [BitConverter]::GetBytes($i); [Array]::Reverse($b)
            $hosts += [Net.IPAddress]::new($b).ToString()
        }
        return $hosts
    }

    throw "Invalid target format: $T  (use x.x.x.x, x.x.x.x/n, or x.x.x.x-y.y.y.y)"
}

function Expand-Ports {
    param([string]$P)
    $common = @(21,22,23,25,53,80,88,110,111,135,139,143,389,443,445,
                993,995,1433,1723,3306,3389,5900,8080,8443,8888)
    if ($P -eq 'common')           { return $common }
    if ($P -match '^\d+$')         { return @([int]$P) }
    if ($P -match '^(\d+)-(\d+)$') { return [int]$Matches[1]..[int]$Matches[2] }
    return $P -split ',' | ForEach-Object { [int]$_.Trim() }
}

$targets  = Expand-Target $Target
$portList = Expand-Ports  $Ports

Write-Host "[*] Scanning $($targets.Count) host(s) x $($portList.Count) port(s) | threads=$Threads timeout=${Timeout}ms" -ForegroundColor Cyan

$scanScript = {
    param([string]$h, [int]$p, [int]$t)
    $tcp = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $tcp.BeginConnect($h, $p, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne($t, $false) -and $tcp.Connected) {
            return [PSCustomObject]@{ Host = $h; Port = $p }
        }
    } catch { }
    finally { try { $tcp.Close() } catch { } }
    return $null
}

$pool = [RunspaceFactory]::CreateRunspacePool(1, $Threads)
$pool.Open()
$jobs = [System.Collections.Generic.List[hashtable]]::new()

foreach ($h in $targets) {
    foreach ($p in $portList) {
        $ps = [PowerShell]::Create()
        $ps.RunspacePool = $pool
        $ps.AddScript($scanScript).AddArgument($h).AddArgument($p).AddArgument($Timeout) | Out-Null
        $jobs.Add(@{ PS = $ps; Handle = $ps.BeginInvoke() })
    }
}

$openCount = 0
foreach ($job in $jobs) {
    $r = $job.PS.EndInvoke($job.Handle)
    if ($r) {
        Write-Host ("[+] {0,-20} {1,5}/tcp  OPEN" -f $r.Host, $r.Port) -ForegroundColor Green
        $openCount++
    }
    $job.PS.Dispose()
}

$pool.Close()
$pool.Dispose()
Write-Host "[*] Done. $openCount open port(s) found." -ForegroundColor Cyan

#Requires -Version 5.1
# ATT&CK: T1046 - Network Service Discovery
# OPSEC: Event 4688 (process creation); outbound TCP connections visible in firewall/proxy logs

<#
.SYNOPSIS
    Service banner grabber using native .NET sockets — no netcat required.
.DESCRIPTION
    Connects to each target:port, sends an HTTP HEAD probe for web ports (80/443/8080/8443)
    or a blank line for others, then reads and displays the initial server response.
.EXAMPLE
    .\banner_grab.ps1 -Target 192.168.1.10 -Ports 22,80,443,3306
    .\banner_grab.ps1 -Target 10.0.0.5 -Ports 1-1024 -Timeout 2000
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory, HelpMessage = "Target IP or hostname")]
    [string]$Target,

    [Parameter(Mandatory, HelpMessage = "Ports: single (22), list (22,80,443), or range (1-1024)")]
    [string]$Ports,

    [Parameter()]
    [ValidateRange(500, 15000)]
    [int]$Timeout = 3000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$httpPorts = @(80, 443, 8080, 8443, 8000, 8888)

function Expand-Ports {
    param([string]$P)
    if ($P -match '^\d+$')         { return @([int]$P) }
    if ($P -match '^(\d+)-(\d+)$') { return [int]$Matches[1]..[int]$Matches[2] }
    return $P -split ',' | ForEach-Object { [int]$_.Trim() }
}

function Get-Banner {
    param([string]$h, [int]$p, [int]$t)

    $tcp = New-Object System.Net.Sockets.TcpClient
    $tcp.ReceiveTimeout = $t
    $tcp.SendTimeout    = $t

    try {
        $ar = $tcp.BeginConnect($h, $p, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($t, $false)) { return $null }
        $tcp.EndConnect($ar)
    } catch { return $null }

    try {
        $stream = $tcp.GetStream()
        $writer = New-Object System.IO.StreamWriter($stream)
        $writer.AutoFlush = $true

        if ($p -in $httpPorts) {
            $writer.Write("HEAD / HTTP/1.0`r`nHost: $h`r`n`r`n")
        } else {
            $writer.Write("`r`n")
        }

        $deadline = [DateTime]::UtcNow.AddMilliseconds($t)
        while (-not $stream.DataAvailable -and [DateTime]::UtcNow -lt $deadline) {
            Start-Sleep -Milliseconds 50
        }

        if ($stream.DataAvailable) {
            $buf  = New-Object byte[] 4096
            $read = $stream.Read($buf, 0, $buf.Length)
            if ($read -gt 0) {
                return ([Text.Encoding]::ASCII.GetString($buf, 0, $read)).Trim()
            }
        }
    } catch { }
    finally { try { $tcp.Close() } catch { } }
    return $null
}

$portList = Expand-Ports $Ports
Write-Host "[*] Grabbing banners from $Target | $($portList.Count) port(s) | timeout=${Timeout}ms" -ForegroundColor Cyan

$found = 0
foreach ($p in $portList) {
    $banner = Get-Banner -h $Target -p $p -t $Timeout
    if ($banner) {
        $preview = ($banner -replace "`r`n|`r|`n", " | ")
        if ($preview.Length -gt 140) { $preview = $preview.Substring(0, 140) + "..." }
        Write-Host ("[+] {0}:{1,-5}  {2}" -f $Target, $p, $preview) -ForegroundColor Green
        $found++
    }
}

Write-Host "[*] Done. $found port(s) returned banners." -ForegroundColor Cyan

#Requires -Version 5.1
# ATT&CK: T1595.003 - Active Scanning: Wordlist Scanning
# OPSEC: Triggers 4104 (ScriptBlock logging). Generates sequential GET requests visible
#        in target access logs. Each followed link adds another request. Use -DelayMs to
#        throttle. Crawler stays within the target origin — no external requests made.

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

param(
    [Parameter(Mandatory)][string]$Url,
    [int]$MaxDepth    = 0,
    [int]$TimeoutSec  = 5,
    [int]$DelayMs     = 0,
    [string]$OutFile  = "",
    [switch]$Help
)

if ($Help) {
    Get-Help $MyInvocation.MyCommand.Path -Detailed
    exit 1
}

<#
.SYNOPSIS
    Recursive web crawler using native Invoke-WebRequest. No external tools required.

.DESCRIPTION
    BFS crawl starting from the seed URL. Extracts href links from each page, normalizes
    them, and enqueues same-origin URLs not yet visited. Uses a hashtable as the visited
    set and a System.Collections.Generic.Queue for BFS ordering.

.PARAMETER Url
    Seed URL to start crawling (e.g. http://192.168.1.10 or http://target.local:8080).

.PARAMETER MaxDepth
    Maximum crawl depth from the seed. 0 = unlimited. Default: 0.

.PARAMETER TimeoutSec
    Per-request timeout in seconds. Default: 5.

.PARAMETER DelayMs
    Milliseconds to sleep between requests (throttle). Default: 0.

.PARAMETER OutFile
    Optional file path to save discovered URLs (appended, not overwritten).

.PARAMETER Help
    Show this help message.

.EXAMPLE
    .\crawler.ps1 -Url http://192.168.1.10
    .\crawler.ps1 -Url http://10.10.10.10:8080 -MaxDepth 2 -OutFile urls.txt
    .\crawler.ps1 -Url http://target.local -MaxDepth 3 -DelayMs 200 -OutFile out.txt
#>

function Normalize-Url {
    param([string]$Link, [string]$Base, [string]$CurrentPage)

    # Strip fragment and whitespace
    $Link = $Link.Trim() -replace '#.*$', ''
    if ($Link -eq '' -or $Link -match '^(javascript|mailto|data):') { return $null }

    if ($Link -match '^https?://') {
        return $Link.TrimEnd('/')
    }
    if ($Link.StartsWith('/')) {
        $uri = [Uri]$Base
        return "$($uri.Scheme)://$($uri.Authority)$Link".TrimEnd('/')
    }
    # Relative path — resolve against current page directory
    $base64 = $CurrentPage -replace '[^/]+$', ''
    return "$base64$Link".TrimEnd('/')
}

function Extract-Links {
    param([string]$Html)

    $pattern = '(?i)href\s*=\s*["'']([^"'']+)["'']'
    [regex]::Matches($Html, $pattern) |
        ForEach-Object { $_.Groups[1].Value } |
        Sort-Object -Unique
}

$baseUrl = $Url.TrimEnd('/')
$origin  = ([Uri]$baseUrl).GetLeftPart([UriPartial]::Authority)

# BFS queue holds [url, depth] pairs
$queue   = [System.Collections.Generic.Queue[object]]::new()
$visited = [System.Collections.Generic.HashSet[string]]::new()

$queue.Enqueue(@($baseUrl, 0))
[void]$visited.Add($baseUrl)

Write-Host "[*] Crawling $baseUrl" -ForegroundColor Yellow
$total = 0

while ($queue.Count -gt 0) {
    $item         = $queue.Dequeue()
    $currentUrl   = $item[0]
    $currentDepth = $item[1]

    Write-Host "[+] $currentUrl" -ForegroundColor Green
    $total++

    if ($OutFile -ne "") {
        $currentUrl | Out-File -FilePath $OutFile -Append -Encoding utf8
    }

    if ($MaxDepth -gt 0 -and $currentDepth -ge $MaxDepth) { continue }

    try {
        $resp = Invoke-WebRequest -Uri $currentUrl `
                                  -UseBasicParsing `
                                  -TimeoutSec $TimeoutSec `
                                  -ErrorAction Stop
        $html = $resp.Content
    } catch {
        Write-Host "[-] Failed: $currentUrl — $($_.Exception.Message)" -ForegroundColor Red
        if ($DelayMs -gt 0) { Start-Sleep -Milliseconds $DelayMs }
        continue
    }

    foreach ($link in (Extract-Links -Html $html)) {
        $normalized = Normalize-Url -Link $link -Base $baseUrl -CurrentPage $currentUrl
        if ($null -eq $normalized) { continue }

        # Stay within same origin
        if (-not $normalized.StartsWith($origin)) { continue }

        if ($visited.Add($normalized)) {
            $queue.Enqueue(@($normalized, $currentDepth + 1))
        }
    }

    if ($DelayMs -gt 0) { Start-Sleep -Milliseconds $DelayMs }
}

Write-Host "[*] Crawl complete — $total URL(s) discovered." -ForegroundColor Yellow
if ($OutFile -ne "") {
    Write-Host "[*] Saved to $OutFile" -ForegroundColor Yellow
}

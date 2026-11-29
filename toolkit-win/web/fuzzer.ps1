#Requires -Version 5.1
# ATT&CK: T1595.003 - Active Scanning: Wordlist Scanning
# OPSEC: Triggers 4104 (ScriptBlock logging). Each request generates target-side access logs.
#        High request volume may trigger IDS/WAF alerts. Use -DelayMs to throttle.

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

param(
    [Parameter(Mandatory)][string]$Url,
    [Parameter(Mandatory)][string]$Wordlist,
    [string]$Codes    = "200,301,302,401,403,500",
    [int]$TimeoutSec  = 3,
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
    HTTP path fuzzer using native Invoke-WebRequest. No external tools required.

.DESCRIPTION
    Iterates a wordlist against a base URL, reporting responses whose status codes
    match the filter list. Useful for directory/endpoint discovery in restricted
    environments where curl/gobuster/ffuf are unavailable.

.PARAMETER Url
    Base URL to fuzz (e.g. http://192.168.1.10 or http://target.local:8080).

.PARAMETER Wordlist
    Path to a file with one path per line.

.PARAMETER Codes
    Comma-separated HTTP status codes to report. Default: 200,301,302,401,403,500.

.PARAMETER TimeoutSec
    Per-request timeout in seconds. Default: 3.

.PARAMETER DelayMs
    Milliseconds to sleep between requests (throttle). Default: 0.

.PARAMETER OutFile
    Optional file path to save results (appended, not overwritten).

.PARAMETER Help
    Show this help message.

.EXAMPLE
    .\fuzzer.ps1 -Url http://192.168.1.10 -Wordlist .\common.txt
    .\fuzzer.ps1 -Url http://10.10.10.10:8080 -Wordlist .\paths.txt -Codes 200,403 -DelayMs 100
    .\fuzzer.ps1 -Url http://target.local -Wordlist .\paths.txt -OutFile results.txt
#>

if (-not (Test-Path $Wordlist)) {
    Write-Host "[-] Wordlist not found: $Wordlist" -ForegroundColor Red
    exit 2
}

$baseUrl   = $Url.TrimEnd('/')
$codeSet   = $Codes -split ',' | ForEach-Object { $_.Trim() }
$paths     = @(Get-Content $Wordlist)   # @() forces array — single-line files return string
$total     = $paths.Count

Write-Host "[*] Fuzzing $baseUrl — $total paths — interesting codes: $Codes" -ForegroundColor Yellow

$found = 0

for ($i = 0; $i -lt $paths.Count; $i++) {
    $path    = $paths[$i].TrimStart('/')
    $target  = "$baseUrl/$path"
    $pct     = [int](($i / $total) * 100)

    Write-Progress -Activity "Fuzzing $baseUrl" `
                   -Status "$($i+1)/$total — /$path" `
                   -PercentComplete $pct

    try {
        $resp = Invoke-WebRequest -Uri $target `
                                  -UseBasicParsing `
                                  -TimeoutSec $TimeoutSec `
                                  -ErrorAction Stop
        $code = [int]$resp.StatusCode
    } catch [System.Net.WebException] {
        $code = [int]$_.Exception.Response.StatusCode
    } catch {
        if ($DelayMs -gt 0) { Start-Sleep -Milliseconds $DelayMs }
        continue
    }

    $codeStr = "$code"
    if ($codeSet -contains $codeStr) {
        $found++
        $color = switch -Wildcard ($codeStr) {
            "2*"  { "Green"  }
            "301" { "Yellow" }
            "302" { "Yellow" }
            "401" { "Yellow" }
            "403" { "Yellow" }
            "5*"  { "Red"    }
            default { "White" }
        }
        Write-Host "[+] /$path -> $code" -ForegroundColor $color
        if ($OutFile -ne "") {
            "/$path -> $code" | Out-File -FilePath $OutFile -Append -Encoding utf8
        }
    }

    if ($DelayMs -gt 0) { Start-Sleep -Milliseconds $DelayMs }
}

Write-Progress -Activity "Fuzzing $baseUrl" -Completed
Write-Host "[*] Done. $found hit(s) found." -ForegroundColor Yellow
if ($OutFile -ne "") {
    Write-Host "[*] Results saved to $OutFile" -ForegroundColor Yellow
}

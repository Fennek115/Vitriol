# recon/

Network and host discovery using only native PowerShell and LoLBins. No nmap, no arp (by default), no netcat — all probing goes through `.NET` sockets, `arp -a` output parsing, and `Resolve-DnsName`.

---

## Scripts

### `tcp_scan.ps1` — Network and port scanner

**ATT&CK:** T1046 — Network Service Discovery

Parallel port scanner built on `.NET` `TcpClient` and `RunspacePool`. Supports single IP, CIDR notation, and IP ranges. Port input accepts single values, comma lists, numeric ranges, or the keyword `common` (25 well-known ports).

```powershell
# Scan a single host — common ports
.\tcp_scan.ps1 -Target 192.168.1.10 -Ports common

# Full /24 with 100 threads, 300ms timeout
.\tcp_scan.ps1 -Target 192.168.1.0/24 -Ports 22,80,443,8080 -Threads 100 -Timeout 300

# IP range, full first 1024 ports
.\tcp_scan.ps1 -Target 10.0.0.1-10.0.0.50 -Ports 1-1024
```

**Output:**
```
[*] Scanning 254 host(s) x 25 port(s) | threads=50 timeout=500ms
[+] 192.168.1.1          80/tcp  OPEN
[+] 192.168.1.1         443/tcp  OPEN
[+] 192.168.1.10         22/tcp  OPEN
[+] 192.168.1.10         80/tcp  OPEN
[*] Done. 4 open port(s) found.
```

**How it works:**

The key primitive is an async `.NET` socket connection with a millisecond-resolution timeout:

```powershell
$tcp = New-Object System.Net.Sockets.TcpClient
$ar  = $tcp.BeginConnect($host, $port, $null, $null)
$ar.AsyncWaitHandle.WaitOne($timeoutMs, $false) -and $tcp.Connected
```

Each `[host, port]` pair runs as an independent `[PowerShell]` instance inside a `RunspacePool`, capped at `-Threads`. `BeginInvoke` / `EndInvoke` collects results non-blocking. This avoids the sequential overhead of `foreach` + `TcpClient.Connect()`.

**OPSEC:** Event 4688 (powershell.exe process creation). Each TCP SYN attempt is visible in firewall and IDS logs. Use `-Timeout` to tune aggressiveness vs. noise.

---

### `banner_grab.ps1` — Service banner grabber

**ATT&CK:** T1046 — Network Service Discovery

Connects to each specified port on a target, sends a probe, and reads the initial response. HTTP ports (80, 443, 8080, 8443, 8000, 8888) receive an HTTP `HEAD /` probe; all other ports receive a blank line to trigger service self-identification.

```powershell
# Grab banners from common services
.\banner_grab.ps1 -Target 192.168.1.10 -Ports 22,80,443,3306

# Sweep a port range
.\banner_grab.ps1 -Target 10.0.0.5 -Ports 1-1024 -Timeout 2000
```

**Output:**
```
[*] Grabbing banners from 192.168.1.10 | 4 port(s) | timeout=3000ms
[+] 192.168.1.10:22     SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6
[+] 192.168.1.10:80     HTTP/1.1 200 OK | Server: Apache/2.4.52 (Ubuntu) | ...
[+] 192.168.1.10:3306   5.7.42-0ubuntu0... | mysql_native_password
[*] Done. 3 port(s) returned banners.
```

**How it works:**

Uses `TcpClient.BeginConnect` for the connection (same async pattern as `tcp_scan.ps1`) then promotes to a `StreamWriter`/raw read loop:

```powershell
$stream = $tcp.GetStream()
$writer.Write("HEAD / HTTP/1.0`r`nHost: $h`r`n`r`n")   # HTTP ports
# -or-
$writer.Write("`r`n")                                    # everything else
```

Polls `stream.DataAvailable` up to the timeout, then reads up to 4096 bytes. The banner is truncated at 140 characters for readable terminal output; multi-line responses are collapsed with ` | ` separators.

**OPSEC:** Event 4688. Outbound TCP connections visible in firewall/proxy logs. Each connection completes the handshake (not SYN-only), so the service logs the connection.

---

### `arp_map.ps1` — Local network host discovery

**ATT&CK:** T1018 — Remote System Discovery

Maps live hosts on local segments by reading the Windows ARP/neighbor cache. Uses two complementary sources: `arp -a` output (all Windows versions) and `Get-NetNeighbor` (Windows 8+/Server 2012+, more reliable state info). Deduplicates by IP across both sources. Default run generates zero network traffic.

```powershell
# Read cached ARP table only (no traffic)
.\arp_map.ps1

# Ping-sweep first to populate the cache, then read it
.\arp_map.ps1 -Refresh -Subnet 192.168.1.0/24
```

**Output:**
```
[*] Reading neighbor cache...
[+] 192.168.1.1     00-50-56-C0-00-08  [Reachable  ]  iface: Ethernet0
[+] 192.168.1.10    00-0C-29-3A-1B-FF  [Reachable  ]  iface: Ethernet0
[+] 192.168.1.20    00-0C-29-7D-22-A1  [Stale      ]  iface: Ethernet0
[*] 3 neighbor(s) found.
```

**How it works:**

`arp -a` is a LoLBin present on every Windows version. Its output is parsed line by line:

```powershell
(& arp -a) | ForEach-Object {
    if ($_ -match 'Interface:\s+(\d+\.\d+\.\d+\.\d+)') { $currentIface = $Matches[1] }
    if ($_ -match '^\s+(\d+\.\d+\.\d+\.\d+)\s+([\da-fA-F\-]{17})\s+(\w+)') { ... }
}
```

`-Refresh` uses `Net.NetworkInformation.Ping.SendAsync` fire-and-forget to sweep the subnet (CIDR-expanded in memory) without caring about results — the purpose is solely to force the OS to populate the ARP cache before reading it.

**OPSEC:** Default run is passive (no traffic). `-Refresh` sends ICMP echo requests — visible in IDS. Prefer running without `-Refresh` if the cache is already warm from prior network activity.

---

### `dns_enum.ps1` — DNS subdomain enumerator

**ATT&CK:** T1018 — Remote System Discovery

Brute-forces subdomains of a target domain using `Resolve-DnsName`. Also dumps NS, MX, TXT, and SOA records for the root domain. Ships with a built-in 50-word list covering common infrastructure subdomains; accepts an external wordlist for deeper coverage.

```powershell
# Built-in wordlist against public domain
.\dns_enum.ps1 -Domain example.com

# External wordlist, query a specific DNS server
.\dns_enum.ps1 -Domain corp.local -Wordlist .\subdomains.txt -Server 10.0.0.1

# Skip root record dump, only brute-force subdomains
.\dns_enum.ps1 -Domain target.com -SkipRootEnum
```

**Output:**
```
[*] Target: corp.local | 50 words | resolver: 10.0.0.1
[*] Root domain records:
    NS     dc01.corp.local
    MX     mail.corp.local [pref=10]
    TXT    v=spf1 include:corp.local ~all
[*] Subdomain brute-force:
[+] www.corp.local                               192.168.1.80
[+] mail.corp.local                              192.168.1.25
[+] vpn.corp.local                               10.10.0.1
[*] 3 subdomain(s) resolved.
```

**How it works:**

`Resolve-DnsName` is a native PS cmdlet that wraps the Windows DNS client API. The `-Server` parameter redirects queries to an attacker-controlled resolver, which is useful both for pivoting through internal DNS and for logging which names the target resolves (forward proxy logging). The root record dump uses typed queries:

```powershell
foreach ($type in @("NS","MX","TXT","SOA")) {
    Resolve-DnsName -Name $Domain -Type $type -Server $resolver
}
```

Subdomain results are filtered to A records only to avoid false positives from CNAME chains that don't resolve to IPs.

**OPSEC:** Event 4688. All DNS queries are logged at the resolver. Use `-Server` to route through an attacker-controlled DNS server and capture query logs. Internal corporate resolvers may alert on wordlist-volume subdomain queries.

---

### `ad_enum.ps1` — Active Directory enumeration without RSAT

**ATT&CK:** T1018 — Remote System Discovery / T1087.002 — Account Discovery: Domain Account / T1069.002 — Permission Groups Discovery: Domain Groups

Maps the entire AD environment without RSAT or the ActiveDirectory PS module. Uses `net` LoLBin for common queries and `[System.DirectoryServices.DirectorySearcher]` for LDAP queries. Results are paged at 1000 objects to avoid LDAP anomaly detection thresholds.

```powershell
# Full enumeration (all modules)
.\ad_enum.ps1

# Specific module
.\ad_enum.ps1 -Module users -OutFile ad_users.txt
.\ad_enum.ps1 -Module computers | Out-File computers.txt
.\ad_enum.ps1 -Module groups

# Explicit DC and domain
.\ad_enum.ps1 -Domain corp.local -DC 192.168.1.10 -Module trusts
```

**Available modules:** `all` `users` `groups` `computers` `trusts` `policy` `gpo`

**Output:**
```
════════════════════════════════════════
  AD ENUM — 2024-11-15 14:32:01
════════════════════════════════════════
[*] Domain  : corp.local
[*] DC      : DC01.corp.local

[*] Password & Lockout Policy
    Maximum password age (days): 90
    Minimum password length: 8
    Lockout threshold: 5

[*] Domain Users
  [!] Privileged accounts (adminCount=1):
    Administrator             last=2024-11-14  [NoPwdExpiry]
    svc_backup                last=2024-09-01  [TrustedForDelegation]

[*] High-Value Group Members
  [Domain Admins]
    Administrator
    john.smith

[*] Domain Computers
  Name                      OS                                       LastLogon    FQDN
  WEB01                     Windows Server 2019 Standard             2024-11-15   web01.corp.local
  WORKSTATION-05            Windows 10 Enterprise                    2024-11-14   ws05.corp.local

[*] Domain Trusts
  [!] partner.com       Direction=Bidirectional  Type=Uplevel(AD)
```

**Key findings to act on:**

| Finding | Operational value |
|---------|------------------|
| `adminCount=1` users | High-value credential targets |
| `TrustedForDelegation` | Kerberoasting / delegation attacks |
| `NoPwdExpiry` service accounts | Stable long-term credentials |
| Bidirectional trusts | Lateral movement to partner domain |
| SYSVOL GPO paths | `cred_hunt.ps1` target for Group Policy Preferences creds |

**How it works:**

Domain discovery uses `[System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()` — pure .NET, no cmdlet. LDAP queries use `DirectorySearcher` with `PageSize = 1000` to avoid single large query anomalies. `net` LoLBin handles group membership queries that LDAP would require recursive resolution for.

**Domain recon chain:**
```powershell
.\dns_enum.ps1 -Domain corp.local           # Discover domain exists
.\ad_enum.ps1 -Module computers -OutFile computers.txt  # Map attack surface
.\local_admin_spray.ps1 -HostFile computers.txt -User administrator -Password "..."
```

**OPSEC:** Events 4688 (net.exe), 4661 (DS object access on DC if auditing enabled), 5156 (LDAP traffic to DC:389).

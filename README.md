# VITRIOL

> *Visita Interiora Terrae Rectificando Invenies Occultum Lapidem*
> "Visit the interior of the earth, and by rectifying, you will find the hidden stone."
> — Tabula Smaragdina, Hermes Trismegistus

The alchemists sought transformation through what already existed in nature. This toolkit applies the same principle to offensive security: **Living off the Land** — using only what the system already provides to move, persist, enumerate, and exfiltrate. No external binaries. No dropped tools. No noise.

Every script maps to a [MITRE ATT&CK](https://attack.mitre.org/) technique and follows a consistent interface.

> **Legal notice:** This toolkit is intended for authorized penetration testing, CTF competitions, and security research only. Never run these scripts against systems you do not own or have explicit written permission to test.

---

## Structure

```
vitriol/
├── toolkit/          Bash — Linux LotL scripts
│   ├── recon/
│   ├── web/
│   ├── postex/
│   ├── lateral/
│   ├── persist/
│   └── exfil/
├── toolkit-win/      PowerShell — Windows LotL scripts
│   ├── recon/
│   ├── web/
│   ├── postex/
│   ├── lateral/
│   ├── persist/
│   └── exfil/
└── collectors/       Forensic artifact collectors (defensive, blue-team)
```

---

## Philosophy

On any Linux system you'll find Bash, `/dev/tcp`, `curl`, `sed`, `grep`, `find`, `awk` and `nslookup`. On any Windows system you'll find PowerShell, `.NET` sockets, `reg.exe`, `certutil.exe`, `schtasks.exe`, `wmic`, `nslookup.exe` and WMI. That's enough to run a full engagement on either platform — from initial recon to exfiltration — without dropping a single external binary.

VITRIOL is the executable counterpart to references like [GTFOBins](https://gtfobins.github.io/) and [LOLBAS](https://lolbas-project.github.io/): not just a catalogue of techniques, but parameterized, reusable scripts ready to run.

---

## Requirements

**Linux (`toolkit/`)**
- Bash 5.x (`bash --version`)
- Standard Linux userland (tested on Debian/Ubuntu and RHEL/CentOS minimal installs)
- No root required unless noted per script

**Windows (`toolkit-win/`)**
- PowerShell 5.1+ (built into Windows 10/Server 2016 and later)
- No external modules — all scripts use only built-in cmdlets and .NET classes
- Some scripts require an elevated (admin) session; each one documents this

**Forensic collectors (`collectors/`)**
- Linux: Bash 4+; full collection requires `sudo`
- Windows: PowerShell 5.1+; full collection requires an admin console

---

## Modules — Linux

| Module | Description | ATT&CK Tactics |
|--------|-------------|----------------|
| [`toolkit/recon/`](toolkit/recon/README.md) | Network and host discovery without standard recon tools | Discovery |
| [`toolkit/web/`](toolkit/web/README.md) | HTTP enumeration, crawling, fuzzing, and brute force | Reconnaissance, Credential Access |
| [`toolkit/postex/`](toolkit/postex/README.md) | Local privilege escalation paths and credential hunting | Privilege Escalation, Credential Access |
| [`toolkit/lateral/`](toolkit/lateral/README.md) | Lateral movement and file transfer via native channels | Lateral Movement |
| [`toolkit/persist/`](toolkit/persist/README.md) | Persistence via cron and shell configuration | Persistence |
| [`toolkit/exfil/`](toolkit/exfil/README.md) | Data exfiltration over DNS, TCP, and HTTP | Exfiltration |

## Modules — Windows

| Module | Description | ATT&CK Tactics |
|--------|-------------|----------------|
| [`toolkit-win/recon/`](toolkit-win/recon/README.md) | AD enumeration, port scan, ARP map, DNS enum, banner grabbing | Discovery |
| [`toolkit-win/web/`](toolkit-win/web/README.md) | HTTP brute force, crawling, path fuzzing | Reconnaissance, Credential Access |
| [`toolkit-win/postex/`](toolkit-win/postex/README.md) | Privilege check, credential hunting, SAM dump, VSS, process/service enum | Privilege Escalation, Credential Access |
| [`toolkit-win/lateral/`](toolkit-win/lateral/README.md) | Local admin spray via WMI, remote execution via WinRM and WMI | Lateral Movement |
| [`toolkit-win/persist/`](toolkit-win/persist/README.md) | Registry Run keys, scheduled tasks, startup folder shortcuts | Persistence |
| [`toolkit-win/exfil/`](toolkit-win/exfil/README.md) | DNS, HTTP, and certutil-staged TCP exfiltration | Exfiltration |

## Forensic Collectors

| Script | Platform | Description |
|--------|----------|-------------|
| [`collectors/apt115-collect-linux.sh`](collectors/README.md) | Linux | Collects logs, auth records, cron, SSH keys, process list, network state |
| [`collectors/apt115-collect-windows.ps1`](collectors/README.md) | Windows | Collects event logs, prefetch, registry autoruns, scheduled tasks, VSS state |

---

## Quick Start

**Linux:**
```bash
git clone https://github.com/Fennek115/Vitriol.git
cd vitriol

# Network scan — discover live hosts and open ports using /dev/tcp/
bash toolkit/recon/tcp_scan.sh 192.168.56

# Web fuzzer — find paths returning interesting HTTP codes
bash toolkit/web/fuzzer.sh http://192.168.56.96 wordlist.txt
```

**Windows:**
```powershell
# Network scan — parallel TcpClient via RunspacePool
.\toolkit-win\recon\tcp_scan.ps1 -Target 192.168.56.0/24 -Ports common

# AD enumeration without RSAT
.\toolkit-win\recon\ad_enum.ps1 -Module users
```

Each script prints usage when called with `-h` (Bash) or `-Help` (PowerShell) or without required arguments.

---

## Script Interface Contract

All scripts in this toolkit follow the same conventions.

**Bash (`toolkit/`):**
- Accept `-h` for help
- Write errors and usage to stderr
- Exit `0` on success, `1` on usage error, `2` on runtime error
- Color output: green `[+]` for hits, yellow `[*]` for info, red `[-]` for errors

**PowerShell (`toolkit-win/`):**
- `#Requires -Version 5.1` at the top of every script
- `Set-StrictMode -Version Latest` to catch uninitialized variables
- `-Help` switch triggers `Get-Help`
- Exit `0` on success, `1` on usage/validation error, `2` on runtime error
- Same color convention: `[+]` green, `[*]` yellow, `[-]` red
- `-OutFile` parameter on scripts that produce findings — appends, never overwrites

---

## MITRE ATT&CK Coverage

### Linux

| Script | Technique ID | Technique Name |
|--------|-------------|----------------|
| `toolkit/recon/tcp_scan.sh` | T1046 | Network Service Discovery |
| `toolkit/web/fuzzer.sh` | T1595.003 | Active Scanning: Wordlist Scanning |
| `toolkit/web/crawler.sh` | T1595.003 | Active Scanning: Wordlist Scanning |
| `toolkit/web/cewl_gen.sh` | T1589 | Gather Victim Identity Information |
| `toolkit/web/brute_login.sh` | T1110.001 | Brute Force: Password Guessing |
| `toolkit/postex/suid_check.sh` | T1548.001 | Abuse Elevation Control: Setuid/Setgid |
| `toolkit/postex/cred_hunt.sh` | T1552.001 | Unsecured Credentials: Credentials in Files |
| `toolkit/postex/proc_enum.sh` | T1057 | Process Discovery |
| `toolkit/postex/ssh_harvest.sh` | T1552.004 | Unsecured Credentials: Private Keys |
| `toolkit/postex/container_check.sh` | T1613 | Container and Resource Discovery |
| `toolkit/postex/sudo_enum.sh` | T1548.003 | Abuse Elevation Control: Sudo |
| `toolkit/postex/sysinfo.sh` | T1082 | System Information Discovery |
| `toolkit/lateral/tcp_transfer.sh` | T1570 | Lateral Tool Transfer |
| `toolkit/lateral/ssh_spray.sh` | T1110.003 | Brute Force: Password Spraying |
| `toolkit/persist/cron_persist.sh` | T1053.003 | Scheduled Task/Job: Cron |
| `toolkit/persist/bashrc_backdoor.sh` | T1546.004 | Event Triggered Execution: Unix Shell Config |
| `toolkit/exfil/dns_exfil.sh` | T1048.003 | Exfiltration Over Alternative Protocol: DNS |
| `toolkit/exfil/tcp_exfil.sh` | T1048 | Exfiltration Over C2 Channel |
| `toolkit/exfil/http_exfil.sh` | T1048.002 | Exfiltration Over Web Service |

### Windows

| Script | Technique ID | Technique Name |
|--------|-------------|----------------|
| `toolkit-win/recon/tcp_scan.ps1` | T1046 | Network Service Discovery |
| `toolkit-win/recon/banner_grab.ps1` | T1046 | Network Service Discovery |
| `toolkit-win/recon/arp_map.ps1` | T1018 | Remote System Discovery |
| `toolkit-win/recon/dns_enum.ps1` | T1018 / T1590.002 | Remote System Discovery / DNS |
| `toolkit-win/recon/ad_enum.ps1` | T1018 / T1087.002 / T1069.002 | AD Discovery |
| `toolkit-win/web/fuzzer.ps1` | T1595.003 | Active Scanning: Wordlist Scanning |
| `toolkit-win/web/crawler.ps1` | T1595.003 | Active Scanning: Wordlist Scanning |
| `toolkit-win/web/brute_login.ps1` | T1110.001 | Brute Force: Password Guessing |
| `toolkit-win/postex/priv_check.ps1` | T1069 / T1082 | Permission Groups Discovery / System Info |
| `toolkit-win/postex/proc_enum.ps1` | T1057 | Process Discovery |
| `toolkit-win/postex/service_enum.ps1` | T1007 | System Service Discovery |
| `toolkit-win/postex/unquoted_svc.ps1` | T1574.009 | Hijack Execution Flow: Unquoted Service Path |
| `toolkit-win/postex/cred_hunt.ps1` | T1552.001 | Unsecured Credentials: Credentials in Files |
| `toolkit-win/postex/sam_dump.ps1` | T1003.002 | OS Credential Dumping: SAM |
| `toolkit-win/postex/vss_shadow.ps1` | T1003.002 / T1006 | SAM via VSS / Direct Volume Access |
| `toolkit-win/lateral/local_admin_spray.ps1` | T1110.003 | Brute Force: Password Spraying |
| `toolkit-win/lateral/wmi_exec.ps1` | T1047 | Windows Management Instrumentation |
| `toolkit-win/lateral/winrm_exec.ps1` | T1021.006 | Remote Services: Windows Remote Management |
| `toolkit-win/persist/registry_persist.ps1` | T1547.001 | Registry Run Keys |
| `toolkit-win/persist/schtask_persist.ps1` | T1053.005 | Scheduled Task |
| `toolkit-win/persist/startup_persist.ps1` | T1547.001 | Startup Folder |
| `toolkit-win/exfil/dns_exfil.ps1` | T1048.003 | Exfiltration Over DNS |
| `toolkit-win/exfil/http_exfil.ps1` | T1048.002 | Exfiltration Over Web Service |
| `toolkit-win/exfil/certutil_exfil.ps1` | T1048 / T1140 | Exfiltration / Deobfuscate via certutil |

---

## Background

Linux scripts evolved from hands-on LotL labs built on top of the [Bash Scripting Profesional](https://lionxsecurity.es/course/3/) course by [sec2john](https://sec2john.com/). The Windows counterpart and forensic collectors were added later to complete both sides of an engagement.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the script conventions, extension points, and what to change when modifying a script.

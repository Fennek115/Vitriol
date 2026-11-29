# CONTRIBUTING — Script conventions and extension guide

This document describes the internal structure of VITRIOL scripts and what to change
when modifying or adding one. It covers both the Bash side (`toolkit/`) and the
PowerShell side (`toolkit-win/`), plus the forensic collectors.

---

## 1. Bash scripts (`toolkit/`)

### 1.1 Structure of every script

```
#!/usr/bin/env bash
set -euo pipefail

# --- defaults ---------------------------------------------------------------
VAR="default"            # all configurable values at the top, easy to find

# --- usage ------------------------------------------------------------------
usage() { ... }          # always a function, called with -h or on bad args

# --- functions --------------------------------------------------------------
function_name() { ... }  # one function per logical unit

# --- argument parsing -------------------------------------------------------
while getopts "..." opt; do ... done
shift $((OPTIND - 1))

# --- validation -------------------------------------------------------------
[ -z "$REQUIRED" ] && usage "error message"

# --- main -------------------------------------------------------------------
main_logic_here
```

### 1.2 What to change for a modification

| Goal | What to touch |
|------|--------------|
| Change a default value (port, chunk size, timeout…) | The variable at the top of the file, inside the `# --- defaults ---` block |
| Add a new flag | Add a `getopts` case, a variable above, and a line in `usage()` |
| Change the target path or pattern for a scan | The hardcoded array or variable in the defaults block (e.g. `PATHS=`, `GTFOBINS=`) |
| Add a new GTFOBins entry to `suid_check.sh` | The `GTFOBINS` array near the top |
| Add a credential file path to `cred_hunt.sh` | The `CLOUD_PATHS` or `HIST_FILES` arrays |
| Change the DNS label size in `dns_exfil.sh` | `CHUNK_SIZE` default; keep it ≤ 45 to stay under the 63-char DNS label limit |
| Change the encoding in `tcp_exfil.sh` or `http_exfil.sh` | The `-b` flag logic in `main` |

### 1.3 Adding a new script

1. Copy the structure above. Use `set -euo pipefail`.
2. Put all tuneable values in the `# --- defaults ---` block.
3. Implement `-h` via `usage()`.
4. Exit codes: `0` = success, `1` = usage/arg error, `2` = runtime error.
5. Output convention: `[+]` (green) for hits, `[*]` (yellow) for info, `[-]` (red) for errors.
   Use `echo -e "\033[0;32m[+]\033[0m ..."` or define color variables at the top.
6. Add a `README.md` section in the module's `README.md` following the existing format.
7. Add the new technique to the ATT&CK table in the root `README.md`.

### 1.4 Key patterns used across scripts

**Port pre-check via `/dev/tcp/`** (no nc needed):
```bash
(echo >/dev/tcp/"$host"/"$port") 2>/dev/null && echo "open" || echo "closed"
```

**SSH_ASKPASS credential injection** (`ssh_spray.sh`):
```bash
# A helper script in /dev/shm echoes the password; setsid detaches from TTY
HELPER=$(mktemp /dev/shm/.XXXXXX)
printf '#!/bin/sh\nprintf "%%s" "%s"' "$password" > "$HELPER"
chmod +x "$HELPER"
SSH_ASKPASS="$HELPER" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 \
  setsid ssh -o BatchMode=no "$user@$host" exit 2>/dev/null
```
To add more SSH options (e.g. port, timeout), add `-o` flags to the `setsid ssh` call.

**Base64url encoding for DNS** (`dns_exfil.sh`):
```bash
base64 -w0 "$FILE" | tr '+/' '-_' | tr -d '='
```
DNS labels can't contain `+`, `/`, or `=`. Reassembly reverses: `tr -- '-_' '+/'` and re-pads.

---

## 2. PowerShell scripts (`toolkit-win/`)

### 2.1 Structure of every script

```powershell
#Requires -Version 5.1
# ATT&CK: T#### — technique name
# OPSEC:  which events this triggers

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"   # or "SilentlyContinue" for recon scripts

param(
    [Parameter(Mandatory)] [string] $RequiredParam,
    [string] $OptionalParam = "default",
    [switch] $Help
)

if ($Help) { Get-Help $MyInvocation.MyCommand.Path -Detailed; exit 1 }

<#
.SYNOPSIS   one line
.DESCRIPTION full explanation
.PARAMETER  one block per param
.EXAMPLE    one or more examples
#>

function Write-Out {
    param([string]$Line, [string]$Color = "White")
    Write-Host $Line -ForegroundColor $Color
    if ($OutFile -ne "") { $Line | Out-File -FilePath $OutFile -Append -Encoding utf8 }
}

# validation
# main logic
```

### 2.2 What to change for a modification

| Goal | What to touch |
|------|--------------|
| Change a default value | The `param()` block — each parameter has its default there |
| Add a new parameter | Add it to `param()`, add `-Parameter` to the `.SYNOPSIS` block, add an example |
| Change thread count or timeout defaults | `param([int]$Threads = 20)`, `param([int]$TimeoutMs = 3000)` |
| Add a port to the `common` preset in `tcp_scan.ps1` | The `$commonPorts` array near the top of the script body |
| Add an AD query to `ad_enum.ps1` | Add a new `function Invoke-*` following the existing pattern, add it to the `switch ($Module)` block, add `"newmodule"` to the `[ValidateSet]` on `$Module` |
| Add a file type to `cred_hunt.ps1` | The `$Include` default in `param()` (extensions array) or the `$cloudPaths` array in the script body |
| Add a GTFOBins equivalent to `unquoted_svc.ps1` | There is no equivalent list; `unquoted_svc.ps1` checks for unquoted paths with spaces — extend `Test-WritablePath` to add more writable-path heuristics |
| Change the certutil stage filename | `$StagePath` default in `param()` in `certutil_exfil.ps1` |
| Change the DNS chunk size | `$ChunkSize` default in `param()` in `dns_exfil.ps1`; keep ≤ 45 |
| Change the Run key name or task name for persistence | `$KeyName` / `$TaskName` default in `param()` in `registry_persist.ps1` / `schtask_persist.ps1` |

### 2.3 RunspacePool pattern (tcp_scan.ps1, local_admin_spray.ps1)

Both parallel scripts use the same pattern. If you add a new parallel script, copy it exactly:

```powershell
# 1. Define the work unit as a scriptblock — it must be self-contained (no closures)
$workScript = {
    param([string]$target, [int]$timeout)
    # ... do work ...
    return $result   # or $null to signal "no result"
}

# 2. Create the pool
$pool = [RunspaceFactory]::CreateRunspacePool(1, $Threads)
$pool.Open()
$jobs = [System.Collections.Generic.List[hashtable]]::new()

# 3. Dispatch
foreach ($item in $items) {
    $ps = [PowerShell]::Create()
    $ps.RunspacePool = $pool
    $ps.AddScript($workScript).AddArgument($item).AddArgument($Timeout) | Out-Null
    $jobs.Add(@{ PS = $ps; Handle = $ps.BeginInvoke() })
}

# 4. Collect — always Dispose() each runspace
foreach ($job in $jobs) {
    $result = $job.PS.EndInvoke($job.Handle)
    $job.PS.Dispose()
    if ($result) { ... }
}
$pool.Close(); $pool.Dispose()
```

**Important:** the scriptblock cannot reference variables from the outer scope. All inputs
must be passed as `AddArgument()`. Forgetting this causes silent failures with `StrictMode`.

### 2.4 vss_shadow.ps1 — Get-ShadowCopies

The parser handles both `vssadmin` and `wmic` output. If Microsoft changes `vssadmin`'s
output format in a future Windows version, add a new `elseif` branch with the new field name:

```powershell
} elseif ($line -match 'NewFieldName:\s*(.+)') {
    $current["Path"] = $Matches[1].Trim()
```

The object keys used downstream are `Path`, `Created`, `Volume`, and `ID`. Any regex that
populates these four keys works, regardless of the source format.

### 2.5 Adding a new script

1. Copy the structure from §2.1.
2. Decide `$ErrorActionPreference`: use `"Stop"` for scripts that must abort on first error
   (write operations, lateral movement); use `"SilentlyContinue"` for recon scripts that
   should keep going when individual probes fail.
3. Add `Write-Out` for any line that also goes to `-OutFile`.
4. Exit codes: `0` = success, `1` = usage/validation error, `2` = runtime error.
5. Add the ATT&CK comment header and OPSEC note.
6. Add a `README.md` section in the module's `README.md`.
7. Add the technique to the Windows table in the root `README.md`.

### 2.6 reg.exe argument quoting

When calling `reg.exe` (or any external command) with a value that may contain spaces,
pass it as a quoted string:

```powershell
# Correct — $Command is passed as a single argument even with spaces
& reg add $key /v $name /t REG_SZ /d "$Command" /f

# Wrong — spaces in $Command split into extra arguments
& reg add $key /v $name /t REG_SZ /d $Command /f
```

This applies to any `& externalTool ... $variable ...` call where the variable might have
spaces. PowerShell's `&` operator passes each whitespace-separated token as a separate
argument to the external process.

### 2.7 $null comparisons with StrictMode

With `Set-StrictMode -Version Latest`, access to an uninitialized variable throws.
For null checks, prefer the `$null`-on-the-left convention:

```powershell
if ($null -eq $obj) { ... }   # preferred — $null -eq never throws
if ($obj -eq $null) { ... }   # works for scalars, but can silently filter arrays
```

The difference matters when `$obj` is an array: `$arr -ne $null` returns a filtered array
(always truthy), while `$null -ne $arr` correctly returns `$true`/`$false`.

---

## 3. Forensic collectors (`collectors/`)

The collectors live in this repo as reference copies. The canonical versions are maintained
in a separate project (APT115). **Do not edit them here directly** — apply changes there
and copy the updated files into `collectors/` to keep the two in sync.

### 3.1 What the collectors do

| Script | What it collects |
|--------|-----------------|
| `apt115-collect-linux.sh` | `/var/log/auth.log`, wtmp/btmp, cron, `/etc/passwd`, `/etc/sudoers`, running processes, network state, bash history, SSH keys and known_hosts, systemd unit files |
| `apt115-collect-windows.ps1` | Windows Event Logs (Security, System, PowerShell), prefetch files (via VSS if admin), registry autoruns, scheduled tasks, network connections, process list, DNS cache |

### 3.2 Adding a new artifact

Both scripts follow the same pattern:

```bash
# Linux — each artifact section is a function
collect_<artifact>() {
    local dest="$OUTDIR/<tool-name>/<artifact-name>"
    mkdir -p "$dest"
    cp "$source" "$dest/" 2>/dev/null || true
}
```

```powershell
# Windows — each section is a labeled block
Write-Section "Artifact Name"
$dest = Join-Path $OutDir "tool-name\artifact-name"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
# ... copy / export ...
```

The destination folder name must match the folder name that the corresponding APT115 tool
expects. Check `collectors/README.md` for the full folder-to-tool mapping before adding
a new artifact.

---

## 4. General rules

- **No external binaries.** Every script must work with what the OS ships. If a script
  needs a tool that isn't present by default, it must check for it and exit clearly, not
  assume it's there.
- **Fail loudly on required inputs, silently on optional probes.** A missing `-Target`
  should print usage and exit. A TCP probe that times out should produce `[-] host: closed`
  and continue, not abort the whole scan.
- **Leave no artifacts by default.** Scripts that create temporary files must clean up on
  exit (use `trap` in Bash, `finally` / `-Cleanup` in PowerShell). Persistence scripts are
  the deliberate exception — their whole job is to leave something behind.
- **Document the OPSEC note.** Every script has a `# OPSEC:` comment at the top listing
  which Windows Event IDs or Linux log entries it triggers. Update it when you add
  functionality that generates new telemetry.

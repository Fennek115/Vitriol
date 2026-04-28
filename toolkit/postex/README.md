# postex/

Post-exploitation enumeration on Linux using `/proc`, `find`, `grep`, and `stat`. No linpeas, no pspy, no external tools.

---

## Scripts

### `suid_check.sh` — SUID/SGID binary finder

**ATT&CK:** T1548.001 — Abuse Elevation Control: Setuid and Setgid

Finds all SUID and SGID binaries on the system and flags those matching a hardcoded GTFOBins list — binaries known to allow privilege escalation when misconfigured.

```bash
# Full scan
bash suid_check.sh

# GTFOBins matches only
bash suid_check.sh -g

# Limit search scope
bash suid_check.sh -p /usr/bin
```

**Output:**
```
[*] Searching for SUID/SGID binaries in /
[+] SUID: /usr/bin/chfn
[+] SUID: /usr/bin/mount
[!] GTFOBin SUID: /usr/bin/find
[!] GTFOBin SUID: /usr/bin/python3
[*] Done — GTFOBins reference: https://gtfobins.github.io
```

**Color coding:** Red `[!]` = GTFOBins match (immediate escalation vector). Green `[+]` = SUID binary, not in the known list — worth manual review.

**How it works:**

```bash
find / \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null
```

`-perm -4000` matches SUID; `-perm -2000` matches SGID. Results are piped through a function that compares each `basename` against a hardcoded array of GTFOBins entries.

---

### `cred_hunt.sh` — Credential file hunter

**ATT&CK:** T1552.001 — Unsecured Credentials: Credentials in Files

Searches for plaintext credentials across the filesystem. Covers shell history, cloud provider credential files, and `grep` patterns across text files in configurable paths.

```bash
# Default scan (searches /home, /root, /var/www, /opt, /etc, /tmp)
bash cred_hunt.sh

# Focus on a web app directory
bash cred_hunt.sh -p /var/www/html -e php,env,conf

# Custom pattern
bash cred_hunt.sh -P "DB_PASS|DATABASE_URL|SECRET_KEY"
```

**Output:**
```
[*] Shell history files:
[!] /home/alice/.bash_history
    curl -u admin:SuperS3cr3t http://internal-api/

[*] Cloud & tool credential files:
[!] Found: /home/alice/.aws/credentials

[*] Grepping files for credential patterns:
[+] /var/www/html/.env
    DB_PASSWORD=mysecretpass
    API_KEY=sk-live-abc123
```

**Sections covered:**

| Section | What it checks |
|---------|---------------|
| Shell history | `.bash_history`, `.zsh_history` for all users |
| Cloud credentials | `.aws/credentials`, `.azure/`, `.docker/config.json`, `.git-credentials`, `.netrc` |
| File grep | Text files in search paths, filtered by grep pattern |

---

### `proc_enum.sh` — Process enumerator via /proc

**ATT&CK:** T1057 — Process Discovery

Lists running processes by reading `/proc/$pid/cmdline` directly — no `ps`, no `top`. Useful in hardened environments where standard process enumeration tools are removed or restricted.

```bash
# List all processes
bash proc_enum.sh

# Filter by user
bash proc_enum.sh -u www-data

# Filter by keyword in command line
bash proc_enum.sh -k python

# Show environment variables with credential-related keys
bash proc_enum.sh -u root -e
```

**Output:**
```
[*] Enumerating processes via /proc

PID      USER            COMMAND
---      ----            -------
1        root            /sbin/init
423      www-data        /usr/sbin/apache2 -k start
891      alice           python3 /opt/app/server.py --port 8080
```

**Color coding:** Red = root-owned, Yellow = nobody/daemon, Green = regular user.

**How it works:**

```bash
tr '\0' ' ' < /proc/$pid/cmdline   # null-delimited args → space-separated string
stat -c '%U' /proc/$pid            # resolve UID to username via stat
```

The `-e` flag additionally reads `/proc/$pid/environ`, filtering for variables likely to contain secrets (`password`, `token`, `key`, etc.).

---

### `ssh_harvest.sh` — SSH artifact harvester

**ATT&CK:** T1552.004 — Unsecured Credentials: Private Keys

Locates SSH private keys, `authorized_keys`, `known_hosts`, and SSH config files. Distinguishes between encrypted and unencrypted private keys and detects hashed `known_hosts`.

```bash
# Full harvest
bash ssh_harvest.sh

# Paths only, no content preview
bash ssh_harvest.sh -q

# Custom search paths
bash ssh_harvest.sh -p /home -p /var/www
```

**Output:**
```
[!] Private keys:
[!] /home/alice/.ssh/id_rsa (unencrypted)
    -----BEGIN RSA PRIVATE KEY-----
    [...]

[~] /home/bob/.ssh/id_ed25519 (encrypted — needs passphrase)

[+] authorized_keys:
[+] /home/alice/.ssh/authorized_keys (2 entries)

[+] known_hosts:
[+] /home/alice/.ssh/known_hosts (5 entries)
    192.168.56.10
    gitlab.corp.internal

[*] SSH config files:
[+] /home/alice/.ssh/config
    Host bastion
    User alice
    IdentityFile ~/.ssh/id_rsa
```

**What each artifact reveals:**

| File | Intel |
|------|-------|
| Private key (unencrypted) | Direct lateral movement to any host with matching `authorized_keys` |
| Private key (encrypted) | Offline crack attempt with `ssh2john` + hashcat |
| `authorized_keys` | What identities can log into this account |
| `known_hosts` (plain) | Hosts this machine has connected to — pivot targets |
| `known_hosts` (hashed) | Query with `ssh-keygen -F <host>` to confirm specific targets |
| SSH config | Aliases, jump hosts, non-standard ports, key assignments |

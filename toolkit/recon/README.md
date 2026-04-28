# recon/

Network and host discovery using only native Bash mechanisms. No nmap, no arp, no ping — all probing goes through `/dev/tcp/` and `/proc/net/`.

---

## Scripts

### `tcp_scan.sh` — Network and port scanner

**ATT&CK:** T1046 — Network Service Discovery

Discovers live hosts in a /24 subnet and scans a configurable set of ports. Uses Bash's `/dev/tcp/` pseudo-device to open raw TCP connections and spawns probes as background subshells for speed.

```bash
# Basic scan of 192.168.56.0/24
bash tcp_scan.sh 192.168.56

# Change discovery port (useful when 22 is filtered)
bash tcp_scan.sh -p 80 192.168.56

# Custom port list, 2s timeout
bash tcp_scan.sh -P 22,80,443,3306,8080 -t 2 10.10.10

# Full help
bash tcp_scan.sh -h
```

**Output:**
```
[*] Scanning 192.168.56.0/24 — discovery port: 22
[+] Host up: 192.168.56.10
    [+] 192.168.56.10:22 open
[+] Host up: 192.168.56.96
    [+] 192.168.56.96:22 open
    [+] 192.168.56.96:80 open
[*] Scan complete
```

**How it works:**

The key primitive is Bash's network device:

```bash
timeout 1 bash -c "echo > /dev/tcp/$HOST/$PORT" 2>/dev/null
```

Opening `/dev/tcp/host/port` makes Bash initiate a TCP connection. Exit code 0 means the port accepted the connection (open); non-zero means it timed out or was refused (closed/filtered). Each host is probed in a background subshell (`&`) and `wait` blocks until all finish.

**Limitations:**
- /24 only (hardcoded loop 1–254)
- No UDP support (`/dev/udp/` exists but reliability varies by kernel config)
- Results may interleave on stdout when multiple hosts respond simultaneously

---

## Planned scripts

| Script | ATT&CK | Status |
|--------|--------|--------|
| `banner_grab.sh` | T1046 | pending |
| `arp_map.sh` | T1018 | pending |
| `dns_enum.sh` | T1018 | pending |

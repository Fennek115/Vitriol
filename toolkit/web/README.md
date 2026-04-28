# web/

HTTP enumeration using `curl`, `sed`, and `grep`. No dirb, no gobuster, no wget — everything goes through `curl` with Bash parsing.

---

## Scripts

### `fuzzer.sh` — HTTP path fuzzer

**ATT&CK:** T1595.003 — Active Scanning: Wordlist Scanning

Iterates a wordlist against a base URL and reports paths that return interesting HTTP status codes. Progress is shown inline; results print above it so the output stays clean.

```bash
# Basic fuzz
bash fuzzer.sh http://192.168.56.96 wordlist.txt

# Only report 200s and 403s, 5s timeout, save to file
bash fuzzer.sh -c 200,403 -t 5 -o results.txt http://10.10.10.10 paths.txt

# With a common wordlist if available on the system
bash fuzzer.sh http://10.10.10.10 /usr/share/wordlists/dirb/common.txt
```

**Output:**
```
[*] Fuzzing http://192.168.56.96 — 4614 paths — interesting codes: 200,301,302,401,403,500
[+] /index.html → 200
[+] /robots.txt → 200
[+] /admin → 403
[+] /cgi-bin → 301
[*] Done
```

**Color coding:**
| Code | Color | Meaning |
|------|-------|---------|
| 2xx | Green | Found and accessible |
| 301/302 | Yellow | Redirect — follow manually |
| 401/403 | Yellow | Exists but restricted |
| 5xx | Red | Server error — potentially exploitable |

**How it works:**

```bash
curl -s -o /dev/null -w "%{http_code}" --max-time 2 "$BASE_URL/$path"
```

`-o /dev/null` discards the body; `-w "%{http_code}"` captures only the status code. The response is matched against a regex built from the `-c` list (`^(200|301|...)$`). Runs sequentially — intentional, to avoid triggering rate limiting or WAF rules on target applications.

---

### `crawler.sh` — Recursive web crawler

**ATT&CK:** T1595.003 — Active Scanning: Wordlist Scanning

Recursively discovers URLs by extracting `href` links from each page. Maintains a file-backed queue so it handles large sites without memory pressure. Stays within the same origin — external links are discarded.

```bash
# Crawl and print to stdout
bash crawler.sh http://192.168.56.200:8080

# Save URL list (useful as input for fuzzer or cewl_gen)
bash crawler.sh -o urls.txt http://10.10.10.10:8080

# Limit depth to 2 levels
bash crawler.sh -d 2 -o urls.txt http://10.10.10.10
```

**Output:**
```
[*] Crawling http://192.168.56.200:8080
[+] http://192.168.56.200:8080/
[+] http://192.168.56.200:8080/login
[+] http://192.168.56.200:8080/directorio
[+] http://192.168.56.200:8080/sobre-nosotros
[*] Crawl complete — 12 URLs discovered
[*] Saved to urls.txt
```

**How it works:**

The queue is a temp file where each line is `url<TAB>depth`. The main loop pops the first line with `head -n1` and removes it with `sed -i '1d'`. A separate visited file prevents re-queueing already-seen URLs. Link extraction handles both `href="..."` and `href='...'` via two `grep -oE` passes:

```bash
grep -oE 'href="[^"]+"' | cut -d'"' -f2
grep -oE "href='[^']+'" | cut -d"'" -f2
```

Temp files are cleaned up automatically via `trap 'rm -f "$QUEUE" "$VISITED"' EXIT`.

**Using crawler output with other scripts:**

```bash
# Feed crawler output into cewl_gen to build a target-specific wordlist
bash crawler.sh -o /tmp/urls.txt http://10.10.10.10
bash cewl_gen.sh /tmp/urls.txt wordlist.txt

# Feed fuzzer with a wordlist, use crawler output as seed for manual review
bash fuzzer.sh http://10.10.10.10 wordlist.txt
```

---

---

### `cewl_gen.sh` — Target-specific wordlist generator

**ATT&CK:** T1589 — Gather Victim Identity Information

Extracts words from a list of URLs and produces a deduplicated wordlist, filtering by word length. Designed to consume the output of `crawler.sh` directly. The resulting wordlist contains vocabulary specific to the target — far more effective for password attacks than generic dictionaries.

```bash
# Full pipeline: crawl → extract words → brute force
bash crawler.sh -o urls.txt http://192.168.56.200:8080
bash cewl_gen.sh urls.txt wordlist.txt
bash brute_login.sh -w wordlist.txt http://192.168.56.200:8080/login user@corp.com

# Custom length filter
bash cewl_gen.sh -l 8 -L 20 urls.txt wordlist.txt
```

**Output:**
```
[*] Extracting words from 12 URLs — min length: 5
[+] 347 unique words saved to wordlist.txt
```

**How it works:**

For each URL, strips HTML tags with `sed 's/<[^>]*>//g'` and splits on non-alphabetic characters with `tr -cs 'A-Za-z' '\n'`. All words are accumulated in a temp file, then `sort -u` deduplicates and `awk` applies the length filter in a single pass. The temp file is cleaned up via `trap EXIT`.

---

---

### `brute_login.sh` — HTTP login brute forcer

**ATT&CK:** T1110.001 — Brute Force: Password Guessing

Attacks HTTP login forms with a password list. Detection is flexible — you define what a successful response looks like via a success string (`-s`) or a failure string (`-f`). Supports single user or a user list, custom POST body templates, and rate limiting to avoid account lockouts.

```bash
# Detect success by response containing "Welcome"
bash brute_login.sh -u admin -s "Welcome" http://10.10.10.10/login passwords.txt

# Detect success by failure string disappearing from response
bash brute_login.sh -u admin -f "Invalid credentials" http://10.10.10.10/login passwords.txt

# Custom POST fields, user list, 1s delay between requests
bash brute_login.sh -D "mail=__USER__&p=__PASS__" -U users.txt -f "error" -r 1 \
    http://10.10.10.10/auth wordlist.txt

# Stop on first hit, across a user list
bash brute_login.sh -U users.txt -s "dashboard" -x http://10.10.10.10/login passwords.txt
```

**Output:**
```
[*] Attacking user: admin — 347 passwords
[+] VALID: admin : Acero2024
[*] Done
```

**How detection works:**

| Flag | Logic |
|------|-------|
| `-s "string"` | Hit when response body **contains** the string |
| `-f "string"` | Hit when response body **does not contain** the string |

Use `-f` with the error message shown on failed logins — it's more reliable than `-s` because success pages vary, but error messages tend to be consistent.

**POST body template:** Use `__USER__` and `__PASS__` as placeholders in the `-D` value. They are substituted per request:
```bash
-D "username=__USER__&password=__PASS__&_token=abc123"
```

**Tip — Get the POST body from the browser:** Open DevTools → Network → submit the login form → copy the request body and replace credential values with `__USER__` and `__PASS__`.

**Pipeline with cewl_gen:**
```bash
bash crawler.sh -o urls.txt http://corp.target
bash cewl_gen.sh -l 6 urls.txt corp_wordlist.txt
bash brute_login.sh -u admin@corp.target -f "Incorrect" http://corp.target/login corp_wordlist.txt
```

#!/usr/bin/env bash
# ATT&CK: T1552.001 - Unsecured Credentials: Credentials in Files
set -euo pipefail

GREEN='\e[32m'; YELLOW='\e[33m'; RED='\e[31m'; RESET='\e[0m'

SEARCH_PATHS=(/home /root /var/www /opt /etc /tmp)
PATTERNS="password|passwd|secret|token|api_key|apikey|credential|db_pass|dbpass|auth_key"

usage() {
    cat >&2 <<EOF
Usage: $(basename "$0") [options]

Hunts for plaintext credentials across common filesystem locations.

Options:
  -p <path>     Add a search path (repeatable, replaces defaults)
  -P <pattern>  Custom grep pattern (default: password|passwd|secret|...)
  -e <ext>      File extension filter (e.g. php,env,conf — default: all text files)
  -h            Show this help

Examples:
  $(basename "$0")
  $(basename "$0") -p /var/www -p /opt/app
  $(basename "$0") -e env,php,conf
  $(basename "$0") -P "password|secret" -p /home
EOF
    exit 1
}

CUSTOM_PATHS=()
PATTERN=$PATTERNS
EXT_FILTER=""

while getopts ":p:P:e:h" opt; do
    case $opt in
        p) CUSTOM_PATHS+=("$OPTARG") ;;
        P) PATTERN=$OPTARG ;;
        e) EXT_FILTER=$OPTARG ;;
        h) usage ;;
        :) echo -e "${RED}[-] Option -$OPTARG requires an argument${RESET}" >&2; usage ;;
        \?) echo -e "${RED}[-] Unknown option: -$OPTARG${RESET}" >&2; usage ;;
    esac
done

[[ ${#CUSTOM_PATHS[@]} -gt 0 ]] && SEARCH_PATHS=("${CUSTOM_PATHS[@]}")

build_find_cmd() {
    local cmd=(find "${SEARCH_PATHS[@]}" -type f)
    if [[ -n "$EXT_FILTER" ]]; then
        IFS=',' read -ra exts <<< "$EXT_FILTER"
        cmd+=(\()
        local first=true
        for ext in "${exts[@]}"; do
            [[ "$first" == false ]] && cmd+=(-o)
            cmd+=(-name "*.${ext}")
            first=false
        done
        cmd+=(\))
    fi
    echo "${cmd[@]}"
}

echo -e "${YELLOW}[*] Hunting credentials in: ${SEARCH_PATHS[*]}${RESET}"
echo -e "${YELLOW}[*] Pattern: $PATTERN${RESET}"

# History files — always check regardless of extension filter
echo -e "\n${YELLOW}[*] Shell history files:${RESET}"
for hist in /home/*/.bash_history /home/*/.zsh_history /root/.bash_history /root/.zsh_history; do
    [[ -f "$hist" ]] || continue
    hits=$(grep -iE "$PATTERN" "$hist" 2>/dev/null) || true
    if [[ -n "$hits" ]]; then
        echo -e "${RED}[!] $hist${RESET}"
        echo "$hits" | head -5
    fi
done

# Cloud and tool credentials
echo -e "\n${YELLOW}[*] Cloud & tool credential files:${RESET}"
CREDENTIAL_FILES=(
    /home/*/.aws/credentials /root/.aws/credentials
    /home/*/.azure/accessTokens.json
    /home/*/.docker/config.json
    /home/*/.git-credentials
    /home/*/.netrc /root/.netrc
)
for cred_file in "${CREDENTIAL_FILES[@]}"; do
    [[ -f "$cred_file" ]] && echo -e "${RED}[!] Found: $cred_file${RESET}"
done

# Grep across text files
echo -e "\n${YELLOW}[*] Grepping files for credential patterns:${RESET}"
find_cmd=$(build_find_cmd)

while IFS= read -r file; do
    [[ -r "$file" ]] || continue
    file --mime "$file" 2>/dev/null | grep -q "text" || continue

    hits=$(grep -inE "$PATTERN" "$file" 2>/dev/null) || true
    if [[ -n "$hits" ]]; then
        echo -e "${GREEN}[+] $file${RESET}"
        echo "$hits" | head -3 | sed 's/^/    /'
    fi
done < <(eval "$find_cmd" 2>/dev/null)

echo -e "\n${YELLOW}[*] Done${RESET}"

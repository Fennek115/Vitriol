#!/usr/bin/env bash
# ATT&CK: T1548.001 - Abuse Elevation Control: Setuid and Setgid
set -euo pipefail

GREEN='\e[32m'; YELLOW='\e[33m'; RED='\e[31m'; RESET='\e[0m'

# Binaries known to allow privilege escalation when SUID — subset of GTFOBins
GTFOBINS=(
    bash sh dash zsh fish python python2 python3 perl ruby php node lua
    awk gawk nawk mawk find vim vi nmap env tee cp mv cat dd tar zip
    openssl curl wget base64 xxd od strace gdb gcc make as
    git screen tmux docker lxc kubectl pkexec
)

usage() {
    cat >&2 <<EOF
Usage: $(basename "$0") [options]

Finds SUID/SGID binaries and flags those matching known GTFOBins entries.

Options:
  -p <path>   Search path (default: /)
  -g          Show GTFOBins matches only
  -h          Show this help

Examples:
  $(basename "$0")
  $(basename "$0") -p /usr
  $(basename "$0") -g
EOF
    exit 1
}

is_gtfobin() {
    local binary
    binary=$(basename "$1")
    for known in "${GTFOBINS[@]}"; do
        [[ "$binary" == "$known" ]] && return 0
    done
    return 1
}

SEARCH_PATH="/"
GTFO_ONLY=false

while getopts ":p:gh" opt; do
    case $opt in
        p) SEARCH_PATH=$OPTARG ;;
        g) GTFO_ONLY=true ;;
        h) usage ;;
        :) echo -e "${RED}[-] Option -$OPTARG requires an argument${RESET}" >&2; usage ;;
        \?) echo -e "${RED}[-] Unknown option: -$OPTARG${RESET}" >&2; usage ;;
    esac
done

echo -e "${YELLOW}[*] Searching for SUID/SGID binaries in $SEARCH_PATH${RESET}"

while IFS= read -r binary; do
    if is_gtfobin "$binary"; then
        echo -e "${RED}[!] GTFOBin SUID: $binary${RESET}"
    elif [[ "$GTFO_ONLY" == false ]]; then
        echo -e "${GREEN}[+] SUID: $binary${RESET}"
    fi
done < <(find "$SEARCH_PATH" \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | sort)

echo -e "${YELLOW}[*] Done — GTFOBins reference: https://gtfobins.github.io${RESET}"

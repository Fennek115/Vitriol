#!/usr/bin/env bash
# ATT&CK: T1595.003 - Active Scanning: Wordlist Scanning
set -euo pipefail

GREEN='\e[32m'; YELLOW='\e[33m'; RED='\e[31m'; RESET='\e[0m'

DEFAULT_CODES="200,301,302,401,403,500"
DEFAULT_TIMEOUT=2

usage() {
    cat >&2 <<EOF
Usage: $(basename "$0") [options] <url> <wordlist>

  <url>         Base URL to fuzz (e.g. http://192.168.56.96)
  <wordlist>    File with one path per line

Options:
  -c <codes>    Comma-separated HTTP codes to report (default: $DEFAULT_CODES)
  -t <seconds>  Request timeout (default: $DEFAULT_TIMEOUT)
  -o <file>     Save results to file
  -h            Show this help

Examples:
  $(basename "$0") http://192.168.56.96 wordlist.txt
  $(basename "$0") -c 200,403 -t 5 http://10.10.10.10 paths.txt
  $(basename "$0") -o results.txt http://10.10.10.10 /usr/share/wordlists/dirb/common.txt
EOF
    exit 1
}

color_for_code() {
    case $1 in
        2*)      echo "$GREEN" ;;
        301|302) echo "$YELLOW" ;;
        401|403) echo "$YELLOW" ;;
        5*)      echo "$RED" ;;
        *)       echo "$RESET" ;;
    esac
}

CODES=$DEFAULT_CODES
TIMEOUT=$DEFAULT_TIMEOUT
OUTPUT=""

while getopts ":c:t:o:h" opt; do
    case $opt in
        c) CODES=$OPTARG ;;
        t) TIMEOUT=$OPTARG ;;
        o) OUTPUT=$OPTARG ;;
        h) usage ;;
        :) echo -e "${RED}[-] Option -$OPTARG requires an argument${RESET}" >&2; usage ;;
        \?) echo -e "${RED}[-] Unknown option: -$OPTARG${RESET}" >&2; usage ;;
    esac
done
shift $((OPTIND - 1))

[[ $# -eq 2 ]] || usage

BASE_URL=${1%/}
WORDLIST=$2

[[ -f "$WORDLIST" ]] || { echo -e "${RED}[-] Wordlist not found: $WORDLIST${RESET}" >&2; exit 2; }

CODE_PATTERN="^(${CODES//,/|})$"
TOTAL=$(wc -l < "$WORDLIST")
COUNT=0

echo -e "${YELLOW}[*] Fuzzing $BASE_URL — $TOTAL paths — interesting codes: $CODES${RESET}"

while IFS= read -r path; do
    COUNT=$((COUNT + 1))
    path=${path#/}
    printf "\r${YELLOW}[*] %d/%d  %-40s${RESET}" "$COUNT" "$TOTAL" "$path"

    code=$(curl -s -o /dev/null -w "%{http_code}" --max-time "$TIMEOUT" "$BASE_URL/$path") || continue

    if [[ "$code" =~ $CODE_PATTERN ]]; then
        color=$(color_for_code "$code")
        printf "\r%-80s\r" ""
        echo -e "${color}[+] /$path → $code${RESET}"
        [[ -n "$OUTPUT" ]] && echo "/$path → $code" >> "$OUTPUT"
    fi
done < "$WORDLIST"

printf "\r%-80s\r" ""
echo -e "${YELLOW}[*] Done${RESET}"
[[ -n "$OUTPUT" ]] && echo -e "${YELLOW}[*] Results saved to $OUTPUT${RESET}"

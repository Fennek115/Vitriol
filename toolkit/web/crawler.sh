#!/usr/bin/env bash
# ATT&CK: T1595.003 - Active Scanning: Wordlist Scanning
set -euo pipefail

GREEN='\e[32m'; YELLOW='\e[33m'; RED='\e[31m'; RESET='\e[0m'

usage() {
    cat >&2 <<EOF
Usage: $(basename "$0") [options] <url>

  <url>       Base URL to crawl (e.g. http://192.168.56.200:8080)

Options:
  -o <file>   Save discovered URLs to file
  -d <depth>  Max crawl depth (default: unlimited)
  -t <secs>   Request timeout (default: 5)
  -h          Show this help

Examples:
  $(basename "$0") http://192.168.56.200:8080
  $(basename "$0") -o urls.txt http://10.10.10.10
  $(basename "$0") -d 2 -o urls.txt http://10.10.10.10:8080
EOF
    exit 1
}

OUTPUT=""
MAX_DEPTH=""
TIMEOUT=5

while getopts ":o:d:t:h" opt; do
    case $opt in
        o) OUTPUT=$OPTARG ;;
        d) MAX_DEPTH=$OPTARG ;;
        t) TIMEOUT=$OPTARG ;;
        h) usage ;;
        :) echo -e "${RED}[-] Option -$OPTARG requires an argument${RESET}" >&2; usage ;;
        \?) echo -e "${RED}[-] Unknown option: -$OPTARG${RESET}" >&2; usage ;;
    esac
done
shift $((OPTIND - 1))

[[ $# -eq 1 ]] || usage

BASE_URL=${1%/}

QUEUE=$(mktemp)
VISITED=$(mktemp)
trap 'rm -f "$QUEUE" "$VISITED"' EXIT

# Queue format: "url<TAB>depth"
# Seed without trailing slash — matches how normalize() strips it, so grep -qxF is consistent
printf '%s\t0\n' "$BASE_URL" > "$QUEUE"
echo "$BASE_URL" > "$VISITED"

extract_links() {
    local html=$1
    {
        echo "$html" | grep -oE 'href="[^"]+"' | cut -d'"' -f2
        echo "$html" | grep -oE "href='[^']+'" | cut -d"'" -f2
    } | grep -v '^#' | grep -v '^javascript' | grep -v '^mailto' | sort -u
}

normalize() {
    local link=$1
    if [[ "$link" == /* ]]; then
        echo "$BASE_URL$link"
    elif [[ "$link" == http* ]]; then
        echo "$link"
    else
        echo "$BASE_URL/$link"
    fi
}

echo -e "${YELLOW}[*] Crawling $BASE_URL${RESET}"

while [[ -s "$QUEUE" ]]; do
    IFS=$'\t' read -r current_url current_depth < "$QUEUE"
    sed -i '1d' "$QUEUE"

    echo -e "${GREEN}[+] $current_url${RESET}"
    [[ -n "$OUTPUT" ]] && echo "$current_url" >> "$OUTPUT"

    if [[ -n "$MAX_DEPTH" && "$current_depth" -ge "$MAX_DEPTH" ]]; then
        continue
    fi

    html=$(curl -s --max-time "$TIMEOUT" "$current_url" 2>/dev/null) || continue

    while IFS= read -r link; do
        [[ -z "$link" ]] && continue

        full_url=$(normalize "$link")
        full_url=${full_url%/}

        [[ "$full_url" == "$BASE_URL"* ]] || continue

        if ! grep -qxF "$full_url" "$VISITED"; then
            echo "$full_url" >> "$VISITED"
            printf '%s\t%d\n' "$full_url" "$((current_depth + 1))" >> "$QUEUE"
        fi
    done < <(extract_links "$html")

done

TOTAL=$(wc -l < "$VISITED")
echo -e "${YELLOW}[*] Crawl complete — $TOTAL URLs discovered${RESET}"
[[ -n "$OUTPUT" ]] && echo -e "${YELLOW}[*] Saved to $OUTPUT${RESET}"

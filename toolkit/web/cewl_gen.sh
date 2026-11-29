#!/usr/bin/env bash
# ATT&CK: T1589 - Gather Victim Identity Information
set -euo pipefail

GREEN='\e[32m'; YELLOW='\e[33m'; RED='\e[31m'; RESET='\e[0m'

DEFAULT_MIN=5

usage() {
    cat >&2 <<EOF
Usage: $(basename "$0") [options] <url-file> <output>

  <url-file>    File with one full URL per line (output of crawler.sh)
  <output>      Destination wordlist file

Options:
  -l <length>   Minimum word length (default: $DEFAULT_MIN)
  -L <length>   Maximum word length (default: unlimited)
  -h            Show this help

Examples:
  $(basename "$0") urls.txt wordlist.txt
  $(basename "$0") -l 6 -L 20 urls.txt wordlist.txt

Pipeline:
  bash crawler.sh -o urls.txt http://10.10.10.10
  bash cewl_gen.sh urls.txt wordlist.txt
EOF
    exit 1
}

MIN_LEN=$DEFAULT_MIN
MAX_LEN=""

while getopts ":l:L:h" opt; do
    case $opt in
        l) MIN_LEN=$OPTARG ;;
        L) MAX_LEN=$OPTARG ;;
        h) usage ;;
        :) echo -e "${RED}[-] Option -$OPTARG requires an argument${RESET}" >&2; usage ;;
        \?) echo -e "${RED}[-] Unknown option: -$OPTARG${RESET}" >&2; usage ;;
    esac
done
shift $((OPTIND - 1))

[[ $# -eq 2 ]] || usage

URL_FILE=$1
OUTPUT=$2

[[ -f "$URL_FILE" ]] || { echo -e "${RED}[-] URL file not found: $URL_FILE${RESET}" >&2; exit 2; }

TOTAL=$(wc -l < "$URL_FILE")
COUNT=0
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT

echo -e "${YELLOW}[*] Extracting words from $TOTAL URLs — min length: $MIN_LEN${RESET}"

while IFS= read -r url; do
    COUNT=$((COUNT + 1))
    printf "\r${YELLOW}[*] %d/%d  %-50s${RESET}" "$COUNT" "$TOTAL" "$url"

    curl -s --max-time 5 "$url" 2>/dev/null \
        | sed 's/<[^>]*>//g' \
        | tr -cs 'A-Za-z' '\n' \
        >> "$TMP" || true
done < "$URL_FILE"

length_filter() {
    if [[ -n "$MAX_LEN" ]]; then
        awk -v min="$MIN_LEN" -v max="$MAX_LEN" 'length >= min && length <= max'
    else
        awk -v min="$MIN_LEN" 'length >= min'
    fi
}

printf "\r%-80s\r" ""

sort -u "$TMP" | length_filter > "$OUTPUT"

WORD_COUNT=$(wc -l < "$OUTPUT")
echo -e "${GREEN}[+] $WORD_COUNT unique words saved to $OUTPUT${RESET}"

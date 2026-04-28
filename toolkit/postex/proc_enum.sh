#!/usr/bin/env bash
# ATT&CK: T1057 - Process Discovery
set -euo pipefail

GREEN='\e[32m'; YELLOW='\e[33m'; RED='\e[31m'; RESET='\e[0m'

usage() {
    cat >&2 <<EOF
Usage: $(basename "$0") [options]

Enumerates running processes via /proc without relying on ps or top.

Options:
  -u <user>    Filter by username
  -k <keyword> Filter by keyword in command line
  -e           Show environment variables for each process (verbose)
  -h           Show this help

Examples:
  $(basename "$0")
  $(basename "$0") -u www-data
  $(basename "$0") -k python
  $(basename "$0") -u root -e
EOF
    exit 1
}

FILTER_USER=""
FILTER_KEYWORD=""
SHOW_ENV=false

while getopts ":u:k:eh" opt; do
    case $opt in
        u) FILTER_USER=$OPTARG ;;
        k) FILTER_KEYWORD=$OPTARG ;;
        e) SHOW_ENV=true ;;
        h) usage ;;
        :) echo -e "${RED}[-] Option -$OPTARG requires an argument${RESET}" >&2; usage ;;
        \?) echo -e "${RED}[-] Unknown option: -$OPTARG${RESET}" >&2; usage ;;
    esac
done

echo -e "${YELLOW}[*] Enumerating processes via /proc${RESET}\n"
printf "%-8s %-15s %s\n" "PID" "USER" "COMMAND"
printf "%-8s %-15s %s\n" "---" "----" "-------"

for pid_dir in /proc/[0-9]*; do
    pid=${pid_dir##*/}

    cmdline=$(tr '\0' ' ' < "$pid_dir/cmdline" 2>/dev/null | sed 's/ $//') || continue
    [[ -z "$cmdline" ]] && continue

    owner=$(stat -c '%U' "$pid_dir" 2>/dev/null) || owner="unknown"

    [[ -n "$FILTER_USER"    && "$owner"   != "$FILTER_USER"    ]] && continue
    [[ -n "$FILTER_KEYWORD" ]] && echo "$cmdline" | grep -q "$FILTER_KEYWORD" || [[ -z "$FILTER_KEYWORD" ]] || continue

    case $owner in
        root)    color=$RED ;;
        nobody)  color=$YELLOW ;;
        *)       color=$GREEN ;;
    esac

    printf "${color}%-8s %-15s %s${RESET}\n" "$pid" "$owner" "$cmdline"

    if [[ "$SHOW_ENV" == true ]]; then
        tr '\0' '\n' < "$pid_dir/environ" 2>/dev/null \
            | grep -iE "password|token|secret|key|path|home|user|shell" \
            | sed 's/^/         /'
    fi
done

echo -e "\n${YELLOW}[*] Done${RESET}"

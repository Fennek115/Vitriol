#!/usr/bin/env bash
# ATT&CK: T1046 - Network Service Discovery
set -euo pipefail

GREEN='\e[32m'; YELLOW='\e[33m'; RED='\e[31m'; RESET='\e[0m'

COMMON_PORT=22
PORTS=(21 22 23 25 53 80 443 3306 8080 8443)

usage() {
    cat >&2 <<EOF
Usage: $(basename "$0") [options] <subnet>

  <subnet>      First three octets of the target network (e.g. 192.168.56)

Options:
  -p <port>     Port used for initial host discovery (default: $COMMON_PORT)
  -P <ports>    Comma-separated list of ports to scan on live hosts
                (default: ${PORTS[*]})
  -t <seconds>  Connection timeout per probe (default: 1)
  -h            Show this help

Examples:
  $(basename "$0") 192.168.56
  $(basename "$0") -p 80 -t 2 10.10.10
  $(basename "$0") -P 22,80,443,8080 192.168.1
EOF
    exit 1
}

probe() {
    local host=$1 port=$2 timeout=$3
    timeout "$timeout" bash -c "echo > /dev/tcp/$host/$port" 2>/dev/null
}

scan_host() {
    local host=$1 timeout=$2
    if probe "$host" "$COMMON_PORT" "$timeout"; then
        echo -e "${GREEN}[+] Host up: $host${RESET}"
        for port in "${PORTS[@]}"; do
            if probe "$host" "$port" "$timeout"; then
                echo -e "${GREEN}    [+] $host:$port open${RESET}"
            fi
        done
    fi
}

TIMEOUT=1

while getopts ":p:P:t:h" opt; do
    case $opt in
        p) COMMON_PORT=$OPTARG ;;
        P) IFS=',' read -ra PORTS <<< "$OPTARG" ;;
        t) TIMEOUT=$OPTARG ;;
        h) usage ;;
        :) echo -e "${RED}[-] Option -$OPTARG requires an argument${RESET}" >&2; usage ;;
        \?) echo -e "${RED}[-] Unknown option: -$OPTARG${RESET}" >&2; usage ;;
    esac
done
shift $((OPTIND - 1))

[[ $# -eq 1 ]] || usage
SUBNET=$1

echo -e "${YELLOW}[*] Scanning $SUBNET.0/24 — discovery port: $COMMON_PORT${RESET}"

for i in $(seq 1 254); do
    printf "\r${YELLOW}[*] Probing $SUBNET.$i${RESET}    "
    scan_host "$SUBNET.$i" "$TIMEOUT" &
done

wait
echo -e "\n${YELLOW}[*] Scan complete${RESET}"

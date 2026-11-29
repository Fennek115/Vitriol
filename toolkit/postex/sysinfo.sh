#!/usr/bin/env bash
# ATT&CK: T1082 - System Information Discovery
set -euo pipefail

GREEN='\e[32m'; YELLOW='\e[33m'; RED='\e[31m'; CYAN='\e[36m'; RESET='\e[0m'

QUIET=false
OUTPUT=""

usage() {
    cat >&2 <<EOF
Usage: $(basename "$0") [options]

One-shot situational awareness. Run this first on any new shell.

Options:
  -q          Quiet mode — no section headers, raw key=value output
  -o <file>   Tee output to file
  -h          Show this help

Examples:
  $(basename "$0")
  $(basename "$0") | tee /tmp/.si
  $(basename "$0") -o /tmp/.si
EOF
    exit 1
}

while getopts ":qo:h" opt; do
    case $opt in
        q) QUIET=true ;;
        o) OUTPUT=$OPTARG ;;
        h) usage ;;
        :) echo -e "${RED}[-] Option -$OPTARG requires an argument${RESET}" >&2; usage ;;
        \?) echo -e "${RED}[-] Unknown option: -$OPTARG${RESET}" >&2; usage ;;
    esac
done

out() {
    if [[ -n "$OUTPUT" ]]; then
        echo -e "$1" | tee -a "$OUTPUT"
    else
        echo -e "$1"
    fi
}

header() {
    [[ "$QUIET" == false ]] && out "\n${CYAN}[*] $1${RESET}"
}

# ── Identity ──────────────────────────────────────────────────────────────────
get_identity() {
    header "Identity"
    local user host os kernel
    user=$(id 2>/dev/null || echo "unknown")
    host=$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || echo "unknown")
    os=$(grep -oP '^PRETTY_NAME="\K[^"]+' /etc/os-release 2>/dev/null \
         || cat /etc/issue 2>/dev/null | head -1 \
         || echo "unknown")
    kernel=$(uname -r 2>/dev/null || cat /proc/version 2>/dev/null | awk '{print $3}' || echo "unknown")

    out "    User     : $user"
    out "    Hostname : $host"
    out "    OS       : $os"
    out "    Kernel   : $kernel"

    # Domain membership
    local domain=""
    if [[ -f /etc/sssd/sssd.conf ]]; then
        domain=$(grep -oP '^domains\s*=\s*\K.+' /etc/sssd/sssd.conf 2>/dev/null | head -1 || true)
    fi
    if [[ -z "$domain" && -f /etc/krb5.conf ]]; then
        domain=$(grep -oP '^\s*default_realm\s*=\s*\K\S+' /etc/krb5.conf 2>/dev/null | head -1 || true)
    fi
    if [[ -z "$domain" ]]; then
        domain=$(grep -oP '(?<=^domain\s|^search\s)\S+' /etc/resolv.conf 2>/dev/null | head -1 || true)
    fi
    if [[ -n "$domain" ]]; then
        out "    Domain   : ${RED}$domain${RESET}"
    else
        out "    Domain   : (none / workgroup)"
    fi

    # Container hint
    if grep -qE 'docker|lxc|kubepods' /proc/1/cgroup 2>/dev/null || [[ -f /.dockerenv ]]; then
        out "    ${RED}[!] Container environment detected — run container_check.sh${RESET}"
    fi
}

# ── Active users ──────────────────────────────────────────────────────────────
get_users() {
    header "Active sessions"
    # Read utmp via 'who' if available, fallback to /proc loginuid
    if command -v who &>/dev/null; then
        who 2>/dev/null | while IFS= read -r line; do
            out "    $line"
        done
    else
        for pid_dir in /proc/[0-9]*; do
            local uid
            uid=$(cat "$pid_dir/loginuid" 2>/dev/null) || continue
            [[ "$uid" == "4294967295" || "$uid" == "0" ]] && continue
            local uname
            uname=$(getent passwd "$uid" 2>/dev/null | cut -d: -f1) || uname="uid:$uid"
            local comm
            comm=$(cat "$pid_dir/comm" 2>/dev/null) || comm="?"
            [[ "$comm" == "sshd" || "$comm" == "login" || "$comm" == "bash" || "$comm" == "sh" ]] || continue
            out "    $uname (pid ${pid_dir##*/}, $comm)"
        done | sort -u
    fi

    # Last logins
    if command -v last &>/dev/null; then
        out ""
        out "    ${YELLOW}Recent logins:${RESET}"
        last -w 2>/dev/null | head -5 | while IFS= read -r line; do
            out "    $line"
        done
    fi
}

# ── Network interfaces ────────────────────────────────────────────────────────
get_network() {
    header "Network interfaces"

    # Parse IPs from /proc/net/fib_trie (native, no ip/ifconfig needed)
    declare -A iface_ips
    local current_iface=""
    while IFS= read -r line; do
        if [[ "$line" =~ ^[[:space:]]+([a-zA-Z0-9@._-]+)[[:space:]]+LOCAL ]]; then
            local ip="${BASH_REMATCH[1]}"
            # Filter loopback and link-local
            [[ "$ip" == "127."* || "$ip" == "169.254."* ]] && continue
            if [[ -n "$current_iface" ]]; then
                iface_ips["$current_iface"]+="$ip "
            fi
        elif [[ "$line" =~ ^[[:space:]]+([a-zA-Z0-9@._-]+)[[:space:]] ]]; then
            : # intermediate node, skip
        fi
    done < <(awk '/^[[:space:]]+[a-z]/{iface=$1} /LOCAL/{print iface, $0}' /proc/net/fib_trie 2>/dev/null)

    # Simpler: parse /proc/net/if_inet6 and combine with /proc/net/dev for interface list
    # Primary: use 'ip addr' if available, fallback to /proc
    if command -v ip &>/dev/null; then
        ip addr 2>/dev/null | awk '
            /^[0-9]+:/{iface=$2; gsub(/:$/,"",iface)}
            /inet /{print "    " iface "\t" $2}
        ' | while IFS= read -r line; do out "$line"; done
    else
        # Fallback: parse /proc/net/fib_trie properly
        awk '
        /LOCAL/ && !/127\.0\.0\.1/ && !/::1/{
            for (i=1;i<=NF;i++) if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) print "    " $i
        }' /proc/net/fib_trie 2>/dev/null | sort -u | while IFS= read -r line; do out "$line"; done
    fi
}

# ── Routes ────────────────────────────────────────────────────────────────────
get_routes() {
    header "Routes"
    if command -v ip &>/dev/null; then
        ip route 2>/dev/null | while IFS= read -r line; do out "    $line"; done
    else
        # Parse /proc/net/route — hex fields, little-endian
        awk 'NR>1 && $2!="00000000" || NR>1 && $3!="00000000" {
            # Convert hex to dotted decimal (little-endian)
            cmd = "printf \"%d.%d.%d.%d\" 0x" substr($2,7,2) " 0x" substr($2,5,2) " 0x" substr($2,3,2) " 0x" substr($2,1,2)
            cmd | getline dest; close(cmd)
            cmd = "printf \"%d.%d.%d.%d\" 0x" substr($3,7,2) " 0x" substr($3,5,2) " 0x" substr($3,3,2) " 0x" substr($3,1,2)
            cmd | getline gw; close(cmd)
            print "    " $1 "\t" dest "\tvia " gw
        }' /proc/net/route 2>/dev/null | while IFS= read -r line; do out "$line"; done
    fi
}

# ── Listening ports ───────────────────────────────────────────────────────────
get_listening() {
    header "Listening ports (TCP/UDP)"
    if command -v ss &>/dev/null; then
        ss -tlnup 2>/dev/null | { grep LISTEN || true; } | while IFS= read -r line; do out "    $line"; done
        ss -ulnup 2>/dev/null | { grep -v ESTAB || true; } | head -10 | while IFS= read -r line; do out "    $line"; done
    elif command -v netstat &>/dev/null; then
        netstat -tlnup 2>/dev/null | { grep LISTEN || true; } | while IFS= read -r line; do out "$line"; done
    else
        # Parse /proc/net/tcp — field 2 is local_address:port in hex
        out "    ${YELLOW}(ss/netstat unavailable — parsing /proc/net/tcp)${RESET}"
        awk 'NR>1 && $4=="0A" {
            split($2, a, ":")
            port = strtonum("0x" a[2])
            printf "    TCP 0.0.0.0:%d\n", port
        }' /proc/net/tcp 2>/dev/null | sort -t: -k2 -n | uniq | while IFS= read -r line; do out "$line"; done
    fi
}

# ── AV / EDR detection ────────────────────────────────────────────────────────
get_av() {
    header "AV / EDR processes"
    local av_names=(
        # CrowdStrike
        "falcon-sensor" "falcond" "crowdstrike"
        # SentinelOne
        "sentineld" "sentinelone" "SentinelAgent"
        # Carbon Black
        "cbdaemon" "cbagentd" "cb-psc" "carbonblack"
        # Cylance
        "cylancesvc" "CylanceSvc"
        # Defender / MDE
        "mdatp" "wdavdaemon" "microsoft-mdatp"
        # McAfee / Trellix
        "masvc" "mfemms" "mfefire" "mfetpd"
        # Sophos
        "sophos" "savd" "sav-protect"
        # Trend Micro
        "ds_agent" "imsva" "tmlisten"
        # ESET
        "ekrn" "esets_daemon"
        # Symantec / Broadcom
        "symcfgd" "rtvscand" "smcd"
        # Wazuh / OSSEC
        "wazuh-agentd" "ossec-agentd"
        # Sysdig / Falco
        "falco" "sysdig"
    )

    local found=false
    for proc_comm in /proc/[0-9]*/comm; do
        local name
        name=$(cat "$proc_comm" 2>/dev/null) || continue
        local pid="${proc_comm%/comm}"; pid="${pid##*/proc/}"
        for av in "${av_names[@]}"; do
            if [[ "$name" == *"$av"* ]]; then
                out "    ${RED}[!] $name (pid $pid)${RESET}"
                found=true
            fi
        done
    done

    $found || out "    [-] No known AV/EDR processes detected"
}

# ── Sudo summary ──────────────────────────────────────────────────────────────
get_sudo() {
    header "Sudo rights (brief — run sudo_enum.sh for full analysis)"
    local sudo_out
    sudo_out=$(sudo -l -n 2>/dev/null) || { out "    [-] sudo requires password or not available"; return; }
    if echo "$sudo_out" | grep -q "NOPASSWD"; then
        out "    ${RED}[!] NOPASSWD entries found — run sudo_enum.sh${RESET}"
    fi
    echo "$sudo_out" | grep -vE '^Matching|^User |^Defaults' | head -10 | while IFS= read -r line; do
        out "    $line"
    done
}

# ── Main ──────────────────────────────────────────────────────────────────────
[[ -n "$OUTPUT" ]] && > "$OUTPUT"   # truncate/create output file

out "${YELLOW}════════════════════════════════════════${RESET}"
out "${YELLOW}  SYSINFO — $(date '+%Y-%m-%d %H:%M:%S')${RESET}"
out "${YELLOW}════════════════════════════════════════${RESET}"

get_identity
get_users
get_network
get_routes
get_listening
get_av
get_sudo

out "\n${YELLOW}[*] Done — next: sudo_enum.sh / cred_hunt.sh / container_check.sh${RESET}"

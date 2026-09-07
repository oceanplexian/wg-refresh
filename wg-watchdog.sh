#!/bin/bash
# wg-watchdog — last-resort WireGuard tunnel healer, independent of wg-refresh.
#
# Layering contract: the wg-refresh daemon repairs a stale tunnel within ~3
# minutes (re-resolve + `wg set`). This script only acts when the daemon has
# already failed, using a deliberately different implementation (shell,
# getent/dig) so a single bug cannot take out both layers:
#
#   interface missing        -> systemctl restart wg-quick@IFACE (rate-limited)
#   handshake stale >10 min  -> re-resolve endpoint, wg set (non-destructive)
#   handshake stale >30 min  -> full restart of wg-quick@IFACE (rate-limited;
#                               the tunnel has been dead half an hour, there
#                               is nothing left to lose)
#
# Runs from /etc/cron.d/wg-watchdog every 2 minutes. Logs to syslog as
# "wg-watchdog". Handles the first [Peer] in the config (this host has one).
set -u
IFACE="${1:-wg0}"
CONF="/etc/wireguard/${IFACE}.conf"
STAMP="/run/wg-watchdog-${IFACE}.restart"

log() { logger -t wg-watchdog "$*"; }

rate_limited_restart() {
    local now last
    now=$(date +%s); last=0
    [ -f "$STAMP" ] && last=$(cat "$STAMP" 2>/dev/null || echo 0)
    if [ $((now - last)) -lt 300 ]; then
        log "restart wanted ($1) but last attempt was $((now - last))s ago; waiting"
        return 0
    fi
    echo "$now" > "$STAMP"
    log "restarting wg-quick@${IFACE}: $1"
    systemctl restart "wg-quick@${IFACE}" 2>&1 | logger -t wg-watchdog
}

if ! wg show "$IFACE" >/dev/null 2>&1; then
    rate_limited_restart "interface missing"
    exit 0
fi

now=$(date +%s)
newest=0
while read -r _ hs; do
    [ -n "${hs:-}" ] && [ "$hs" -gt "$newest" ] 2>/dev/null && newest=$hs
done < <(wg show "$IFACE" latest-handshakes)
if [ "$newest" -eq 0 ]; then
    age=999999
else
    age=$((now - newest))
fi

[ "$age" -lt 600 ] && exit 0

# Stale >= 10 min: the daemon should have fixed this. Re-resolve and re-point.
host_port=$(sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*//p' "$CONF" | head -1)
host=${host_port%:*}
port=${host_port##*:}
pubkey=$(sed -n 's/^[[:space:]]*PublicKey[[:space:]]*=[[:space:]]*//p' "$CONF" | head -1)

if [ -z "$host" ] || [ -z "$pubkey" ]; then
    log "stale ${age}s but no Endpoint/PublicKey parsed from ${CONF}; cannot re-point"
else
    ip=$(getent ahostsv4 "$host" 2>/dev/null | awk '{print $1; exit}')
    [ -z "$ip" ] && ip=$(dig +short +time=2 +tries=1 "$host" A @8.8.8.8 2>/dev/null | grep -E '^[0-9.]+$' | head -1)
    [ -z "$ip" ] && ip=$(dig +short +time=2 +tries=1 "$host" A @1.1.1.1 2>/dev/null | grep -E '^[0-9.]+$' | head -1)
    if [ -n "$ip" ]; then
        cur=$(wg show "$IFACE" endpoints | awk '{print $2; exit}')
        if [ "$cur" != "${ip}:${port}" ]; then
            log "handshake stale ${age}s: re-pointing peer to ${ip}:${port} (was ${cur:-none})"
            wg set "$IFACE" peer "$pubkey" endpoint "${ip}:${port}" 2>&1 | logger -t wg-watchdog
        else
            log "handshake stale ${age}s: endpoint ${cur} already matches DNS for ${host}"
        fi
    else
        log "handshake stale ${age}s: DNS resolution failed for ${host}"
    fi
fi

# Stale >= 30 min: escalate to a full wg-quick restart.
[ "$age" -ge 1800 ] && rate_limited_restart "handshake stale ${age}s"
exit 0

#!/bin/bash
set -euo pipefail

# wg-refresh installer: daemon + independent cron watchdog.
#
# Safe to run on a live tunnel: nothing here touches the WireGuard interface.
# The daemon is swapped under systemd; the tunnel is owned by wg-quick@ and
# is never restarted by this script.

INSTALL_DIR="/opt/wg-refresh"
SERVICE_NAME="wg-refresh"
BINARY_NAME="wg-refresh-linux-amd64"

if [[ $EUID -ne 0 ]]; then
    echo "Error: run as root" >&2
    exit 1
fi
if ! command -v wg &>/dev/null; then
    echo "Error: wireguard-tools (wg) not installed" >&2
    exit 1
fi
if [[ ! -f "$BINARY_NAME" ]]; then
    echo "Error: $BINARY_NAME not found in current directory (build with: CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o $BINARY_NAME)" >&2
    exit 1
fi

mkdir -p "$INSTALL_DIR"

# Keep the previous binary and unit for instant rollback.
if [[ -f "$INSTALL_DIR/wg-refresh" ]]; then
    cp -f "$INSTALL_DIR/wg-refresh" "$INSTALL_DIR/wg-refresh.prev"
fi
if [[ -f "/etc/systemd/system/$SERVICE_NAME.service" ]]; then
    cp -f "/etc/systemd/system/$SERVICE_NAME.service" "$INSTALL_DIR/wg-refresh.service.prev"
fi

install -m 0755 "$BINARY_NAME" "$INSTALL_DIR/wg-refresh"
install -m 0644 "$SERVICE_NAME.service" "/etc/systemd/system/$SERVICE_NAME.service"

# Independent watchdog: install BEFORE (re)starting the daemon so the
# parachute is armed while the daemon is swapped.
install -m 0755 wg-watchdog.sh /usr/local/sbin/wg-watchdog.sh
install -m 0644 wg-watchdog.cron /etc/cron.d/wg-watchdog

"$INSTALL_DIR/wg-refresh" -version

systemctl daemon-reload
systemctl enable "$SERVICE_NAME"
systemctl restart "$SERVICE_NAME"
sleep 2
systemctl --no-pager --full status "$SERVICE_NAME" | head -12

cat <<'EOF'

=== Installed ===
Verify:   journalctl -fu wg-refresh
Watchdog: grep wg-watchdog /var/log/syslog
Rollback: cp /opt/wg-refresh/wg-refresh.prev /opt/wg-refresh/wg-refresh \
          && cp /opt/wg-refresh/wg-refresh.service.prev /etc/systemd/system/wg-refresh.service \
          && systemctl daemon-reload && systemctl restart wg-refresh
EOF

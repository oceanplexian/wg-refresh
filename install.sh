#!/bin/bash
set -euo pipefail

# WireGuard DNS Monitor Installation Script
# This script installs wg-refresh as a systemd service

INSTALL_DIR="/opt/wg-refresh"
SERVICE_NAME="wg-refresh"
BINARY_NAME="wg-refresh-linux-amd64"

echo "=== WireGuard DNS Monitor Installation ==="

# Check if running as root
if [[ $EUID -ne 0 ]]; then
   echo "Error: This script must be run as root (use sudo)"
   exit 1
fi

# Check if WireGuard is installed
if ! command -v wg-quick &> /dev/null; then
    echo "Error: WireGuard (wg-quick) is not installed"
    echo "Please install WireGuard first: apt install wireguard"
    exit 1
fi

# Create installation directory
echo "Creating installation directory: $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"

# Copy binary
if [[ ! -f "$BINARY_NAME" ]]; then
    echo "Error: Binary $BINARY_NAME not found in current directory"
    echo "Please ensure you have the compiled Linux binary"
    exit 1
fi

echo "Installing binary to $INSTALL_DIR/wg-refresh"
cp "$BINARY_NAME" "$INSTALL_DIR/wg-refresh"
chmod +x "$INSTALL_DIR/wg-refresh"

# Copy and install systemd service
echo "Installing systemd service"
cp "$SERVICE_NAME.service" "/etc/systemd/system/$SERVICE_NAME.service"
chmod 644 "/etc/systemd/system/$SERVICE_NAME.service"

# Reload systemd and enable service
echo "Reloading systemd daemon"
systemctl daemon-reload

echo "Enabling $SERVICE_NAME service"
systemctl enable "$SERVICE_NAME"

# Test the binary
echo "Testing binary installation"
if ! "$INSTALL_DIR/wg-refresh" --help &> /dev/null; then
    echo "Error: Binary test failed"
    exit 1
fi

echo ""
echo "=== Installation Complete ==="
echo ""
echo "Service installed successfully!"
echo ""
echo "Next steps:"
echo "1. Test in noop mode first:"
echo "   systemctl start $SERVICE_NAME"
echo "   journalctl -fu $SERVICE_NAME"
echo ""
echo "2. If working correctly, stop and edit service to disable noop:"
echo "   systemctl stop $SERVICE_NAME"
echo "   systemctl edit $SERVICE_NAME"
echo "   Add: [Service]"
echo "        ExecStart="
echo "        ExecStart=/opt/wg-refresh/wg-refresh -noop=false"
echo ""
echo "3. Start the production service:"
echo "   systemctl start $SERVICE_NAME"
echo ""
echo "Useful commands:"
echo "  systemctl status $SERVICE_NAME     # Check service status"
echo "  journalctl -fu $SERVICE_NAME       # View live logs"
echo "  systemctl restart $SERVICE_NAME    # Restart service"
echo "  systemctl stop $SERVICE_NAME       # Stop service"


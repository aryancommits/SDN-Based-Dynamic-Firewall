#!/usr/bin/env bash
# ==============================================================================
# cleanup.sh - Clean up Mininet, OVS, and background processes
# ==============================================================================

echo "[*] Cleaning up SDN environment..."

# 1. Mininet cleanup
if command -v mn &> /dev/null; then
  sudo mn -c > /dev/null 2>&1 || true
fi

# 2. Terminate background processes
pkill -9 -f "ryu-manager" > /dev/null 2>&1 || true
pkill -9 -f "firewall_controller.py" > /dev/null 2>&1 || true
pkill -9 -f "logger_service.py" > /dev/null 2>&1 || true
pkill -9 -f "web_server.py" > /dev/null 2>&1 || true
pkill -9 -f "tcp_server.py" > /dev/null 2>&1 || true
pkill -9 -f "tcp_client.py" > /dev/null 2>&1 || true

# 3. Clean temporary files
rm -f /tmp/mininet_*.pid
rm -f /tmp/sdn_*.log
rm -f /tmp/tcp_server.log

echo "[+] Cleanup complete. All processes stopped."

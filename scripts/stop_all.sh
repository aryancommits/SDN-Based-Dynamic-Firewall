#!/usr/bin/env bash
# ==============================================================================
# stop_all.sh - Gracefully shuts down all SDN Dynamic Firewall stack processes
# ==============================================================================

echo "=================================================================="
echo " Stopping all SDN Dynamic Firewall processes..."
echo "=================================================================="

# 1. Clean Mininet networks and switches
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

# 3. Clean temporary PID and log files
rm -f /tmp/mininet_*.pid
rm -f /tmp/sdn_*.log
rm -f /tmp/tcp_server.log

echo "[+] All SDN services, controllers, and Mininet instances terminated."
echo "=================================================================="

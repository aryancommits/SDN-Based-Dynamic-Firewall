#!/usr/bin/env bash
# ==============================================================================
# diagnose_live.sh - Live SDN Firewall Diagnosis & Telemetry Inspection Tool
# ==============================================================================

set -e

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

echo "=================================================================="
echo " SDN Dynamic Firewall - Live Environment Diagnosis"
echo "=================================================================="

# Check for risky characters in path
if [[ "$PROJECT_DIR" =~ [';'\"'('')'\'\ \$\&\*\?] ]]; then
  echo "[!] Warning: Project path contains special characters or spaces:"
  echo "    $PROJECT_DIR"
  echo "[*] Recommendation: Move or copy project to a simple path in WSL filesystem,"
  echo "    e.g. ~/cn_firewall"
  echo "=================================================================="
fi

# Ensure sudo session is active
if command -v sudo &> /dev/null; then
  sudo -v || true
fi

echo "[1/6] Open vSwitch Bridge & Controller Status (ovs-vsctl show):"
echo "------------------------------------------------------------------"
if command -v ovs-vsctl &> /dev/null; then
  sudo ovs-vsctl show || true
else
  echo "[!] ovs-vsctl not found."
fi
echo ""

echo "[2/6] Switch s1 Port Statistics (ovs-ofctl dump-ports):"
echo "------------------------------------------------------------------"
if command -v ovs-ofctl &> /dev/null; then
  sudo ovs-ofctl -O OpenFlow13 dump-ports s1 || true
else
  echo "[!] ovs-ofctl not found."
fi
echo ""

echo "[3/6] Switch s1 Flow Table (ovs-ofctl dump-flows):"
echo "------------------------------------------------------------------"
if command -v ovs-ofctl &> /dev/null; then
  sudo ovs-ofctl -O OpenFlow13 dump-flows s1 || true
else
  echo "[!] ovs-ofctl not found."
fi
echo ""

echo "[4/6] Controller Health & Detector Per-IP Counters (Port 8080):"
echo "------------------------------------------------------------------"
if curl -s http://127.0.0.1:8080/health > /dev/null 2>&1; then
  echo "[*] /health:"
  curl -s http://127.0.0.1:8080/health | python3 -m json.tool || true
  echo ""
  echo "[*] /api/rates (Per-IP rolling counts & rates):"
  curl -s http://127.0.0.1:8080/api/rates | python3 -m json.tool || true
else
  echo "[!] Ryu Controller REST API (http://127.0.0.1:8080) is unreachable."
fi
echo ""

echo "[5/6] Logger Service Count & Recent Events (Port 8081):"
echo "------------------------------------------------------------------"
if curl -s http://127.0.0.1:8081/health > /dev/null 2>&1; then
  curl -s "http://127.0.0.1:8081/events?limit=5" | python3 -m json.tool || true
else
  echo "[!] Logger Service (http://127.0.0.1:8081) is unreachable."
fi
echo ""

echo "[6/6] Ryu Controller Log Output (/tmp/sdn_controller.log tail):"
echo "------------------------------------------------------------------"
if [ -f "/tmp/sdn_controller.log" ]; then
  tail -n 35 /tmp/sdn_controller.log || true
else
  echo "[!] /tmp/sdn_controller.log not found."
fi
echo "=================================================================="

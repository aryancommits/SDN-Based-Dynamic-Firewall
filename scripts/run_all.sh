#!/usr/bin/env bash
# ==============================================================================
# run_all.sh - Orchestrates complete SDN Dynamic Firewall Stack on Ubuntu / WSL2
# ==============================================================================

set -e

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

echo "=================================================================="
echo " Starting SDN-Based Dynamic Firewall Environment"
echo "=================================================================="

# Check for risky characters in path
if [[ "$PROJECT_DIR" =~ [';'\"'('')'\'\ \$\&\*\?] ]]; then
  echo "[!] Warning: Project path contains special characters or spaces:"
  echo "    $PROJECT_DIR"
  echo "[*] Recommendation: Move or copy project to a simple path in WSL filesystem,"
  echo "    e.g. ~/cn_firewall"
  echo "=================================================================="
fi

# Acquire sudo credentials upfront
if command -v sudo &> /dev/null; then
  sudo -v
fi

# 0. Environment & Pre-requisite Checks
if [[ "$OSTYPE" != "linux-gnu"* ]]; then
  echo "[!] Error: Full SDN stack orchestration requires Linux (Ubuntu / WSL2)."
  echo "[*] For Windows / macOS, please run the Web Simulator:"
  echo "    py -3.13 web_server.py --http-port 8082 --ws-port 8083"
  echo "=================================================================="
  exit 1
fi

for tool in sudo mn ovs-ofctl ryu-manager python3 curl; do
  if ! command -v "$tool" &> /dev/null; then
    echo "[!] Error: Missing required system dependency '$tool'."
    echo "[*] On Ubuntu, install dependencies via:"
    echo "    sudo apt-get update && sudo apt-get install -y mininet openvswitch-switch curl python3-websockets python3-yaml"
    echo "    sudo apt-get install -y python3.9 python3.9-venv && python3.9 -m venv /opt/ryu_env"
    echo "    /opt/ryu_env/bin/pip install 'setuptools<58' wheel && /opt/ryu_env/bin/pip install --no-build-isolation ryu 'eventlet==0.30.2' pyyaml websockets"
    echo "    sudo ln -sf /opt/ryu_env/bin/ryu-manager /usr/local/bin/ryu-manager"
    echo "=================================================================="
    exit 1
  fi
done

# 1. Clean previous state
echo "[1/5] Cleaning old Mininet / OVS states..."
sudo mn -c > /dev/null 2>&1 || true
pkill -9 -f "ryu-manager" > /dev/null 2>&1 || true
pkill -9 -f "firewall_controller.py" > /dev/null 2>&1 || true
pkill -9 -f "logger_service.py" > /dev/null 2>&1 || true
pkill -9 -f "web_server.py" > /dev/null 2>&1 || true
pkill -9 -f "tcp_server.py" > /dev/null 2>&1 || true
pkill -9 -f "tcp_client.py" > /dev/null 2>&1 || true
rm -f /tmp/mininet_*.pid

# 2. Start Security Event Logger Service
echo "[2/5] Starting Security Event Logger Service (port 8081)..."
python3 logger_service.py --host 0.0.0.0 --port 8081 > /tmp/sdn_logger.log 2>&1 &
LOGGER_PID=$!
sleep 1
if ! curl -s http://127.0.0.1:8081/health > /dev/null; then
  echo "[!] Warning: Logger service health check did not respond yet. Continuing..."
fi
echo "      Logger running (PID: $LOGGER_PID)"

# 3. Start Dashboard Web Server
echo "[3/5] Starting Real-time Dashboard Backend (HTTP :8082 / WS :8083)..."
python3 web_server.py --http-port 8082 --ws-port 8083 > /tmp/sdn_webserver.log 2>&1 &
WEB_PID=$!
sleep 1
echo "      Dashboard running at http://localhost:8082 (PID: $WEB_PID)"

# 4. Start Ryu OpenFlow 1.3 Controller
echo "[4/5] Starting Ryu Dynamic Firewall Controller (OpenFlow :6653 / REST :8080)..."
ryu-manager --ofp-tcp-listen-port 6653 --wsapi-port 8080 firewall_controller.py > /tmp/sdn_controller.log 2>&1 &
RYU_PID=$!
sleep 2
echo "      Ryu Controller running (PID: $RYU_PID)"

# 5. Launch Mininet Topology
echo "[5/5] Launching Mininet Topology (s1, h1..h4)..."
echo "=================================================================="
echo " Dashboard URL:    http://localhost:8082"
echo " Logger API:       http://localhost:8081/events"
echo " Controller REST:  http://localhost:8080/api/status"
echo " Press Ctrl+C or type 'exit' in Mininet CLI to terminate."
echo "=================================================================="

sudo python3 topology.py

echo "[*] Mininet session closed. Running cleanup..."
bash scripts/cleanup.sh

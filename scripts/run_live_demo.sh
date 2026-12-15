#!/usr/bin/env bash
# ==============================================================================
# run_live_demo.sh - Complete Automated Live Mininet Stack & Attack Demonstration
# ==============================================================================

set -e

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

echo "=================================================================="
echo " SDN Dynamic Firewall - Automated Live Mininet Demonstration"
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

# 0. Check Environment
if [[ "$OSTYPE" != "linux-gnu"* ]]; then
  echo "[!] Error: Live Mininet demonstration requires Linux (Ubuntu / WSL2)."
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
echo "[1/7] Cleaning previous Mininet and process state..."
bash scripts/cleanup.sh > /dev/null 2>&1 || true
sleep 1

# 2. Start Logger Service
echo "[2/7] Starting Security Event Logger Service (:8081)..."
python3 logger_service.py --host 0.0.0.0 --port 8081 > /tmp/sdn_logger.log 2>&1 &
LOGGER_PID=$!
sleep 1

# Wait for Logger Health
for i in {1..10}; do
  if curl -s http://127.0.0.1:8081/health | grep -q "healthy"; then
    echo "      Logger service active (PID: $LOGGER_PID)"
    break
  fi
  sleep 0.5
done

# 3. Start Web Server & WebSocket Backend
echo "[3/7] Starting Real-time Dashboard Backend (:8082 / :8083)..."
python3 web_server.py --http-port 8082 --ws-port 8083 > /tmp/sdn_webserver.log 2>&1 &
WEB_PID=$!
sleep 1

# Switch mode to live
curl -s -X POST http://127.0.0.1:8082/api/mode \
  -H "Content-Type: application/json" \
  -d '{"mode": "live"}' > /dev/null || true
echo "      Dashboard active at http://localhost:8082 (PID: $WEB_PID) [Live Mode]"

# 4. Start Ryu OpenFlow 1.3 Controller
echo "[4/7] Starting Ryu OpenFlow Controller (:6653 / REST :8080)..."
ryu-manager --ofp-tcp-listen-port 6653 --wsapi-port 8080 firewall_controller.py > /tmp/sdn_controller.log 2>&1 &
RYU_PID=$!
sleep 2

# Wait for Ryu REST API
for i in {1..10}; do
  if curl -s http://127.0.0.1:8080/health > /dev/null 2>&1; then
    echo "      Ryu Controller active (PID: $RYU_PID)"
    break
  fi
  sleep 0.5
done

# 5. Start Mininet Topology in Non-Interactive Daemon Mode
echo "[5/7] Launching Mininet Topology (s1, h1..h4)..."
sudo python3 topology.py --non-interactive > /tmp/sdn_topology.log 2>&1 &
TOPO_PID=$!

# Wait for Mininet Host PID files to be created
echo "      Waiting for Mininet network to initialize..."
for i in {1..20}; do
  if [ -f "/tmp/mininet_h1.pid" ] && [ -f "/tmp/mininet_h2.pid" ] && [ -f "/tmp/mininet_h3.pid" ]; then
    echo "      Mininet hosts initialized (s1 connected)."
    break
  fi
  sleep 0.5
done

sleep 2

# Helper function to run inside host namespaces
mn_exec() {
  local host="$1"
  shift
  local pid
  pid=$(cat "/tmp/mininet_${host}.pid")
  sudo mnexec -a "$pid" "$@"
}

echo ""
echo "=================================================================="
echo " LIVE TRAFFIC & ATTACK PHASE"
echo "=================================================================="

echo "[*] Phase 1: Sending benign baseline traffic from Client h2 (10.0.0.2)..."
mn_exec h2 python3 tcp_client.py --server-ip 10.0.0.1 --server-port 9999 --mode normal --count 3
echo ""

echo "[*] Phase 2: OpenFlow Flow Table on s1 BEFORE attack:"
sudo ovs-ofctl -O OpenFlow13 dump-flows s1
echo ""

echo "[*] Phase 3: Launching rapid TCP SYN burst attack from Attacker h3 (10.0.0.3)..."
echo "    Rate: 20 conn/s, 22 requests (Threshold: 10 SYNs)"
mn_exec h3 python3 tcp_client.py --server-ip 10.0.0.1 --server-port 9999 --mode attack --rate 20 --count 22 || true
echo ""

echo "[*] Phase 4: OpenFlow Flow Table on s1 AFTER attack breach:"
echo "    Look for Priority 100 DROP flow matching ipv4_src=10.0.0.3:"
sudo ovs-ofctl -O OpenFlow13 dump-flows s1
echo ""

echo "[*] Phase 5: Confirming wire-speed drop on subsequent packet from h3..."
mn_exec h3 python3 tcp_client.py --server-ip 10.0.0.1 --server-port 9999 --mode normal --count 1 || true
echo ""

echo "[*] Phase 6: Verifying legitimate tenant h2 is UNIMPACTED (Isolation)..."
mn_exec h2 python3 tcp_client.py --server-ip 10.0.0.1 --server-port 9999 --mode normal --count 2
echo ""

echo "[*] Phase 7: Incident Log from Centralized Logger Service:"
curl -s http://127.0.0.1:8081/events?limit=2 | python3 -m json.tool || true
echo ""

echo "=================================================================="
echo " DEMO LIVE & MONITORING ACTIVE"
echo " Dashboard URL:       http://localhost:8082"
echo " Pipeline Health:     http://localhost:8082/api/health"
echo " Controller API:      http://localhost:8080/api/status"
echo " Logger Incidents:    http://localhost:8081/events"
echo ""
echo " You can test manual unblock via API or Dashboard:"
echo "   curl -X POST http://localhost:8082/api/unblock -H 'Content-Type: application/json' -d '{\"src_ip\":\"10.0.0.3\"}'"
echo ""
echo " When done, stop all services with: bash scripts/stop_all.sh"
echo "=================================================================="

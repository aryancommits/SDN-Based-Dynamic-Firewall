#!/usr/bin/env bash
# ==============================================================================
# run_attack_demo.sh - Automated Attack & Mitigation Demonstration with Step Verification
# Runs traffic generators INSIDE Mininet host namespaces (h2, h3, h4) via mnexec.
# ==============================================================================

set -e

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

echo "=================================================================="
echo " SDN Dynamic Firewall - Live Attack Demo & Verification"
echo "=================================================================="

# Check for risky characters in path
if [[ "$PROJECT_DIR" =~ [';'\"'('')'\'\ \$\&\*\?] ]]; then
  echo "[!] Warning: Project path contains special characters or spaces:"
  echo "    $PROJECT_DIR"
  echo "[*] Recommendation: Move or copy project to a simple path in WSL filesystem,"
  echo "    e.g. ~/cn_firewall"
  echo "=================================================================="
fi

# 1. Environment & Pre-requisite Checks
if [[ "$OSTYPE" != "linux-gnu"* ]]; then
  echo "[!] Error: Live Mininet demonstration requires a Linux environment (Ubuntu / WSL2)."
  echo "[*] For Windows / macOS, please run the Web Simulator:"
  echo "    py -3.13 web_server.py --http-port 8082 --ws-port 8083"
  echo "=================================================================="
  exit 1
fi

# Acquire sudo credentials once upfront to avoid mid-run password prompts
if command -v sudo &> /dev/null; then
  sudo -v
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

WAIT_RECOVERY=false
ATTACK_MODE="attack"
for arg in "$@"; do
  if [ "$arg" == "--wait-recovery" ]; then
    WAIT_RECOVERY=true
  elif [ "$arg" == "--reconnect" ]; then
    ATTACK_MODE="reconnect"
  elif [ "$arg" == "--halfopen" ]; then
    ATTACK_MODE="halfopen"
  fi
done

# Helper function to execute commands inside Mininet host network namespaces
mn_exec() {
  local host="$1"
  shift
  local pid_file="/tmp/mininet_${host}.pid"
  if [ -f "$pid_file" ]; then
    local pid
    pid=$(cat "$pid_file")
    sudo mnexec -a "$pid" "$@"
  else
    local proc_pid
    proc_pid=$(pgrep -f "mininet:${host}" | head -n 1 || true)
    if [ -n "$proc_pid" ]; then
      sudo mnexec -a "$proc_pid" "$@"
    else
      echo "[!] Error: Mininet host '$host' is not running (PID file $pid_file missing)."
      echo "[*] Please start Mininet first: sudo python3 topology.py (or bash scripts/run_live_demo.sh)"
      exit 1
    fi
  fi
}

echo "[*] Step 1: Sending legitimate traffic from Client h2 (Normal mode)..."
echo "    Rate: 1 conn / 1.5s, 4 requests"
if mn_exec h2 python3 tcp_client.py --server-ip 10.0.0.1 --server-port 9999 --mode normal --rate 0.7 --count 4; then
  echo "[PASS] Step 1: Legitimate client h2 traffic succeeded."
else
  echo "[FAIL] Step 1: Client h2 baseline traffic failed."
fi
echo ""

echo "[*] Step 2: Switch flow table BEFORE attack:"
sudo ovs-ofctl -O OpenFlow13 dump-flows s1 || true
echo ""

if [ "$ATTACK_MODE" == "reconnect" ]; then
  echo "[*] Step 3: Launching Rapid Reconnect cycling from Attacker h3..."
  echo "    Rate: 2.0 conn/s, 18 requests (Target: RAPID_RECONNECT threshold of 15)"
  mn_exec h3 python3 tcp_client.py --server-ip 10.0.0.1 --server-port 9999 --mode reconnect --rate 2.0 --count 18 || true
elif [ "$ATTACK_MODE" == "halfopen" ]; then
  echo "[*] Step 3: Launching Half-Open SYN probe attack from Attacker h3..."
  echo "    Rate: 1.5 probes/s, 8 requests (Target: HALF_OPEN threshold of 5)"
  mn_exec h3 python3 tcp_client.py --server-ip 10.0.0.1 --server-port 9999 --mode halfopen --rate 1.5 --count 8 || true
else
  echo "[*] Step 3: Launching rapid TCP SYN burst attack from Attacker h3..."
  echo "    Rate: 20 conn/s, 25 requests (Breaches SYN_RATE threshold of 10 SYNs)"
  mn_exec h3 python3 tcp_client.py --server-ip 10.0.0.1 --server-port 9999 --mode attack --rate 20 --count 25 || true
fi
echo ""

echo "[*] Step 4: Verifying OpenFlow DROP flow on switch s1..."
FLOWS=$(sudo ovs-ofctl -O OpenFlow13 dump-flows s1 2>&1 || true)
echo "$FLOWS"
echo ""

if echo "$FLOWS" | grep -E "priority=100.*nw_src=10\.0\.0\.3" > /dev/null 2>&1; then
  echo "[PASS] Step 4: Priority 100 DROP flow actively installed on switch s1 for 10.0.0.3."
elif echo "$FLOWS" | grep -E "priority=100.*10\.0\.0\.3" > /dev/null 2>&1; then
  echo "[PASS] Step 4: Priority 100 DROP flow actively installed on switch s1 for 10.0.0.3."
else
  echo "[FAIL] Step 4: No Priority 100 DROP flow found for 10.0.0.3 on switch s1!"
fi
echo ""

echo "[*] Step 5: Testing subsequent connection from Attacker h3..."
echo "    Expected: DROP / TIMEOUT (Wire-speed datapath quarantine)"
ATTACK_POST=$(mn_exec h3 python3 tcp_client.py --server-ip 10.0.0.1 --server-port 9999 --mode normal --count 1 2>&1 || true)
echo "$ATTACK_POST"
if echo "$ATTACK_POST" | grep -q "BLOCKED"; then
  echo "[PASS] Step 5: Attacker h3 is quarantined and connection timed out/dropped."
else
  echo "[FAIL] Step 5: Attacker h3 connection was not blocked!"
fi
echo ""

echo "[*] Step 6: Verifying legitimate Client h2 is UNIMPACTED (Multi-Tenant Isolation)..."
echo "    Expected: SUCCESS (h2 can still reach server h1)"
H2_POST=$(mn_exec h2 python3 tcp_client.py --server-ip 10.0.0.1 --server-port 9999 --mode normal --count 2 2>&1 || true)
echo "$H2_POST"
if echo "$H2_POST" | grep -q "Echoes:     2"; then
  echo "[PASS] Step 6: Legitimate tenant h2 unaffected. Multi-tenant isolation verified."
else
  echo "[FAIL] Step 6: Tenant h2 experienced failure!"
fi
echo ""

echo "[*] Step 7: Verifying Centralized Security Event Logger (Port 8081)..."
LOG_RESP=$(curl -s "http://127.0.0.1:8081/events?limit=5" 2>&1 || true)
echo "$LOG_RESP" | python3 -m json.tool 2>/dev/null || echo "$LOG_RESP"

if echo "$LOG_RESP" | grep -q '"src_ip": "10.0.0.3"'; then
  RULE_NAME=$(echo "$LOG_RESP" | grep -o '"rule_name": "[^"]*"' | head -n 1)
  echo "[PASS] Step 7: Security event logged successfully ($RULE_NAME)."
else
  echo "[FAIL] Step 7: No security event found for 10.0.0.3 in Logger Service!"
fi
echo ""

if [ "$WAIT_RECOVERY" = true ]; then
  echo "[*] Step 8: Waiting for Automatic Recovery (block_duration expiration)..."
  echo "    Polling switch flow table until DROP flow is purged..."
  RECOVERED=false
  for i in {1..35}; do
    FLOW_CHECK=$(sudo ovs-ofctl -O OpenFlow13 dump-flows s1 2>&1 || true)
    if ! echo "$FLOW_CHECK" | grep -E "priority=100.*10\.0\.0\.3" > /dev/null 2>&1; then
      echo "[PASS] Step 8: Priority 100 DROP flow purged after recovery period ($i s elapsed)."
      RECOVERED=true
      break
    fi
    sleep 1
  done

  if [ "$RECOVERED" = false ]; then
    echo "[FAIL] Step 8: DROP flow was not purged within expected duration."
  else
    # Confirm AUTO_UNBLOCK was logged
    RECOV_EVENT=$(curl -s "http://127.0.0.1:8081/events?limit=3" 2>&1 || true)
    if echo "$RECOV_EVENT" | grep -q "AUTO_UNBLOCK"; then
      echo "[PASS] Step 8: AUTO_UNBLOCK event confirmed in Logger Service."
    fi
  fi
  echo ""
fi

echo "=================================================================="
echo " Attack Demonstration Finished"
echo " Dashboard URL: http://localhost:8082"
echo "=================================================================="

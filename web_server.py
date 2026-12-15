#!/usr/bin/env python3
"""
web_server.py
Real-Time Dashboard Backend & WebSocket Gateway for SDN Multi-Rule Dynamic Firewall.

Supports both:
1. "simulation" mode: High-fidelity in-memory SDN simulation (cross-platform, zero Mininet needed).
2. "live" mode: Bridges real Mininet traffic, Open vSwitch flow-mods, and Ryu controller events to the frontend.

Features:
- Static file server for dashboard frontend.
- WebSocket streaming (ws://localhost:8083) for live telemetry:
  * Real packet animations along SDN topology links (simulated or live from Mininet)
  * Real-time multi-rule metrics (SYN_RATE, RAPID_RECONNECT, HALF_OPEN)
  * Live Open vSwitch flow table inspection
  * Packet Loss Monitor stats (sent, received, lost, loss %, firewall drops)
  * Security incident alerts, quarantine countdowns, and manual unblock notifications
- REST API (/api/*):
  * GET /api/status - Complete snapshot (switches between live controller and simulator)
  * GET /api/health - Pipeline health monitoring (switch, controller, logger, websocket)
  * GET /api/flows - OpenFlow flow table
  * GET /api/rules - All rule thresholds and window settings
  * POST /api/rules - Live parameter updates per rule with range validation
  * POST /api/mode - Switch between 'simulation' and 'live' modes cleanly
  * POST /api/unblock - Manual unblock endpoint (dispatches OFPFC_DELETE in live mode)
  * POST /api/unblock_all - Manual unblock for all quarantined hosts
  * POST /api/block - Manual quarantine trigger
  * POST /api/demo - Trigger specific rule demonstration
  * POST /api/event - Ingestion endpoint for live events from Ryu controller
  * POST /api/packet - Ingestion endpoint for live packet animations from Mininet/Ryu
"""

import sys
import os
import time
import json
import asyncio
import threading
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import urllib.request
import urllib.error

# Import simulator and detector
from simulator import SDNSimulator
from detector import SlidingWindowDetector

try:
    import yaml
    HAVE_YAML = True
except ImportError:
    HAVE_YAML = False

try:
    import websockets
    HAVE_WEBSOCKETS = True
except ImportError:
    HAVE_WEBSOCKETS = False

# Global state
SIMULATOR = None
CONNECTED_WEBSOCKETS = set()
WS_LOCK = threading.Lock()
WS_LOOP = None          # The asyncio event loop running the WebSocket server
MODE = "simulation"  # "simulation" or "live"
FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "frontend"))
LAST_EVENT_TIME = 0.0


def load_config(config_path="config.yaml"):
    defaults = {
        "controller_host": "127.0.0.1",
        "controller_port": 8080,
        "logger_host": "127.0.0.1",
        "logger_port": 8081,
        "dashboard_host": "127.0.0.1",
        "dashboard_port": 8082,
        "ws_port": 8083
    }
    if HAVE_YAML and os.path.exists(config_path):
        try:
            with open(config_path, "r") as f:
                cfg = yaml.safe_load(f)
                ctrl = cfg.get("services", {}).get("controller", {})
                defaults["controller_host"] = ctrl.get("host", "127.0.0.1")
                defaults["controller_port"] = ctrl.get("rest_port", 8080)

                log_cfg = cfg.get("services", {}).get("logger", {})
                defaults["logger_host"] = log_cfg.get("host", "127.0.0.1")
                defaults["logger_port"] = log_cfg.get("port", 8081)

                dash = cfg.get("services", {}).get("dashboard", {})
                defaults["dashboard_host"] = dash.get("host", "127.0.0.1")
                defaults["dashboard_port"] = dash.get("port", 8082)
                defaults["ws_port"] = dash.get("ws_port", 8083)
        except Exception:
            pass
    return defaults


def broadcast_event(event_dict):
    """Dispatches a JSON event to all connected WebSocket clients.
    
    Uses the globally stored asyncio WS_LOOP so this can be called safely
    from any thread (HTTP handler thread, simulator thread, telemetry thread).
    The websockets library v10+ removed ws.loop; we store the loop explicitly.
    """
    global LAST_EVENT_TIME, WS_LOOP
    if event_dict.get("type") == "security_event":
        LAST_EVENT_TIME = time.time()

    if WS_LOOP is None or not WS_LOOP.is_running():
        return  # WebSocket server not yet started or already stopped

    msg = json.dumps(event_dict)
    with WS_LOCK:
        clients = list(CONNECTED_WEBSOCKETS)

    for ws in clients:
        try:
            asyncio.run_coroutine_threadsafe(ws.send(msg), WS_LOOP)
        except Exception:
            pass


def forward_to_controller(method, path, body=None, timeout=1.5):
    """Forwards REST request to Ryu Controller (:8080). Returns (status_code, response_dict)."""
    cfg = load_config()
    url = f"http://{cfg['controller_host']}:{cfg['controller_port']}{path}"
    data = json.dumps(body).encode('utf-8') if body is not None else None
    headers = {"Content-Type": "application/json"}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            content = resp.read().decode('utf-8')
            return resp.status, json.loads(content)
    except urllib.error.HTTPError as e:
        content = e.read().decode('utf-8')
        try:
            return e.code, json.loads(content)
        except Exception:
            return e.code, {"error": content or str(e)}
    except Exception as e:
        return 503, {"status": "error", "error": f"Ryu Controller unreachable ({e})"}


def check_pipeline_health():
    """Queries all components to compute live pipeline health."""
    cfg = load_config()
    now = time.time()

    # 1. Controller & Switch check
    ctrl_healthy = False
    switch_connected = False
    ctrl_url = f"http://{cfg['controller_host']}:{cfg['controller_port']}/health"
    try:
        req = urllib.request.Request(ctrl_url, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=0.6) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode('utf-8'))
                ctrl_healthy = True
                switch_connected = bool(data.get("switch_connected", False))
    except Exception:
        pass

    # 2. Logger check
    logger_healthy = False
    log_url = f"http://{cfg['logger_host']}:{cfg['logger_port']}/health"
    try:
        req = urllib.request.Request(log_url, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=0.6) as resp:
            if resp.status == 200:
                logger_healthy = True
    except Exception:
        pass

    # 3. WebSocket check
    ws_active = HAVE_WEBSOCKETS and len(CONNECTED_WEBSOCKETS) > 0

    # 4. Last event seconds
    last_sec = round(now - LAST_EVENT_TIME, 1) if LAST_EVENT_TIME > 0 else None

    # Determine broken links
    broken = []
    if MODE == "live":
        if not ctrl_healthy:
            broken.append("Ryu Controller (:8080) is unreachable")
        elif not switch_connected:
            broken.append("Switch s1 is not connected to Ryu Controller (:6653)")
    if not logger_healthy:
        broken.append("Logger Service (:8081) is unreachable")
    if not ws_active:
        broken.append("WebSocket (:8083) has no active clients")

    return {
        "mode": MODE,
        "switch_connected": switch_connected if MODE == "live" else True,
        "controller_connected": ctrl_healthy if MODE == "live" else True,
        "logger_reachable": logger_healthy,
        "websocket_active": ws_active,
        "last_event_seconds_ago": last_sec,
        "broken_links": broken
    }


class DashboardHTTPRequestHandler(SimpleHTTPRequestHandler):
    """Serves frontend static assets and responds to control REST calls."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=FRONTEND_DIR, **kwargs)

    def _send_cors_json(self, status_code, data):
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode("utf-8"))

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        global SIMULATOR, MODE

        if path == "/api/status":
            if MODE == "live":
                code, data = forward_to_controller("GET", "/api/status", timeout=1.0)
                if code == 200:
                    data["mode"] = "live"
                    self._send_cors_json(200, data)
                else:
                    self._send_cors_json(200, {
                        "mode": "live",
                        "controller_connected": False,
                        "switch_connected": False,
                        "threshold": 10,
                        "window": 5.0,
                        "rates": {},
                        "rolling_counts": {},
                        "blocked_hosts": [],
                        "flows": [],
                        "loss_stats": {"clients": {}},
                        "error": data.get("error", "Ryu Controller unreachable")
                    })
            else:
                snapshot = SIMULATOR.get_snapshot()
                snapshot["mode"] = "simulation"
                self._send_cors_json(200, snapshot)

        elif path == "/api/health":
            health = check_pipeline_health()
            self._send_cors_json(200, health)

        elif path == "/api/rules":
            if MODE == "live":
                code, data = forward_to_controller("GET", "/api/rules", timeout=1.0)
                self._send_cors_json(code, data)
            else:
                cfg = SIMULATOR.detector.get_all_rule_configs()
                self._send_cors_json(200, cfg)

        elif path == "/api/flows":
            if MODE == "live":
                code, data = forward_to_controller("GET", "/api/flows", timeout=1.0)
                self._send_cors_json(code, data)
            else:
                self._send_cors_json(200, {"flows": SIMULATOR.flow_table})

        elif path == "/api/loss":
            loss_data = SIMULATOR.get_loss_stats()
            self._send_cors_json(200, loss_data)

        elif path.startswith("/api/"):
            self._send_cors_json(404, {"error": "API route not found"})
        else:
            # Fall back to serving static frontend files
            super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        try:
            data = json.loads(body)
        except Exception:
            data = {}

        global SIMULATOR, MODE, LAST_EVENT_TIME

        if path == "/api/mode":
            new_mode = data.get("mode", "simulation").lower()
            if new_mode in ["live", "mininet"]:
                MODE = "live"
                SIMULATOR.normal_traffic_enabled = False
            else:
                MODE = "simulation"
                SIMULATOR.normal_traffic_enabled = True

            broadcast_event({"type": "mode_changed", "mode": MODE})
            self._send_cors_json(200, {"status": "ok", "mode": MODE})

        elif path == "/api/unblock":
            target = data.get("src_ip") or data.get("host", "h3")
            if MODE == "live":
                code, res = forward_to_controller("POST", "/api/unblock", {"src_ip": target}, timeout=1.5)
                if code == 200:
                    # Also fetch updated flows and broadcast
                    _, f_data = forward_to_controller("GET", "/api/flows", timeout=0.8)
                    if f_data and "flows" in f_data:
                        broadcast_event({"type": "flow_table_updated", "flows": f_data["flows"]})
                self._send_cors_json(code, res)
            else:
                res = SIMULATOR.manual_unblock(target)
                status_code = 400 if res.get("status") == "error" else 200
                self._send_cors_json(status_code, res)

        elif path == "/api/unblock_all":
            if MODE == "live":
                code, res = forward_to_controller("POST", "/api/unblock_all", timeout=1.5)
                if code == 200:
                    _, f_data = forward_to_controller("GET", "/api/flows", timeout=0.8)
                    if f_data and "flows" in f_data:
                        broadcast_event({"type": "flow_table_updated", "flows": f_data["flows"]})
                self._send_cors_json(code, res)
            else:
                res = SIMULATOR.manual_unblock_all()
                status_code = 400 if res.get("status") == "error" else 200
                self._send_cors_json(status_code, res)

        elif path == "/api/block":
            target = data.get("src_ip") or data.get("host", "h3")
            if MODE == "live":
                code, res = forward_to_controller("POST", "/api/block", {"src_ip": target}, timeout=1.5)
                self._send_cors_json(code, res)
            else:
                res = SIMULATOR.manual_block(target)
                status_code = 400 if res.get("status") == "error" else 200
                self._send_cors_json(status_code, res)

        elif path == "/api/event":
            # Ingestion endpoint for events from Ryu controller
            LAST_EVENT_TIME = time.time()
            broadcast_event(data)
            self._send_cors_json(200, {"status": "broadcasted"})

        elif path == "/api/packet":
            # Ingestion endpoint for packet animations from Mininet
            broadcast_event(data)
            self._send_cors_json(200, {"status": "broadcasted"})

        elif path == "/api/rules":
            if MODE == "live":
                code, res = forward_to_controller("POST", "/api/rules", data, timeout=1.5)
                self._send_cors_json(code, res)
            else:
                rule_name = data.get("rule_name", "SYN_RATE").upper()
                try:
                    SIMULATOR.detector.update_rule_config(
                        rule_name=rule_name,
                        threshold=data.get("threshold"),
                        window_seconds=data.get("window_seconds"),
                        block_duration=data.get("block_duration")
                    )
                    updated_cfg = SIMULATOR.detector.get_all_rule_configs()
                    broadcast_event({
                        "type": "rules_config_updated",
                        "rules_config": updated_cfg
                    })
                    self._send_cors_json(200, {"status": "ok", "rules_config": updated_cfg})
                except ValueError as e:
                    self._send_cors_json(400, {"status": "error", "error": str(e)})

        elif path == "/api/demo":
            mode = data.get("rule") or data.get("mode") or "syn_rate"
            host = data.get("host", "h3")
            count = data.get("count")
            rate = data.get("rate")
            res = SIMULATOR.trigger_demo(mode=mode, host_id=host, count=count, rate=rate)
            self._send_cors_json(200, res)

        elif path == "/api/attack":
            host = data.get("host", "h3")
            count = int(data.get("count", 18))
            rate = float(data.get("rate", 20.0))
            res = SIMULATOR.trigger_demo(mode="syn_rate", host_id=host, count=count, rate=rate)
            self._send_cors_json(200, res)

        elif path == "/api/loss/config":
            try:
                val = float(data.get("warning_percent", 5.0))
                if not (0.0 <= val <= 50.0):
                    raise ValueError("Loss warning percent must be between 0.0 and 50.0%")
                SIMULATOR.loss_warning_percent = val
                broadcast_event({"type": "loss_config_updated", "warning_percent": val})
                self._send_cors_json(200, {"status": "ok", "warning_percent": val})
            except ValueError as e:
                self._send_cors_json(400, {"status": "error", "error": str(e)})

        elif path == "/api/traffic/toggle":
            enabled = bool(data.get("enabled", not SIMULATOR.normal_traffic_enabled))
            SIMULATOR.normal_traffic_enabled = enabled
            broadcast_event({"type": "traffic_mode", "normal_traffic_enabled": enabled})
            self._send_cors_json(200, {"status": "ok", "normal_traffic_enabled": enabled})

        else:
            self._send_cors_json(404, {"error": "API POST route not found"})

    def log_message(self, format, *args):
        pass


async def ws_handler(websocket):
    """Handles an incoming WebSocket connection from dashboard."""
    global WS_LOOP
    # Capture the running event loop on first connection (all WS connections share one loop)
    WS_LOOP = asyncio.get_running_loop()

    with WS_LOCK:
        CONNECTED_WEBSOCKETS.add(websocket)

    try:
        # Send initial snapshot immediately upon connection
        if MODE == "live":
            code, snap = forward_to_controller("GET", "/api/status", timeout=0.8)
            if code == 200:
                await websocket.send(json.dumps({"type": "init", "snapshot": snap}))
            else:
                snap = SIMULATOR.get_snapshot()
                snap["mode"] = "live"
                await websocket.send(json.dumps({"type": "init", "snapshot": snap}))
        else:
            snapshot = SIMULATOR.get_snapshot()
            await websocket.send(json.dumps({"type": "init", "snapshot": snapshot}))

        async for message in websocket:
            try:
                msg = json.loads(message)
                action = msg.get("action")
                if action == "demo":
                    SIMULATOR.trigger_demo(
                        mode=msg.get("rule", "syn_rate"),
                        host_id=msg.get("host", "h3"),
                        count=msg.get("count"),
                        rate=msg.get("rate")
                    )
                elif action in ["manual_block", "block"]:
                    target = msg.get("src_ip") or msg.get("host", "h3")
                    if MODE == "live":
                        forward_to_controller("POST", "/api/block", {"src_ip": target})
                    else:
                        SIMULATOR.manual_block(target)
                elif action in ["manual_unblock", "unblock"]:
                    target = msg.get("src_ip") or msg.get("host", "h3")
                    if MODE == "live":
                        forward_to_controller("POST", "/api/unblock", {"src_ip": target})
                    else:
                        SIMULATOR.manual_unblock(target)
                elif action == "unblock_all":
                    if MODE == "live":
                        forward_to_controller("POST", "/api/unblock_all")
                    else:
                        SIMULATOR.manual_unblock_all()
                elif action == "ping":
                    await websocket.send(json.dumps({"type": "pong"}))
            except Exception:
                pass
    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        with WS_LOCK:
            CONNECTED_WEBSOCKETS.discard(websocket)


def start_websocket_server(host="0.0.0.0", port=8083):
    """Runs asyncio WebSocket server in a dedicated background thread.
    Stores the event loop globally so broadcast_event() can dispatch from any thread.
    """
    global WS_LOOP

    def _run_ws():
        global WS_LOOP
        async def _main():
            global WS_LOOP
            WS_LOOP = asyncio.get_running_loop()
            server = await websockets.serve(ws_handler, host, port)
            print(f"[*] WebSocket Server live on ws://{host}:{port}")
            await asyncio.Future()   # run forever

        asyncio.run(_main())

    t = threading.Thread(target=_run_ws, daemon=True)
    t.start()
    return t


def telemetry_broadcaster_loop():
    """Broadcasts sliding window rates, rolling counts for all 3 criteria, and loss stats every 500ms."""
    while True:
        time.sleep(0.5)
        if MODE == "live":
            # Live Mininet Mode: Query rates from Ryu Controller
            status_code, data = forward_to_controller("GET", "/api/rates", timeout=0.4)
            if status_code == 200:
                rates = data.get("rates", {})
                rolling_counts = data.get("rolling_counts", {})
                blocked_hosts = data.get("blocked_hosts", [])
                rules_cfg = data.get("rules_config", {})

                broadcast_event({
                    "type": "rates_update",
                    "mode": "live",
                    "rates": rates,
                    "rolling_counts": rolling_counts,
                    "threshold": rules_cfg.get("rules", {}).get("SYN_RATE", {}).get("threshold", 10),
                    "window": rules_cfg.get("rules", {}).get("SYN_RATE", {}).get("window_seconds", 5.0),
                    "blocked_hosts": blocked_hosts,
                    "rules_config": rules_cfg
                })
        else:
            # Simulation Mode
            if SIMULATOR:
                status = SIMULATOR.detector.get_status()
                rates = SIMULATOR.detector.get_all_rates()
                rolling_counts = SIMULATOR.detector.get_rolling_counts()

                rule_metrics = {}
                for hid, hinfo in SIMULATOR.hosts.items():
                    if hinfo["role"] == "client":
                        rates.setdefault(hinfo["ip"], 0)
                        rule_metrics[hid] = SIMULATOR.detector.get_rule_metrics_for_host(hinfo["ip"])

                broadcast_event({
                    "type": "rates_update",
                    "mode": "simulation",
                    "rates": rates,
                    "rolling_counts": rolling_counts,
                    "rule_metrics": rule_metrics,
                    "threshold": SIMULATOR.detector.threshold,
                    "window": SIMULATOR.detector.window_seconds,
                    "blocked_hosts": status["blocked_hosts"],
                    "rules_config": status["rules_config"]
                })


def main():
    global SIMULATOR

    import argparse
    parser = argparse.ArgumentParser(
        description="SDN Multi-Rule Web & WebSocket Server",
        allow_abbrev=False
    )
    parser.add_argument("--http-port", type=int, default=8082, help="HTTP dashboard port (default: 8082)")
    parser.add_argument("--ws-port", type=int, default=8083, help="WebSocket port (default: 8083)")
    parser.add_argument("--mode", choices=["simulation", "live"], default="simulation", help="Initial mode")
    args = parser.parse_args()

    global MODE
    MODE = args.mode

    # Initialize Simulator
    SIMULATOR = SDNSimulator()
    SIMULATOR.subscribe(broadcast_event)
    if MODE == "live":
        SIMULATOR.normal_traffic_enabled = False

    # Start WebSocket server
    if HAVE_WEBSOCKETS:
        start_websocket_server(host="0.0.0.0", port=args.ws_port)
    else:
        print("[!] websockets library not found. Falling back to HTTP polling.")

    # Start background rate broadcaster
    t_rate = threading.Thread(target=telemetry_broadcaster_loop, daemon=True)
    t_rate.start()

    # Start HTTP server
    server_address = ("0.0.0.0", args.http_port)
    httpd = ThreadingHTTPServer(server_address, DashboardHTTPRequestHandler)

    print("=" * 70)
    print(f"[*] SDN Live Visualization Dashboard (3 Criteria + Loss Monitor)")
    print(f"[*] Frontend Dashboard: http://localhost:{args.http_port}")
    print(f"[*] WebSocket Streaming: ws://localhost:{args.ws_port}")
    print(f"[*] Mode:                {MODE.upper()}")
    print(f"[*] Serving Directory:   {FRONTEND_DIR}")
    print("=" * 70)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Stopping dashboard server...")
    finally:
        httpd.server_close()
        print("[*] Dashboard stopped.")


if __name__ == "__main__":
    main()

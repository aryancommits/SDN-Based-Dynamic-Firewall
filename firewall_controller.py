#!/usr/bin/env python3
"""
firewall_controller.py
Ryu OpenFlow 1.3 SDN Controller Application with Unified REST API & Real-time Live Event Forwarding.

Features:
1. L2 Learning-Switch Forwarding (OpenFlow 1.3 table-miss + MAC learning).
2. Deep Packet Inspection for TCP control packets (SYN, ACK, RST, FIN).
3. Stateful Sliding-Window Multi-Rule Detection:
   - SYN_RATE: Rapid TCP SYN flood bursts.
   - RAPID_RECONNECT: Repeated connections to the same target service.
   - HALF_OPEN: Uncompleted TCP handshakes missing final ACK.
4. Dynamic Reactive Mitigation: Installs high-priority (100) DROP flows on ANY rule breach.
5. Automatic Recovery: Purges DROP flows after block_duration expires and restores traffic.
6. Manual Unblock & Block:
   - Dispatches OpenFlow OFPT_FLOW_MOD with command OFPFC_DELETE to all switches.
   - Clears host detector history across all rules so it is not immediately re-blocked.
   - Cancels automatic recovery timer.
   - Emits MANUAL_UNBLOCK events to both Logger service and Web Server.
7. Observational Packet Loss Monitor (MONITORING ONLY: NEVER blocks or drops).
8. Unified REST API (Port 8080):
   - GET /health, GET /api/health
   - GET /api/status, GET /api/flows, GET /api/rates, GET /api/rules
   - POST /api/rules, POST /api/unblock, POST /api/unblock_all, POST /api/block
9. Dual execution support: Native Ryu WSGIApplication when running under ryu-manager,
   plus standalone embedded HTTP server fallback for mock inspection and testing.
"""

import sys
import os
import time
import json
import threading
import urllib.request
import urllib.error
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

# Import Modular SlidingWindowDetector
from detector import SlidingWindowDetector

def is_valid_ip(ip_str):
    """Validates IPv4 dot-decimal format."""
    try:
        parts = str(ip_str).strip().split(".")
        return len(parts) == 4 and all(0 <= int(p) <= 255 for p in parts)
    except Exception:
        return False

try:
    import yaml
    HAVE_YAML = True
except ImportError:
    HAVE_YAML = False

# Ryu imports (guarded for non-Linux / inspection environments)
try:
    from ryu.base import app_manager
    from ryu.controller import ofp_event
    from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
    from ryu.ofproto import ofproto_v1_3
    from ryu.lib.packet import packet, ethernet, ipv4, tcp, ether_types
    from ryu.lib import hub
    from ryu.app.wsgi import ControllerBase, WSGIApplication, route
    from webob import Response
    HAVE_RYU = True
except ImportError:
    HAVE_RYU = False
    class MockAppManager:
        class RyuApp:
            pass
    app_manager = MockAppManager
    ControllerBase = object
    WSGIApplication = None
    route = None
    Response = None
    class MockEtherTypes:
        ETH_TYPE_IP = 0x0800
        ETH_TYPE_ARP = 0x0806
        ETH_TYPE_LLDP = 0x88cc
    ether_types = MockEtherTypes


def load_config(config_path="config.yaml"):
    defaults = {
        "block_duration": 30.0,
        "priority_drop": 100,
        "priority_forward": 10,
        "priority_default": 0,
        "logger_url": "http://127.0.0.1:8081/event",
        "web_host": "127.0.0.1",
        "web_port": 8082,
        "rest_port": 8080,
        "server_port": 9999,
        "server_ip": "10.0.0.1",
        # Three Rule Configs
        "syn_rate_threshold": 10,
        "syn_rate_window": 5.0,
        "reconnect_threshold": 15,
        "reconnect_window": 10.0,
        "half_open_threshold": 5,
        "half_open_window": 10.0,
        # Packet Loss Monitor Config
        "monitor_enabled": True,
        "monitor_poll_interval": 2.0,
        "loss_warning_percent": 5.0
    }
    if HAVE_YAML and os.path.exists(config_path):
        try:
            with open(config_path, "r") as f:
                cfg = yaml.safe_load(f)
                fw = cfg.get("firewall", {})
                defaults["block_duration"] = fw.get("block_duration_seconds", 30.0)
                defaults["priority_drop"] = fw.get("flow_priority_drop", 100)
                defaults["priority_forward"] = fw.get("flow_priority_forward", 10)
                defaults["priority_default"] = fw.get("flow_priority_default", 0)

                rules = fw.get("rules", {})
                syn_cfg = rules.get("syn_rate", {})
                defaults["syn_rate_threshold"] = syn_cfg.get("threshold", 10)
                defaults["syn_rate_window"] = syn_cfg.get("window_seconds", 5.0)

                rec_cfg = rules.get("rapid_reconnect", {})
                defaults["reconnect_threshold"] = rec_cfg.get("threshold", 15)
                defaults["reconnect_window"] = rec_cfg.get("window_seconds", 10.0)

                ho_cfg = rules.get("half_open", {})
                defaults["half_open_threshold"] = ho_cfg.get("threshold", 5)
                defaults["half_open_window"] = ho_cfg.get("window_seconds", 10.0)

                # Monitor
                mon = cfg.get("monitor", {})
                defaults["monitor_enabled"] = mon.get("enabled", True)
                defaults["monitor_poll_interval"] = mon.get("poll_interval_seconds", 2.0)
                defaults["loss_warning_percent"] = mon.get("loss_warning_percent", 5.0)

                defaults["server_ip"] = cfg.get("network", {}).get("server_ip", "10.0.0.1")
                defaults["server_port"] = cfg.get("network", {}).get("server_port", 9999)

                log_cfg = cfg.get("services", {}).get("logger", {})
                defaults["logger_url"] = f"http://{log_cfg.get('host', '127.0.0.1')}:{log_cfg.get('port', 8081)}/event"

                dash_cfg = cfg.get("services", {}).get("dashboard", {})
                defaults["web_host"] = dash_cfg.get("host", "127.0.0.1")
                defaults["web_port"] = dash_cfg.get("port", 8082)

                ctrl_cfg = cfg.get("services", {}).get("controller", {})
                defaults["rest_port"] = ctrl_cfg.get("rest_port", 8080)
        except Exception as e:
            print(f"[!] Error loading config: {e}")
    return defaults


CONTROLLER_INSTANCE = None


class StandaloneControllerRESTHandler(BaseHTTPRequestHandler):
    """Standalone HTTP Request Handler for Controller REST endpoints."""
    fw_app = None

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
        if not self.fw_app:
            self._send_cors_json(500, {"error": "Controller not initialized"})
            return

        if path in ["/health", "/api/health"]:
            self._send_cors_json(200, self.fw_app.get_health_status())
        elif path == "/api/status":
            self._send_cors_json(200, self.fw_app.get_full_status())
        elif path == "/api/flows":
            self._send_cors_json(200, {"flows": self.fw_app.get_formatted_flows()})
        elif path == "/api/rates":
            self._send_cors_json(200, self.fw_app.get_rates_and_counts())
        elif path == "/api/rules":
            self._send_cors_json(200, self.fw_app.detector.get_all_rule_configs())
        else:
            self._send_cors_json(404, {"error": "Endpoint not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        try:
            data = json.loads(body)
        except Exception:
            data = {}

        if not self.fw_app:
            self._send_cors_json(500, {"error": "Controller not initialized"})
            return

        if path == "/api/unblock":
            target = data.get("src_ip") or data.get("host", "h3")
            res = self.fw_app.manual_unblock(target)
            status_code = 400 if res.get("status") == "error" else 200
            self._send_cors_json(status_code, res)
        elif path == "/api/unblock_all":
            res = self.fw_app.manual_unblock_all()
            self._send_cors_json(200, res)
        elif path == "/api/block":
            target = data.get("src_ip") or data.get("host", "h3")
            res = self.fw_app.manual_block(target)
            self._send_cors_json(200, res)
        elif path == "/api/rules":
            try:
                res = self.fw_app.update_rules(data)
                self._send_cors_json(200, res)
            except Exception as e:
                self._send_cors_json(400, {"status": "error", "error": str(e)})
        else:
            self._send_cors_json(404, {"error": "Endpoint not found"})

    def log_message(self, format, *args):
        pass


if HAVE_RYU:
    class RyuFirewallWSGIController(ControllerBase):
        """Ryu WSGI Controller exposing REST endpoints under Ryu WSGIApplication."""

        def __init__(self, req, link, data, **config):
            super(RyuFirewallWSGIController, self).__init__(req, link, data, **config)
            self.fw_app = data['fw_app']

        def _json_resp(self, data, status=200):
            return Response(
                status=status,
                content_type='application/json',
                headers={
                    'Access-Control-Allow-Origin': '*',
                    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
                    'Access-Control-Allow-Headers': 'Content-Type'
                },
                body=json.dumps(data).encode('utf-8')
            )

        @route('firewall', '/health', methods=['GET', 'OPTIONS'])
        def health(self, req, **kwargs):
            if req.method == 'OPTIONS':
                return self._json_resp({}, status=204)
            return self._json_resp(self.fw_app.get_health_status())

        @route('firewall', '/api/health', methods=['GET', 'OPTIONS'])
        def api_health(self, req, **kwargs):
            if req.method == 'OPTIONS':
                return self._json_resp({}, status=204)
            return self._json_resp(self.fw_app.get_health_status())

        @route('firewall', '/api/status', methods=['GET', 'OPTIONS'])
        def api_status(self, req, **kwargs):
            if req.method == 'OPTIONS':
                return self._json_resp({}, status=204)
            return self._json_resp(self.fw_app.get_full_status())

        @route('firewall', '/api/flows', methods=['GET', 'OPTIONS'])
        def api_flows(self, req, **kwargs):
            if req.method == 'OPTIONS':
                return self._json_resp({}, status=204)
            return self._json_resp({"flows": self.fw_app.get_formatted_flows()})

        @route('firewall', '/api/rates', methods=['GET', 'OPTIONS'])
        def api_rates(self, req, **kwargs):
            if req.method == 'OPTIONS':
                return self._json_resp({}, status=204)
            return self._json_resp(self.fw_app.get_rates_and_counts())

        @route('firewall', '/api/rules', methods=['GET', 'POST', 'OPTIONS'])
        def api_rules(self, req, **kwargs):
            if req.method == 'OPTIONS':
                return self._json_resp({}, status=204)
            if req.method == 'POST':
                try:
                    body = json.loads(req.body.decode('utf-8'))
                    res = self.fw_app.update_rules(body)
                    return self._json_resp(res)
                except Exception as e:
                    return self._json_resp({"status": "error", "error": str(e)}, status=400)
            return self._json_resp(self.fw_app.detector.get_all_rule_configs())

        @route('firewall', '/api/unblock', methods=['POST', 'OPTIONS'])
        def api_unblock(self, req, **kwargs):
            if req.method == 'OPTIONS':
                return self._json_resp({}, status=204)
            try:
                body = json.loads(req.body.decode('utf-8'))
                target = body.get("src_ip") or body.get("host", "h3")
                res = self.fw_app.manual_unblock(target)
                status_code = 400 if res.get("status") == "error" else 200
                return self._json_resp(res, status=status_code)
            except Exception as e:
                return self._json_resp({"status": "error", "error": str(e)}, status=400)

        @route('firewall', '/api/unblock_all', methods=['POST', 'OPTIONS'])
        def api_unblock_all(self, req, **kwargs):
            if req.method == 'OPTIONS':
                return self._json_resp({}, status=204)
            res = self.fw_app.manual_unblock_all()
            return self._json_resp(res, status=200)

        @route('firewall', '/api/block', methods=['POST', 'OPTIONS'])
        def api_block(self, req, **kwargs):
            if req.method == 'OPTIONS':
                return self._json_resp({}, status=204)
            try:
                body = json.loads(req.body.decode('utf-8'))
                target = body.get("src_ip") or body.get("host", "h3")
                res = self.fw_app.manual_block(target)
                return self._json_resp(res, status=200)
            except Exception as e:
                return self._json_resp({"status": "error", "error": str(e)}, status=400)


class DynamicFirewallController(app_manager.RyuApp):
    """
    Ryu OpenFlow 1.3 Multi-Rule Dynamic Firewall & Statistics Monitor Controller.
    """
    if HAVE_RYU:
        OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
        _CONTEXTS = {'wsgi': WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(DynamicFirewallController, self).__init__(*args, **kwargs)
        global CONTROLLER_INSTANCE
        CONTROLLER_INSTANCE = self

        self.cfg = load_config()
        self.lock = threading.RLock()

        self.detector = SlidingWindowDetector(
            threshold=self.cfg["syn_rate_threshold"],
            window_seconds=self.cfg["syn_rate_window"],
            block_duration=self.cfg["block_duration"],
            reconnect_threshold=self.cfg["reconnect_threshold"],
            reconnect_window=self.cfg["reconnect_window"],
            half_open_threshold=self.cfg["half_open_threshold"],
            half_open_window=self.cfg["half_open_window"]
        )

        # L2 Learning switch state: dpid -> { mac: port }
        self.mac_to_port = {}
        # Active datapath references: dpid -> datapath
        self.datapaths = {}
        # Flow rule tracking for UI inspection
        self.active_flows = []
        self.table_miss_packet_count = 0
        self.table_miss_byte_count = 0

        # Packet Loss Telemetry Tracking (strictly monitoring)
        self.loss_stats = {
            "enabled": self.cfg["monitor_enabled"],
            "warning_percent": self.cfg["loss_warning_percent"],
            "clients": {}
        }

        # Register REST API
        if HAVE_RYU and 'wsgi' in kwargs and kwargs['wsgi']:
            wsgi = kwargs['wsgi']
            wsgi.register(RyuFirewallWSGIController, {'fw_app': self})
            print("[*] Ryu WSGI REST Controller registered on port 8080.")
        else:
            self._start_standalone_rest(port=self.cfg.get("rest_port", 8080))

        # Spawn background periodic recovery and monitoring loops
        if HAVE_RYU:
            self.recovery_thread = hub.spawn(self._recovery_loop)
            if self.cfg["monitor_enabled"]:
                self.monitor_thread = hub.spawn(self._stats_poll_loop)
        else:
            self.recovery_thread = threading.Thread(target=self._recovery_loop, daemon=True)
            self.recovery_thread.start()

        print("=" * 70)
        print("[*] SDN Dynamic Firewall Controller Initialized (3 Criteria + Loss Monitor)")
        print(f"[*] Rule 1 (SYN_RATE):        {self.cfg['syn_rate_threshold']} SYNs / {self.cfg['syn_rate_window']}s")
        print(f"[*] Rule 2 (RAPID_RECONNECT): {self.cfg['reconnect_threshold']} conns / {self.cfg['reconnect_window']}s")
        print(f"[*] Rule 3 (HALF_OPEN):       {self.cfg['half_open_threshold']} pending / {self.cfg['half_open_window']}s")
        print(f"[*] Block Recovery Duration:  {self.cfg['block_duration']}s")
        print(f"[*] Packet Loss Monitor:      Enabled={self.cfg['monitor_enabled']}, Warning Threshold={self.cfg['loss_warning_percent']}%")
        print(f"[*] REST API Target:          http://0.0.0.0:{self.cfg.get('rest_port', 8080)}/api/*")
        print("=" * 70)

    def _start_standalone_rest(self, port=8080):
        """Starts a fallback standalone HTTP server for testing or non-WSGI execution."""
        StandaloneControllerRESTHandler.fw_app = self
        def _run():
            try:
                server_address = ("0.0.0.0", port)
                httpd = HTTPServer(server_address, StandaloneControllerRESTHandler)
                print(f"[*] Standalone Controller REST Server active on http://0.0.0.0:{port}")
                httpd.serve_forever()
            except Exception as e:
                print(f"[!] Controller Standalone REST Server bind note: {e}")

        t = threading.Thread(target=_run, daemon=True)
        t.start()

    def get_health_status(self):
        """Returns controller connectivity and pipeline health."""
        with self.lock:
            return {
                "status": "healthy",
                "service": "ryu_firewall_controller",
                "switch_connected": len(self.datapaths) > 0,
                "dpids": list(self.datapaths.keys()),
                "active_flows_count": len(self.active_flows),
                "blocked_count": len(self.detector.blocked_hosts),
                "blocked_hosts": list(self.detector.blocked_hosts.keys())
            }

    def get_full_status(self):
        """Returns complete system snapshot matching dashboard schema."""
        det_status = self.detector.get_status()
        with self.lock:
            return {
                "mode": "live",
                "switch_connected": len(self.datapaths) > 0,
                "dpids": list(self.datapaths.keys()),
                "threshold": self.detector.threshold,
                "window": self.detector.window_seconds,
                "block_duration": self.detector.block_duration,
                "rates": self.detector.get_all_rates(),
                "rolling_counts": self.detector.get_rolling_counts(),
                "packet_counts": getattr(self.detector, 'packet_counts', {}),
                "blocked_hosts": det_status["blocked_hosts"],
                "rules_config": det_status["rules_config"],
                "flows": self.get_formatted_flows(),
                "loss_stats": self.loss_stats
            }

    def get_rates_and_counts(self):
        """Returns live rates, rolling counts, and blocked hosts."""
        det_status = self.detector.get_status()
        return {
            "rates": self.detector.get_all_rates(),
            "rolling_counts": self.detector.get_rolling_counts(),
            "packet_counts": getattr(self.detector, 'packet_counts', {}),
            "blocked_hosts": det_status["blocked_hosts"],
            "rules_config": det_status["rules_config"]
        }

    def get_formatted_flows(self):
        """Returns flows matching dashboard table structure."""
        with self.lock:
            res = [
                {
                    "id": 0,
                    "priority": self.cfg["priority_default"],
                    "match": "* (Table-Miss)",
                    "action": "OUTPUT:CONTROLLER",
                    "packet_count": self.table_miss_packet_count,
                    "byte_count": self.table_miss_byte_count,
                    "installed_at": "INIT",
                    "type": "table_miss"
                }
            ]
            for idx, f in enumerate(self.active_flows, start=1):
                prio = f.get("priority", 10)
                m_str = f.get("match_str") or str(f.get("match", ""))
                act_str = f.get("action_str") or (", ".join(f.get("actions", [])) if f.get("actions") else "DROP")
                flow_type = "drop" if prio == self.cfg["priority_drop"] else ("forward" if prio == self.cfg["priority_forward"] else "other")
                res.append({
                    "id": idx,
                    "priority": prio,
                    "match": m_str,
                    "action": act_str,
                    "packet_count": f.get("packet_count", 0),
                    "byte_count": f.get("byte_count", 0),
                    "installed_at": f.get("installed_at", "DYNAMIC"),
                    "type": flow_type
                })
            return res

    def update_rules(self, data):
        """Updates rule thresholds and windows live under lock."""
        rule_name = data.get("rule_name", "SYN_RATE").upper()
        self.detector.update_rule_config(
            rule_name=rule_name,
            threshold=data.get("threshold"),
            window_seconds=data.get("window_seconds"),
            block_duration=data.get("block_duration")
        )
        updated_cfg = self.detector.get_all_rule_configs()
        # Notify web server of live config update
        self._notify_event({
            "type": "rules_config_updated",
            "rules_config": updated_cfg
        })
        return {"status": "ok", "rules_config": updated_cfg}

    def _recovery_loop(self):
        """Periodically scans for expired blocks and restores host communication."""
        while True:
            if HAVE_RYU:
                hub.sleep(1.0)
            else:
                time.sleep(1.0)

            unblocked_list = self.detector.check_expirations()
            for record in unblocked_list:
                src_ip = record["src_ip"]
                if hasattr(self, 'logger'):
                    self.logger.info(f"[+] [RECOVERY] Host {src_ip} quarantine expired. Restoring access...")
                self._remove_drop_flow(src_ip)
                rule_name = record.get("rule_name", "SYN_RATE")
                duration = record.get("duration", self.cfg["block_duration"])

                evt = {
                    "type": "security_event",
                    "event_type": "AUTO_UNBLOCK",
                    "rule_name": rule_name,
                    "src_ip": src_ip,
                    "dst_ip": self.cfg["server_ip"],
                    "dst_port": self.cfg["server_port"],
                    "action": "UNBLOCK",
                    "reason": f"Automatic recovery timer expired ({duration:.0f}s). Rule {rule_name} DROP flow removed.",
                    "remaining_seconds": 0.0,
                    "source": "controller",
                    "rule_id": record["rule_id"],
                    "threshold": 0,
                    "observed": 0,
                    "observed_value": 0,
                    "limit": 0,
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
                }
                self._notify_event(evt)

    def manual_block(self, host_or_ip="h3"):
        """Manually installs Priority 100 DROP rule in switch datapath for host_or_ip."""
        ip = "10.0.0.3" if host_or_ip == "h3" else ("10.0.0.2" if host_or_ip == "h2" else ("10.0.0.4" if host_or_ip == "h4" else host_or_ip))
        if not is_valid_ip(ip):
            return {"status": "error", "error": f"Invalid IP address: {ip}"}

        if self.detector.is_blocked(ip):
            return {
                "status": "ok",
                "ok": True,
                "already": True,
                "message": f"Host {ip} is already blocked",
                "src_ip": ip
            }

        record = self.detector.manual_block(ip, reason="Manual block via Dashboard Control Panel", rule_name="MANUAL")

        for dp in self.datapaths.values():
            self._delete_client_flows(dp, ip)
            self._install_drop_flow(dp, ip, rule_name="MANUAL")

        evt = {
            "type": "security_event",
            "event_type": "BLOCK",
            "rule_name": "MANUAL",
            "src_ip": ip,
            "dst_ip": self.cfg["server_ip"],
            "dst_port": self.cfg["server_port"],
            "action": "DROP",
            "reason": record["reason"],
            "threshold": 0,
            "observed": 0,
            "observed_value": 0,
            "limit": 0,
            "rule_id": record["rule_id"],
            "source": "dashboard",
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        }
        self._notify_event(evt)
        return {"status": "blocked", "ok": True, "already": False, "record": record}

    def manual_unblock(self, attacker_ip):
        """
        Manually removes quarantine DROP flow and clears detector state for attacker_ip:
        1. Validates host is currently quarantined.
        2. Dispatches OpenFlow OFPFC_DELETE message for Priority 100 DROP flow to all connected switches.
        3. Removes flow entry from active_flows tracking.
        4. Cancels automatic recovery timer and purges detector history for ALL rules.
        5. Emits and logs a MANUAL_UNBLOCK event to both Logger and Web Server.
        """
        ip = "10.0.0.3" if attacker_ip == "h3" else ("10.0.0.2" if attacker_ip == "h2" else ("10.0.0.4" if attacker_ip == "h4" else attacker_ip))
        if not is_valid_ip(ip):
            return {"status": "error", "error": f"Invalid IP address: {ip}"}

        if not self.detector.is_blocked(ip):
            return {
                "status": "ok",
                "ok": True,
                "already": True,
                "message": f"Host {ip} is already unblocked",
                "src_ip": ip
            }

        record, err = self.detector.manual_unblock(ip)
        if err or not record:
            return {
                "status": "ok",
                "ok": True,
                "already": True,
                "message": f"Host {ip} is already unblocked",
                "src_ip": ip
            }

        self._remove_drop_flow(ip)
        rule_name = record.get("rule_name", "SYN_RATE")
        rem = record.get("remaining_seconds", 0.0)

        if hasattr(self, 'logger'):
            self.logger.info(f"[+] [MANUAL-UNBLOCK] Host {ip} manually unblocked via dashboard. Rule {rule_name} removed.")

        evt = {
            "type": "security_event",
            "event_type": "MANUAL_UNBLOCK",
            "rule_name": rule_name,
            "src_ip": ip,
            "dst_ip": self.cfg["server_ip"],
            "dst_port": self.cfg["server_port"],
            "action": "UNBLOCK",
            "reason": f"Manual unblock via dashboard. Rule {rule_name} DROP flow removed ({rem:.1f}s remaining).",
            "remaining_seconds": rem,
            "source": "dashboard",
            "rule_id": record["rule_id"],
            "threshold": 0,
            "observed": 0,
            "observed_value": 0,
            "limit": 0,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        }
        self._notify_event(evt)
        return {
            "status": "unblocked",
            "ok": True,
            "already": False,
            "src_ip": ip,
            "remaining_seconds": rem,
            "rule_name": rule_name,
            "event": evt
        }

    def manual_unblock_all(self):
        """Manually unblocks all currently blocked hosts."""
        blocked_ips = list(self.detector.blocked_hosts.keys())
        if not blocked_ips:
            return {
                "status": "ok",
                "ok": True,
                "already": True,
                "message": "No hosts currently blocked",
                "unblocked_count": 0,
                "hosts": []
            }
        res = []
        for ip in blocked_ips:
            r = self.manual_unblock(ip)
            if r.get("status") in ["unblocked", "ok"]:
                res.append(r)
        return {"status": "ok", "ok": True, "already": False, "unblocked_count": len(res), "hosts": res}

    def _stats_poll_loop(self):
        """Periodically polls OpenFlow flow statistics from connected switches."""
        while True:
            if HAVE_RYU:
                hub.sleep(self.cfg["monitor_poll_interval"])
            else:
                time.sleep(self.cfg["monitor_poll_interval"])

            for dp in self.datapaths.values():
                self._request_stats(dp)

    def _request_stats(self, datapath):
        """Sends OFPFlowStatsRequest to datapath."""
        if not HAVE_RYU:
            return
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)

    def _notify_event(self, event_dict):
        """Asynchronously dispatches event adhering to unified schema to BOTH Logger service and Web Server."""
        def _post():
            data = json.dumps(event_dict).encode("utf-8")
            # 1. Post to Logger Service (:8081/event)
            try:
                req = urllib.request.Request(
                    self.cfg["logger_url"],
                    data=data,
                    headers={"Content-Type": "application/json"},
                    method="POST"
                )
                with urllib.request.urlopen(req, timeout=1.0) as _:
                    pass
            except Exception as e:
                if hasattr(self, 'logger'):
                    self.logger.warning(f"[!] Notification error for Logger ({self.cfg.get('logger_url')}): {e}")

            # 2. Post to Web Server (:8082/api/event)
            try:
                web_url = f"http://{self.cfg['web_host']}:{self.cfg['web_port']}/api/event"
                req = urllib.request.Request(
                    web_url,
                    data=data,
                    headers={"Content-Type": "application/json"},
                    method="POST"
                )
                with urllib.request.urlopen(req, timeout=1.0) as _:
                    pass
            except Exception as e:
                if hasattr(self, 'logger'):
                    self.logger.warning(f"[!] Notification error for Web Server ({web_url}): {e}")

        if HAVE_RYU:
            hub.spawn(_post)
        else:
            threading.Thread(target=_post, daemon=True).start()

    def _notify_packet(self, pkt_dict):
        """Dispatches real-time packet event to Web Server (:8082/api/packet) for live canvas animation."""
        def _post():
            try:
                web_url = f"http://{self.cfg['web_host']}:{self.cfg['web_port']}/api/packet"
                data = json.dumps(pkt_dict).encode("utf-8")
                req = urllib.request.Request(
                    web_url,
                    data=data,
                    headers={"Content-Type": "application/json"},
                    method="POST"
                )
                with urllib.request.urlopen(req, timeout=0.5) as _:
                    pass
            except Exception:
                pass

        if HAVE_RYU:
            hub.spawn(_post)
        else:
            threading.Thread(target=_post, daemon=True).start()

    if HAVE_RYU:
        @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
        def switch_features_handler(self, ev):
            datapath = ev.msg.datapath
            ofproto = datapath.ofproto
            parser = datapath.ofproto_parser
            dpid = datapath.id

            self.datapaths[dpid] = datapath
            self.mac_to_port.setdefault(dpid, {})

            # Priority 0 Table-Miss: Send unmatched packets to controller
            match = parser.OFPMatch()
            actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
            self.add_flow(datapath, priority=self.cfg["priority_default"], match=match, actions=actions)
            self.logger.info(f"[*] Switch connected [DPID={dpid}]. Table-Miss flow installed.")

        @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
        def flow_stats_reply_handler(self, ev):
            """Computes packet loss statistics and updates flow counters from switch."""
            body = ev.msg.body
            now = time.time()

            client_counts = {}
            dropped_counts = {}

            with self.lock:
                for stat in body:
                    match = stat.match
                    priority = stat.priority
                    pkt_count = stat.packet_count
                    byte_count = stat.byte_count

                    # Table-Miss tracking
                    if priority == self.cfg["priority_default"]:
                        self.table_miss_packet_count = pkt_count
                        self.table_miss_byte_count = byte_count

                    # DROP flow counters (Priority 100)
                    if priority == self.cfg["priority_drop"]:
                        src_ip = match.get("ipv4_src")
                        if src_ip:
                            dropped_counts[src_ip] = dropped_counts.get(src_ip, 0) + pkt_count
                            for f in self.active_flows:
                                if f.get("priority") == self.cfg["priority_drop"] and src_ip in f.get("match_str", ""):
                                    f["packet_count"] = pkt_count
                                    f["byte_count"] = byte_count

                    # Forwarding flow counters (Priority 10)
                    elif priority == self.cfg["priority_forward"]:
                        src_ip = match.get("ipv4_src")
                        if src_ip:
                            client_counts[src_ip] = client_counts.get(src_ip, 0) + pkt_count
                            for f in self.active_flows:
                                if f.get("priority") == self.cfg["priority_forward"] and src_ip in f.get("match_str", ""):
                                    f["packet_count"] = pkt_count
                                    f["byte_count"] = byte_count

            # Update loss stats
            for src_ip, sent_pkts in client_counts.items():
                fw_dropped = dropped_counts.get(src_ip, 0)
                received_pkts = max(0, sent_pkts - fw_dropped)
                lost_pkts = max(0, sent_pkts - received_pkts)
                other_loss = max(0, lost_pkts - fw_dropped)
                loss_pct = round((lost_pkts / sent_pkts) * 100, 2) if sent_pkts > 0 else 0.0

                self.loss_stats["clients"][src_ip] = {
                    "sent": sent_pkts,
                    "received": received_pkts,
                    "lost": lost_pkts,
                    "loss_percent": loss_pct,
                    "dropped_by_firewall": fw_dropped,
                    "other_loss": other_loss,
                    "last_updated": now
                }

                # Emit informational LOSS_WARNING if network loss exceeds configured threshold
                if other_loss > 0 and loss_pct >= self.cfg["loss_warning_percent"]:
                    self._notify_event({
                        "type": "security_event",
                        "event_type": "LOSS_WARNING",
                        "rule_name": "MONITOR",
                        "src_ip": src_ip,
                        "dst_ip": self.cfg["server_ip"],
                        "dst_port": self.cfg["server_port"],
                        "action": "WARN",
                        "reason": f"High packet loss detected: {loss_pct}% on traffic from {src_ip}",
                        "rule_id": "loss_monitor",
                        "threshold": int(self.cfg["loss_warning_percent"]),
                        "observed": int(loss_pct),
                        "observed_value": int(loss_pct),
                        "limit": int(self.cfg["loss_warning_percent"]),
                        "source": "monitor",
                        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
                    })

    def add_flow(self, datapath, priority, match, actions, buffer_id=None, idle_timeout=0, hard_timeout=0):
        action_names = [type(a).__name__ for a in actions] if actions else ["DROP"]
        match_str = str(match)
        if hasattr(match, 'to_jsondict'):
            try:
                m_dict = match.to_jsondict().get("OFPMatch", {}).get("oxm_fields", [])
                parts = []
                for field in m_dict:
                    val = field.get("OXMTlv", {})
                    parts.append(f"{val.get('field')}={val.get('value')}")
                if parts:
                    match_str = ", ".join(parts)
            except Exception:
                pass

        with self.lock:
            self.active_flows.append({
                "dpid": getattr(datapath, 'id', 1),
                "priority": priority,
                "match_str": match_str,
                "action_str": ", ".join(action_names) if action_names else "DROP",
                "actions": action_names,
                "packet_count": 0,
                "byte_count": 0,
                "installed_at": time.strftime("%H:%M:%S")
            })

        if not HAVE_RYU or not hasattr(datapath, 'ofproto'):
            return

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        if buffer_id:
            mod = parser.OFPFlowMod(
                datapath=datapath, buffer_id=buffer_id,
                priority=priority, match=match,
                instructions=inst, idle_timeout=idle_timeout,
                hard_timeout=hard_timeout
            )
        else:
            mod = parser.OFPFlowMod(
                datapath=datapath, priority=priority,
                match=match, instructions=inst,
                idle_timeout=idle_timeout, hard_timeout=hard_timeout
            )
        datapath.send_msg(mod)

    def _install_drop_flow(self, datapath, attacker_ip, rule_name="SYN_RATE"):
        """Installs high-priority (100) OpenFlow DROP flow for the attacker IP matching all IPv4 traffic."""
        parser = datapath.ofproto_parser
        match = parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_IP,
            ipv4_src=attacker_ip
        )
        actions = []  # Empty actions = packet DROP
        # add_flow records the entry in active_flows AND sends the OFPFlowMod when HAVE_RYU.
        self.add_flow(
            datapath=datapath,
            priority=self.cfg["priority_drop"],
            match=match,
            actions=actions,
            hard_timeout=int(self.cfg["block_duration"])
        )
        if hasattr(self, 'logger'):
            self.logger.info(f"[!] [DYNAMIC-DROP-INSTALLED] IP={attacker_ip} Priority={self.cfg['priority_drop']} Rule={rule_name}")

    def _delete_client_flows(self, datapath, client_ip):
        """Deletes any existing per-connection or L2 flows for client_ip so it cannot reuse them."""
        # Always purge the in-memory flow tracking list (works without Ryu too).
        with self.lock:
            self.active_flows = [
                f for f in self.active_flows
                if not (client_ip in f.get("match_str", "") and f.get("priority") != self.cfg["priority_drop"])
            ]

        # Send OFPFlowMod DELETE messages only when running under Ryu with a real datapath.
        if not HAVE_RYU:
            return
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        # Delete flows where client is source
        match_src = parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_IP,
            ipv4_src=client_ip
        )
        mod_src = parser.OFPFlowMod(
            datapath=datapath,
            command=ofproto.OFPFC_DELETE,
            out_port=ofproto.OFPP_ANY,
            out_group=ofproto.OFPG_ANY,
            priority=self.cfg["priority_forward"],
            match=match_src
        )
        datapath.send_msg(mod_src)

        # Delete flows where client is destination
        match_dst = parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_IP,
            ipv4_dst=client_ip
        )
        mod_dst = parser.OFPFlowMod(
            datapath=datapath,
            command=ofproto.OFPFC_DELETE,
            out_port=ofproto.OFPP_ANY,
            out_group=ofproto.OFPG_ANY,
            priority=self.cfg["priority_forward"],
            match=match_dst
        )
        datapath.send_msg(mod_dst)

    def _remove_drop_flow(self, attacker_ip):
        """Removes the DROP flow for attacker IP from all active datapaths and local flow cache."""
        for dpid, datapath in self.datapaths.items():
            if not HAVE_RYU:
                continue
            parser = datapath.ofproto_parser
            ofproto = datapath.ofproto
            match = parser.OFPMatch(
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=attacker_ip
            )
            mod = parser.OFPFlowMod(
                datapath=datapath,
                command=ofproto.OFPFC_DELETE,
                out_port=ofproto.OFPP_ANY,
                out_group=ofproto.OFPG_ANY,
                priority=self.cfg["priority_drop"],
                match=match
            )
            datapath.send_msg(mod)
            if hasattr(self, 'logger'):
                self.logger.info(f"[-] [DROP-FLOW-REMOVED] Cleared rules for IP={attacker_ip} on DPID={dpid}")

        with self.lock:
            self.active_flows = [
                f for f in self.active_flows
                if not (f.get("priority") == self.cfg["priority_drop"] and attacker_ip in f.get("match_str", ""))
            ]

    def packet_in_handler(self, ev):
        """
        Deep Packet Inspection & Stateful Rule Evaluation (Option A):
        1. ARP & Non-TCP IPv4 traffic: uses L2 learning switch forwarding.
        2. TCP IPv4 traffic:
           - Inspects TCP 5-tuple and TCP control flags (SYN, ACK, RST, FIN).
           - Feeds arriving packets to multi-rule detector (SYN_RATE, RAPID_RECONNECT, HALF_OPEN).
           - If quarantined or breached: installs Priority 100 DROP flow, purges existing flows, drops packet.
           - If safe: installs granular per-connection 5-tuple flows (with short idle_timeout=10s)
             so every new connection initiates a table-miss to keep detector counters accurate,
             while established connection data streams are switched at line rate in the kernel.
        """
        msg = ev.msg
        datapath = getattr(msg, 'datapath', None)
        ofproto = getattr(datapath, 'ofproto', None)
        parser = getattr(datapath, 'ofproto_parser', None)
        if isinstance(msg.match, dict):
            in_port = msg.match.get('in_port', 1)
        elif hasattr(msg.match, '__getitem__'):
            try:
                in_port = msg.match['in_port']
            except Exception:
                in_port = 1
        else:
            in_port = 1

        dpid = getattr(datapath, 'id', 1)
        self.mac_to_port.setdefault(dpid, {})

        ipv4_pkt = None
        tcp_pkt = None
        dst_mac = "00:00:00:00:00:01"
        src_mac = "00:00:00:00:00:03"

        if hasattr(msg, 'data') and msg.data and HAVE_RYU:
            pkt = packet.Packet(msg.data)
            eth = pkt.get_protocols(ethernet.ethernet)[0]
            if eth.ethertype == ether_types.ETH_TYPE_LLDP:
                return
            dst_mac = eth.dst
            src_mac = eth.src
            ipv4_pkt = pkt.get_protocol(ipv4.ipv4)
            tcp_pkt = pkt.get_protocol(tcp.tcp)
        elif hasattr(msg, 'ipv4') and hasattr(msg, 'tcp'):
            dst_mac = getattr(msg, 'dst_mac', dst_mac)
            src_mac = getattr(msg, 'src_mac', src_mac)
            ipv4_pkt = msg.ipv4
            tcp_pkt = msg.tcp

        self.mac_to_port[dpid][src_mac] = in_port

        if dst_mac in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst_mac]
        else:
            out_port = ofproto.OFPP_FLOOD if ofproto else 65531

        # ==============================================================
        # A. IPv4 TCP Traffic Path (Deep Packet Inspection & Protection)
        # ==============================================================
        if ipv4_pkt and tcp_pkt:
            src_ip = ipv4_pkt.src
            dst_ip = ipv4_pkt.dst
            dst_port = tcp_pkt.dst_port
            src_port = tcp_pkt.src_port

            # Parse TCP flags
            is_syn = (tcp_pkt.bits & 0x02 != 0) and (tcp_pkt.bits & 0x10 == 0)
            is_ack = (tcp_pkt.bits & 0x10 != 0) and (tcp_pkt.bits & 0x02 == 0)
            is_rst = (tcp_pkt.bits & 0x04 != 0)
            is_fin = (tcp_pkt.bits & 0x01 != 0)

            tcp_flags = "SYN" if is_syn else ("ACK" if is_ack else ("RST" if is_rst else ("FIN" if is_fin else "OTHER")))

            host_map = {"10.0.0.1": "h1", "10.0.0.2": "h2", "10.0.0.3": "h3", "10.0.0.4": "h4"}
            src_host = host_map.get(src_ip, "h3")

            # 1. Quarantined Host Check
            if self.detector.is_blocked(src_ip):
                self._install_drop_flow(datapath, src_ip, rule_name="QUARANTINE")
                self._notify_packet({
                    "type": "packet",
                    "timestamp": time.strftime("%H:%M:%S"),
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_host": src_host,
                    "dst_host": "h1",
                    "flags": tcp_flags,
                    "decision": "BLOCKED_BY_OVS_FLOW",
                    "rule_name": "FIREWALL",
                    "color": "#B87878",
                    "path": [src_host, "s1"]
                })
                return  # Drop packet immediately

            # 2. Stateful Multi-Rule Evaluation
            breach, details = self.detector.record_packet(
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                tcp_flags=tcp_flags,
                src_port=src_port,
                is_syn=is_syn
            )

            if breach:
                rule_fired = details.get("rule_name", "SYN_RATE")
                if hasattr(self, 'logger'):
                    self.logger.warning(
                        f"[SECURITY ALERT] Attacker {src_ip} breached {rule_fired}! "
                        f"{details['reason']}. INSTALLING OPENFLOW DROP RULE..."
                    )

                # a. Install Priority 100 DROP flow
                self._install_drop_flow(datapath, src_ip, rule_name=rule_fired)

                # b. Delete all existing flows for this client
                self._delete_client_flows(datapath, src_ip)

                # c. Dispatch event to Logger and Web Server
                sec_evt = {
                    "type": "security_event",
                    "event_type": "BLOCK",
                    "rule_name": rule_fired,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "action": "DROP",
                    "reason": details["reason"],
                    "rule_id": details["rule_id"],
                    "threshold": details.get("limit", self.cfg["syn_rate_threshold"]),
                    "observed": details.get("observed_value", 0),
                    "observed_value": details.get("observed_value", 0),
                    "limit": details.get("limit", 0),
                    "source": "controller",
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
                }
                self._notify_event(sec_evt)

                # d. Send UI particle animation
                self._notify_packet({
                    "type": "packet",
                    "timestamp": time.strftime("%H:%M:%S"),
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_host": src_host,
                    "dst_host": "h1",
                    "flags": tcp_flags,
                    "decision": "BREACH_DROP_INSTALLED",
                    "rule_name": rule_fired,
                    "color": "#B87878",
                    "path": [src_host, "s1", "c0"]
                })
                return  # Drop packet immediately

            # 3. Legitimate / Monitored TCP Traffic
            self._notify_packet({
                "type": "packet",
                "timestamp": time.strftime("%H:%M:%S"),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_host": src_host,
                "dst_host": "h1",
                "flags": tcp_flags,
                "decision": "FORWARD_ALLOWED",
                "rule_name": "TCP Forward",
                "color": "#6FA88A",
                "path": [src_host, "s1", "h1"]
            })

            # Option A: Install per-connection 5-tuple flows with short idle_timeout
            flood_port = ofproto.OFPP_FLOOD if ofproto else 65531
            if out_port != flood_port and parser:
                # Reverse flow: Server -> Client
                match_rev = parser.OFPMatch(
                    eth_type=ether_types.ETH_TYPE_IP,
                    ip_proto=6,
                    ipv4_src=dst_ip,
                    ipv4_dst=src_ip,
                    tcp_src=dst_port,
                    tcp_dst=src_port
                )
                actions_rev = [parser.OFPActionOutput(in_port)] if parser else []
                self.add_flow(datapath, self.cfg["priority_forward"], match_rev, actions_rev, idle_timeout=10)

                # Forward flow: Client -> Server
                # On initial SYN, we do not install the forward flow so the client's final ACK
                # will also cause a packet-in to resolve HALF_OPEN tracking.
                # Once the handshake completes (or on data / ACK packets), we install the forward flow
                # so data payloads are switched at wire speed in OVS kernel.
                if not is_syn:
                    match_fwd = parser.OFPMatch(
                        eth_type=ether_types.ETH_TYPE_IP,
                        ip_proto=6,
                        ipv4_src=src_ip,
                        ipv4_dst=dst_ip,
                        tcp_src=src_port,
                        tcp_dst=dst_port
                    )
                    actions_fwd = [parser.OFPActionOutput(out_port)] if parser else []
                    self.add_flow(datapath, self.cfg["priority_forward"], match_fwd, actions_fwd, idle_timeout=10)

            # PacketOut current TCP packet (Ryu live mode only)
            if HAVE_RYU and ofproto and parser and hasattr(datapath, 'send_msg'):
                actions = [parser.OFPActionOutput(out_port)]
                data = None
                buf_id = getattr(msg, 'buffer_id', ofproto.OFP_NO_BUFFER)
                if buf_id == ofproto.OFP_NO_BUFFER:
                    data = getattr(msg, 'data', None)
                out = parser.OFPPacketOut(
                    datapath=datapath, buffer_id=buf_id,
                    in_port=in_port, actions=actions, data=data
                )
                datapath.send_msg(out)
            return

        # ==============================================================
        # B. Non-TCP / ARP Traffic Path (L2 Learning Switch)
        # ==============================================================
        if ofproto and parser:
            actions = [parser.OFPActionOutput(out_port)]
            if out_port != ofproto.OFPP_FLOOD:
                # Install L2 forwarding flow matching in_port, eth_dst, eth_src
                match = parser.OFPMatch(in_port=in_port, eth_dst=dst_mac, eth_src=src_mac)
                buf_id = getattr(msg, 'buffer_id', ofproto.OFP_NO_BUFFER)
                if buf_id != ofproto.OFP_NO_BUFFER:
                    self.add_flow(datapath, self.cfg["priority_forward"], match, actions, buf_id)
                    return
                else:
                    self.add_flow(datapath, self.cfg["priority_forward"], match, actions)

            data = None
            buf_id = getattr(msg, 'buffer_id', ofproto.OFP_NO_BUFFER)
            if buf_id == ofproto.OFP_NO_BUFFER:
                data = getattr(msg, 'data', None)

            if hasattr(datapath, 'send_msg'):
                out = parser.OFPPacketOut(
                    datapath=datapath, buffer_id=buf_id,
                    in_port=in_port, actions=actions, data=data
                )
                datapath.send_msg(out)


if HAVE_RYU:
    DynamicFirewallController.packet_in_handler = set_ev_cls(
        ofp_event.EventOFPPacketIn, MAIN_DISPATCHER
    )(DynamicFirewallController.packet_in_handler)


def main():
    print("This file is a Ryu application. To run with Ryu on Linux:")
    print("  ryu-manager --ofp-tcp-listen-port 6653 --wsapi-port 8080 firewall_controller.py")


if __name__ == "__main__":
    main()

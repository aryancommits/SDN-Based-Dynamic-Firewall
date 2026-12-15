#!/usr/bin/env python3
"""
simulator.py
High-Fidelity SDN Network, OpenFlow 1.3 & Multi-Rule Simulator with Packet Loss Telemetry.

Emulates Mininet hosts (h1-h4), Open vSwitch s1, Ryu dynamic firewall controller,
and wire-speed packet processing without requiring Linux, root permissions, or kernel modules.

Features:
- Three Rule Demonstration Modes:
  1. syn_rate / attack: High-frequency TCP SYN flood.
  2. rapid_reconnect / reconnect: Rapid connection cycling to same service (triggers RAPID_RECONNECT without SYN_RATE).
  3. half_open / halfopen: Incomplete handshakes missing ACK (triggers HALF_OPEN).
- Packet Loss Monitor (MONITORING ONLY):
  Computes sent, received, lost, loss %, dropped by firewall, and other loss.
  Emits informational LOSS_WARNING events when loss % exceeds warning threshold.
  NEVER blocks traffic or installs rules.
"""

import time
import threading
import random
import json
import urllib.request
from collections import deque

from detector import SlidingWindowDetector


def is_valid_ip(ip_str):
    """Validates IPv4 dot-decimal format."""
    try:
        parts = str(ip_str).strip().split(".")
        return len(parts) == 4 and all(0 <= int(p) <= 255 for p in parts)
    except Exception:
        return False


class SDNSimulator:
    """
    Simulates:
    - 4 hosts: h1 (10.0.0.1, Echo Server), h2 (10.0.0.2), h3 (10.0.0.3), h4 (10.0.0.4)
    - 1 switch: s1 with OpenFlow 1.3 flow table and hardware packet counters
    - 1 controller: c0 with 3-Rule SlidingWindowDetector
    - Real-time packet event feed for canvas animation, flow timeline, and telemetry
    - Strictly observational Packet Loss Monitor
    """

    def __init__(self, logger_url="http://127.0.0.1:8081/event",
                 syn_threshold=10, syn_window=5.0, block_duration=30.0,
                 reconnect_threshold=15, reconnect_window=10.0,
                 half_open_threshold=5, half_open_window=10.0,
                 loss_warning_percent=5.0):
        self.logger_url = logger_url
        self.detector = SlidingWindowDetector(
            threshold=syn_threshold,
            window_seconds=syn_window,
            block_duration=block_duration,
            reconnect_threshold=reconnect_threshold,
            reconnect_window=reconnect_window,
            half_open_threshold=half_open_threshold,
            half_open_window=half_open_window
        )

        self.hosts = {
            "h1": {"ip": "10.0.0.1", "name": "h1 (Echo Server)", "role": "server", "port": 1},
            "h2": {"ip": "10.0.0.2", "name": "h2 (Client)", "role": "client", "port": 2},
            "h3": {"ip": "10.0.0.3", "name": "h3 (Client / Attacker)", "role": "client", "port": 3},
            "h4": {"ip": "10.0.0.4", "name": "h4 (Client)", "role": "client", "port": 4}
        }

        # OpenFlow 1.3 Flow Table
        self.flow_table = [
            {
                "id": 0,
                "priority": 0,
                "match": "* (Table-Miss)",
                "action": "OUTPUT:CONTROLLER",
                "packet_count": 0,
                "byte_count": 0,
                "installed_at": "INIT",
                "type": "table_miss"
            }
        ]
        self.flow_counter = 1

        # Packet Loss Monitor Telemetry (Cumulative + Sliding Window)
        self.loss_warning_percent = float(loss_warning_percent)
        self.packet_loss_data = {
            "h2": {"sent": 24, "received": 24, "dropped_by_firewall": 0, "other_loss": 0},
            "h3": {"sent": 0,  "received": 0,  "dropped_by_firewall": 0, "other_loss": 0},
            "h4": {"sent": 18, "received": 18, "dropped_by_firewall": 0, "other_loss": 0}
        }

        # Event callbacks: function(event_dict)
        self.subscribers = []
        self.lock = threading.RLock()

        # Traffic flags
        self.normal_traffic_enabled = True
        self.attack_in_progress = False
        self.is_running = True

        # Threads
        self.traffic_thread = threading.Thread(target=self._normal_traffic_loop, daemon=True)
        self.recovery_thread = threading.Thread(target=self._recovery_loop, daemon=True)
        self.loss_monitor_thread = threading.Thread(target=self._loss_monitor_loop, daemon=True)

        self.traffic_thread.start()
        self.recovery_thread.start()
        self.loss_monitor_thread.start()

    def subscribe(self, callback):
        with self.lock:
            self.subscribers.append(callback)

    def unsubscribe(self, callback):
        with self.lock:
            if callback in self.subscribers:
                self.subscribers.remove(callback)

    def emit(self, event):
        with self.lock:
            for cb in self.subscribers:
                try:
                    cb(event)
                except Exception:
                    pass

    def _recovery_loop(self):
        """Continuously checks for unblock expirations and removes switch DROP rules."""
        while self.is_running:
            time.sleep(1.0)
            unblocked = self.detector.check_expirations()
            for record in unblocked:
                src_ip = record["src_ip"]
                self._remove_drop_flow(src_ip)
                rule_name = record.get("rule_name", "SYN_RATE")
                duration = record.get("duration", self.detector.block_duration)
                unblock_event = {
                    "type": "security_event",
                    "event_type": "AUTO_UNBLOCK",
                    "rule_name": rule_name,
                    "src_ip": src_ip,
                    "dst_ip": "10.0.0.1",
                    "dst_port": 9999,
                    "action": "UNBLOCK",
                    "reason": f"Automatic recovery timer expired ({duration:.0f}s). Rule {rule_name} DROP flow removed.",
                    "rule_id": record["rule_id"],
                    "threshold": 0,
                    "observed": 0,
                    "observed_value": 0,
                    "limit": 0,
                    "remaining_seconds": 0.0,
                    "source": "controller",
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
                }
                self.emit(unblock_event)
                self._dispatch_to_logger(unblock_event)

    def _loss_monitor_loop(self):
        """
        Periodically computes and broadcasts packet loss telemetry every 2.0s.
        Observational only; never modifies flow rules.
        """
        while self.is_running:
            time.sleep(2.0)
            stats = self.get_loss_stats()
            self.emit({"type": "loss_stats", "data": stats})

            # Check if non-firewall network loss exceeds warning threshold
            for client_id, c_data in stats["clients"].items():
                if c_data["sent"] > 0 and c_data["other_loss"] > 0:
                    loss_ratio = (c_data["lost"] / c_data["sent"]) * 100
                    if loss_ratio >= self.loss_warning_percent:
                        warning_evt = {
                            "type": "security_event",
                            "event_type": "LOSS_WARNING",
                            "rule_name": "MONITOR",
                            "src_ip": self.hosts[client_id]["ip"],
                            "dst_ip": "10.0.0.1",
                            "dst_port": 9999,
                            "action": "WARN",
                            "reason": f"Elevated packet loss: {loss_ratio:.1f}% on {client_id} (Warning limit: {self.loss_warning_percent}%)",
                            "threshold": int(self.loss_warning_percent),
                            "observed": int(loss_ratio),
                            "observed_value": int(loss_ratio),
                            "limit": int(self.loss_warning_percent),
                            "rule_id": "loss_monitor",
                            "source": "monitor",
                            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
                        }
                        self._dispatch_to_logger(warning_evt)

    def _dispatch_to_logger(self, evt):
        """Sends security event to logger service."""
        try:
            req = urllib.request.Request(
                self.logger_url,
                data=json.dumps(evt).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=0.8) as _:
                pass
        except Exception:
            pass

    def _normal_traffic_loop(self):
        """Background generator for normal periodic client traffic (1 conn / 2s)."""
        while self.is_running:
            time.sleep(2.0)
            if self.normal_traffic_enabled and not self.attack_in_progress:
                client_id = random.choice(["h2", "h4"])
                client_ip = self.hosts[client_id]["ip"]
                self.simulate_packet(
                    src_ip=client_ip,
                    dst_ip="10.0.0.1",
                    src_host=client_id,
                    dst_host="h1",
                    flags="SYN",
                    is_attack=False
                )

    def trigger_demo(self, mode="syn_rate", host_id="h3", count=None, rate=None):
        """
        Triggers an attack scenario for one of the three criteria or normal traffic:
        - 'syn_rate' / 'attack': Rapid SYN flood (default: 18 pkts @ 20/s)
        - 'rapid_reconnect' / 'reconnect': Completed connection cycling (default: 17 pkts @ 1.7/s)
        - 'half_open' / 'halfopen': Incomplete handshakes without ACK (default: 7 pkts @ 1.5/s)
        - 'normal': Safe single connection (1 conn / 2s)
        """
        if host_id not in self.hosts:
            host_id = "h3"
        host_ip = self.hosts[host_id]["ip"]

        mode_clean = mode.lower().replace("-", "_")

        if mode_clean in ["syn_rate", "attack"]:
            p_count = int(count) if count else 18
            p_rate = float(rate) if rate else 20.0
            p_flags = "SYN"
        elif mode_clean in ["rapid_reconnect", "reconnect"]:
            p_count = int(count) if count else 17
            p_rate = float(rate) if rate else 1.7
            p_flags = "ESTABLISHED"
        elif mode_clean in ["half_open", "halfopen"]:
            p_count = int(count) if count else 7
            p_rate = float(rate) if rate else 1.5
            p_flags = "HALF_OPEN_SYN"
        else:
            # Normal traffic test
            p_count = 1
            p_rate = 0.5
            p_flags = "SYN"

        def _worker():
            self.attack_in_progress = True
            delay = 1.0 / p_rate
            for i in range(p_count):
                if not self.is_running:
                    break
                self.simulate_packet(
                    src_ip=host_ip,
                    dst_ip="10.0.0.1",
                    src_host=host_id,
                    dst_host="h1",
                    flags=p_flags,
                    is_attack=(mode_clean != "normal")
                )
                time.sleep(delay)
            self.attack_in_progress = False

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        return {
            "status": "started",
            "mode": mode_clean,
            "host": host_id,
            "count": p_count,
            "rate": p_rate
        }

    def trigger_attack(self, host_id="h3", count=15, rate=20):
        """Legacy helper for backward compatibility."""
        return self.trigger_demo(mode="syn_rate", host_id=host_id, count=count, rate=rate)

    def simulate_packet(self, src_ip, dst_ip="10.0.0.1", src_host="h2", dst_host="h1", flags="SYN", is_attack=False):
        """
        Executes OpenFlow 1.3 pipeline simulation with multi-rule detection:
        1. Check Switch Flow Table for match (priority 100 DROP vs priority 10 FORWARD vs Table-Miss)
        2. If DROP: switch drops at wire speed, logs packet to drop counters, updates firewall loss stats.
        3. If Miss: send to Controller -> Modular Sliding-Window Detector -> Flow-Mod
        """
        t_now = time.strftime("%H:%M:%S")
        timestamp_sec = time.time()

        # Update sent packets counter in loss monitor
        with self.lock:
            if src_host in self.packet_loss_data:
                self.packet_loss_data[src_host]["sent"] += 1

        # Step 1: Check if switch has an active DROP flow rule for this IP
        drop_rule = None
        forward_rule = None
        table_miss_rule = self.flow_table[0]

        with self.lock:
            for rule in self.flow_table:
                if rule["priority"] == 100 and rule["match"].get("ipv4_src") == src_ip:
                    drop_rule = rule
                    break
                elif rule["priority"] == 10 and rule["match"].get("ipv4_src") == src_ip:
                    forward_rule = rule

        if drop_rule:
            # Wire-speed DROP on switch (never reaches server)
            with self.lock:
                drop_rule["packet_count"] += 1
                drop_rule["byte_count"] += 64
                if src_host in self.packet_loss_data:
                    self.packet_loss_data[src_host]["dropped_by_firewall"] += 1

            pkt_event = {
                "type": "packet",
                "timestamp": t_now,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_host": src_host,
                "dst_host": dst_host,
                "flags": flags,
                "decision": "BLOCKED_BY_OVS_FLOW",
                "rule_name": drop_rule.get("rule_name", "SYN_RATE"),
                "color": "#B87878",  # Muted dusty red
                "rule_id": drop_rule["id"],
                "path": [src_host, "s1"]
            }
            self.emit(pkt_event)
            return pkt_event

        # Step 2: Packet-In to controller
        with self.lock:
            table_miss_rule["packet_count"] += 1

        breach, info = self.detector.record_packet(
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=9999,
            tcp_flags=flags,
            timestamp=timestamp_sec
        )

        if breach:
            rule_fired = info.get("rule_name", "SYN_RATE")
            # Install dynamic DROP flow in s1
            flow_entry = self._install_drop_flow(src_ip, info["reason"], rule_name=rule_fired)

            # Update loss stats: this packet was dropped by firewall
            with self.lock:
                if src_host in self.packet_loss_data:
                    self.packet_loss_data[src_host]["dropped_by_firewall"] += 1

            # Send Security Event to Logger
            sec_event = {
                "type": "security_event",
                "event_type": "BLOCK",
                "rule_name": rule_fired,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "dst_port": 9999,
                "action": "DROP",
                "reason": info["reason"],
                "threshold": info.get("limit", 10),
                "observed": info.get("observed_value", 0),
                "observed_value": info.get("observed_value", 0),
                "limit": info.get("limit", 10),
                "rule_id": info["rule_id"],
                "source": "simulator",
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
            }
            self.emit(sec_event)
            self._dispatch_to_logger(sec_event)

            pkt_event = {
                "type": "packet",
                "timestamp": t_now,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_host": src_host,
                "dst_host": dst_host,
                "flags": flags,
                "decision": "BREACH_DROP_INSTALLED",
                "rule_name": rule_fired,
                "color": "#B87878",
                "rule_id": flow_entry["id"],
                "path": [src_host, "s1", "c0"]
            }
            self.emit(pkt_event)
            return pkt_event

        elif self.detector.is_blocked(src_ip):
            with self.lock:
                if src_host in self.packet_loss_data:
                    self.packet_loss_data[src_host]["dropped_by_firewall"] += 1

            pkt_event = {
                "type": "packet",
                "timestamp": t_now,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_host": src_host,
                "dst_host": dst_host,
                "flags": flags,
                "decision": "BLOCKED_STATE",
                "rule_name": "FIREWALL",
                "color": "#B87878",
                "path": [src_host, "s1"]
            }
            self.emit(pkt_event)
            return pkt_event

        else:
            # Normal allowed traffic
            if not forward_rule:
                forward_rule = self._install_forward_flow(src_ip, dst_ip)

            with self.lock:
                forward_rule["packet_count"] += 1
                forward_rule["byte_count"] += 64
                if src_host in self.packet_loss_data:
                    self.packet_loss_data[src_host]["received"] += 1

            pkt_event = {
                "type": "packet",
                "timestamp": t_now,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_host": src_host,
                "dst_host": dst_host,
                "flags": flags,
                "decision": "FORWARD_ALLOWED",
                "rule_name": "NORMAL_L2",
                "color": "#6FA88A",  # Muted sage green
                "path": [src_host, "s1", dst_host]
            }
            self.emit(pkt_event)
            return pkt_event

    def _install_drop_flow(self, src_ip, reason, rule_name="SYN_RATE"):
        with self.lock:
            rule_id = f"flow_drop_{self.flow_counter}"
            self.flow_counter += 1
            rule = {
                "id": rule_id,
                "priority": 100,
                "match": {"eth_type": "0x0800", "ip_proto": 6, "ipv4_src": src_ip},
                "action": "DROP",
                "rule_name": rule_name,
                "packet_count": 1,
                "byte_count": 64,
                "installed_at": time.strftime("%H:%M:%S"),
                "reason": reason,
                "type": "dynamic_drop",
                "is_new": True
            }
            self.flow_table.insert(0, rule)
            self.emit({"type": "flow_table_updated", "flows": self.flow_table})
            return rule

    def _install_forward_flow(self, src_ip, dst_ip):
        with self.lock:
            rule_id = f"flow_fwd_{self.flow_counter}"
            self.flow_counter += 1
            rule = {
                "id": rule_id,
                "priority": 10,
                "match": {"eth_type": "0x0800", "ipv4_src": src_ip, "ipv4_dst": dst_ip},
                "action": "OUTPUT:PORT_1 (h1)",
                "packet_count": 0,
                "byte_count": 0,
                "installed_at": time.strftime("%H:%M:%S"),
                "type": "forwarding"
            }
            self.flow_table.append(rule)
            self.emit({"type": "flow_table_updated", "flows": self.flow_table})
            return rule

    def _remove_drop_flow(self, src_ip):
        with self.lock:
            self.flow_table = [
                r for r in self.flow_table 
                if not (r.get("priority") == 100 and r.get("match", {}).get("ipv4_src") == src_ip)
            ]
            self.emit({"type": "flow_table_updated", "flows": self.flow_table})

    def manual_block(self, host_or_ip="h3"):
        """Manually installs a dynamic Priority 100 DROP flow for any client host."""
        ip = self.hosts[host_or_ip]["ip"] if host_or_ip in self.hosts else host_or_ip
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
        self._install_drop_flow(ip, record["reason"], rule_name="MANUAL")
        evt = {
            "type": "security_event",
            "event_type": "BLOCK",
            "rule_name": "MANUAL",
            "src_ip": ip,
            "dst_ip": "10.0.0.1",
            "dst_port": 9999,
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
        self.emit(evt)
        self._dispatch_to_logger(evt)
        return {
            "status": "blocked",
            "ok": True,
            "already": False,
            "record": record
        }

    def manual_unblock(self, host_or_ip="h3"):
        """
        Manually removes quarantine for a host:
        1. Resolves host_id (e.g. 'h3') or ip ('10.0.0.3').
        2. Validates IP address format.
        3. Returns idempotent ok if already unblocked.
        4. Cancels automatic recovery timer and removes from detector.blocked_hosts.
        5. Clears detector history across all rules so it is not immediately re-blocked.
        6. Removes DROP flow from switch s1 datapath.
        7. Emits and logs a MANUAL_UNBLOCK event.
        """
        ip = self.hosts[host_or_ip]["ip"] if host_or_ip in self.hosts else host_or_ip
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
        rem_sec = record.get("remaining_seconds", 0.0)

        evt = {
            "type": "security_event",
            "event_type": "MANUAL_UNBLOCK",
            "rule_name": rule_name,
            "src_ip": ip,
            "dst_ip": "10.0.0.1",
            "dst_port": 9999,
            "action": "UNBLOCK",
            "reason": f"Manual unblock via dashboard. Rule {rule_name} DROP flow removed ({rem_sec:.1f}s remaining).",
            "remaining_seconds": rem_sec,
            "source": "dashboard",
            "rule_id": record["rule_id"],
            "threshold": 0,
            "observed": 0,
            "observed_value": 0,
            "limit": 0,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "metadata": {
                "source": "dashboard",
                "remaining_seconds": rem_sec,
                "rule_name": rule_name
            }
        }
        self.emit(evt)
        self._dispatch_to_logger(evt)
        return {
            "status": "unblocked",
            "ok": True,
            "already": False,
            "src_ip": ip,
            "rule_name": rule_name,
            "remaining_seconds": rem_sec,
            "event": evt
        }

    def manual_unblock_all(self):
        """Unblocks all currently quarantined hosts."""
        with self.lock:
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

        unblocked_results = []
        for ip in blocked_ips:
            res = self.manual_unblock(ip)
            if res.get("status") in ["unblocked", "ok"]:
                unblocked_results.append(res)

        return {
            "status": "ok",
            "ok": True,
            "already": False,
            "unblocked_count": len(unblocked_results),
            "hosts": unblocked_results
        }

    def get_loss_stats(self):
        """
        Computes structured packet loss metrics per client.
        Categorizes intentional firewall drops vs other network losses.
        """
        with self.lock:
            clients_stats = {}
            for host_id, hinfo in self.hosts.items():
                if hinfo["role"] != "client":
                    continue
                raw = self.packet_loss_data.get(host_id, {"sent": 0, "received": 0, "dropped_by_firewall": 0, "other_loss": 0})
                sent = raw["sent"]
                recv = raw["received"]
                fw_drop = raw["dropped_by_firewall"]
                other = raw["other_loss"]
                lost = max(0, sent - recv)
                loss_pct = round((lost / sent) * 100, 1) if sent > 0 else None

                clients_stats[host_id] = {
                    "ip": hinfo["ip"],
                    "name": hinfo["name"],
                    "sent": sent,
                    "received": recv,
                    "lost": lost,
                    "loss_percent": loss_pct,
                    "dropped_by_firewall": fw_drop,
                    "other_loss": other,
                    "has_data": (sent > 0),
                    "status": "NORMAL" if (loss_pct is None or loss_pct < self.loss_warning_percent) else "WARNING"
                }

            return {
                "warning_percent": self.loss_warning_percent,
                "clients": clients_stats,
                "monitoring_only": True,
                "timestamp": time.strftime("%H:%M:%S")
            }

    def get_snapshot(self):
        """Returns full system snapshot for initial UI handshake."""
        rates = self.detector.get_all_rates()
        for hid, hinfo in self.hosts.items():
            if hinfo["role"] == "client":
                rates.setdefault(hinfo["ip"], 0)

        det_status = self.detector.get_status()
        rule_metrics = {}
        for hid, hinfo in self.hosts.items():
            if hinfo["role"] == "client":
                rule_metrics[hid] = self.detector.get_rule_metrics_for_host(hinfo["ip"])

        return {
            "hosts": self.hosts,
            "flows": self.flow_table,
            "rates": rates,
            "rolling_counts": self.detector.get_rolling_counts(),
            "threshold": self.detector.threshold,
            "window": self.detector.window_seconds,
            "block_duration": self.detector.block_duration,
            "blocked_hosts": det_status["blocked_hosts"],
            "rules_config": det_status["rules_config"],
            "rule_metrics": rule_metrics,
            "loss_stats": self.get_loss_stats(),
            "normal_traffic_enabled": self.normal_traffic_enabled,
            "mode": "simulation"
        }

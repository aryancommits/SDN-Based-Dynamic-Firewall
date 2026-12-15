#!/usr/bin/env python3
"""
detector.py
Modular Rule-Based Detection Engine for SDN Dynamic Firewall.

Implements three stateful sliding-window security criteria:
1. SYN_RATE: Rapid bursts of TCP SYN attempts exceeding threshold within sliding window.
2. RAPID_RECONNECT: Repeated connections to the same target IP:port within sliding window,
   even when connections complete legitimately (detects scanner / connection cycling abuse).
3. HALF_OPEN: Uncompleted TCP handshakes (SYN observed without corresponding completing ACK)
   within sliding window (detects stealth SYN / half-open backlog exhaustion).

A source IP is quarantined with a dynamic OpenFlow DROP flow rule when ANY rule fires.
Provides runtime slider configuration, thread safety, and telemetry for live UI gauges.
"""

import time
from collections import deque
import threading


class BaseRule:
    """Base class for firewall detection criteria."""

    def __init__(self, name, description):
        self.name = name
        self.description = description
        self.enabled = True

    def record_packet(self, src_ip, dst_ip, dst_port, tcp_flags="SYN", src_port=None, timestamp=None):
        raise NotImplementedError

    def update_config(self, **kwargs):
        raise NotImplementedError

    def get_metrics(self, src_ip, current_time=None):
        raise NotImplementedError

    def reset(self, src_ip=None):
        raise NotImplementedError

    def get_config(self):
        raise NotImplementedError


class SynRateRule(BaseRule):
    """
    Rule 1: SYN_RATE
    Detects abnormal bursts of TCP SYN packets within a rolling time window.
    Default: > 10 SYNs within 5.0 seconds.
    """

    def __init__(self, threshold=10, window_seconds=5.0):
        super().__init__("SYN_RATE", "High-frequency TCP SYN flood bursts")
        self.threshold = int(threshold)
        self.window_seconds = float(window_seconds)
        # src_ip -> deque of timestamps
        self.history = {}

    def update_config(self, threshold=None, window_seconds=None):
        if threshold is not None:
            val = int(threshold)
            if not (1 <= val <= 50):
                raise ValueError("SYN_RATE threshold must be between 1 and 50")
            self.threshold = val
        if window_seconds is not None:
            val = float(window_seconds)
            if not (1.0 <= val <= 30.0):
                raise ValueError("SYN_RATE window must be between 1.0 and 30.0 seconds")
            self.window_seconds = val

    def get_config(self):
        return {
            "name": self.name,
            "description": self.description,
            "threshold": self.threshold,
            "window_seconds": self.window_seconds,
            "min_threshold": 1,
            "max_threshold": 50,
            "min_window": 1.0,
            "max_window": 30.0,
            "enabled": self.enabled
        }

    def record_packet(self, src_ip, dst_ip="10.0.0.1", dst_port=9999, tcp_flags="SYN", src_port=None, timestamp=None):
        now = time.time() if timestamp is None else float(timestamp)
        # Check if packet has SYN flag
        is_syn = (tcp_flags == "SYN") or ("SYN" in str(tcp_flags) and "ACK" not in str(tcp_flags))
        if not is_syn:
            return False, 0, self.threshold, None

        if src_ip not in self.history:
            self.history[src_ip] = deque()

        window = self.history[src_ip]
        window.append(now)

        # Purge timestamps outside sliding window
        cutoff = now - self.window_seconds
        while window and window[0] < cutoff:
            window.popleft()

        current_count = len(window)
        if current_count > self.threshold:
            reason = (f"SYN_RATE breach: {current_count} SYNs in "
                      f"{self.window_seconds:.1f}s window (limit: {self.threshold})")
            return True, current_count, self.threshold, reason

        return False, current_count, self.threshold, None

    def get_metrics(self, src_ip, current_time=None):
        now = time.time() if current_time is None else float(current_time)
        cutoff = now - self.window_seconds
        count = 0
        if src_ip in self.history:
            window = self.history[src_ip]
            while window and window[0] < cutoff:
                window.popleft()
            count = len(window)

        ratio = round((count / self.threshold) * 100, 1) if self.threshold > 0 else 0
        status = "OK"
        if count > self.threshold:
            status = "BREACH"
        elif ratio >= 70.0:
            status = "WARNING"

        return {
            "rule_name": self.name,
            "observed_value": count,
            "limit": self.threshold,
            "window_seconds": self.window_seconds,
            "ratio": ratio,
            "status": status
        }

    def reset(self, src_ip=None):
        if src_ip:
            if src_ip in self.history:
                self.history[src_ip].clear()
        else:
            self.history.clear()


class RapidReconnectRule(BaseRule):
    """
    Rule 2: RAPID_RECONNECT
    Detects excessive completed or cycling reconnections to the same target IP:port
    within a rolling time window, even when each handshake completes.
    Default: > 15 connections to the same target within 10.0 seconds.

    Fires independently of SYN_RATE:
    A client establishing 1.6 conns/sec completes 16 connections in 10s (exceeding 15),
    while in any 5s slice it only has 8 SYNs (under SYN_RATE limit 10).
    """

    def __init__(self, threshold=15, window_seconds=10.0):
        super().__init__("RAPID_RECONNECT", "Repeated reconnections to same target service")
        self.threshold = int(threshold)
        self.window_seconds = float(window_seconds)
        # (src_ip, dst_ip, dst_port) -> deque of timestamps
        self.connection_history = {}

    def update_config(self, threshold=None, window_seconds=None):
        if threshold is not None:
            val = int(threshold)
            if not (1 <= val <= 100):
                raise ValueError("RAPID_RECONNECT threshold must be between 1 and 100")
            self.threshold = val
        if window_seconds is not None:
            val = float(window_seconds)
            if not (1.0 <= val <= 60.0):
                raise ValueError("RAPID_RECONNECT window must be between 1.0 and 60.0 seconds")
            self.window_seconds = val

    def get_config(self):
        return {
            "name": self.name,
            "description": self.description,
            "threshold": self.threshold,
            "window_seconds": self.window_seconds,
            "min_threshold": 1,
            "max_threshold": 100,
            "min_window": 1.0,
            "max_window": 60.0,
            "enabled": self.enabled
        }

    def record_packet(self, src_ip, dst_ip="10.0.0.1", dst_port=9999, tcp_flags="SYN", src_port=None, timestamp=None):
        now = time.time() if timestamp is None else float(timestamp)
        # Count connection attempts or completions directed to target service
        # Both SYN and ESTABLISHED transitions to dst_ip:dst_port count as a connection event
        is_conn_event = ("SYN" in str(tcp_flags)) or ("ESTABLISHED" in str(tcp_flags)) or ("RECONNECT" in str(tcp_flags))
        if not is_conn_event:
            return False, 0, self.threshold, None

        key = (src_ip, dst_ip, int(dst_port))
        if key not in self.connection_history:
            self.connection_history[key] = deque()

        window = self.connection_history[key]
        window.append(now)

        cutoff = now - self.window_seconds
        while window and window[0] < cutoff:
            window.popleft()

        current_count = len(window)
        if current_count > self.threshold:
            reason = (f"RAPID_RECONNECT breach: {current_count} reconnections to "
                      f"{dst_ip}:{dst_port} in {self.window_seconds:.1f}s window (limit: {self.threshold})")
            return True, current_count, self.threshold, reason

        return False, current_count, self.threshold, None

    def get_metrics(self, src_ip, current_time=None):
        now = time.time() if current_time is None else float(current_time)
        cutoff = now - self.window_seconds
        max_count = 0
        for (s_ip, d_ip, d_port), window in list(self.connection_history.items()):
            if s_ip == src_ip:
                while window and window[0] < cutoff:
                    window.popleft()
                if len(window) > max_count:
                    max_count = len(window)

        ratio = round((max_count / self.threshold) * 100, 1) if self.threshold > 0 else 0
        status = "OK"
        if max_count > self.threshold:
            status = "BREACH"
        elif ratio >= 70.0:
            status = "WARNING"

        return {
            "rule_name": self.name,
            "observed_value": max_count,
            "limit": self.threshold,
            "window_seconds": self.window_seconds,
            "ratio": ratio,
            "status": status
        }

    def reset(self, src_ip=None):
        if src_ip:
            keys_to_del = [k for k in self.connection_history if k[0] == src_ip]
            for k in keys_to_del:
                self.connection_history[k].clear()
        else:
            self.connection_history.clear()


class HalfOpenRule(BaseRule):
    """
    Rule 3: HALF_OPEN
    Detects hanging or incomplete TCP handshakes: SYN packets initiated where no
    completing ACK is received before the handshake window expires.
    Default: > 5 uncompleted handshakes within 10.0 seconds.

    Architecture & SDN Limits:
    - In an SDN environment, TCP control packets (SYN, SYN-ACK, ACK, RST) must be directed
      to the controller via table-miss or specific flow match rules, while bulk data traffic
      is switched at line rate in Open vSwitch kernel.
    - Limits: If forwarding rules bypass the controller completely for all packets, the controller
      cannot observe the final ACK without explicit OFP control packet matching.
      Asymmetric routing (where ACKs return via an unmonitored path) can also generate false positives.
    """

    def __init__(self, threshold=5, window_seconds=10.0):
        super().__init__("HALF_OPEN", "Incomplete TCP handshakes without completing ACK")
        self.threshold = int(threshold)
        self.window_seconds = float(window_seconds)
        # (src_ip, src_port, dst_ip, dst_port) -> initiated_timestamp
        self.pending_handshakes = {}
        # Counter of generated incomplete attempts per src_ip
        self.half_open_records = {}

    def update_config(self, threshold=None, window_seconds=None):
        if threshold is not None:
            val = int(threshold)
            if not (1 <= val <= 30):
                raise ValueError("HALF_OPEN threshold must be between 1 and 30")
            self.threshold = val
        if window_seconds is not None:
            val = float(window_seconds)
            if not (1.0 <= val <= 60.0):
                raise ValueError("HALF_OPEN window must be between 1.0 and 60.0 seconds")
            self.window_seconds = val

    def get_config(self):
        return {
            "name": self.name,
            "description": self.description,
            "threshold": self.threshold,
            "window_seconds": self.window_seconds,
            "min_threshold": 1,
            "max_threshold": 30,
            "min_window": 1.0,
            "max_window": 60.0,
            "enabled": self.enabled
        }

    def record_packet(self, src_ip, dst_ip="10.0.0.1", dst_port=9999, tcp_flags="SYN", src_port=None, timestamp=None):
        now = time.time() if timestamp is None else float(timestamp)
        flags = str(tcp_flags).upper()

        # Generate unique connection flow tuple
        flow_key = (src_ip, src_port or 0, dst_ip, int(dst_port))

        # 1. Purge expired pending handshakes older than window_seconds
        cutoff = now - self.window_seconds
        expired_keys = [k for k, t in self.pending_handshakes.items() if t < cutoff]
        for k in expired_keys:
            del self.pending_handshakes[k]

        # 2. Process TCP Flag
        if "HALF_OPEN_SYN" in flags or (flags == "SYN"):
            # Mark a new pending handshake
            # For half-open attack testing, each halfopen packet represents an uncompleted handshake
            if "HALF_OPEN_SYN" in flags:
                # Direct half-open marker
                if src_ip not in self.half_open_records:
                    self.half_open_records[src_ip] = deque()
                self.half_open_records[src_ip].append(now)
            else:
                self.pending_handshakes[flow_key] = now

        elif "ACK" in flags or "RST" in flags or "FIN" in flags:
            # Completing handshake or teardown: resolve pending
            if flow_key in self.pending_handshakes:
                del self.pending_handshakes[flow_key]

        # 3. Calculate current half-open count for src_ip
        # Clean deque records
        if src_ip in self.half_open_records:
            dq = self.half_open_records[src_ip]
            while dq and dq[0] < cutoff:
                dq.popleft()
            active_from_dq = len(dq)
        else:
            active_from_dq = 0

        active_from_pending = sum(1 for (s, _, _, _), t in self.pending_handshakes.items() if s == src_ip and t >= cutoff)
        total_half_open = max(active_from_dq, active_from_pending)

        if total_half_open > self.threshold:
            reason = (f"HALF_OPEN breach: {total_half_open} incomplete handshakes "
                      f"in {self.window_seconds:.1f}s window (limit: {self.threshold})")
            return True, total_half_open, self.threshold, reason

        return False, total_half_open, self.threshold, None

    def get_metrics(self, src_ip, current_time=None):
        now = time.time() if current_time is None else float(current_time)
        cutoff = now - self.window_seconds

        active_from_dq = 0
        if src_ip in self.half_open_records:
            dq = self.half_open_records[src_ip]
            while dq and dq[0] < cutoff:
                dq.popleft()
            active_from_dq = len(dq)

        active_from_pending = sum(1 for (s, _, _, _), t in self.pending_handshakes.items() if s == src_ip and t >= cutoff)
        total_half_open = max(active_from_dq, active_from_pending)

        ratio = round((total_half_open / self.threshold) * 100, 1) if self.threshold > 0 else 0
        status = "OK"
        if total_half_open > self.threshold:
            status = "BREACH"
        elif ratio >= 70.0:
            status = "WARNING"

        return {
            "rule_name": self.name,
            "observed_value": total_half_open,
            "limit": self.threshold,
            "window_seconds": self.window_seconds,
            "ratio": ratio,
            "status": status
        }

    def reset(self, src_ip=None):
        if src_ip:
            keys_to_del = [k for k in self.pending_handshakes if k[0] == src_ip]
            for k in keys_to_del:
                del self.pending_handshakes[k]
            if src_ip in self.half_open_records:
                self.half_open_records[src_ip].clear()
        else:
            self.pending_handshakes.clear()
            self.half_open_records.clear()


class SlidingWindowDetector:
    """
    Coordinator engine managing all detection rules and the IP quarantine lifecycle.
    Triggers a block when ANY active rule evaluates to breached.
    """

    def __init__(self, threshold=10, window_seconds=5.0, block_duration=30.0,
                 reconnect_threshold=15, reconnect_window=10.0,
                 half_open_threshold=5, half_open_window=10.0):
        self.lock = threading.RLock()
        self.block_duration = float(block_duration)

        # Rules
        self.rules = {
            "SYN_RATE": SynRateRule(threshold=threshold, window_seconds=window_seconds),
            "RAPID_RECONNECT": RapidReconnectRule(threshold=reconnect_threshold, window_seconds=reconnect_window),
            "HALF_OPEN": HalfOpenRule(threshold=half_open_threshold, window_seconds=half_open_window)
        }

        # Legacy convenience properties for backward compatibility
        self.threshold = int(threshold)
        self.window_seconds = float(window_seconds)

        # src_ip -> { 'blocked_at', 'expires_at', 'duration', 'rule_id', 'rule_name', 'reason', 'observed_value', 'limit' }
        self.blocked_hosts = {}
        # src_ip -> total packets observed
        self.packet_counts = {}

    def update_rule_config(self, rule_name, **kwargs):
        """Validates and updates configuration for a specific rule or shared setting."""
        with self.lock:
            rule_key = rule_name.upper()
            if rule_key == "SHARED":
                if "block_duration" in kwargs and kwargs["block_duration"] is not None:
                    dur = float(kwargs["block_duration"])
                    if not (5.0 <= dur <= 120.0):
                        raise ValueError("block_duration must be between 5.0 and 120.0 seconds")
                    self.block_duration = dur
                return

            if rule_key not in self.rules:
                raise ValueError(f"Unknown rule '{rule_name}'. Available: {list(self.rules.keys())}")

            self.rules[rule_key].update_config(**kwargs)

            # Sync legacy properties if SYN_RATE was updated
            if rule_key == "SYN_RATE":
                self.threshold = self.rules["SYN_RATE"].threshold
                self.window_seconds = self.rules["SYN_RATE"].window_seconds

    def update_config(self, threshold=None, window_seconds=None, block_duration=None):
        """Legacy helper for backward compatibility."""
        with self.lock:
            if threshold is not None or window_seconds is not None:
                self.rules["SYN_RATE"].update_config(threshold=threshold, window_seconds=window_seconds)
                self.threshold = self.rules["SYN_RATE"].threshold
                self.window_seconds = self.rules["SYN_RATE"].window_seconds
            if block_duration is not None:
                dur = float(block_duration)
                if not (5.0 <= dur <= 120.0):
                    raise ValueError("block_duration must be between 5.0 and 120.0 seconds")
                self.block_duration = dur

    def record_packet(self, src_ip, dst_ip="10.0.0.1", dst_port=9999, tcp_flags="SYN",
                      src_port=None, is_syn=True, timestamp=None):
        """
        Processes an arriving packet against all three detection rules.
        Returns:
            breach_detected (bool): True if ANY rule triggered a block
            event_info (dict): Detailed breach record or allow state
        """
        now = time.time() if timestamp is None else float(timestamp)

        # Normalize flags
        if is_syn and tcp_flags == "SYN":
            effective_flags = "SYN"
        else:
            effective_flags = str(tcp_flags)

        with self.lock:
            # 1. Check if host is already quarantined
            if src_ip in self.blocked_hosts:
                info = self.blocked_hosts[src_ip]
                if now < info["expires_at"]:
                    remaining = round(info["expires_at"] - now, 1)
                    return False, {
                        "status": "ALREADY_BLOCKED",
                        "src_ip": src_ip,
                        "remaining_seconds": remaining,
                        "rule_id": info["rule_id"],
                        "rule_name": info.get("rule_name", "SYN_RATE")
                    }
                else:
                    self.unblock(src_ip)

            # 2. Update packet counters
            self.packet_counts[src_ip] = self.packet_counts.get(src_ip, 0) + 1

            # 3. Check each active rule in sequence
            for rule_name, rule in self.rules.items():
                if not rule.enabled:
                    continue

                breach, observed, limit, reason = rule.record_packet(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    tcp_flags=effective_flags,
                    src_port=src_port,
                    timestamp=now
                )

                if breach:
                    rule_id = f"flow_drop_{src_ip.replace('.', '_')}_{rule_name.lower()}_{int(now)}"
                    expires_at = now + self.block_duration

                    block_record = {
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "blocked_at": now,
                        "expires_at": expires_at,
                        "duration": self.block_duration,
                        "rule_id": rule_id,
                        "rule_name": rule_name,
                        "observed_value": observed,
                        "limit": limit,
                        "threshold": limit,  # Backward compatibility
                        "reason": reason,
                        "count": observed
                    }
                    self.blocked_hosts[src_ip] = block_record

                    # Note: We do NOT wipe rule history on quarantine so the rolling window
                    # accurately reflects the breach peak on the telemetry graph during the window.
                    # History is purged cleanly upon unblock (auto recovery or manual unblock).

                    return True, block_record

            return False, {
                "status": "ALLOWED",
                "src_ip": src_ip,
                "current_count": self.rules["SYN_RATE"].get_metrics(src_ip, now)["observed_value"],
                "threshold": self.rules["SYN_RATE"].threshold,
                "window": self.rules["SYN_RATE"].window_seconds
            }

    def check_expirations(self, current_time=None):
        """Scans quarantined hosts and restores any whose block duration has passed."""
        now = time.time() if current_time is None else float(current_time)
        unblocked = []

        with self.lock:
            for src_ip, info in list(self.blocked_hosts.items()):
                if now >= info["expires_at"]:
                    record = self.unblock(src_ip)
                    if record:
                        unblocked.append(record)
        return unblocked

    def unblock(self, src_ip, reason="Recovery period elapsed (automatic recovery)"):
        """Restores a quarantined host and purges rule state upon recovery."""
        with self.lock:
            if src_ip in self.blocked_hosts:
                info = self.blocked_hosts.pop(src_ip)
                for r in self.rules.values():
                    r.reset(src_ip)
                return {
                    "src_ip": src_ip,
                    "rule_id": info["rule_id"],
                    "rule_name": info.get("rule_name", "SYN_RATE"),
                    "blocked_at": info.get("blocked_at", time.time() - self.block_duration),
                    "unblocked_at": time.time(),
                    "duration": info.get("duration", self.block_duration),
                    "remaining_seconds": 0.0,
                    "reason": reason
                }
            return None

    def manual_unblock(self, src_ip, current_time=None):
        """
        Manually cancels quarantine for a host:
        - Cancels the block timer.
        - Removes from blocked_hosts.
        - Purges history across all rules so old counts do not immediately re-block.
        - Returns unblock metadata and None on success; (None, error_msg) if not blocked.
        """
        with self.lock:
            if src_ip not in self.blocked_hosts:
                return None, f"Host {src_ip} is not currently blocked"

            info = self.blocked_hosts.pop(src_ip)
            now = time.time() if current_time is None else float(current_time)
            rem = max(0.0, round(info["expires_at"] - now, 1))

            # Clear detector history so host is not instantly re-blocked by old counts
            for r in self.rules.values():
                r.reset(src_ip)

            rule_name = info.get("rule_name", "SYN_RATE")
            record = {
                "src_ip": src_ip,
                "rule_id": info["rule_id"],
                "rule_name": rule_name,
                "blocked_at": info["blocked_at"],
                "unblocked_at": now,
                "remaining_seconds": rem,
                "duration": info.get("duration", self.block_duration),
                "reason": f"Manual unblock via dashboard. Rule {rule_name} DROP flow removed ({rem}s remaining)."
            }
            return record, None

    def manual_unblock_all(self, current_time=None):
        """Manually unblocks all currently quarantined hosts."""
        with self.lock:
            unblocked = []
            for ip in list(self.blocked_hosts.keys()):
                rec, _ = self.manual_unblock(ip, current_time=current_time)
                if rec:
                    unblocked.append(rec)
            return unblocked

    def manual_block(self, src_ip, dst_ip="10.0.0.1", dst_port=9999, duration=None,
                     reason="Manual administrator block", rule_name="MANUAL"):
        """Manually applies a quarantine block."""
        now = time.time()
        dur = self.block_duration if duration is None else float(duration)
        with self.lock:
            rule_id = f"flow_manual_drop_{src_ip.replace('.', '_')}_{int(now)}"
            record = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "blocked_at": now,
                "expires_at": now + dur,
                "duration": dur,
                "rule_id": rule_id,
                "rule_name": rule_name,
                "observed_value": 0,
                "limit": 0,
                "threshold": 0,
                "reason": reason,
                "count": 0
            }
            self.blocked_hosts[src_ip] = record
            for r in self.rules.values():
                r.reset(src_ip)
            return record

    def is_blocked(self, src_ip, current_time=None):
        now = time.time() if current_time is None else float(current_time)
        with self.lock:
            if src_ip in self.blocked_hosts:
                if now < self.blocked_hosts[src_ip]["expires_at"]:
                    return True
                else:
                    self.unblock(src_ip)
            return False

    def get_rate(self, src_ip, current_time=None):
        """Returns the number of SYNs recorded within the rolling window (Rule 1)."""
        return self.rules["SYN_RATE"].get_metrics(src_ip, current_time)["observed_value"]

    def get_all_rates(self, current_time=None):
        """Returns SYN_RATE metrics for all standard clients."""
        now = time.time() if current_time is None else float(current_time)
        rates = {}
        with self.lock:
            for ip in ["10.0.0.2", "10.0.0.3", "10.0.0.4"]:
                rates[ip] = self.get_rate(ip, now)
        return rates

    def get_rolling_counts(self, current_time=None):
        """
        Returns the true rolling count for every rule and client IP.
        Recomputed every 500ms using the exact sliding-window logic of each rule.
        """
        now = time.time() if current_time is None else float(current_time)
        with self.lock:
            res = {}
            for r_name, rule in self.rules.items():
                res[r_name] = {}
                for ip in ["10.0.0.2", "10.0.0.3", "10.0.0.4"]:
                    res[r_name][ip] = rule.get_metrics(ip, now)["observed_value"]
            return res

    def get_rule_metrics_for_host(self, src_ip, current_time=None):
        """Returns live metrics for all 3 criteria for a given host (for UI demonstration cards)."""
        now = time.time() if current_time is None else float(current_time)
        with self.lock:
            metrics = {}
            for r_name, r in self.rules.items():
                metrics[r_name] = r.get_metrics(src_ip, now)
            return metrics

    def get_all_rule_configs(self):
        """Returns configurations of all 3 rules + shared block duration."""
        with self.lock:
            rules_cfg = {}
            for r_name, r in self.rules.items():
                rules_cfg[r_name] = r.get_config()
            return {
                "rules": rules_cfg,
                "block_duration": self.block_duration,
                "min_block_duration": 5.0,
                "max_block_duration": 120.0
            }

    def get_status(self):
        """Returns comprehensive detector status for UI and REST endpoints."""
        now = time.time()
        with self.lock:
            blocked_list = []
            for ip, info in self.blocked_hosts.items():
                rem = max(0.0, round(info["expires_at"] - now, 1))
                blocked_list.append({
                    "src_ip": ip,
                    "rule_id": info["rule_id"],
                    "rule_name": info.get("rule_name", "SYN_RATE"),
                    "reason": info["reason"],
                    "observed_value": info.get("observed_value", 0),
                    "limit": info.get("limit", 0),
                    "blocked_at": info["blocked_at"],
                    "expires_at": info["expires_at"],
                    "remaining_seconds": rem,
                    "duration": info["duration"]
                })

            rates = self.get_all_rates(now)

            return {
                "threshold": self.threshold,
                "window_seconds": self.window_seconds,
                "block_duration": self.block_duration,
                "rates": rates,
                "rolling_counts": self.get_rolling_counts(now),
                "blocked_hosts": blocked_list,
                "active_block_count": len(blocked_list),
                "rules_config": self.get_all_rule_configs()
            }

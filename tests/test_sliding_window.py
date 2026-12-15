#!/usr/bin/env python3
"""
tests/test_sliding_window.py
Comprehensive Unit Tests for Multi-Rule Detection Engine & Packet Loss Monitor.

Covers:
1. SYN_RATE: breach, just under limit, window expiration, runtime config update.
2. RAPID_RECONNECT: breach, just under limit, window expiration, runtime config update.
   - Proof that RAPID_RECONNECT can fire without SYN_RATE firing.
3. HALF_OPEN: breach, just under limit, window expiration, runtime config update.
4. False Positive Test: normal traffic (1 conn / 2s) triggers no rule over 30s.
5. Packet Loss Monitor: no loss, partial loss, sent=0 (no data), counter reset.
6. Proof that high packet loss NEVER triggers a block or installs drop rules.
"""

import unittest
import time
import os
import sys

# Ensure root directory is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from detector import SlidingWindowDetector, SynRateRule, RapidReconnectRule, HalfOpenRule
from simulator import SDNSimulator


class TestSynRateRule(unittest.TestCase):
    """Unit tests for Rule 1: SYN_RATE."""

    def setUp(self):
        self.detector = SlidingWindowDetector(threshold=5, window_seconds=2.0, block_duration=3.0)

    def test_syn_rate_just_under_limit(self):
        """5 SYNs with threshold=5 should NOT breach."""
        t0 = 1000.0
        for i in range(5):
            breach, _ = self.detector.record_packet("10.0.0.2", tcp_flags="SYN", timestamp=t0 + i * 0.2)
            self.assertFalse(breach)
        self.assertFalse(self.detector.is_blocked("10.0.0.2", t0 + 1.2))

    def test_syn_rate_breach(self):
        """6th SYN with threshold=5 triggers breach on SYN_RATE."""
        t0 = 2000.0
        for i in range(5):
            self.detector.record_packet("10.0.0.2", tcp_flags="SYN", timestamp=t0 + i * 0.2)
        breach, info = self.detector.record_packet("10.0.0.2", tcp_flags="SYN", timestamp=t0 + 1.1)
        self.assertTrue(breach)
        self.assertEqual(info["rule_name"], "SYN_RATE")
        self.assertEqual(info["observed_value"], 6)
        self.assertEqual(info["limit"], 5)
        self.assertTrue(self.detector.is_blocked("10.0.0.2", t0 + 1.2))

    def test_syn_rate_window_expiry(self):
        """Timestamps older than window expire and prevent breach."""
        t0 = 3000.0
        for i in range(4):
            self.detector.record_packet("10.0.0.2", tcp_flags="SYN", timestamp=t0 + i * 0.1)
        # Advance beyond 2.0s window
        for i in range(3):
            breach, _ = self.detector.record_packet("10.0.0.2", tcp_flags="SYN", timestamp=t0 + 2.5 + i * 0.1)
            self.assertFalse(breach)

    def test_syn_rate_runtime_config_update(self):
        """Updating threshold and window at runtime modifies detection behaviour immediately."""
        self.detector.update_rule_config("SYN_RATE", threshold=8, window_seconds=4.0)
        cfg = self.detector.get_all_rule_configs()["rules"]["SYN_RATE"]
        self.assertEqual(cfg["threshold"], 8)
        self.assertEqual(cfg["window_seconds"], 4.0)
        # Out of bounds rejected
        with self.assertRaises(ValueError):
            self.detector.update_rule_config("SYN_RATE", threshold=60)
        with self.assertRaises(ValueError):
            self.detector.update_rule_config("SYN_RATE", window_seconds=0.5)


class TestRapidReconnectRule(unittest.TestCase):
    """Unit tests for Rule 2: RAPID_RECONNECT."""

    def setUp(self):
        self.detector = SlidingWindowDetector(
            threshold=10, window_seconds=5.0,
            reconnect_threshold=5, reconnect_window=10.0
        )

    def test_reconnect_just_under_limit(self):
        """5 completed reconnections with threshold=5 should NOT breach."""
        t0 = 1000.0
        for i in range(5):
            breach, _ = self.detector.record_packet(
                "10.0.0.3", dst_ip="10.0.0.1", dst_port=9999,
                tcp_flags="ESTABLISHED", timestamp=t0 + i * 1.5
            )
            self.assertFalse(breach)
        self.assertFalse(self.detector.is_blocked("10.0.0.3", t0 + 8.0))

    def test_reconnect_breach(self):
        """6th reconnection to same dst:port triggers RAPID_RECONNECT."""
        t0 = 2000.0
        for i in range(5):
            self.detector.record_packet("10.0.0.3", dst_ip="10.0.0.1", dst_port=9999, tcp_flags="ESTABLISHED", timestamp=t0 + i * 1.0)
        breach, info = self.detector.record_packet("10.0.0.3", dst_ip="10.0.0.1", dst_port=9999, tcp_flags="ESTABLISHED", timestamp=t0 + 5.5)
        self.assertTrue(breach)
        self.assertEqual(info["rule_name"], "RAPID_RECONNECT")
        self.assertEqual(info["observed_value"], 6)
        self.assertEqual(info["limit"], 5)
        self.assertTrue(self.detector.is_blocked("10.0.0.3", t0 + 5.6))

    def test_reconnect_fires_without_syn_rate_firing(self):
        """
        Proof that RAPID_RECONNECT can fire while SYN_RATE does NOT.
        Scenario: syn_threshold=10 in 5s. reconnect_threshold=5 in 10s.
        A client sends 6 connections spaced by 1.2s (7.2s total):
        In any 5s slice, client has at most 5 connections (<= 10, so SYN_RATE never fires).
        In the 10s window, client has 6 reconnections (> 5), triggering RAPID_RECONNECT!
        """
        t0 = 3000.0
        for i in range(5):
            breach, _ = self.detector.record_packet("10.0.0.3", dst_ip="10.0.0.1", dst_port=9999, tcp_flags="SYN", timestamp=t0 + i * 1.2)
            self.assertFalse(breach, f"Conn {i+1} should not trigger breach")

        # 6th packet at t0 + 6.0s (in the 5.0s window from t0+1.0 to t0+6.0, only 5 SYNs exist -> SYN_RATE safe)
        breach, info = self.detector.record_packet("10.0.0.3", dst_ip="10.0.0.1", dst_port=9999, tcp_flags="SYN", timestamp=t0 + 6.0)
        self.assertTrue(breach, "RAPID_RECONNECT must fire on 6th reconnect")
        self.assertEqual(info["rule_name"], "RAPID_RECONNECT")

    def test_reconnect_window_expiry(self):
        """Old connections expire outside reconnect_window."""
        t0 = 4000.0
        for i in range(4):
            self.detector.record_packet("10.0.0.3", tcp_flags="ESTABLISHED", timestamp=t0 + i * 0.5)
        # Advance 11 seconds (reconnect_window is 10.0s)
        for i in range(3):
            breach, _ = self.detector.record_packet("10.0.0.3", tcp_flags="ESTABLISHED", timestamp=t0 + 11.0 + i * 0.5)
            self.assertFalse(breach)

    def test_reconnect_runtime_config_update(self):
        """Updating reconnect threshold and window at runtime."""
        self.detector.update_rule_config("RAPID_RECONNECT", threshold=25, window_seconds=20.0)
        cfg = self.detector.get_all_rule_configs()["rules"]["RAPID_RECONNECT"]
        self.assertEqual(cfg["threshold"], 25)
        self.assertEqual(cfg["window_seconds"], 20.0)
        # Out of bounds rejected
        with self.assertRaises(ValueError):
            self.detector.update_rule_config("RAPID_RECONNECT", threshold=150)


class TestHalfOpenRule(unittest.TestCase):
    """Unit tests for Rule 3: HALF_OPEN."""

    def setUp(self):
        self.detector = SlidingWindowDetector(half_open_threshold=3, half_open_window=8.0)

    def test_half_open_just_under_limit(self):
        """3 uncompleted handshakes with threshold=3 should NOT breach."""
        t0 = 1000.0
        for i in range(3):
            breach, _ = self.detector.record_packet(
                "10.0.0.4", tcp_flags="HALF_OPEN_SYN", src_port=5000+i, timestamp=t0 + i * 0.5
            )
            self.assertFalse(breach)
        self.assertFalse(self.detector.is_blocked("10.0.0.4", t0 + 2.0))

    def test_half_open_breach(self):
        """4th uncompleted handshake triggers HALF_OPEN breach."""
        t0 = 2000.0
        for i in range(3):
            self.detector.record_packet("10.0.0.4", tcp_flags="HALF_OPEN_SYN", src_port=5000+i, timestamp=t0 + i * 0.5)
        breach, info = self.detector.record_packet("10.0.0.4", tcp_flags="HALF_OPEN_SYN", src_port=5004, timestamp=t0 + 1.8)
        self.assertTrue(breach)
        self.assertEqual(info["rule_name"], "HALF_OPEN")
        self.assertEqual(info["observed_value"], 4)
        self.assertEqual(info["limit"], 3)
        self.assertTrue(self.detector.is_blocked("10.0.0.4", t0 + 1.9))

    def test_half_open_completed_handshakes_resolve(self):
        """When completing ACK is seen, handshake is resolved and doesn't count as half-open."""
        t0 = 3000.0
        # Start handshake
        self.detector.record_packet("10.0.0.4", tcp_flags="SYN", src_port=6001, timestamp=t0)
        # Complete handshake with ACK
        self.detector.record_packet("10.0.0.4", tcp_flags="ACK", src_port=6001, timestamp=t0 + 0.1)
        # Metrics should show 0 half-open
        metrics = self.detector.get_rule_metrics_for_host("10.0.0.4", t0 + 0.5)
        self.assertEqual(metrics["HALF_OPEN"]["observed_value"], 0)

    def test_half_open_window_expiry(self):
        """Uncompleted handshakes age out after window_seconds."""
        t0 = 4000.0
        for i in range(3):
            self.detector.record_packet("10.0.0.4", tcp_flags="HALF_OPEN_SYN", timestamp=t0 + i * 0.2)
        # Advance 10s (window is 8.0s)
        for i in range(2):
            breach, _ = self.detector.record_packet("10.0.0.4", tcp_flags="HALF_OPEN_SYN", timestamp=t0 + 10.0 + i * 0.2)
            self.assertFalse(breach)

    def test_half_open_runtime_config_update(self):
        """Updating half_open parameters at runtime."""
        self.detector.update_rule_config("HALF_OPEN", threshold=12, window_seconds=15.0)
        cfg = self.detector.get_all_rule_configs()["rules"]["HALF_OPEN"]
        self.assertEqual(cfg["threshold"], 12)
        self.assertEqual(cfg["window_seconds"], 15.0)
        with self.assertRaises(ValueError):
            self.detector.update_rule_config("HALF_OPEN", threshold=45)


class TestFalsePositiveBaseline(unittest.TestCase):
    """Verifies that normal benign traffic does NOT trigger any of the 3 rules."""

    def test_normal_traffic_false_positive_immunity(self):
        """1 connection every 2.0s over 30s should never trigger any rule."""
        detector = SlidingWindowDetector(
            threshold=10, window_seconds=5.0,
            reconnect_threshold=15, reconnect_window=10.0,
            half_open_threshold=5, half_open_window=10.0
        )
        t0 = 1000.0
        for i in range(15):
            curr_t = t0 + i * 2.0
            # SYN followed by completing ACK
            breach, _ = detector.record_packet("10.0.0.2", dst_ip="10.0.0.1", dst_port=9999, tcp_flags="SYN", src_port=7000+i, timestamp=curr_t)
            self.assertFalse(breach, f"Normal connection #{i+1} SYN must not breach")
            breach, _ = detector.record_packet("10.0.0.2", dst_ip="10.0.0.1", dst_port=9999, tcp_flags="ACK", src_port=7000+i, timestamp=curr_t + 0.05)
            self.assertFalse(breach, f"Normal connection #{i+1} ACK must not breach")

        self.assertFalse(detector.is_blocked("10.0.0.2", t0 + 35.0))


class TestPacketLossMonitor(unittest.TestCase):
    """Unit tests for Packet Loss calculation and proof that loss never triggers blocks."""

    def setUp(self):
        self.sim = SDNSimulator()

    def test_loss_calculation_no_loss(self):
        """When sent == received, loss is 0.0%."""
        self.sim.packet_loss_data["h2"] = {"sent": 50, "received": 50, "dropped_by_firewall": 0, "other_loss": 0}
        stats = self.sim.get_loss_stats()
        h2 = stats["clients"]["h2"]
        self.assertEqual(h2["sent"], 50)
        self.assertEqual(h2["received"], 50)
        self.assertEqual(h2["lost"], 0)
        self.assertEqual(h2["loss_percent"], 0.0)
        self.assertEqual(h2["status"], "NORMAL")

    def test_loss_calculation_partial_loss(self):
        """Partial loss calculates correct loss % and categories."""
        self.sim.packet_loss_data["h2"] = {"sent": 100, "received": 90, "dropped_by_firewall": 5, "other_loss": 5}
        stats = self.sim.get_loss_stats()
        h2 = stats["clients"]["h2"]
        self.assertEqual(h2["lost"], 10)
        self.assertEqual(h2["loss_percent"], 10.0)
        self.assertEqual(h2["dropped_by_firewall"], 5)
        self.assertEqual(h2["other_loss"], 5)

    def test_loss_calculation_sent_zero(self):
        """When sent == 0, loss_percent is None / 'no data' (not zero loss)."""
        self.sim.packet_loss_data["h3"] = {"sent": 0, "received": 0, "dropped_by_firewall": 0, "other_loss": 0}
        stats = self.sim.get_loss_stats()
        h3 = stats["clients"]["h3"]
        self.assertIsNone(h3["loss_percent"])
        self.assertFalse(h3["has_data"])

    def test_loss_counter_reset(self):
        """Counters can be updated and recalculated without distortion."""
        self.sim.packet_loss_data["h4"] = {"sent": 20, "received": 18, "dropped_by_firewall": 0, "other_loss": 2}
        stats1 = self.sim.get_loss_stats()
        self.assertEqual(stats1["clients"]["h4"]["loss_percent"], 10.0)

        # Reset counters
        self.sim.packet_loss_data["h4"] = {"sent": 10, "received": 10, "dropped_by_firewall": 0, "other_loss": 0}
        stats2 = self.sim.get_loss_stats()
        self.assertEqual(stats2["clients"]["h4"]["loss_percent"], 0.0)

    def test_high_loss_never_triggers_block(self):
        """CRITICAL: Verifies that high network loss (even 90%) NEVER triggers an IP quarantine or block rule."""
        self.sim.packet_loss_data["h2"] = {"sent": 100, "received": 10, "dropped_by_firewall": 0, "other_loss": 90}
        stats = self.sim.get_loss_stats()
        self.assertEqual(stats["clients"]["h2"]["loss_percent"], 90.0)

        # Verify detector state is completely untouched
        self.assertFalse(self.sim.detector.is_blocked("10.0.0.2"))
        self.assertEqual(len(self.sim.detector.blocked_hosts), 0)
        # Verify no drop rule installed in flow table
        drop_flows = [r for r in self.sim.flow_table if r.get("priority") == 100]
        self.assertEqual(len(drop_flows), 0, "Packet Loss Monitor must NEVER install drop flow rules!")


class TestManualUnblockAndTelemetryFix(unittest.TestCase):
    """Unit tests for ADD-ON TASK 3: True rolling counts on telemetry and Manual Unblock."""

    def setUp(self):
        self.detector = SlidingWindowDetector(
            threshold=5, window_seconds=4.0, block_duration=20.0,
            reconnect_threshold=10, reconnect_window=6.0,
            half_open_threshold=4, half_open_window=6.0
        )

    def test_detector_retains_rolling_count_after_breach(self):
        """
        Confirms fix for Telemetry Graph:
        Upon breach, the rolling count does NOT reset to 0; it retains the peak value (>= threshold)
        for the duration of window_seconds so the telemetry line visibly crosses the threshold!
        """
        t0 = 5000.0
        # Send 6 SYNs (threshold is 5)
        for i in range(5):
            self.detector.record_packet("10.0.0.3", tcp_flags="SYN", timestamp=t0 + i * 0.1)
        breach, info = self.detector.record_packet("10.0.0.3", tcp_flags="SYN", timestamp=t0 + 0.6)
        self.assertTrue(breach)
        self.assertEqual(info["observed_value"], 6)

        # Crucial check: 0.2s after the breach, the rolling count must be 6 (NOT 0!)
        rate = self.detector.get_rate("10.0.0.3", t0 + 0.8)
        self.assertEqual(rate, 6, "Rolling rate must retain peak value (6) and not prematurely reset to 0!")

        rolling = self.detector.get_rolling_counts(t0 + 0.8)
        self.assertEqual(rolling["SYN_RATE"]["10.0.0.3"], 6)

        # After window_seconds (4.0s) elapses, timestamps age out naturally
        rate_aged = self.detector.get_rate("10.0.0.3", t0 + 5.0)
        self.assertEqual(rate_aged, 0, "Rolling count should naturally decay to 0 after window_seconds expires")

    def test_manual_unblock_cancels_timer_and_clears_history(self):
        """Manual unblock cancels quarantine, clears old history, and restores host."""
        t0 = 6000.0
        for i in range(6):
            self.detector.record_packet("10.0.0.3", tcp_flags="SYN", timestamp=t0 + i * 0.1)

        self.assertTrue(self.detector.is_blocked("10.0.0.3", t0 + 1.0))

        # Manually unblock
        rec, err = self.detector.manual_unblock("10.0.0.3", current_time=t0 + 1.0)
        self.assertIsNone(err)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["src_ip"], "10.0.0.3")
        self.assertEqual(rec["rule_name"], "SYN_RATE")
        self.assertGreater(rec["remaining_seconds"], 10.0)

        # Host is no longer blocked
        self.assertFalse(self.detector.is_blocked("10.0.0.3", t0 + 1.5))

        # History is cleared so host is not instantly re-blocked
        rate_after = self.detector.get_rate("10.0.0.3", t0 + 1.5)
        self.assertEqual(rate_after, 0)

    def test_manual_unblock_reblock_on_new_attack(self):
        """Host can be blocked again normally if an attack resumes after manual unblock."""
        t0 = 7000.0
        for i in range(6):
            self.detector.record_packet("10.0.0.3", tcp_flags="SYN", timestamp=t0 + i * 0.1)

        self.assertTrue(self.detector.is_blocked("10.0.0.3", t0 + 1.0))
        self.detector.manual_unblock("10.0.0.3", current_time=t0 + 1.0)
        self.assertFalse(self.detector.is_blocked("10.0.0.3", t0 + 1.5))

        # New attack sequence
        t1 = 7010.0
        for i in range(5):
            breach, _ = self.detector.record_packet("10.0.0.3", tcp_flags="SYN", timestamp=t1 + i * 0.1)
            self.assertFalse(breach)

        # 6th packet triggers re-block
        breach2, info2 = self.detector.record_packet("10.0.0.3", tcp_flags="SYN", timestamp=t1 + 0.6)
        self.assertTrue(breach2)
        self.assertEqual(info2["observed_value"], 6)
        self.assertTrue(self.detector.is_blocked("10.0.0.3", t1 + 0.7))

    def test_manual_unblock_unknown_or_unblocked_host(self):
        """Attempting to unblock an unblocked host returns an error tuple without crashing."""
        rec, err = self.detector.manual_unblock("10.0.0.99")
        self.assertIsNone(rec)
        self.assertIn("not currently blocked", err)

    def test_manual_unblock_all(self):
        """manual_unblock_all restores all blocked hosts at once."""
        t0 = 8000.0
        # Block h3 and h4
        for i in range(6):
            self.detector.record_packet("10.0.0.3", tcp_flags="SYN", timestamp=t0 + i * 0.1)
            self.detector.record_packet("10.0.0.4", tcp_flags="SYN", timestamp=t0 + i * 0.1)

        self.assertTrue(self.detector.is_blocked("10.0.0.3", t0 + 1.0))
        self.assertTrue(self.detector.is_blocked("10.0.0.4", t0 + 1.0))

        unblocked = self.detector.manual_unblock_all(current_time=t0 + 1.0)
        self.assertEqual(len(unblocked), 2)
        self.assertFalse(self.detector.is_blocked("10.0.0.3", t0 + 1.5))
        self.assertFalse(self.detector.is_blocked("10.0.0.4", t0 + 1.5))


if __name__ == '__main__':
    unittest.main()

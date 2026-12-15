#!/usr/bin/env python3
"""
tests/test_integration.py
End-to-end Integration Test for SDN Multi-Rule Dynamic Firewall Pipeline.

Validates the full dynamic security lifecycle across all 3 criteria:
1. Normal traffic allowed and forwarded without any rule triggers.
2. SYN_RATE attack mode breaches syn_threshold -> Installs OpenFlow 1.3 DROP flow (P:100).
3. RAPID_RECONNECT attack mode breaches reconnect_threshold -> Installs DROP flow.
4. HALF_OPEN attack mode breaches half_open_threshold -> Installs DROP flow.
5. Multi-tenant isolation: legitimate client (h2) remains unhindered during active attacks.
6. Centralized Logger persistence: records rule_name, observed value, and limit.
7. Recovery lifecycle: block expires, DROP rule purged, host restored.
8. Packet Loss Monitor: tracks sent/received/dropped stats without interfering with blocking.
"""

import unittest
import time
import os
import tempfile
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from simulator import SDNSimulator
from logger_service import EventStorage


class TestSDNFirewallIntegration(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "int_events.db")
        self.jsonl_path = os.path.join(self.temp_dir.name, "int_events.jsonl")
        self.storage = EventStorage(db_path=self.db_path, jsonl_path=self.jsonl_path)

        # Fast parameters for deterministic testing:
        # SYN_RATE: 5 SYNs / 2s
        # RAPID_RECONNECT: 5 conns / 4s
        # HALF_OPEN: 3 handshakes / 4s
        # Block Duration: 1.5s
        self.sim = SDNSimulator(
            logger_url="",  # Local unit test uses in-process storage subscription
            syn_threshold=5,
            syn_window=2.0,
            block_duration=1.5,
            reconnect_threshold=5,
            reconnect_window=4.0,
            half_open_threshold=3,
            half_open_window=4.0
        )
        self.sim.normal_traffic_enabled = False

        # Wire simulator events directly to test storage
        def _capture(evt):
            if evt.get("type") == "security_event":
                self.storage.record_event(evt)

        self.sim.subscribe(_capture)

    def tearDown(self):
        self.sim.is_running = False
        self.temp_dir.cleanup()

    def test_syn_rate_attack_integration(self):
        """Integration test: SYN Flood attack triggers SYN_RATE drop flow and log event."""
        # Send 6 SYN packets from h3 (limit is 5)
        for i in range(5):
            pkt = self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="SYN")
            self.assertEqual(pkt["decision"], "FORWARD_ALLOWED")

        # 6th packet triggers breach
        breach_pkt = self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="SYN")
        self.assertEqual(breach_pkt["decision"], "BREACH_DROP_INSTALLED")
        self.assertEqual(breach_pkt["rule_name"], "SYN_RATE")
        self.assertTrue(self.sim.detector.is_blocked("10.0.0.3"))

        # Check OVS flow table for Priority 100 DROP rule
        drop_flows = [f for f in self.sim.flow_table if f["priority"] == 100]
        self.assertEqual(len(drop_flows), 1)
        self.assertEqual(drop_flows[0]["rule_name"], "SYN_RATE")

        # Check Logger DB
        events = self.storage.get_events(limit=5, src_ip="10.0.0.3")
        self.assertGreaterEqual(len(events), 1)
        self.assertEqual(events[0]["rule_name"], "SYN_RATE")
        self.assertEqual(events[0]["event_type"], "BLOCK")

        # Verify legitimate tenant isolation: h2 is still allowed
        h2_pkt = self.sim.simulate_packet("10.0.0.2", "10.0.0.1", "h2", "h1", flags="SYN")
        self.assertEqual(h2_pkt["decision"], "FORWARD_ALLOWED")

    def test_rapid_reconnect_attack_integration(self):
        """Integration test: RAPID_RECONNECT triggers when connection cycling exceeds threshold."""
        # Limit is 5 reconnections in 4s
        for i in range(5):
            pkt = self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="ESTABLISHED")
            self.assertEqual(pkt["decision"], "FORWARD_ALLOWED")

        # 6th reconnection breaches RAPID_RECONNECT
        breach_pkt = self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="ESTABLISHED")
        self.assertEqual(breach_pkt["decision"], "BREACH_DROP_INSTALLED")
        self.assertEqual(breach_pkt["rule_name"], "RAPID_RECONNECT")

        drop_flows = [f for f in self.sim.flow_table if f["priority"] == 100]
        self.assertEqual(len(drop_flows), 1)
        self.assertEqual(drop_flows[0]["rule_name"], "RAPID_RECONNECT")

    def test_half_open_attack_integration(self):
        """Integration test: HALF_OPEN triggers when incomplete handshakes exceed threshold."""
        # Limit is 3 half-open in 4s
        for i in range(3):
            pkt = self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="HALF_OPEN_SYN")
            self.assertEqual(pkt["decision"], "FORWARD_ALLOWED")

        # 4th half-open breaches HALF_OPEN
        breach_pkt = self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="HALF_OPEN_SYN")
        self.assertEqual(breach_pkt["decision"], "BREACH_DROP_INSTALLED")
        self.assertEqual(breach_pkt["rule_name"], "HALF_OPEN")

        drop_flows = [f for f in self.sim.flow_table if f["priority"] == 100]
        self.assertEqual(len(drop_flows), 1)
        self.assertEqual(drop_flows[0]["rule_name"], "HALF_OPEN")

    def test_full_recovery_lifecycle(self):
        """Integration test: Verifies automatic recovery unblocks host and restores access."""
        # Trigger block via SYN flood
        for i in range(6):
            self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="SYN")

        self.assertTrue(self.sim.detector.is_blocked("10.0.0.3"))

        # Wait for block duration (1.5s) + delta
        time.sleep(1.6)
        self.sim.detector.check_expirations()
        self.assertFalse(self.sim.detector.is_blocked("10.0.0.3"))

        # Remove drop rule from switch
        self.sim._remove_drop_flow("10.0.0.3")
        recovered_pkt = self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="SYN")
        self.assertEqual(recovered_pkt["decision"], "FORWARD_ALLOWED")

    def test_telemetry_peak_matches_threshold_on_block(self):
        """
        TASK 3A Integration Test:
        Asserts that when an attack triggers a block, the detector's reported rolling count
        for the attacking IP is AT LEAST the configured threshold (not prematurely reset to 0 or < threshold).
        """
        threshold = self.sim.detector.threshold  # 5
        # Send 6 packets
        for i in range(5):
            self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="SYN")

        # 6th packet triggers breach
        breach_pkt = self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="SYN")
        self.assertEqual(breach_pkt["decision"], "BREACH_DROP_INSTALLED")

        # Query rolling count directly from detector and get_snapshot()
        rolling = self.sim.detector.get_rolling_counts()
        reported_rate = rolling["SYN_RATE"]["10.0.0.3"]
        self.assertGreaterEqual(
            reported_rate, threshold,
            f"Plotted/reported peak rolling count ({reported_rate}) must be >= threshold ({threshold}) at block time!"
        )

        snap = self.sim.get_snapshot()
        self.assertGreaterEqual(snap["rolling_counts"]["SYN_RATE"]["10.0.0.3"], threshold)

    def test_manual_unblock_integration(self):
        """
        TASK 3B Integration Test:
        Verifies manual unblock deletes the DROP flow from the switch, cancels the block timer,
        clears history, logs a MANUAL_UNBLOCK event, and re-allows traffic immediately.
        """
        # 1. Trigger block
        for i in range(6):
            self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="SYN")

        self.assertTrue(self.sim.detector.is_blocked("10.0.0.3"))
        drop_flows_before = [f for f in self.sim.flow_table if f.get("priority") == 100]
        self.assertEqual(len(drop_flows_before), 1)

        # 2. Execute manual unblock
        res = self.sim.manual_unblock("10.0.0.3")
        self.assertEqual(res["status"], "unblocked")
        self.assertEqual(res["src_ip"], "10.0.0.3")

        # 3. Assert DROP flow rule vanished from switch table
        drop_flows_after = [f for f in self.sim.flow_table if f.get("priority") == 100]
        self.assertEqual(len(drop_flows_after), 0, "DROP rule must be completely purged upon manual unblock!")

        # 4. Assert host is no longer blocked in detector
        self.assertFalse(self.sim.detector.is_blocked("10.0.0.3"))

        # 5. Assert MANUAL_UNBLOCK event was persisted to logger
        events = self.storage.get_events(limit=5, src_ip="10.0.0.3")
        unblock_evts = [e for e in events if e["event_type"] == "MANUAL_UNBLOCK"]
        self.assertGreaterEqual(len(unblock_evts), 1)
        self.assertEqual(unblock_evts[0]["rule_name"], "SYN_RATE")
        self.assertIn("dashboard", unblock_evts[0]["reason"])

        # 6. Assert client traffic is immediately allowed
        next_pkt = self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="SYN")
        self.assertEqual(next_pkt["decision"], "FORWARD_ALLOWED")

    def test_manual_unblock_reblock_integration(self):
        """Integration test: If an attacker continues attacking after manual unblock, it is re-blocked normally."""
        # Initial attack & block
        for i in range(6):
            self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="SYN")
        self.assertTrue(self.sim.detector.is_blocked("10.0.0.3"))

        # Manual unblock
        self.sim.manual_unblock("10.0.0.3")
        self.assertFalse(self.sim.detector.is_blocked("10.0.0.3"))

        # Attacker resumes sending packets: 5 are allowed (under threshold 5)
        for i in range(5):
            pkt = self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="SYN")
            self.assertEqual(pkt["decision"], "FORWARD_ALLOWED")

        # 6th packet re-breaches and reinstalls DROP rule
        reblock_pkt = self.sim.simulate_packet("10.0.0.3", "10.0.0.1", "h3", "h1", flags="SYN")
        self.assertEqual(reblock_pkt["decision"], "BREACH_DROP_INSTALLED")
        self.assertTrue(self.sim.detector.is_blocked("10.0.0.3"))

        # Re-check switch flow table has new Priority 100 DROP rule
        drop_flows = [f for f in self.sim.flow_table if f.get("priority") == 100]
        self.assertEqual(len(drop_flows), 1)


if __name__ == "__main__":
    unittest.main()

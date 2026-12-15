#!/usr/bin/env python3
"""
tests/test_idempotent_control.py
Unit tests verifying idempotent backend behavior for manual unblock, block, and unblock_all.

Requirements:
- Unblocking a host that is already unblocked returns HTTP 200 / {ok: True, already: True, message: "..."}.
- Invalid / unknown IP format returns {status: "error", error: "..."}.
- Blocking an already blocked host returns {ok: True, already: True, message: "..."}.
- Unblocking all when nothing is blocked returns {ok: True, already: True, message: "...", unblocked_count: 0}.
- Only one MANUAL_UNBLOCK event is emitted per unblock operation.
"""

import unittest
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from simulator import SDNSimulator
from firewall_controller import DynamicFirewallController


class TestIdempotentControlBackend(unittest.TestCase):

    def setUp(self):
        self.sim = SDNSimulator(logger_url="")
        self.sim.normal_traffic_enabled = False

    def test_unblock_when_not_blocked_returns_ok_already_true(self):
        """Unblocking an unblocked host returns status ok with already=True."""
        self.assertFalse(self.sim.detector.is_blocked("10.0.0.3"))
        res = self.sim.manual_unblock("10.0.0.3")

        self.assertEqual(res.get("status"), "ok")
        self.assertTrue(res.get("ok"))
        self.assertTrue(res.get("already"))
        self.assertIn("already unblocked", res.get("message", "").lower())

    def test_unblock_invalid_ip_returns_error(self):
        """Invalid IP addresses are rejected with status error."""
        res = self.sim.manual_unblock("999.999.999.999")
        self.assertEqual(res.get("status"), "error")
        self.assertIn("Invalid IP address", res.get("error", ""))

        res2 = self.sim.manual_unblock("not-an-ip")
        self.assertEqual(res2.get("status"), "error")

    def test_block_when_already_blocked_returns_ok_already_true(self):
        """Blocking an already-quarantined host returns status ok with already=True."""
        # First block succeeds
        res1 = self.sim.manual_block("10.0.0.3")
        self.assertEqual(res1.get("status"), "blocked")
        self.assertTrue(self.sim.detector.is_blocked("10.0.0.3"))

        # Second block returns idempotent ok
        res2 = self.sim.manual_block("10.0.0.3")
        self.assertEqual(res2.get("status"), "ok")
        self.assertTrue(res2.get("ok"))
        self.assertTrue(res2.get("already"))
        self.assertIn("already blocked", res2.get("message", "").lower())

    def test_block_invalid_ip_returns_error(self):
        """Blocking an invalid IP address returns status error."""
        res = self.sim.manual_block("bad.ip")
        self.assertEqual(res.get("status"), "error")

    def test_unblock_all_when_none_blocked_returns_ok_already_true(self):
        """Unblock all when no hosts are blocked returns ok with already=True."""
        res = self.sim.manual_unblock_all()
        self.assertEqual(res.get("status"), "ok")
        self.assertTrue(res.get("ok"))
        self.assertTrue(res.get("already"))
        self.assertEqual(res.get("unblocked_count"), 0)

    def test_unblock_all_with_blocked_hosts(self):
        """Unblock all restores all blocked hosts cleanly."""
        self.sim.manual_block("10.0.0.3")
        self.sim.manual_block("10.0.0.2")
        self.assertEqual(len(self.sim.detector.blocked_hosts), 2)

        res = self.sim.manual_unblock_all()
        self.assertEqual(res.get("status"), "ok")
        self.assertFalse(res.get("already", False))
        self.assertEqual(res.get("unblocked_count"), 2)
        self.assertEqual(len(self.sim.detector.blocked_hosts), 0)

    def test_single_manual_unblock_event_logged(self):
        """Only one MANUAL_UNBLOCK event is emitted per unblock call."""
        events = []
        self.sim.subscribe(lambda evt: events.append(evt) if evt.get("event_type") == "MANUAL_UNBLOCK" else None)

        self.sim.manual_block("10.0.0.3")
        self.sim.manual_unblock("10.0.0.3")

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["src_ip"], "10.0.0.3")
        self.assertEqual(events[0]["event_type"], "MANUAL_UNBLOCK")

        # Second call should not emit any event
        self.sim.manual_unblock("10.0.0.3")
        self.assertEqual(len(events), 1)

    def test_controller_idempotency(self):
        """Verifies DynamicFirewallController implements identical idempotency."""
        ctrl = DynamicFirewallController()

        # Unblock when not blocked
        res = ctrl.manual_unblock("10.0.0.3")
        self.assertEqual(res.get("status"), "ok")
        self.assertTrue(res.get("already"))

        # Block
        res_b = ctrl.manual_block("10.0.0.3")
        self.assertEqual(res_b.get("status"), "blocked")

        # Block again (idempotent)
        res_b2 = ctrl.manual_block("10.0.0.3")
        self.assertEqual(res_b2.get("status"), "ok")
        self.assertTrue(res_b2.get("already"))

        # Unblock (fresh)
        res_u = ctrl.manual_unblock("10.0.0.3")
        self.assertEqual(res_u.get("status"), "unblocked")

        # Unblock again (idempotent)
        res_u2 = ctrl.manual_unblock("10.0.0.3")
        self.assertEqual(res_u2.get("status"), "ok")
        self.assertTrue(res_u2.get("already"))

        # Unblock all when none blocked
        res_all = ctrl.manual_unblock_all()
        self.assertEqual(res_all.get("status"), "ok")
        self.assertTrue(res_all.get("already"))


if __name__ == "__main__":
    unittest.main()

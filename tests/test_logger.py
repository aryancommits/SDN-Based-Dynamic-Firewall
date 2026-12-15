#!/usr/bin/env python3
"""
tests/test_logger.py
Unit tests verifying Security Event Logger SQLite and JSONL persistence.
"""

import unittest
import os
import json
import tempfile
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from logger_service import EventStorage


class TestLoggerService(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_events.db")
        self.jsonl_path = os.path.join(self.temp_dir.name, "test_events.jsonl")
        self.storage = EventStorage(db_path=self.db_path, jsonl_path=self.jsonl_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_record_and_query_event(self):
        """Verify events are correctly inserted and retrieved with filters."""
        evt1 = {
            "event_type": "BLOCK",
            "src_ip": "10.0.0.3",
            "dst_ip": "10.0.0.1",
            "dst_port": 9999,
            "reason": "15 SYNs in 3.0s breached limit 10",
            "threshold": 10,
            "rule_id": "flow_drop_1"
        }
        res1 = self.storage.record_event(evt1)
        self.assertEqual(res1["event_type"], "BLOCK")
        self.assertEqual(res1["src_ip"], "10.0.0.3")
        self.assertGreater(res1["id"], 0)

        # Query events from DB
        events = self.storage.get_events(limit=10, event_type="BLOCK")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["src_ip"], "10.0.0.3")

        # Verify JSONL logfile was created and contains valid JSON
        self.assertTrue(os.path.exists(self.jsonl_path))
        with open(self.jsonl_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
            self.assertEqual(len(lines), 1)
            parsed = json.loads(lines[0])
            self.assertEqual(parsed["src_ip"], "10.0.0.3")

    def test_unblock_and_stats(self):
        """Verify summary statistics calculation with AUTO_UNBLOCK and MANUAL_UNBLOCK."""
        self.storage.record_event({
            "event_type": "BLOCK",
            "src_ip": "10.0.0.3",
            "reason": "Block 1",
            "rule_id": "r1"
        })
        self.storage.record_event({
            "event_type": "MANUAL_UNBLOCK",
            "src_ip": "10.0.0.3",
            "reason": "Manual unblock via dashboard",
            "rule_id": "r1",
            "metadata": {"source": "dashboard", "remaining_seconds": 15.2}
        })
        self.storage.record_event({
            "event_type": "BLOCK",
            "src_ip": "10.0.0.4",
            "reason": "Block 2",
            "rule_id": "r2"
        })
        self.storage.record_event({
            "event_type": "AUTO_UNBLOCK",
            "src_ip": "10.0.0.4",
            "reason": "Auto recovery timer expired",
            "rule_id": "r2"
        })

        stats = self.storage.get_stats()
        self.assertEqual(stats["total_events"], 4)
        self.assertEqual(stats["blocks"], 2)
        self.assertEqual(stats["unblocks"], 2)
        self.assertEqual(stats["manual_unblocks"], 1)
        self.assertEqual(stats["auto_unblocks"], 1)
        self.assertEqual(stats["active_blocked_count"], 0)


if __name__ == "__main__":
    unittest.main()

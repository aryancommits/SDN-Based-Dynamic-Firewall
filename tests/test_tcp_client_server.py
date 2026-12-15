#!/usr/bin/env python3
"""
tests/test_tcp_client_server.py
Unit tests verifying TCP Server and TCP Client communication.
"""

import unittest
import socket
import threading
import time
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from tcp_server import ThreadedTCPServer
from tcp_client import send_single_connection


class TestTCPClientServer(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        # Pick dynamic free port
        s = socket.socket()
        s.bind(("", 0))
        cls.test_port = s.getsockname()[1]
        s.close()

        cls.server = ThreadedTCPServer(host="127.0.0.1", port=cls.test_port)
        cls.server_thread = threading.Thread(target=cls.server.start, daemon=True)
        cls.server_thread.start()
        time.sleep(0.5)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def test_echo_communication(self):
        """Verify client can connect, send message, and receive echo response."""
        status, latency, reply = send_single_connection(
            server_ip="127.0.0.1",
            server_port=self.test_port,
            payload="HELLO_SDN",
            timeout=2.0
        )
        self.assertEqual(status, "SUCCESS")
        self.assertIn("HELLO_SDN", reply)
        self.assertGreater(latency, 0.0)

    def test_connection_refused_or_dropped_on_inactive_port(self):
        """Verify proper error detection when server port is unreachable or dropped."""
        status, _, _ = send_single_connection(
            server_ip="127.0.0.1",
            server_port=59999,
            payload="SHOULD_FAIL",
            timeout=0.2
        )
        self.assertIn(status, ["REFUSED", "DROPPED_OR_TIMEOUT"])


if __name__ == "__main__":
    unittest.main()

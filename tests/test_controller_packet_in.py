#!/usr/bin/env python3
"""
tests/test_controller_packet_in.py
Unit tests verifying that the Ryu DynamicFirewallController packet_in_handler
evaluates all three detection rules (SYN_RATE, RAPID_RECONNECT, HALF_OPEN)
using synthetic/mock packet-in events.
"""

import unittest
import sys
import os
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from firewall_controller import DynamicFirewallController


class MockTCP:
    def __init__(self, src_port, dst_port, bits):
        self.src_port = src_port
        self.dst_port = dst_port
        self.bits = bits


class MockIPv4:
    def __init__(self, src, dst, proto=6):
        self.src = src
        self.dst = dst
        self.proto = proto


class MockDatapath:
    def __init__(self, dpid=1):
        self.id = dpid
        self.ofproto = type("OFProto", (), {
            "OFPP_FLOOD": 65531,
            "OFPP_CONTROLLER": 65533,
            "OFPCML_NO_BUFFER": 65535,
            "OFP_NO_BUFFER": 0xffffffff,
            "OFPIT_APPLY_ACTIONS": 4,
            "OFPFC_DELETE": 3,
            "OFPP_ANY": 0xffffffff,
            "OFPG_ANY": 0xffffffff
        })()
        self.ofproto_parser = type("Parser", (), {
            "OFPMatch": lambda *args, **kwargs: kwargs,
            "OFPActionOutput": lambda *args, **kwargs: "OUTPUT",
            "OFPInstructionActions": lambda *args, **kwargs: [],
            "OFPFlowMod": lambda *args, **kwargs: kwargs,
            "OFPPacketOut": lambda *args, **kwargs: kwargs
        })()
        self.sent_msgs = []

    def send_msg(self, msg):
        self.sent_msgs.append(msg)


class MockMsg:
    def __init__(self, datapath, in_port, src_ip, dst_ip, src_port, dst_port, flags="SYN"):
        self.datapath = datapath
        self.match = {"in_port": in_port}
        self.buffer_id = 0xffffffff
        self.data = None
        self.ipv4 = MockIPv4(src_ip, dst_ip)
        bits = 0
        if "SYN" in flags:
            bits |= 0x02
        if "ACK" in flags:
            bits |= 0x10
        if "RST" in flags:
            bits |= 0x04
        if "FIN" in flags:
            bits |= 0x01
        self.tcp = MockTCP(src_port, dst_port, bits)
        self.src_mac = "00:00:00:00:00:03" if src_ip == "10.0.0.3" else "00:00:00:00:00:02"
        self.dst_mac = "00:00:00:00:00:01"


class MockEvent:
    def __init__(self, msg):
        self.msg = msg


class TestControllerPacketInRules(unittest.TestCase):

    def setUp(self):
        # Create fresh controller instance with known thresholds
        self.ctrl = DynamicFirewallController()
        # Seed MAC learning for server h1 on port 1
        self.ctrl.mac_to_port.setdefault(1, {})["00:00:00:00:00:01"] = 1
        self.dp = MockDatapath(dpid=1)
        self.ctrl.datapaths[1] = self.dp

    def test_packet_in_syn_rate_breach(self):
        """Simulate rapid SYN flood burst (11 SYNs with unique ports) -> triggers SYN_RATE breach."""
        self.ctrl.detector.rules["SYN_RATE"].threshold = 10
        self.ctrl.detector.rules["SYN_RATE"].window_seconds = 5.0
        self.ctrl.detector.rules["RAPID_RECONNECT"].threshold = 100  # Isolate SYN_RATE
        self.ctrl.detector.rules["HALF_OPEN"].threshold = 100        # Isolate SYN_RATE

        attacker_ip = "10.0.0.3"
        server_ip = "10.0.0.1"

        # Send 10 SYNs (under/at threshold)
        for i in range(1, 11):
            msg = MockMsg(self.dp, in_port=3, src_ip=attacker_ip, dst_ip=server_ip,
                          src_port=40000 + i, dst_port=9999, flags="SYN")
            self.ctrl.packet_in_handler(MockEvent(msg))
            self.assertFalse(self.ctrl.detector.is_blocked(attacker_ip), f"Blocked early at SYN #{i}")

        # Send 11th SYN (breaches threshold of 10)
        msg11 = MockMsg(self.dp, in_port=3, src_ip=attacker_ip, dst_ip=server_ip,
                        src_port=40011, dst_port=9999, flags="SYN")
        self.ctrl.packet_in_handler(MockEvent(msg11))

        # Attacker must be quarantined
        self.assertTrue(self.ctrl.detector.is_blocked(attacker_ip))
        info = self.ctrl.detector.blocked_hosts[attacker_ip]
        self.assertEqual(info["rule_name"], "SYN_RATE")

        # Verify Priority 100 DROP flow exists in active_flows
        drop_flows = [f for f in self.ctrl.active_flows if f["priority"] == 100 and attacker_ip in str(f["match_str"])]
        self.assertTrue(len(drop_flows) >= 1)

    def test_packet_in_rapid_reconnect_breach(self):
        """Simulate repeated completed reconnections (SYN + ACK pairs) -> triggers RAPID_RECONNECT."""
        self.ctrl.detector.rules["SYN_RATE"].threshold = 50  # Isolate RAPID_RECONNECT
        self.ctrl.detector.rules["RAPID_RECONNECT"].threshold = 5
        self.ctrl.detector.rules["RAPID_RECONNECT"].window_seconds = 10.0
        self.ctrl.detector.rules["HALF_OPEN"].threshold = 50

        attacker_ip = "10.0.0.3"
        server_ip = "10.0.0.1"

        # Send 5 completed connections (SYN then ACK)
        for i in range(1, 6):
            port = 45000 + i
            # SYN
            syn_msg = MockMsg(self.dp, in_port=3, src_ip=attacker_ip, dst_ip=server_ip,
                              src_port=port, dst_port=9999, flags="SYN")
            self.ctrl.packet_in_handler(MockEvent(syn_msg))
            # ACK
            ack_msg = MockMsg(self.dp, in_port=3, src_ip=attacker_ip, dst_ip=server_ip,
                              src_port=port, dst_port=9999, flags="ACK")
            self.ctrl.packet_in_handler(MockEvent(ack_msg))
            self.assertFalse(self.ctrl.detector.is_blocked(attacker_ip))

        # 6th connection triggers breach (threshold is 5)
        syn6 = MockMsg(self.dp, in_port=3, src_ip=attacker_ip, dst_ip=server_ip,
                       src_port=45006, dst_port=9999, flags="SYN")
        self.ctrl.packet_in_handler(MockEvent(syn6))

        self.assertTrue(self.ctrl.detector.is_blocked(attacker_ip))
        info = self.ctrl.detector.blocked_hosts[attacker_ip]
        self.assertEqual(info["rule_name"], "RAPID_RECONNECT")

    def test_packet_in_half_open_breach(self):
        """Simulate incomplete handshakes (SYNs with no completing ACKs) -> triggers HALF_OPEN."""
        self.ctrl.detector.rules["SYN_RATE"].threshold = 50  # Isolate HALF_OPEN
        self.ctrl.detector.rules["RAPID_RECONNECT"].threshold = 50
        self.ctrl.detector.rules["HALF_OPEN"].threshold = 3
        self.ctrl.detector.rules["HALF_OPEN"].window_seconds = 10.0

        attacker_ip = "10.0.0.3"
        server_ip = "10.0.0.1"

        # Send 3 uncompleted SYNs
        for i in range(1, 4):
            syn_msg = MockMsg(self.dp, in_port=3, src_ip=attacker_ip, dst_ip=server_ip,
                              src_port=48000 + i, dst_port=9999, flags="SYN")
            self.ctrl.packet_in_handler(MockEvent(syn_msg))
            self.assertFalse(self.ctrl.detector.is_blocked(attacker_ip))

        # 4th uncompleted SYN triggers breach (threshold is 3)
        syn4 = MockMsg(self.dp, in_port=3, src_ip=attacker_ip, dst_ip=server_ip,
                       src_port=48004, dst_port=9999, flags="SYN")
        self.ctrl.packet_in_handler(MockEvent(syn4))

        self.assertTrue(self.ctrl.detector.is_blocked(attacker_ip))
        info = self.ctrl.detector.blocked_hosts[attacker_ip]
        self.assertEqual(info["rule_name"], "HALF_OPEN")

    def test_normal_client_remains_unblocked(self):
        """Normal client h2 sending periodic completed connections is never quarantined."""
        h2_ip = "10.0.0.2"
        server_ip = "10.0.0.1"

        for i in range(1, 4):
            port = 52000 + i
            syn = MockMsg(self.dp, in_port=2, src_ip=h2_ip, dst_ip=server_ip,
                          src_port=port, dst_port=9999, flags="SYN")
            self.ctrl.packet_in_handler(MockEvent(syn))
            ack = MockMsg(self.dp, in_port=2, src_ip=h2_ip, dst_ip=server_ip,
                          src_port=port, dst_port=9999, flags="ACK")
            self.ctrl.packet_in_handler(MockEvent(ack))
            self.assertFalse(self.ctrl.detector.is_blocked(h2_ip))

    def test_manual_unblock_restores_traffic(self):
        """Manual unblock purges Priority 100 DROP flow and clears detector state."""
        ip = "10.0.0.3"
        self.ctrl.manual_block("h3")
        self.assertTrue(self.ctrl.detector.is_blocked(ip))

        res = self.ctrl.manual_unblock(ip)
        self.assertEqual(res["status"], "unblocked")
        self.assertFalse(self.ctrl.detector.is_blocked(ip))

        # DROP flows for 10.0.0.3 must be removed
        drop_flows = [f for f in self.ctrl.active_flows if f["priority"] == 100 and ip in str(f["match_str"])]
        self.assertEqual(len(drop_flows), 0)


if __name__ == "__main__":
    unittest.main()

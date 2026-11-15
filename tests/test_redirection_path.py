#!/usr/bin/env python3
"""
test_redirection_path.py

Unit and behavioral tests for transparent two-way OpenFlow redirection in ADG.
Validates forward NAT, reverse NAT, explicit port output (preventing OVS MAC learning poisoning),
scope enforcement, and strict deletion across all policy transitions.
"""

import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../controller')))

from os_ken.ofproto import ofproto_v1_3 as ofp, ofproto_v1_3_parser as ofp_parser
from os_ken.lib.packet import packet, ethernet, ipv4, tcp
from flow import FlowInstaller, ADG_IP_POLICY_COOKIE, IP_POLICY_PRIORITY
from policy import Action, DeceptionConfig, DeceptionScopeConfig
from detector import TrustChangeDetector


class FakeSwitch:
    """Simulates OVS OpenFlow 1.3 switch table."""

    def __init__(self, dpid=1):
        self.id = dpid
        self.ofproto = ofp
        self.ofproto_parser = ofp_parser
        self.table = {}
        self.sent = []

    def send_msg(self, msg):
        self.sent.append(msg)
        if not isinstance(msg, ofp_parser.OFPFlowMod):
            return
        key = (msg.priority, tuple(sorted(msg.match.items())))
        if msg.command == ofp.OFPFC_ADD:
            self.table[key] = msg
        elif msg.command == ofp.OFPFC_DELETE_STRICT:
            self.table.pop(key, None)
        elif msg.command == ofp.OFPFC_DELETE:
            fields = set(msg.match.items())
            for k in [k for k in list(self.table.keys()) if fields <= set(k[1])]:
                del self.table[k]


class TestRedirectionPath(unittest.TestCase):
    def setUp(self):
        self.logger = MagicMock()
        self.installer = FlowInstaller(self.logger)
        self.sw = FakeSwitch(1)
        self.client_ip = "10.0.0.2"
        self.target_info = {
            "target_id": "target-1",
            "protected_ip": "10.0.0.1",
            "protected_port": 80,
            "protected_mac": "00:00:00:00:00:01",
            "hp_ip": "10.0.0.3",
            "hp_mac": "00:00:00:00:00:03",
            "hp_port": 8888,
            "hp_out_port": 3,
            "client_out_port": 2,
        }

    def test_install_redirect_flow_creates_forward_and_reverse_rules(self):
        self.installer.install_ip_policy_flow(self.sw, self.client_ip, Action.REDIRECT, target_info=self.target_info)

        # Check forward rule
        fwd_match = tuple(sorted([
            ("eth_type", 0x0800),
            ("ip_proto", 6),
            ("ipv4_src", "10.0.0.2"),
            ("ipv4_dst", "10.0.0.1"),
            ("tcp_dst", 80),
        ]))
        fwd_key = (150, fwd_match)
        self.assertIn(fwd_key, self.sw.table, "Forward redirection flow must be installed at priority 150")

        fwd_flow = self.sw.table[fwd_key]
        actions = fwd_flow.instructions[0].actions
        # Verify set_field actions
        set_fields = [a for a in actions if isinstance(a, ofp_parser.OFPActionSetField)]
        self.assertEqual(len(set_fields), 3)
        self.assertEqual(fwd_flow.cookie, ADG_IP_POLICY_COOKIE)

        # Check reverse rule
        rev_match = tuple(sorted([
            ("eth_type", 0x0800),
            ("ip_proto", 6),
            ("ipv4_src", "10.0.0.3"),
            ("ipv4_dst", "10.0.0.2"),
            ("tcp_src", 8888),
        ]))
        rev_key = (150, rev_match)
        self.assertIn(rev_key, self.sw.table, "Reverse redirection flow must be installed at priority 150")

        rev_flow = self.sw.table[rev_key]
        rev_actions = rev_flow.instructions[0].actions

        # CRITICAL VERIFICATION: Output action in reverse flow MUST be explicit client port (port 2),
        # NEVER OFPP_NORMAL, to prevent OVS MAC learning table from poisoning h1's MAC on honeypot port.
        output_action = [a for a in rev_actions if isinstance(a, ofp_parser.OFPActionOutput)][0]
        self.assertEqual(output_action.port, 2, "Reverse flow must output explicitly to client port 2")
        self.assertNotEqual(output_action.port, ofp.OFPP_NORMAL, "Reverse flow must NEVER output to OFPP_NORMAL")

    def test_transition_redirect_to_allow_removes_both_rules(self):
        # 1. Install REDIRECT
        self.installer.install_ip_policy_flow(self.sw, self.client_ip, Action.REDIRECT, target_info=self.target_info)
        self.assertEqual(len(self.sw.table), 2)

        # 2. Recover to ALLOW
        self.installer.install_ip_policy_flow(self.sw, self.client_ip, Action.ALLOW, target_info=self.target_info)
        self.assertEqual(len(self.sw.table), 0, "ALLOW must strictly remove both forward and reverse redirect rules")

    def test_transition_redirect_to_drop_removes_redirect_and_installs_drop(self):
        # 1. Install REDIRECT
        self.installer.install_ip_policy_flow(self.sw, self.client_ip, Action.REDIRECT, target_info=self.target_info)

        # 2. Drop to DROP (trust < 40)
        self.installer.install_ip_policy_flow(self.sw, self.client_ip, Action.DROP, target_info=self.target_info)

        # Verify only drop rule (Priority 200) exists
        self.assertEqual(len(self.sw.table), 1)
        drop_key = list(self.sw.table.keys())[0]
        self.assertEqual(drop_key[0], 200)
        drop_flow = self.sw.table[drop_key]
        self.assertEqual(drop_flow.instructions[0].actions, [])

    def test_transition_drop_to_redirect_replaces_drop_with_redirect(self):
        # 1. Start in DROP
        self.installer.install_ip_policy_flow(self.sw, self.client_ip, Action.DROP, target_info=self.target_info)
        self.assertEqual(len(self.sw.table), 1)

        # 2. Transition to REDIRECT
        self.installer.install_ip_policy_flow(self.sw, self.client_ip, Action.REDIRECT, target_info=self.target_info)
        self.assertEqual(len(self.sw.table), 2)
        priorities = [k[0] for k in self.sw.table.keys()]
        self.assertEqual(priorities, [150, 150])

    def test_unrelated_traffic_not_redirected(self):
        # Forward rule matches exact destination 10.0.0.1:80
        self.installer.install_ip_policy_flow(self.sw, self.client_ip, Action.REDIRECT, target_info=self.target_info)

        # Packet to 10.0.0.99:53 does NOT match the forward redirect rule
        unrelated_match = tuple(sorted([
            ("eth_type", 0x0800),
            ("ip_proto", 17),
            ("ipv4_src", "10.0.0.2"),
            ("ipv4_dst", "10.0.0.99"),
            ("udp_dst", 53),
        ]))
        self.assertNotIn((150, unrelated_match), self.sw.table)


if __name__ == '__main__':
    unittest.main()

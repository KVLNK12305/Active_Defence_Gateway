#!/usr/bin/env python3
"""
test_mtd.py

Unit and behavioral tests for Moving Target Defense (MTD) Manager.
Validates target cycling, connection preservation across rotation,
ordered OpenFlow updates, drain/expiry lifecycle, and transition latency metrics.
"""

import os
import sys
import time
import unittest
from unittest.mock import MagicMock

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../controller')))

from mtd import MTDManager, MTDTarget, MTDRollbackError
from policy import Action
from flow import FlowInstaller, IP_POLICY_PRIORITY
from os_ken.ofproto import ofproto_v1_3 as ofp, ofproto_v1_3_parser as ofp_parser


class FakeSwitch:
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


class TestMTDManager(unittest.TestCase):
    def setUp(self):
        self.targets = [
            MTDTarget("target-1", "10.0.0.3", "00:00:00:00:00:03", 8888),
            MTDTarget("target-2", "10.0.0.3", "00:00:00:00:00:03", 8889),
            MTDTarget("target-3", "10.0.0.3", "00:00:00:00:00:03", 8890),
        ]
        self.mtd = MTDManager(targets=self.targets, drain_timeout_s=1.0)
        self.sw = FakeSwitch(1)
        self.controller = MagicMock()
        self.controller.datapaths = {1: self.sw}
        self.controller.flow_installer = FlowInstaller(MagicMock())
        self.controller.detector.installed = {(1, "10.0.0.2"): (Action.REDIRECT, "target-1")}
        self.controller.ip_to_mac = {"10.0.0.2": "00:00:00:00:00:02"}
        self.controller.mac_to_port = {1: {"00:00:00:00:00:02": 2}}

    def test_target_cycling(self):
        self.assertEqual(self.mtd.current_target.target_id, "target-1")
        old, new = self.mtd.rotate_target(self.controller)
        self.assertEqual(old.target_id, "target-1")
        self.assertEqual(new.target_id, "target-2")
        self.assertEqual(self.mtd.current_target.target_id, "target-2")

        old2, new2 = self.mtd.rotate_target(self.controller)
        self.assertEqual(old2.target_id, "target-2")
        self.assertEqual(new2.target_id, "target-3")

        # Wraps around
        old3, new3 = self.mtd.rotate_target(self.controller)
        self.assertEqual(new3.target_id, "target-1")

    def test_connection_preservation_across_rotation(self):
        # Register active session for target-1
        self.mtd.register_session("10.0.0.2", 49152, "target-1")

        # Rotate target
        old, new = self.mtd.rotate_target(self.controller)
        self.assertEqual(new.target_id, "target-2")

        # target-1 must be in draining targets to preserve the connection
        self.assertIn("target-1", self.mtd.draining_targets)

        # Recheck drain: target-1 is NOT expired while connection is active and within timeout
        self.mtd.check_drain_expiry(self.controller)
        self.assertIn("target-1", self.mtd.draining_targets)

        # Release session
        self.mtd.release_session("10.0.0.2", 49152)

        # Now target-1 has 0 connections, check_drain_expiry will reap it
        self.mtd.check_drain_expiry(self.controller)
        self.assertNotIn("target-1", self.mtd.draining_targets)

    def test_switch_rules_updated_on_rotation(self):
        # Initial forward and reverse rules on switch for target-1
        self.controller.flow_installer.install_ip_policy_flow(
            self.sw, "10.0.0.2", Action.REDIRECT,
            target_info={"hp_ip": "10.0.0.3", "hp_port": 8888, "hp_mac": "00:00:00:00:00:03",
                         "protected_ip": "10.0.0.1", "protected_port": 80, "protected_mac": "00:00:00:00:00:01",
                         "client_out_port": 2, "hp_out_port": 3}
        )

        # Rotate to target-2 (port 8889)
        self.mtd.rotate_target(self.controller)

        # Verify new reverse rule for target-2 (8889) was installed
        rev_match_8889 = tuple(sorted([
            ("eth_type", 0x0800),
            ("ip_proto", 6),
            ("ipv4_src", "10.0.0.3"),
            ("ipv4_dst", "10.0.0.2"),
            ("tcp_src", 8889),
        ]))
        self.assertIn((150, rev_match_8889), self.sw.table)

        # Verify forward rule was updated to rewrite to 8889
        fwd_match = tuple(sorted([
            ("eth_type", 0x0800),
            ("ip_proto", 6),
            ("ipv4_src", "10.0.0.2"),
            ("ipv4_dst", "10.0.0.1"),
            ("tcp_dst", 80),
        ]))
        fwd_flow = self.sw.table[(150, fwd_match)]
        actions = fwd_flow.instructions[0].actions
        tcp_set = [a for a in actions if isinstance(a, ofp_parser.OFPActionSetField) and getattr(a, "key", None) == "tcp_dst" and getattr(a, "value", None) == 8889]
        self.assertTrue(len(tcp_set) > 0, "Forward flow must rewrite destination port to 8889")

    def test_transition_latency_recorded(self):
        self.mtd.rotate_target(self.controller)
        self.assertEqual(len(self.mtd.history), 1)
        record = self.mtd.history[0]
        self.assertEqual(record.old_target_id, "target-1")
        self.assertEqual(record.new_target_id, "target-2")
        self.assertGreaterEqual(record.transition_latency_ms, 0.0)
        self.assertLess(record.transition_latency_ms, 50.0)  # Transition must be sub-50ms

    def test_connection_specific_flow_pinning_on_rotation(self):
        # Register active session C1 on target-1
        self.mtd.register_session("10.0.0.2", 45678, "target-1")

        # Rotate target
        self.mtd.rotate_target(self.controller)

        # Check priority 160 pinned forward flow for C1
        fwd_prio160 = tuple(sorted([
            ("eth_type", 0x0800),
            ("ip_proto", 6),
            ("ipv4_src", "10.0.0.2"),
            ("ipv4_dst", "10.0.0.1"),
            ("tcp_src", 45678),
            ("tcp_dst", 80),
        ]))
        self.assertIn((160, fwd_prio160), self.sw.table, "Priority 160 forward flow must be installed for active session C1")
        actions = self.sw.table[(160, fwd_prio160)].instructions[0].actions
        tcp_set = [a for a in actions if isinstance(a, ofp_parser.OFPActionSetField) and getattr(a, "key", None) == "tcp_dst" and getattr(a, "value", None) == 8888]
        self.assertTrue(len(tcp_set) > 0, "Priority 160 flow must preserve destination port 8888 for C1")

        # Check priority 160 pinned reverse flow for C1
        rev_prio160 = tuple(sorted([
            ("eth_type", 0x0800),
            ("ip_proto", 6),
            ("ipv4_src", "10.0.0.3"),
            ("ipv4_dst", "10.0.0.2"),
            ("tcp_src", 8888),
            ("tcp_dst", 45678),
        ]))
        self.assertIn((160, rev_prio160), self.sw.table, "Priority 160 reverse flow must be installed for active session C1")

    def test_rotation_rollback_on_datapath_failure(self):
        failing_sw = MagicMock()
        failing_sw.id = 2
        failing_sw.ofproto = ofp
        failing_sw.ofproto_parser = ofp_parser
        failing_sw.send_msg.side_effect = RuntimeError("Datapath hardware link down")

        self.controller.datapaths[2] = failing_sw
        self.controller.detector.installed[(2, "10.0.0.2")] = (Action.REDIRECT, "target-1")

        # Rotate target should fail and raise RuntimeError
        with self.assertRaises(RuntimeError):
            self.mtd.rotate_target(self.controller)

        # Target index must NOT have advanced
        self.assertEqual(self.mtd.current_target.target_id, "target-1", "Target must rollback to target-1 on failure")
        self.assertNotIn("target-1", self.mtd.draining_targets, "Draining state must rollback on failure")
        self.assertFalse(self.mtd.is_degraded, "Rollback success must keep is_degraded=False")

    def test_rotation_double_failure_reports_degraded_inconsistent(self):
        # Datapath 1 succeeds during rotation, but fails during rollback
        # Datapath 2 fails during rotation
        sw1 = MagicMock()
        sw1.id = 1
        sw1.ofproto = ofp
        sw1.ofproto_parser = ofp_parser
        call_count = {"val": 0}
        def sw1_send_msg(msg):
            call_count["val"] += 1
            if call_count["val"] > 2:  # After initial rotation FlowMods, fail during rollback
                raise RuntimeError("Datapath 1 hardware dropped during rollback")
        sw1.send_msg.side_effect = sw1_send_msg

        sw2 = MagicMock()
        sw2.id = 2
        sw2.ofproto = ofp
        sw2.ofproto_parser = ofp_parser
        sw2.send_msg.side_effect = RuntimeError("Datapath 2 link down during rotation")

        self.controller.datapaths = {1: sw1, 2: sw2}
        self.controller.detector.installed[(1, "10.0.0.2")] = (Action.REDIRECT, "target-1")
        self.controller.detector.installed[(2, "10.0.0.2")] = (Action.REDIRECT, "target-1")

        with self.assertRaises(MTDRollbackError) as ctx:
            self.mtd.rotate_target(self.controller)

        # Confirm that the controller reports degraded/inconsistent state
        self.assertTrue(self.mtd.is_degraded, "Controller/MTD must report degraded state on double failure")
        self.assertIn("INCONSISTENT/DEGRADED", str(ctx.exception))
        # Ensure it does not claim rollback succeeded
        self.assertNotIn("rollback to target-1 succeeded", str(ctx.exception).lower())

    def test_session_registration_and_idempotency(self):
        # Initial registration of TCP session
        self.mtd.register_session("10.0.0.2", 54321, "target-1")
        self.assertIn(("10.0.0.2", 54321), self.mtd.active_sessions)
        self.assertEqual(self.mtd.active_sessions[("10.0.0.2", 54321)], "target-1")

        # Duplicate registration (e.g. TCP SYN retransmit) must not overwrite or clobber target mapping
        self.mtd.register_session("10.0.0.2", 54321, "target-2")
        self.assertEqual(self.mtd.active_sessions[("10.0.0.2", 54321)], "target-1")

    def test_session_release_purges_prio160_rules(self):
        self.mtd.register_session("10.0.0.2", 54321, "target-1")
        # Rotate target to install priority 160 pinned rules
        self.mtd.rotate_target(self.controller)

        # Verify priority 160 rule exists in switch table
        fwd_prio160 = tuple(sorted([
            ("eth_type", 0x0800),
            ("ip_proto", 6),
            ("ipv4_src", "10.0.0.2"),
            ("ipv4_dst", "10.0.0.1"),
            ("tcp_src", 54321),
            ("tcp_dst", 80),
        ]))
        self.assertIn((160, fwd_prio160), self.sw.table)

        # Release session with controller passed
        self.mtd.release_session("10.0.0.2", 54321, controller=self.controller)
        self.assertNotIn(("10.0.0.2", 54321), self.mtd.active_sessions)

        # Check that OFPFC_DELETE messages were sent to datapath
        delete_mods = [m for m in self.sw.sent if isinstance(m, ofp_parser.OFPFlowMod) and m.command == ofp.OFPFC_DELETE and m.priority == 160]
        self.assertGreaterEqual(len(delete_mods), 2, "Must send priority 160 OFPFC_DELETE flow mods for forward and reverse directions")


if __name__ == '__main__':
    unittest.main()

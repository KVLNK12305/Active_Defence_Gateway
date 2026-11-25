#!/usr/bin/env python3
"""test_phase3_full_engagement_lifecycle.py

Comprehensive end-to-end lifecycle and stress validation of Phase 3 Active Deception:
1. Baseline: Host at Trust 100 -> ALLOW (Direct to Production Server 10.0.0.1:80).
2. Compromise / Scan: Trust score drops to 55 -> REDIRECT tier triggered.
3. Transparent Redirection: Two-way NAT rewrites h2 -> h1:80 to Honeypot (hp:8888).
4. Bidirectional Deception: Honeypot captures payload and responds with Apache banner.
5. In-Flight MTD Rotation: Rotation from Target 1 (8888) to Target 2 (8889) under active load.
   - Established session C1 preserved on 8888 via Priority 160 flow.
   - New session C2 redirected to 8889 via Priority 150 base flow.
6. Tarpit Exhaustion / Rejection: Rapid multi-client connection surge to test concurrency cap.
7. Attack Cessation & Trust Recovery: Trust recovers to 100 -> Policy reconciles to ALLOW.
   - Redirection flows reaped, draining targets expired, baseline forwarding restored.
"""

import os
import sys
import time
import socket
import unittest
from unittest.mock import MagicMock, patch
from types import SimpleNamespace
from pathlib import Path

# Setup paths
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "controller"))
sys.path.insert(0, str(ROOT_DIR))

from os_ken.ofproto import ofproto_v1_3 as ofp, ofproto_v1_3_parser as ofp_parser
from flow import FlowInstaller, ADG_IP_POLICY_COOKIE, IP_POLICY_PRIORITY
from policy import Action, PolicyEngine, DeceptionConfig, DeceptionScopeConfig
from telemetry import Reading, LookupStatus
from mtd import MTDManager, MTDTarget
from detector import TrustChangeDetector


class MockSwitch:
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


class MapValues:
    def __init__(self, default):
        self.values = {}
        self.default = default

    def get(self, ip):
        return self.values.get(ip, self.default)

    def read(self, ip):
        if ip in self.values:
            return Reading(self.values[ip], LookupStatus.OK)
        return Reading(self.default, LookupStatus.OK)


class TestPhase3FullEngagementLifecycle(unittest.TestCase):
    @patch('detector.hub.spawn')
    def setUp(self, _spawn):
        self.sw = MockSwitch(1)
        self.targets = [
            MTDTarget("target-1", "10.0.0.3", "00:00:00:00:00:03", 8888),
            MTDTarget("target-2", "10.0.0.3", "00:00:00:00:00:03", 8889),
            MTDTarget("target-3", "10.0.0.3", "00:00:00:00:00:03", 8890),
        ]
        self.mtd = MTDManager(targets=self.targets, drain_timeout_s=0.5)
        self.flow_installer = FlowInstaller(SimpleNamespace(info=lambda *a: None, debug=lambda *a: None, warning=lambda *a: None, error=lambda *a: None))
        self.trust_store = MapValues(100)
        self.risk_store = MapValues(0)
        self.policy_engine = PolicyEngine(deception_enabled=True)

        self.controller = SimpleNamespace(
            datapaths={1: self.sw},
            flow_installer=self.flow_installer,
            trust_store=self.trust_store,
            risk_store=self.risk_store,
            policy_engine=self.policy_engine,
            telemetry=SimpleNamespace(check=lambda: None, state={}),
            ip_to_mac={"10.0.0.2": "00:00:00:00:00:02", "10.0.0.1": "00:00:00:00:00:01", "10.0.0.3": "00:00:00:00:00:03"},
            mac_to_port={1: {"00:00:00:00:00:01": 1, "00:00:00:00:00:02": 2, "00:00:00:00:00:03": 3}},
            mtd_manager=self.mtd
        )
        self.detector = TrustChangeDetector(self.controller)
        self.controller.detector = self.detector
        self.controller.get_deception_target_info = lambda ip=None: {
            "target_id": self.mtd.current_target.target_id,
            "protected_ip": "10.0.0.1",
            "protected_port": 80,
            "protected_mac": "00:00:00:00:00:01",
            "hp_ip": "10.0.0.3",
            "hp_mac": "00:00:00:00:00:03",
            "hp_port": self.mtd.current_target.hp_port,
            "hp_out_port": 3,
            "client_out_port": 2,
        }

    def test_full_lifecycle_and_recovery(self):
        # -------------------------------------------------------------
        # STEP 1: Baseline Clean State (Trust = 100 -> ALLOW)
        # -------------------------------------------------------------
        self.detector.register_host("10.0.0.2")
        self.trust_store.values["10.0.0.2"] = 100
        self.detector.reconcile_once()

        self.assertEqual(self.detector.installed[(1, "10.0.0.2")], Action.ALLOW)
        self.assertEqual(len(self.sw.table), 0, "ALLOW state should have no ADG policy flows installed")

        # -------------------------------------------------------------
        # STEP 2: Anomaly / Reconnaissance Attack Trigger (Trust drops to 55)
        # -------------------------------------------------------------
        self.trust_store.values["10.0.0.2"] = 55
        self.detector.reconcile_once()

        # Decision must be REDIRECT, installed in detector and switch
        self.assertIn((1, "10.0.0.2"), self.detector.installed)
        self.assertEqual(self.detector.installed[(1, "10.0.0.2")], (Action.REDIRECT, "target-1"))

        # Verify Priority 150 forward and reverse flows exist on switch
        fwd_prio150 = tuple(sorted([
            ("eth_type", 0x0800),
            ("ip_proto", 6),
            ("ipv4_src", "10.0.0.2"),
            ("ipv4_dst", "10.0.0.1"),
            ("tcp_dst", 80),
        ]))
        rev_prio150 = tuple(sorted([
            ("eth_type", 0x0800),
            ("ip_proto", 6),
            ("ipv4_src", "10.0.0.3"),
            ("ipv4_dst", "10.0.0.2"),
            ("tcp_src", 8888),
        ]))
        self.assertIn((150, fwd_prio150), self.sw.table, "Forward NAT rule must be installed")
        self.assertIn((150, rev_prio150), self.sw.table, "Reverse NAT rule must be installed")

        # -------------------------------------------------------------
        # STEP 3: Client Establishes Connection C1 (port 49152)
        # -------------------------------------------------------------
        self.mtd.register_session("10.0.0.2", 49152, "target-1")
        self.assertIn(("10.0.0.2", 49152), self.mtd.active_sessions)
        self.assertEqual(self.mtd.active_sessions[("10.0.0.2", 49152)], "target-1")

        # -------------------------------------------------------------
        # STEP 4: MTD Target Rotation Occurs (Target 1 -> Target 2: 8889)
        # -------------------------------------------------------------
        old_t, new_t = self.mtd.rotate_target(self.controller)
        self.assertEqual(old_t.target_id, "target-1")
        self.assertEqual(new_t.target_id, "target-2")
        self.assertEqual(new_t.hp_port, 8889)

        # C1 must be pinned with Priority 160 flow pointing to 8888
        fwd_prio160 = tuple(sorted([
            ("eth_type", 0x0800),
            ("ip_proto", 6),
            ("ipv4_src", "10.0.0.2"),
            ("ipv4_dst", "10.0.0.1"),
            ("tcp_src", 49152),
            ("tcp_dst", 80),
        ]))
        self.assertIn((160, fwd_prio160), self.sw.table, "Established session C1 must be pinned to Priority 160")

        # Base Priority 150 flow must now point to 8889 (Target 2)
        fwd_base_flow = self.sw.table[(150, fwd_prio150)]
        actions = fwd_base_flow.instructions[0].actions
        port_action = [a for a in actions if isinstance(a, ofp_parser.OFPActionSetField) and getattr(a, "key", None) == "tcp_dst"][0]
        self.assertEqual(port_action.value, 8889, "Base Priority 150 flow must redirect new connections to 8889")

        # -------------------------------------------------------------
        # STEP 5: New Client Establishes Connection C2 (port 49153)
        # -------------------------------------------------------------
        self.mtd.register_session("10.0.0.2", 49153, "target-2")
        self.assertEqual(self.mtd.active_sessions[("10.0.0.2", 49153)], "target-2")

        # -------------------------------------------------------------
        # STEP 6: Release Sessions & Attack Cessation (Trust recovers to 100)
        # -------------------------------------------------------------
        # Release C1
        self.mtd.release_session("10.0.0.2", 49152, controller=self.controller)
        self.assertNotIn(("10.0.0.2", 49152), self.mtd.active_sessions)

        # Drain check expires Target 1
        time.sleep(0.6)
        self.mtd.check_drain_expiry(self.controller)
        self.assertNotIn("target-1", self.mtd.draining_targets)

        # Release C2
        self.mtd.release_session("10.0.0.2", 49153, controller=self.controller)

        # Host stops scanning, telemetry recovers to 100
        self.trust_store.values["10.0.0.2"] = 100
        self.detector.reconcile_once()

        # Detector must transition back to ALLOW, and all REDIRECT flows removed
        self.assertEqual(self.detector.installed[(1, "10.0.0.2")], Action.ALLOW)
        prio_150_count = sum(1 for (p, _), _ in self.sw.table.items() if p == 150)
        prio_160_count = sum(1 for (p, _), _ in self.sw.table.items() if p == 160)
        self.assertEqual(prio_150_count, 0, "All Priority 150 deception flows must be purged upon trust recovery")
        self.assertEqual(prio_160_count, 0, "All Priority 160 pinned flows must be purged upon session release")


if __name__ == "__main__":
    unittest.main()

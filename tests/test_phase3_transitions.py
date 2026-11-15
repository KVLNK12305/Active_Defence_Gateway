"""Phase 3 Comprehensive State Transition Integration Test Suite.

Simulates the switch flow table across all 7x7 state transitions:
  ALLOW <-> REDIRECT
  REDIRECT <-> DROP
  REDIRECT <-> MIRROR
  REDIRECT -> REDIRECT (MTD target change)

Verifies:
1. At every step, OVS table has zero contradictory rules.
2. Strict deletion cleans up all stale rules.
3. Unrelated rules (table-miss, ARP, L2 forwarding) remain intact.
4. Idempotent reconciliation in steady state.
"""
import unittest
import sys
import os
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../controller')))

from os_ken.ofproto import ofproto_v1_3 as ofp, ofproto_v1_3_parser as ofp_parser
from detector import TrustChangeDetector
from flow import FlowInstaller, ADG_IP_POLICY_COOKIE, IP_POLICY_PRIORITY
from policy import Action, PolicyEngine, DeceptionConfig
from mtd import MTDManager, MTDTarget
from telemetry import Reading, LookupStatus


CLIENT_IP = "10.0.0.2"
CLIENT_MAC = "00:00:00:00:00:02"
PROTECTED_IP = "10.0.0.1"
PROTECTED_MAC = "00:00:00:00:00:01"
HONEYPOT_IP = "10.0.0.3"
HONEYPOT_MAC = "00:00:00:00:00:03"
UNRELATED_IP = "10.0.0.99"


class FakeSwitch:
    """Simulated OpenFlow 1.3 switch with table-level FlowMod support."""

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
            for k in [k for k in self.table if fields <= set(k[1])]:
                del self.table[k]

    def add_unrelated(self, priority, **match):
        self.send_msg(ofp_parser.OFPFlowMod(datapath=self, priority=priority,
                                            match=ofp_parser.OFPMatch(**match)))

    def get_rules_for_host(self, ip=CLIENT_IP):
        """Returns all rules where ip appears as ipv4_src or ipv4_dst."""
        matching = []
        for (priority, match_items), flow in self.table.items():
            match_dict = dict(match_items)
            if match_dict.get("ipv4_src") == ip or match_dict.get("ipv4_dst") == ip:
                matching.append((priority, match_dict, flow))
        return matching


class MapValues:
    """Mock store for Trust/Risk readings."""

    def __init__(self, default):
        self.values = {}
        self.default = default

    def get(self, ip):
        return self.values.get(ip, self.default)

    def read(self, ip):
        if ip in self.values:
            return Reading(self.values[ip], LookupStatus.OK)
        return Reading(self.default, LookupStatus.OK)


class TestPhase3Transitions(unittest.TestCase):
    @patch('detector.hub.spawn')
    def setUp(self, _spawn):
        self.sw = FakeSwitch(1)
        self.trust = MapValues(100)
        self.risk = MapValues(0)

        targets = [
            MTDTarget("target-1", HONEYPOT_IP, HONEYPOT_MAC, 8888),
            MTDTarget("target-2", HONEYPOT_IP, HONEYPOT_MAC, 8889),
            MTDTarget("target-3", HONEYPOT_IP, HONEYPOT_MAC, 8890),
        ]
        self.mtd = MTDManager(targets=targets, drain_timeout_s=5.0)

        # Baseline switch unrelated rules (hygiene protection)
        self.sw.add_unrelated(0)                                              # table-miss
        self.sw.add_unrelated(10, eth_dst="ff:ff:ff:ff:ff:ff")                # ARP flood
        self.sw.add_unrelated(1, in_port=1, eth_src=PROTECTED_MAC,
                              eth_dst=CLIENT_MAC)                             # learned L2 flow
        self.sw.add_unrelated(200, eth_type=0x0800, ipv4_src=UNRELATED_IP)   # unrelated host DROP
        self.unrelated_keys = set(self.sw.table.keys())

        # Setup controller namespace
        self.controller = SimpleNamespace(
            datapaths={1: self.sw},
            trust_store=self.trust,
            risk_store=self.risk,
            policy_engine=PolicyEngine(deception_enabled=True),
            flow_installer=FlowInstaller(MagicMock()),
            mtd_manager=self.mtd,
            ip_to_mac={CLIENT_IP: CLIENT_MAC, PROTECTED_IP: PROTECTED_MAC, HONEYPOT_IP: HONEYPOT_MAC},
            mac_to_port={1: {PROTECTED_MAC: 1, CLIENT_MAC: 2, HONEYPOT_MAC: 3}},
        )

        def get_deception_target_info(ip=None):
            cur = self.mtd.current_target
            return {
                "target_id": cur.target_id,
                "protected_ip": cur.protected_ip,
                "protected_port": cur.protected_port,
                "protected_mac": cur.protected_mac,
                "hp_ip": cur.hp_ip,
                "hp_mac": cur.hp_mac,
                "hp_port": cur.hp_port,
                "hp_out_port": 3,
                "client_out_port": 2,
            }

        self.controller.get_deception_target_info = get_deception_target_info
        self.det = TrustChangeDetector(self.controller)
        self.controller.detector = self.det
        self.det.register_host(CLIENT_IP)

    def _apply_state(self, state_name):
        """Applies configured state for CLIENT_IP and runs reconciliation."""
        if state_name == "ALLOW":
            self.trust.values[CLIENT_IP] = 100
            self.risk.values[CLIENT_IP] = 0
        elif state_name == "ALLOW_LOG":
            self.trust.values[CLIENT_IP] = 75
            self.risk.values[CLIENT_IP] = 0
        elif state_name == "MIRROR":
            self.trust.values[CLIENT_IP] = 100
            self.risk.values[CLIENT_IP] = 90
        elif state_name == "REDIRECT_T1":
            self.trust.values[CLIENT_IP] = 65
            self.risk.values[CLIENT_IP] = 0
            # Ensure MTD target is target-1
            self.mtd.current_idx = 0
        elif state_name == "REDIRECT_T2":
            self.trust.values[CLIENT_IP] = 55
            self.risk.values[CLIENT_IP] = 0
            # Ensure MTD target is target-2
            self.mtd.current_idx = 1
        elif state_name == "REDIRECT_HIGH_RISK":
            self.trust.values[CLIENT_IP] = 45
            self.risk.values[CLIENT_IP] = 95
            self.mtd.current_idx = 2
        elif state_name == "DROP":
            self.trust.values[CLIENT_IP] = 20
            self.risk.values[CLIENT_IP] = 0
        else:
            raise ValueError(f"Unknown state: {state_name}")

        self.det.reconcile_once()

    def _verify_state(self, state_name):
        """Verifies table rules match expectations and have NO contradictions."""
        # Unrelated rules must NEVER be removed or altered
        self.assertTrue(self.unrelated_keys <= set(self.sw.table.keys()),
                        f"Unrelated rules tampered during state {state_name}")

        rules = self.sw.get_rules_for_host(CLIENT_IP)
        priorities = [p for p, m, f in rules]

        if state_name in ("ALLOW", "ALLOW_LOG"):
            self.assertEqual(len(rules), 0,
                             f"Expected 0 ADG policy rules in {state_name}, found: {priorities}")
            self.assertEqual(self.det.installed.get((1, CLIENT_IP)), Action.ALLOW)

        elif state_name == "MIRROR":
            self.assertEqual(len(rules), 1,
                             f"Expected exactly 1 rule in MIRROR, found: {priorities}")
            p, m, flow = rules[0]
            self.assertEqual(p, 120)
            self.assertEqual(m.get("ipv4_src"), CLIENT_IP)
            self.assertEqual(self.det.installed.get((1, CLIENT_IP)), Action.MIRROR)

        elif state_name in ("REDIRECT_T1", "REDIRECT_T2", "REDIRECT_HIGH_RISK"):
            # Should have exactly 2 rules: forward NAT and reverse NAT
            self.assertEqual(len(rules), 2,
                             f"Expected exactly 2 rules (fwd+rev) in {state_name}, found: {len(rules)} ({priorities})")
            for p, m, flow in rules:
                self.assertEqual(p, 150)

            # Determine expected honeypot port
            expected_hp_port = {
                "REDIRECT_T1": 8888,
                "REDIRECT_T2": 8889,
                "REDIRECT_HIGH_RISK": 8890,
            }[state_name]

            expected_tid = {
                "REDIRECT_T1": "target-1",
                "REDIRECT_T2": "target-2",
                "REDIRECT_HIGH_RISK": "target-3",
            }[state_name]

            fwd_found = False
            rev_found = False
            for p, m, flow in rules:
                if m.get("ipv4_src") == CLIENT_IP and m.get("ipv4_dst") == PROTECTED_IP:
                    fwd_found = True
                    self.assertEqual(m.get("tcp_dst"), 80)
                    # Verify action rewrites to honeypot
                    actions = flow.instructions[0].actions
                    dst_ip_set = [a for a in actions if getattr(a, "key", None) == "ipv4_dst" and getattr(a, "value", None) == HONEYPOT_IP]
                    dst_port_set = [a for a in actions if getattr(a, "key", None) == "tcp_dst" and getattr(a, "value", None) == expected_hp_port]
                    self.assertEqual(len(dst_ip_set), 1, "Forward flow missing ipv4_dst rewrite")
                    self.assertEqual(len(dst_port_set), 1, f"Forward flow missing tcp_dst rewrite to {expected_hp_port}")

                elif m.get("ipv4_src") == HONEYPOT_IP and m.get("ipv4_dst") == CLIENT_IP:
                    rev_found = True
                    self.assertEqual(m.get("tcp_src"), expected_hp_port)
                    # Verify action rewrites to protected host
                    actions = flow.instructions[0].actions
                    src_ip_set = [a for a in actions if getattr(a, "key", None) == "ipv4_src" and getattr(a, "value", None) == PROTECTED_IP]
                    src_port_set = [a for a in actions if getattr(a, "key", None) == "tcp_src" and getattr(a, "value", None) == 80]
                    self.assertEqual(len(src_ip_set), 1, "Reverse flow missing ipv4_src rewrite")
                    self.assertEqual(len(src_port_set), 1, "Reverse flow missing tcp_src rewrite to 80")

            self.assertTrue(fwd_found, f"Forward flow missing in {state_name}")
            self.assertTrue(rev_found, f"Reverse flow missing in {state_name}")
            self.assertEqual(self.det.installed.get((1, CLIENT_IP)), (Action.REDIRECT, expected_tid))

        elif state_name == "DROP":
            self.assertEqual(len(rules), 1,
                             f"Expected exactly 1 rule in DROP, found: {priorities}")
            p, m, flow = rules[0]
            self.assertEqual(p, 200)
            self.assertEqual(m.get("ipv4_src"), CLIENT_IP)
            self.assertEqual(self.det.installed.get((1, CLIENT_IP)), Action.DROP)

    def test_all_7x7_transitions(self):
        """Exhaustively tests all 49 (7x7) pairwise transitions."""
        states = [
            "ALLOW",
            "ALLOW_LOG",
            "MIRROR",
            "REDIRECT_T1",
            "REDIRECT_T2",
            "REDIRECT_HIGH_RISK",
            "DROP",
        ]

        for s_from in states:
            for s_to in states:
                with self.subTest(transition=f"{s_from} -> {s_to}"):
                    # Apply initial state
                    self._apply_state(s_from)
                    self._verify_state(s_from)

                    # Transition to target state
                    self._apply_state(s_to)
                    self._verify_state(s_to)

                    # Verify idempotency: repeated reconcile does not mutate table or send messages
                    sent_before = len(self.sw.sent)
                    self.det.reconcile_once()
                    self.assertEqual(len(self.sw.sent), sent_before,
                                     f"Reconciliation after {s_from} -> {s_to} was not idempotent")

    def test_multi_cycle_flapping_stability(self):
        """Simulates rapid oscillation between REDIRECT, DROP, ALLOW, and MIRROR."""
        flapping_sequence = [
            "REDIRECT_T1", "DROP", "REDIRECT_T2", "ALLOW", "MIRROR",
            "REDIRECT_T1", "ALLOW_LOG", "REDIRECT_HIGH_RISK", "DROP", "ALLOW"
        ]
        for idx, state in enumerate(flapping_sequence):
            self._apply_state(state)
            self._verify_state(state)

    def test_mtd_rotation_preserves_established_session_and_drains(self):
        """Simulates MTD target rotation with active session preservation and drain expiry."""
        # 1. Start in REDIRECT_T1 (target-1 on port 8888)
        self._apply_state("REDIRECT_T1")
        self._verify_state("REDIRECT_T1")

        # 2. Register an established TCP session from client port 49152
        self.mtd.register_session(CLIENT_IP, 49152, "target-1")

        # 3. Trigger MTD rotation to target-2 (port 8889)
        self.mtd.rotate_target(self.controller)

        # 4. Check table:
        # Forward rule should point to target-2 (8889)
        # Reverse rule for target-2 (8889) is installed
        # Reverse rule for target-1 (8888) is PRESERVED because target-1 is draining with active session
        rules = self.sw.get_rules_for_host(CLIENT_IP)
        rev_ports = [m.get("tcp_src") for p, m, f in rules if m.get("ipv4_src") == HONEYPOT_IP]
        self.assertIn(8888, rev_ports, "Old reverse rule (8888) must be preserved for draining session")
        self.assertIn(8889, rev_ports, "New reverse rule (8889) must be installed")

        # 5. Client finishes session
        self.mtd.release_session(CLIENT_IP, 49152)

        # 6. Check drain expiry: reaps target-1
        self.mtd.check_drain_expiry(self.controller)
        self.assertNotIn("target-1", self.mtd.draining_targets)

        # 7. Old reverse rule (8888) should now be removed, target-2 reverse rule remains
        rules_after = self.sw.get_rules_for_host(CLIENT_IP)
        rev_ports_after = [m.get("tcp_src") for p, m, f in rules_after if m.get("ipv4_src") == HONEYPOT_IP]
        self.assertNotIn(8888, rev_ports_after, "Old reverse rule (8888) must be deleted after drain")
        self.assertIn(8889, rev_ports_after, "New reverse rule (8889) must remain")


if __name__ == '__main__':
    unittest.main()

"""Unit tests for spoof-flood mitigation quotas in TrustChangeDetector and MTDManager."""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../controller")))

from detector import TrustChangeDetector
from flow import FlowInstaller
from mtd import MTDManager, MTDTarget
from policy import Action, PolicyEngine
from telemetry import LookupStatus, Reading


class TestSpoofFloodQuotas(unittest.TestCase):
    @patch("detector.hub.spawn")
    def test_rule_quota_prevents_switch_table_exhaustion(self, _spawn):
        trust_store = SimpleNamespace(read=lambda ip: Reading(10, LookupStatus.OK))
        risk_store = SimpleNamespace(read=lambda ip: Reading(0, LookupStatus.OK))
        sw = SimpleNamespace(
            id=1,
            ofproto=MagicMock(),
            ofproto_parser=MagicMock(),
            send_msg=MagicMock(),
        )
        ctrl = SimpleNamespace(
            trust_store=trust_store,
            risk_store=risk_store,
            policy_engine=PolicyEngine(),
            flow_installer=FlowInstaller(MagicMock()),
            datapaths={1: sw},
        )
        det = TrustChangeDetector(ctrl)
        det.MAX_ADG_IP_RULES_PER_DP = 5

        applied = []
        for i in range(1, 11):
            ip = f"10.0.0.{i}"
            det.register_host(ip)
            applied.append(det.enforce(sw, ip, Action.DROP))

        self.assertEqual(sum(1 for a in applied if a), 5)
        self.assertEqual(det.rule_quota_drops, 5)

    def test_mtd_per_host_pin_quota(self):
        targets = [MTDTarget("t1", "10.0.0.3", "00:00:00:00:00:03", 8888)]
        mtd = MTDManager(targets=targets, max_pins_per_host=3)
        self.assertTrue(mtd.register_session("10.0.0.2", 40001))
        self.assertTrue(mtd.register_session("10.0.0.2", 40002))
        self.assertTrue(mtd.register_session("10.0.0.2", 40003))
        # 4th distinct session from same host rejected cleanly
        self.assertFalse(mtd.register_session("10.0.0.2", 40004))
        self.assertEqual(mtd.pin_quota_rejections, 1)
        # Different host still allowed
        self.assertTrue(mtd.register_session("10.0.0.9", 40005))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""
test_deception_policy.py

Unit tests for Phase 3 Active Deception policy decisions in PolicyEngine.
Validates REDIRECT tier, precedence over risk, strict fail-closed DROP,
and DeceptionScopeConfig exclusion rules.
"""

import os
import sys
import unittest

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../controller')))

from policy import Action, DeceptionConfig, DeceptionScopeConfig, PolicyConfig, PolicyEngine, Quality, Resolved


class TestDeceptionPolicy(unittest.TestCase):
    def test_deception_disabled_preserves_mirror(self):
        engine = PolicyEngine(deception_enabled=False)
        self.assertEqual(engine.evaluate(50), Action.MIRROR)
        self.assertEqual(engine.evaluate(40), Action.MIRROR)
        self.assertEqual(engine.evaluate(69), Action.MIRROR)

    def test_deception_enabled_selects_redirect(self):
        engine = PolicyEngine(deception_enabled=True)
        self.assertEqual(engine.evaluate(50), Action.REDIRECT)
        self.assertEqual(engine.evaluate(40), Action.REDIRECT)
        self.assertEqual(engine.evaluate(69), Action.REDIRECT)

    def test_deception_enabled_strict_fail_closed_drop(self):
        engine = PolicyEngine(deception_enabled=True)
        # Trust below 40 MUST always drop, never redirect or mirror
        self.assertEqual(engine.evaluate(39), Action.DROP)
        self.assertEqual(engine.evaluate(20), Action.DROP)
        self.assertEqual(engine.evaluate(0), Action.DROP)
        # Risk >= 80 must never weaken DROP
        self.assertEqual(engine.evaluate(39, 100), Action.DROP)
        self.assertEqual(engine.evaluate(0, 80), Action.DROP)

    def test_deception_enabled_allow_boundaries(self):
        engine = PolicyEngine(deception_enabled=True)
        self.assertEqual(engine.evaluate(100), Action.ALLOW)
        self.assertEqual(engine.evaluate(90), Action.ALLOW)
        self.assertEqual(engine.evaluate(70), Action.ALLOW)

    def test_deception_enabled_risk_escalation(self):
        engine = PolicyEngine(deception_enabled=True)
        # Risk >= 80 escalates ALLOW to MIRROR
        self.assertEqual(engine.evaluate(100, 80), Action.MIRROR)
        # REDIRECT is not weakened or modified by risk
        self.assertEqual(engine.evaluate(50, 80), Action.REDIRECT)
        self.assertEqual(engine.evaluate(50, 0), Action.REDIRECT)

    def test_deception_decide_resolved_unavailable_fails_closed(self):
        engine = PolicyEngine(deception_enabled=True)
        unavail = Resolved(None, Quality.UNAVAILABLE)
        valid_risk = Resolved(0, Quality.VALID)
        # Unavailable trust MUST fail closed to DROP
        self.assertEqual(engine.decide_resolved(unavail, valid_risk), Action.DROP)

    def test_deception_decide_resolved_redirect(self):
        engine = PolicyEngine(deception_enabled=True)
        trust_50 = Resolved(50, Quality.VALID)
        risk_0 = Resolved(0, Quality.VALID)
        self.assertEqual(engine.decide_resolved(trust_50, risk_0), Action.REDIRECT)

    def test_deception_scope_exclusions(self):
        # 1. ARP is excluded from IP redirection
        self.assertFalse(DeceptionScopeConfig.is_in_scope("10.0.0.2", "10.0.0.1", eth_type=0x0806))

        # 2. IGMP (ip_proto=2) is excluded
        self.assertFalse(DeceptionScopeConfig.is_in_scope("10.0.0.2", "224.0.0.1", ip_proto=2))

        # 3. OpenFlow controller ports (6653, 6654) are excluded
        self.assertFalse(DeceptionScopeConfig.is_in_scope("10.0.0.2", "127.0.0.1", ip_proto=6, dst_port=6653))
        self.assertFalse(DeceptionScopeConfig.is_in_scope("10.0.0.2", "127.0.0.1", ip_proto=6, dst_port=6654))

        # 4. Infrastructure IPs are excluded
        self.assertFalse(DeceptionScopeConfig.is_in_scope("127.0.0.1", "10.0.0.1"))
        self.assertFalse(DeceptionScopeConfig.is_in_scope("10.0.0.2", "10.0.0.254"))

        # 5. Honeypot loop prevention
        self.assertFalse(DeceptionScopeConfig.is_in_scope("10.0.0.3", "10.0.0.1"))
        self.assertFalse(DeceptionScopeConfig.is_in_scope("10.0.0.2", "10.0.0.3"))

        # 6. Valid protected target is in scope
        self.assertTrue(DeceptionScopeConfig.is_in_scope("10.0.0.2", "10.0.0.1", ip_proto=6, dst_port=80))


if __name__ == '__main__':
    unittest.main()

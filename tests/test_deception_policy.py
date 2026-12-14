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

from policy import Action, DeceptionConfig, DeceptionScopeConfig, PolicyConfig, PolicyEngine, Quality, Resolved, validate_redirect_min


class TestDeceptionPolicy(unittest.TestCase):
    def test_deception_disabled_preserves_mirror(self):
        engine = PolicyEngine(deception_enabled=False)
        self.assertEqual(engine.evaluate(50), Action.MIRROR)
        self.assertEqual(engine.evaluate(40), Action.MIRROR)
        self.assertEqual(engine.evaluate(69), Action.MIRROR)

    def test_policy_matrix_boundaries_deception_disabled_and_enabled(self):
        disabled = PolicyEngine(deception_enabled=False)
        enabled = PolicyEngine(deception_enabled=True)
        expected_disabled = {39: Action.DROP, 40: Action.MIRROR, 50: Action.MIRROR, 69: Action.MIRROR, 70: Action.ALLOW}
        expected_enabled = {39: Action.DROP, 40: Action.REDIRECT, 50: Action.REDIRECT, 69: Action.REDIRECT, 70: Action.ALLOW}
        for trust, act in expected_disabled.items():
            for risk in (0, 79):
                self.assertEqual(disabled.evaluate(trust, risk), act)
            self.assertEqual(disabled.evaluate(trust, 80), Action.DROP if trust < 40 else Action.MIRROR)
        for trust, act in expected_enabled.items():
            for risk in (0, 79):
                self.assertEqual(enabled.evaluate(trust, risk), act)
            expected_high_risk = Action.DROP if trust < 40 else (Action.REDIRECT if trust <= 69 else Action.MIRROR)
            self.assertEqual(enabled.evaluate(trust, 80), expected_high_risk)

    def test_policy_matrix_unavailable_trust_and_risk_degraded_paths(self):
        unavail = Resolved(None, Quality.UNAVAILABLE)
        for enabled_flag in (False, True):
            eng = PolicyEngine(deception_enabled=enabled_flag)
            for risk in (0, 79, 80):
                self.assertEqual(eng.decide_resolved(unavail, Resolved(risk, Quality.VALID)), Action.DROP)
            self.assertEqual(eng.decide_resolved(unavail, unavail), Action.DROP)
            # Unavailable risk escalates ALLOW (trust>=70) -> MIRROR, never weakens DROP (39), leaves [40,69] per deception flag
            self.assertEqual(eng.decide_resolved(Resolved(70, Quality.VALID), unavail), Action.MIRROR)
            self.assertEqual(
                eng.decide_resolved(Resolved(50, Quality.VALID), unavail),
                Action.REDIRECT if enabled_flag else Action.MIRROR,
            )
            self.assertEqual(eng.decide_resolved(Resolved(39, Quality.VALID), unavail), Action.DROP)

    def test_redirect_min_validation_and_partial_mirror_band(self):
        self.assertEqual(validate_redirect_min(40), 40)
        self.assertEqual(validate_redirect_min(55), 55)
        self.assertEqual(validate_redirect_min(69), 69)
        for bad in (39, 70, -1, 100, True):
            with self.assertRaises(ValueError):
                validate_redirect_min(bad)
        partial = PolicyEngine(deception_enabled=True, redirect_min=55)
        self.assertEqual(partial.evaluate(40), Action.MIRROR)
        self.assertEqual(partial.evaluate(54), Action.MIRROR)
        self.assertEqual(partial.evaluate(55), Action.REDIRECT)
        self.assertEqual(partial.evaluate(69), Action.REDIRECT)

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
        self.assertTrue(DeceptionScopeConfig.is_protected_target("10.0.0.1", ip_proto=6, dst_port=80))

        # 7. Non-protected IP, port, or non-TCP protocol fails protected-target matching
        self.assertFalse(DeceptionScopeConfig.is_protected_target("10.0.0.1", ip_proto=6, dst_port=443))
        self.assertFalse(DeceptionScopeConfig.is_protected_target("10.0.0.4", ip_proto=6, dst_port=80))
        self.assertFalse(DeceptionScopeConfig.is_protected_target("10.0.0.1", ip_proto=17, dst_port=80))
        self.assertFalse(DeceptionScopeConfig.is_protected_target("10.0.0.1", ip_proto=1, dst_port=None))


if __name__ == '__main__':
    unittest.main()

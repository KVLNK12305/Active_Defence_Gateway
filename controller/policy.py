"""
policy.py

Active Defense Gateway Policy Engine

This module contains all security decision logic.
The controller should NEVER make security decisions directly.
"""

import os
from collections import namedtuple
from enum import Enum, auto


class Action(Enum):
    ALLOW = auto()
    DROP = auto()
    MIRROR = auto()      # IDS packet inspection
    REDIRECT = auto()    # Phase 3 Active Deception (Honeypot / Tarpit)


class PolicyConfig:
    ALLOW = 90
    LOG = 70
    MIRROR = 40
    RISK_MIRROR = 80


def validate_redirect_min(value: int) -> int:
    """Validates ADG_REDIRECT_MIN within the suspicion band [40, 69]."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"ADG_REDIRECT_MIN must be an integer, got {value!r}")
    if not (PolicyConfig.MIRROR <= value <= DeceptionConfig.REDIRECT_MAX):
        raise ValueError(
            f"ADG_REDIRECT_MIN must be within [{PolicyConfig.MIRROR}, {DeceptionConfig.REDIRECT_MAX}], got {value}"
        )
    return value


class DeceptionConfig:
    """Phase 3 Active Deception configuration."""
    ENABLED = os.environ.get("ADG_DECEPTION_ENABLED", "0") == "1"
    # Suspicious trust range that triggers redirection to honeypot/tarpit
    REDIRECT_MAX = int(os.environ.get("ADG_REDIRECT_MAX", "69"))
    _raw_redirect_min = int(os.environ.get("ADG_REDIRECT_MIN", "40"))
    if isinstance(_raw_redirect_min, bool) or not (PolicyConfig.MIRROR <= _raw_redirect_min <= REDIRECT_MAX):
        raise ValueError(
            f"ADG_REDIRECT_MIN must be within [{PolicyConfig.MIRROR}, {REDIRECT_MAX}], got {_raw_redirect_min}"
        )
    REDIRECT_MIN = _raw_redirect_min
    # Protected service target (initial experiment scope: h2 -> h1:80 -> hp:8888)
    PROTECTED_IP = os.environ.get("ADG_PROTECTED_IP", "10.0.0.1")
    PROTECTED_PORT = int(os.environ.get("ADG_PROTECTED_PORT", "80"))
    # Honeypot endpoint
    HONEYPOT_IP = os.environ.get("ADG_HONEYPOT_IP", "10.0.0.3")
    HONEYPOT_MAC = os.environ.get("ADG_HONEYPOT_MAC", "00:00:00:00:00:03")
    HONEYPOT_PORT = int(os.environ.get("ADG_HONEYPOT_PORT", "8888"))


class DeceptionScopeConfig:
    """Infrastructure and scope exclusions to prevent accidental redirection."""
    EXCLUDED_IPS = {"127.0.0.1", "10.0.0.254"}
    EXCLUDED_PORTS = {6653, 6654}  # OpenFlow controllers
    # IP protocol exclusions: IGMP is ip_proto=2
    EXCLUDED_IP_PROTOS = {2}  # IGMP (ip_proto=2)
    # EtherType exclusions: ARP (0x0806)
    EXCLUDED_ETHERTYPES = {0x0806}

    @classmethod
    def is_in_scope(cls, src_ip: str, dst_ip: str, ip_proto: int = None, dst_port: int = None, eth_type: int = 0x0800) -> bool:
        """Determines if traffic matches the intended deception scope."""
        if eth_type in cls.EXCLUDED_ETHERTYPES:
            return False
        if ip_proto in cls.EXCLUDED_IP_PROTOS:
            return False
        if src_ip in cls.EXCLUDED_IPS or dst_ip in cls.EXCLUDED_IPS:
            return False
        if dst_port in cls.EXCLUDED_PORTS:
            return False
        # Do not redirect traffic to/from the honeypot itself (prevent redirect loops)
        if src_ip == DeceptionConfig.HONEYPOT_IP or dst_ip == DeceptionConfig.HONEYPOT_IP:
            return False
        return True

    @classmethod
    def is_protected_target(
        cls,
        dst_ip: str,
        ip_proto: int = None,
        dst_port: int = None,
        protected_ip: str = None,
        protected_port: int = None,
    ) -> bool:
        """Returns True iff the packet is TCP targeting the configured protected service."""
        target_ip = protected_ip if protected_ip is not None else DeceptionConfig.PROTECTED_IP
        target_port = protected_port if protected_port is not None else DeceptionConfig.PROTECTED_PORT
        return ip_proto == 6 and dst_ip == target_ip and dst_port == target_port


class Quality(Enum):
    VALID = "valid"              # read from fresh telemetry
    PROVISIONAL = "provisional"  # first contact: host not scored yet, bootstrap value (not an assessment)
    HELD = "held"                # last valid value, within the hold window
    UNAVAILABLE = "unavailable"  # no usable value: degraded telemetry and no (unexpired) hold


# value is None iff quality is UNAVAILABLE
Resolved = namedtuple("Resolved", "value quality")


def _env_action(name, default, permitted=(Action.ALLOW, Action.DROP, Action.MIRROR)):
    value = os.environ.get(name, default).upper()
    permitted_names = [a.name for a in permitted]
    if value not in permitted_names:
        raise ValueError("%s must be one of %s, got %r" % (name, permitted_names, value))
    return Action[value]


class DegradedConfig:
    """Explicit behaviour when telemetry cannot be trusted. All values are configurable."""
    MAX_HOLD_S = float(os.environ.get("ADG_HOLD_MAX_S", "30"))
    # First contact (fresh telemetry, host has no entry yet): the existing defaults, marked PROVISIONAL.
    BOOTSTRAP_TRUST = int(os.environ.get("ADG_BOOTSTRAP_TRUST", "100"))
    BOOTSTRAP_RISK = int(os.environ.get("ADG_BOOTSTRAP_RISK", "0"))
    # Trust unavailable (hold expired or never valid while degraded): fail closed.
    TRUST_UNAVAILABLE_ACTION = _env_action("ADG_TRUST_UNAVAILABLE_ACTION", "DROP")
    # Risk unavailable while trust permits ALLOW: risk could at most have escalated to MIRROR.
    RISK_UNAVAILABLE_ACTION = _env_action("ADG_RISK_UNAVAILABLE_ACTION", "MIRROR")


class PolicyEngine:
    def __init__(self, deception_enabled: bool = None, redirect_min: int = None):
        if deception_enabled is None:
            self.deception_enabled = DeceptionConfig.ENABLED
        else:
            self.deception_enabled = deception_enabled
        if redirect_min is None:
            self.redirect_min = validate_redirect_min(DeceptionConfig.REDIRECT_MIN)
        else:
            self.redirect_min = validate_redirect_min(redirect_min)

    def evaluate(self, trust: int, risk: int = 0) -> Action:
        """Precedence: trust decides first; risk may only escalate it.

        trust action | risk < 80 | risk >= 80
        ALLOW        | ALLOW     | MIRROR
        MIRROR       | MIRROR    | MIRROR
        REDIRECT     | REDIRECT  | REDIRECT
        DROP         | DROP      | DROP   (risk never weakens DROP)
        """
        action = self._trust_action(trust)
        if risk >= PolicyConfig.RISK_MIRROR and action == Action.ALLOW:
            return Action.MIRROR
        return action

    def decide_resolved(self, trust: Resolved, risk: Resolved) -> Action:
        """Same precedence as `evaluate`, extended to unavailable signals.

        trust part: trust action, or TRUST_UNAVAILABLE_ACTION if trust is unavailable
        If the trust part is MIRROR, REDIRECT, or DROP it is final: risk (or its absence) only acts on ALLOW.
        risk part (trust part is ALLOW): MIRROR if risk >= 80, ALLOW if lower,
                                         RISK_UNAVAILABLE_ACTION if risk is unavailable.
        For VALID / PROVISIONAL / HELD values this equals evaluate(trust.value, risk.value).
        """
        if trust.quality == Quality.UNAVAILABLE:
            trust_part = DegradedConfig.TRUST_UNAVAILABLE_ACTION
        else:
            trust_part = self._trust_action(trust.value)
        if trust_part != Action.ALLOW:
            return trust_part
        if risk.quality == Quality.UNAVAILABLE:
            return DegradedConfig.RISK_UNAVAILABLE_ACTION
        return Action.MIRROR if risk.value >= PolicyConfig.RISK_MIRROR else Action.ALLOW

    def _trust_action(self, trust: int) -> Action:
        if trust >= PolicyConfig.ALLOW:
            return Action.ALLOW
        elif trust >= PolicyConfig.LOG:
            # For 70 <= trust < 90, log internally and permit traffic
            return Action.ALLOW
        elif trust >= PolicyConfig.MIRROR:
            # Explicit handling across 40 <= trust <= 69 for both modes:
            # - Deception disabled -> always MIRROR across [40, 69]
            # - Deception enabled  -> REDIRECT within [redirect_min, 69], MIRROR below redirect_min
            if not self.deception_enabled:
                return Action.MIRROR
            if self.redirect_min <= trust <= DeceptionConfig.REDIRECT_MAX:
                return Action.REDIRECT
            return Action.MIRROR
        else:
            return Action.DROP

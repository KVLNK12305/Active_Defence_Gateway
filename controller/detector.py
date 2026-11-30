import os
import time
from collections import namedtuple
from os_ken.lib import hub
from flow import IP_POLICY_PRIORITY
from policy import Action, DegradedConfig, Quality, Resolved
from telemetry import LookupStatus, Reading, SignalState
from utils import get_logger

logger = get_logger("ADG-Detector")

Assessment = namedtuple("Assessment", "trust risk action")   # trust/risk are policy.Resolved


class TrustChangeDetector:
    """Background policy reconciler (class name kept for compatibility).

    Every cycle re-evaluates trust AND risk for each known host with the same `assess()` used by
    the PacketIn path, and makes the ADG IP-level rule on every datapath match that desired
    action. Risk changes therefore take effect without a new PacketIn, and stale tiers are
    replaced rather than left behind.

    Telemetry handling (per signal, per host):
      fresh telemetry + value       -> VALID; remembered with its observation time
      never scored + fresh telemetry + no entry
                                    -> PROVISIONAL bootstrap value (first contact)
      previously scored, and no new valid value (stale/degraded telemetry, map/lookup error,
      or the entry disappeared, e.g. after a daemon restart)
                                    -> HELD last valid value within the hold window,
                                       then UNAVAILABLE (explicit degraded action in policy.py)
      never scored + degraded       -> UNAVAILABLE
    Invariant: no held value is authoritative more than DegradedConfig.MAX_HOLD_S after its
    observation. The observation time is the heartbeat time of the daemon cycle that wrote it
    (controller read time only when no heartbeat is available), so a value read just before
    staleness is detected cannot extend the hold.
    """

    INTERVAL_S = 2
    SIGNALS = ("trust", "risk")
    MAX_ADG_IP_RULES_PER_DP = int(os.environ.get("ADG_MAX_IP_RULES_PER_DP", "1000"))
    MAX_KNOWN_HOSTS = int(os.environ.get("ADG_MAX_KNOWN_HOSTS", "4096"))

    def __init__(self, controller, clock=time.monotonic):
        self.controller = controller
        self.clock = clock
        self.known_hosts = set()
        # (dpid, ip) -> Action this controller last applied; missing = unknown, re-asserted next cycle
        self.installed = {}
        # (signal, ip) -> (value, monotonic seconds of the observation)
        self.last_valid = {}
        # (signal, ip) -> Quality last reported, for transition logging
        self.quality = {}
        self.both_degraded = False
        self.rule_quota_drops = 0
        self.host_quota_drops = 0
        # src_ip -> (expires_monotonic_s, Action, findings_tuple) populated by MirrorInspector IDS
        self.ids_overrides = {}
        self.monitor_thread = hub.spawn(self._monitor)

    SEVERE_IDS_SIGNATURES = frozenset({"TCP_XMAS_SCAN", "TCP_NULL_SCAN", "TCP_SYN_FIN", "PAYLOAD_SIG"})

    def record_ids_alert(self, ip, findings, ttl_s=60.0):
        """Record an inline MirrorInspector finding; severe signatures escalate policy to DROP."""
        if not ip or not findings:
            return False
        severe = [f for f in findings if f in self.SEVERE_IDS_SIGNATURES]
        if not severe:
            return False
        now = self.clock()
        if len(self.ids_overrides) >= self.MAX_KNOWN_HOSTS and ip not in self.ids_overrides:
            # Prune expired entries first, then bound size against flood memory bloat
            self.ids_overrides = {k: v for k, v in self.ids_overrides.items() if v[0] > now}
            if len(self.ids_overrides) >= self.MAX_KNOWN_HOSTS:
                return False
        self.ids_overrides[ip] = (now + ttl_s, Action.DROP, tuple(findings))
        self.register_host(ip)
        return True

    def register_host(self, ip):
        """Register an IP to be monitored by the background thread (bounded against spoof floods)."""
        if ip in self.known_hosts:
            return True
        if len(self.known_hosts) >= self.MAX_KNOWN_HOSTS:
            # Reclaim first idle ALLOW host before dropping new tracking entries
            reclaimed = None
            for cand in self.known_hosts:
                states = [
                    (v[0] if isinstance(v, tuple) else v)
                    for (dpid, h_ip), v in self.installed.items()
                    if h_ip == cand
                ]
                if not states or all(s == Action.ALLOW for s in states):
                    reclaimed = cand
                    break
            if reclaimed is not None:
                self.known_hosts.remove(reclaimed)
                for k in [k for k in self.installed if k[1] == reclaimed]:
                    del self.installed[k]
            else:
                self.host_quota_drops += 1
                return False
        self.known_hosts.add(ip)
        return True

    def _resolve(self, signal, ip, reading, telemetry_state, observed, now):
        key = (signal, ip)
        degraded = (telemetry_state not in (None, SignalState.FRESH)
                    or reading.status in (LookupStatus.MAP_UNAVAILABLE, LookupStatus.LOOKUP_ERROR))
        if not degraded and reading.status == LookupStatus.OK:
            self.last_valid[key] = (reading.value, observed if observed is not None else now)
            return Resolved(reading.value, Quality.VALID)

        last = self.last_valid.get(key)
        if last is not None:   # previously scored: never fall back to the first-contact default
            if now - last[1] <= DegradedConfig.MAX_HOLD_S:
                return Resolved(last[0], Quality.HELD)
            return Resolved(None, Quality.UNAVAILABLE)
        if not degraded:       # never scored, fresh telemetry, no entry: first contact
            bootstrap = DegradedConfig.BOOTSTRAP_TRUST if signal == "trust" else DegradedConfig.BOOTSTRAP_RISK
            return Resolved(bootstrap, Quality.PROVISIONAL)
        return Resolved(None, Quality.UNAVAILABLE)

    def assess(self, ip):
        """Single policy decision for both enforcement paths."""
        c = self.controller
        telemetry = getattr(c, "telemetry", None)
        states = telemetry.state if telemetry is not None else {}
        observed = getattr(telemetry, "observed_s", None) or {}
        now = self.clock()
        readings = {"trust": c.trust_store.read(ip), "risk": c.risk_store.read(ip)}
        mock_trust = os.environ.get("ADG_MOCK_TRUST")
        if mock_trust:
            readings["trust"] = Reading(int(mock_trust), LookupStatus.OK)
        resolved = {s: self._resolve(s, ip, readings[s], states.get(s), observed.get(s), now)
                    for s in self.SIGNALS}
        self._log_quality(ip, resolved)
        action = c.policy_engine.decide_resolved(resolved["trust"], resolved["risk"])
        ov = self.ids_overrides.get(ip)
        if ov is not None:
            if now < ov[0]:
                if action != Action.DROP:
                    action = ov[1]
            else:
                del self.ids_overrides[ip]
        return Assessment(resolved["trust"], resolved["risk"], action)

    def decide(self, ip):
        """Returns (trust, risk, action); trust/risk are None when unavailable."""
        a = self.assess(ip)
        return a.trust.value, a.risk.value, a.action

    def _log_quality(self, ip, resolved):
        for signal, r in resolved.items():
            prev = self.quality.get((signal, ip))
            if r.quality == prev:
                continue
            self.quality[(signal, ip)] = r.quality
            if r.quality == Quality.UNAVAILABLE:
                logger.error("[TELEMETRY ALERT] Host=%s %s unavailable (no valid value within %ss hold); "
                             "applying degraded policy", ip, signal, DegradedConfig.MAX_HOLD_S)
            elif r.quality == Quality.HELD:
                logger.warning("Host=%s %s HELD at last valid value %s", ip, signal, r.value)
            elif prev in (Quality.HELD, Quality.UNAVAILABLE):
                logger.info("Host=%s %s recovered (%s)", ip, signal, r.quality.name)

    def _active_non_allow_count(self, dpid):
        count = 0
        for (d, _), entry in self.installed.items():
            if d == dpid:
                act = entry[0] if isinstance(entry, tuple) else entry
                if act in IP_POLICY_PRIORITY:
                    count += 1
        return count

    def _is_non_allow_installed(self, key):
        entry = self.installed.get(key)
        act = entry[0] if isinstance(entry, tuple) else entry
        return act in IP_POLICY_PRIORITY

    def enforce(self, datapath, ip, action, target_info=None):
        """Idempotently apply `action` for `ip` on `datapath`. Returns True if rules were sent."""
        key = (datapath.id, ip)
        if action in IP_POLICY_PRIORITY and not self._is_non_allow_installed(key):
            if self._active_non_allow_count(datapath.id) >= self.MAX_ADG_IP_RULES_PER_DP:
                self.rule_quota_drops += 1
                if self.rule_quota_drops == 1 or self.rule_quota_drops % 100 == 0:
                    logger.warning(
                        "[QUOTA] Switch %s reached MAX_ADG_IP_RULES_PER_DP=%s; skipping new %s rule for %s",
                        datapath.id, self.MAX_ADG_IP_RULES_PER_DP, action.name, ip,
                    )
                return False
        if action == Action.REDIRECT:
            if target_info is None and hasattr(self.controller, "get_deception_target_info"):
                target_info = self.controller.get_deception_target_info(ip)
            target_id = target_info.get("target_id") if target_info else None
            desired_state = (Action.REDIRECT, target_id)
            if self.installed.get(key) == desired_state:
                return False
            self.controller.flow_installer.install_ip_policy_flow(datapath, ip, action, target_info=target_info)
            self.installed[key] = desired_state
            return True
        else:
            if self.installed.get(key) == action:
                return False
            self.controller.flow_installer.install_ip_policy_flow(datapath, ip, action)
            self.installed[key] = action
            return True

    def reconcile_once(self):
        # Reopen replaced maps and classify telemetry freshness before reading any value, so
        # recovered telemetry is applied in the same cycle it is detected.
        telemetry = getattr(self.controller, "telemetry", None)
        if telemetry is not None:
            states = telemetry.check()
            both = bool(states) and all(st != SignalState.FRESH for st in states.values())
            if both and not self.both_degraded:      # alert on the transition, not every cycle
                logger.error("[TELEMETRY ALERT] trust and risk telemetry both degraded: %s",
                             {k: v.name for k, v in states.items()})
            elif not both and self.both_degraded:
                logger.info("Telemetry no longer fully degraded: %s", {k: v.name for k, v in states.items()})
            self.both_degraded = both
        datapaths = list(self.controller.datapaths.values())
        if not datapaths:
            return
        target_info = getattr(self.controller, "get_deception_target_info", lambda ip=None: None)()
        for ip in list(self.known_hosts):
            a = self.assess(ip)
            changed = [dp.id for dp in datapaths if self.enforce(dp, ip, a.action, target_info=target_info)]
            if changed:
                logger.info("[POLICY UPDATE] Host=%s Trust=%s(%s) Risk=%s(%s) Action=%s Datapaths=%s",
                            ip, a.trust.value, a.trust.quality.name, a.risk.value, a.risk.quality.name,
                            a.action.name, changed)

    def on_rule_removed(self, dpid, ip, priority):
        """An ADG IP-level rule left the switch (idle timeout or another controller's delete).
        Forget it only if it is the tier we believe is active, so the next cycle re-asserts it."""
        key = (dpid, ip)
        entry = self.installed.get(key)
        action = entry[0] if isinstance(entry, tuple) else entry
        if action is not None and IP_POLICY_PRIORITY.get(action) == priority:
            del self.installed[key]

    def forget_datapath(self, dpid):
        """A (re)connected switch may not hold our rules; re-assert everything on it next cycle."""
        for key in [k for k in self.installed if k[0] == dpid]:
            del self.installed[key]

    def _monitor(self):
        """Background loop re-evaluating policy for all known hosts"""
        while True:
            hub.sleep(self.INTERVAL_S)
            try:
                self.reconcile_once()
            except Exception:
                logger.exception("Policy reconciliation cycle failed")

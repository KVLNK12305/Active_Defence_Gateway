"""
mtd.py

Active Defense Gateway - Phase 3 Moving Target Defense (MTD) Manager
Orchestrates dynamic rotation of deception service endpoints,
preserves established connections during rotation through connection tracking,
updates OpenFlow rules with verified ordering, and reaps drained targets.
"""

import logging
import os
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from flow import ADG_IP_POLICY_COOKIE, IP_POLICY_PRIORITY
from policy import Action, DeceptionConfig

logger = logging.getLogger("ADG-MTD")


class MTDRollbackError(RuntimeError):
    """Raised when both MTD target rotation and rollback fail, leaving datapath inconsistent."""
    pass


@dataclass
class MTDTarget:
    target_id: str
    hp_ip: str
    hp_mac: str
    hp_port: int
    protected_ip: str = DeceptionConfig.PROTECTED_IP
    protected_port: int = DeceptionConfig.PROTECTED_PORT
    protected_mac: str = "00:00:00:00:00:01"


@dataclass
class MTDTransitionRecord:
    timestamp: float
    old_target_id: str
    new_target_id: str
    old_endpoint: str
    new_endpoint: str
    transition_latency_ms: float
    active_sessions_preserved: int


class MTDManager:
    """Manages MTD target rotation, connection preservation, and flow lifecycle."""

    def __init__(
        self,
        targets: Optional[List[MTDTarget]] = None,
        drain_timeout_s: float = 15.0,
        max_pins_per_host: Optional[int] = None,
    ):
        if not targets:
            # Default pool for Phase 3 evaluation: rotating service ports on hp (8888 -> 8889 -> 8890)
            self.targets = [
                MTDTarget("target-1", DeceptionConfig.HONEYPOT_IP, DeceptionConfig.HONEYPOT_MAC, 8888),
                MTDTarget("target-2", DeceptionConfig.HONEYPOT_IP, DeceptionConfig.HONEYPOT_MAC, 8889),
                MTDTarget("target-3", DeceptionConfig.HONEYPOT_IP, DeceptionConfig.HONEYPOT_MAC, 8890),
            ]
        else:
            self.targets = targets

        self.current_idx = 0
        self.drain_timeout_s = drain_timeout_s
        self.max_pins_per_host = (
            max_pins_per_host
            if max_pins_per_host is not None
            else int(os.environ.get("ADG_MTD_MAX_PINS_PER_HOST", "256"))
        )
        # Draining targets: target_id -> (MTDTarget, drain_start_time)
        self.draining_targets: Dict[str, Tuple[MTDTarget, float]] = {}
        # Established sessions: (client_ip, client_port) -> target_id
        self.active_sessions: Dict[Tuple[str, int], str] = {}
        self.history: List[MTDTransitionRecord] = []
        self.is_degraded: bool = False
        self.pin_quota_rejections: int = 0

    @property
    def current_target(self) -> MTDTarget:
        return self.targets[self.current_idx]

    def register_session(self, client_ip: str, client_port: int, target_id: Optional[str] = None) -> bool:
        """Registers an active TCP session mapped to a deception target (bounded per client IP)."""
        key = (client_ip, client_port)
        if key in self.active_sessions:
            return True  # Duplicate registration: preserve existing target binding
        if self.max_pins_per_host > 0:
            host_pins = sum(1 for (ip, _) in self.active_sessions if ip == client_ip)
            if host_pins >= self.max_pins_per_host:
                self.pin_quota_rejections += 1
                logger.warning("[MTD QUOTA] Pin limit %s reached for host %s; ignoring session :%s",
                               self.max_pins_per_host, client_ip, client_port)
                return False
        tid = target_id or self.current_target.target_id
        self.active_sessions[key] = tid
        return True

    def release_session(self, client_ip: str, client_port: int, controller=None):
        """Removes a finished TCP session and any associated connection-specific rules."""
        tid = self.active_sessions.pop((client_ip, client_port), None)
        if controller and hasattr(controller, "datapaths"):
            for dp in controller.datapaths.values():
                ofproto = dp.ofproto
                parser = dp.ofproto_parser
                # Delete connection-specific forward rule (priority 160)
                match_conn_fwd = parser.OFPMatch(
                    eth_type=0x0800,
                    ip_proto=6,
                    ipv4_src=client_ip,
                    tcp_src=client_port
                )
                dp.send_msg(parser.OFPFlowMod(
                    datapath=dp,
                    command=ofproto.OFPFC_DELETE,
                    priority=IP_POLICY_PRIORITY[Action.REDIRECT] + 10,
                    out_port=ofproto.OFPP_ANY,
                    out_group=ofproto.OFPG_ANY,
                    match=match_conn_fwd
                ))
                # Delete connection-specific reverse rule (priority 160)
                match_conn_rev = parser.OFPMatch(
                    eth_type=0x0800,
                    ip_proto=6,
                    ipv4_dst=client_ip,
                    tcp_dst=client_port
                )
                dp.send_msg(parser.OFPFlowMod(
                    datapath=dp,
                    command=ofproto.OFPFC_DELETE,
                    priority=IP_POLICY_PRIORITY[Action.REDIRECT] + 10,
                    out_port=ofproto.OFPP_ANY,
                    out_group=ofproto.OFPG_ANY,
                    match=match_conn_rev
                ))

    def rotate_target(self, controller) -> Tuple[MTDTarget, MTDTarget]:
        """Rotates deception target to next endpoint, preserving established sessions.

        Ordered transition:
        1. Keep established connection flows alive on old target (connection preservation).
        2. Install new reverse flow for the new target.
        3. Atomically update base forward flow to redirect future connections to the new target.
        4. Place old target in draining status; schedule stale rule removal after drain timeout.
        Rolls back all datapath modifications if an error occurs.
        """
        start_t = time.time()
        old_idx = self.current_idx
        old_target = self.current_target
        new_idx = (self.current_idx + 1) % len(self.targets)
        new_target = self.targets[new_idx]

        preserved_sessions = sum(1 for tid in self.active_sessions.values() if tid == old_target.target_id)

        logger.info(
            "[MTD ROTATION] Target %s (%s:%s) -> %s (%s:%s) [Preserved sessions: %s]",
            old_target.target_id, old_target.hp_ip, old_target.hp_port,
            new_target.target_id, new_target.hp_ip, new_target.hp_port,
            preserved_sessions
        )

        datapaths = list(getattr(controller, "datapaths", {}).values())
        applied_datapaths = []
        try:
            # Update OpenFlow rules across all datapaths
            for dp in datapaths:
                self._apply_rotation_to_datapath(dp, controller, old_target, new_target)
                applied_datapaths.append(dp)

            # Datapath flows installed successfully; commit in-memory state
            self.current_idx = new_idx
            self.draining_targets[old_target.target_id] = (old_target, start_t)

            # Update controller's deception manager target
            if hasattr(controller, "deception_manager"):
                controller.deception_manager.active_target = new_target
                controller.deception_manager.draining_targets[old_target.target_id] = old_target

            # Update detector installed state to reflect new target identity
            if hasattr(controller, "detector"):
                for key in list(controller.detector.installed.keys()):
                    entry = controller.detector.installed[key]
                    action = entry[0] if isinstance(entry, tuple) else entry
                    if action == Action.REDIRECT:
                        controller.detector.installed[key] = (Action.REDIRECT, new_target.target_id)

        except Exception as e:
            logger.error("[MTD ROTATION ERROR] Failed to rotate target: %s. Rolling back datapath flows.", e)
            rollback_errors = []
            for dp in applied_datapaths:
                try:
                    self._apply_rotation_to_datapath(dp, controller, new_target, old_target)
                except Exception as rb_err:
                    logger.critical("[MTD ROLLBACK ERROR] Rollback on datapath %s failed: %s", dp.id, rb_err)
                    rollback_errors.append((dp.id, rb_err))

            self.current_idx = old_idx
            self.draining_targets.pop(old_target.target_id, None)

            if rollback_errors:
                self.is_degraded = True
                logger.critical("[MTD INCONSISTENT] Both rotation and rollback failed on %s datapath(s). State is INCONSISTENT/DEGRADED.", len(rollback_errors))
                raise MTDRollbackError(
                    f"Rotation failed ({e}) AND datapath rollback failed ({rollback_errors[0][1]}). "
                    f"Datapath state is INCONSISTENT/DEGRADED."
                ) from e

            self.is_degraded = False
            logger.info("[MTD ROLLBACK] Rollback to target %s succeeded.", old_target.target_id)
            raise RuntimeError(f"Rotation failed on datapath ({e}); rollback to {old_target.target_id} succeeded.") from e

        latency_ms = (time.time() - start_t) * 1000.0
        rec = MTDTransitionRecord(
            timestamp=start_t,
            old_target_id=old_target.target_id,
            new_target_id=new_target.target_id,
            old_endpoint=f"{old_target.hp_ip}:{old_target.hp_port}",
            new_endpoint=f"{new_target.hp_ip}:{new_target.hp_port}",
            transition_latency_ms=latency_ms,
            active_sessions_preserved=preserved_sessions,
        )
        self.history.append(rec)
        return old_target, new_target

    def _apply_rotation_to_datapath(self, datapath, controller, old_target: MTDTarget, new_target: MTDTarget):
        """Applies verified ordered transition on OpenFlow datapath."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        flow_installer = controller.flow_installer

        # Find hosts currently in REDIRECT
        redirect_hosts = []
        if hasattr(controller, "detector"):
            for (dpid, ip), entry in controller.detector.installed.items():
                if dpid == datapath.id:
                    act = entry[0] if isinstance(entry, tuple) else entry
                    if act == Action.REDIRECT:
                        redirect_hosts.append(ip)

        for client_ip in redirect_hosts:
            client_out = 2
            hp_out = 3
            if hasattr(controller, "ip_to_mac") and client_ip in controller.ip_to_mac:
                c_mac = controller.ip_to_mac[client_ip]
                client_out = controller.mac_to_port.get(datapath.id, {}).get(c_mac, 2)
            if hasattr(controller, "mac_to_port"):
                hp_out = controller.mac_to_port.get(datapath.id, {}).get(new_target.hp_mac, hp_out)

            t_info = {
                "target_id": new_target.target_id,
                "protected_ip": new_target.protected_ip,
                "protected_port": new_target.protected_port,
                "protected_mac": new_target.protected_mac,
                "hp_ip": new_target.hp_ip,
                "hp_mac": new_target.hp_mac,
                "hp_port": new_target.hp_port,
                "hp_out_port": hp_out,
                "client_out_port": client_out,
            }

            # 1. Connection-aware forwarding: pin established sessions on old_target at priority 160
            for (sess_ip, sess_port), tid in list(self.active_sessions.items()):
                if sess_ip == client_ip and tid == old_target.target_id:
                    old_hp_out = hp_out
                    if hasattr(controller, "mac_to_port"):
                        old_hp_out = controller.mac_to_port.get(datapath.id, {}).get(old_target.hp_mac, old_hp_out)
                    # Specific forward flow for established session -> old_target
                    match_sess_fwd = parser.OFPMatch(
                        eth_type=0x0800,
                        ip_proto=6,
                        ipv4_src=client_ip,
                        tcp_src=sess_port,
                        ipv4_dst=old_target.protected_ip,
                        tcp_dst=old_target.protected_port
                    )
                    actions_sess_fwd = [
                        parser.OFPActionSetField(eth_dst=old_target.hp_mac),
                        parser.OFPActionSetField(ipv4_dst=old_target.hp_ip),
                        parser.OFPActionSetField(tcp_dst=old_target.hp_port),
                        parser.OFPActionOutput(old_hp_out)
                    ]
                    inst_sess_fwd = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions_sess_fwd)]
                    mod_sess_fwd = parser.OFPFlowMod(
                        datapath=datapath,
                        cookie=ADG_IP_POLICY_COOKIE,
                        priority=IP_POLICY_PRIORITY[Action.REDIRECT] + 10,
                        match=match_sess_fwd,
                        instructions=inst_sess_fwd,
                        idle_timeout=int(self.drain_timeout_s),
                        flags=ofproto.OFPFF_SEND_FLOW_REM
                    )
                    datapath.send_msg(mod_sess_fwd)

                    # Specific reverse flow for established session -> client
                    match_sess_rev = parser.OFPMatch(
                        eth_type=0x0800,
                        ip_proto=6,
                        ipv4_src=old_target.hp_ip,
                        tcp_src=old_target.hp_port,
                        ipv4_dst=client_ip,
                        tcp_dst=sess_port
                    )
                    actions_sess_rev = [
                        parser.OFPActionSetField(eth_src=old_target.protected_mac),
                        parser.OFPActionSetField(ipv4_src=old_target.protected_ip),
                        parser.OFPActionSetField(tcp_src=old_target.protected_port),
                        parser.OFPActionOutput(client_out)
                    ]
                    inst_sess_rev = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions_sess_rev)]
                    mod_sess_rev = parser.OFPFlowMod(
                        datapath=datapath,
                        cookie=ADG_IP_POLICY_COOKIE,
                        priority=IP_POLICY_PRIORITY[Action.REDIRECT] + 10,
                        match=match_sess_rev,
                        instructions=inst_sess_rev,
                        idle_timeout=int(self.drain_timeout_s),
                        flags=ofproto.OFPFF_SEND_FLOW_REM
                    )
                    datapath.send_msg(mod_sess_rev)

            # 2. Install New Reverse Flow (Target B) at base REDIRECT priority (150)
            match_rev_new = parser.OFPMatch(
                eth_type=0x0800,
                ip_proto=6,
                ipv4_src=new_target.hp_ip,
                ipv4_dst=client_ip,
                tcp_src=new_target.hp_port
            )
            actions_rev_new = [
                parser.OFPActionSetField(eth_src=new_target.protected_mac),
                parser.OFPActionSetField(ipv4_src=new_target.protected_ip),
                parser.OFPActionSetField(tcp_src=new_target.protected_port),
                parser.OFPActionOutput(client_out)
            ]
            inst_rev_new = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions_rev_new)]
            mod_rev_new = parser.OFPFlowMod(
                datapath=datapath,
                cookie=ADG_IP_POLICY_COOKIE,
                priority=IP_POLICY_PRIORITY[Action.REDIRECT],
                match=match_rev_new,
                instructions=inst_rev_new,
                idle_timeout=60,
                flags=ofproto.OFPFF_SEND_FLOW_REM
            )
            datapath.send_msg(mod_rev_new)

            # 3. In-Place Update Base Forward Flow to Target B at base REDIRECT priority (150)
            match_fwd = parser.OFPMatch(
                eth_type=0x0800,
                ip_proto=6,
                ipv4_src=client_ip,
                ipv4_dst=new_target.protected_ip,
                tcp_dst=new_target.protected_port
            )
            actions_fwd_new = [
                parser.OFPActionSetField(eth_dst=new_target.hp_mac),
                parser.OFPActionSetField(ipv4_dst=new_target.hp_ip),
                parser.OFPActionSetField(tcp_dst=new_target.hp_port),
                parser.OFPActionOutput(hp_out)
            ]
            inst_fwd_new = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions_fwd_new)]
            mod_fwd_new = parser.OFPFlowMod(
                datapath=datapath,
                cookie=ADG_IP_POLICY_COOKIE,
                priority=IP_POLICY_PRIORITY[Action.REDIRECT],
                match=match_fwd,
                instructions=inst_fwd_new,
                idle_timeout=60,
                flags=ofproto.OFPFF_SEND_FLOW_REM
            )
            datapath.send_msg(mod_fwd_new)

    def check_drain_expiry(self, controller):
        """Checks and deletes stale reverse flows for targets that have finished draining."""
        now = time.time()
        expired = []
        for tid, (target, start_t) in self.draining_targets.items():
            # Check if duration exceeded drain timeout OR zero connections remain
            active_count = sum(1 for sid in self.active_sessions.values() if sid == tid)
            if (now - start_t) >= self.drain_timeout_s or active_count == 0:
                expired.append((tid, target))

        for tid, target in expired:
            logger.info("[MTD DRAIN EXPIRED] Target %s drained. Removing stale reverse flows.", tid)
            del self.draining_targets[tid]
            datapaths = getattr(controller, "datapaths", {}).values()
            for dp in datapaths:
                ofproto = dp.ofproto
                parser = dp.ofproto_parser
                # Delete stale reverse rule for expired target (priority 150)
                match_rev_old = parser.OFPMatch(
                    eth_type=0x0800,
                    ip_proto=6,
                    ipv4_src=target.hp_ip,
                    tcp_src=target.hp_port
                )
                mod_del = parser.OFPFlowMod(
                    datapath=dp,
                    command=ofproto.OFPFC_DELETE,
                    priority=IP_POLICY_PRIORITY[Action.REDIRECT],
                    out_port=ofproto.OFPP_ANY,
                    out_group=ofproto.OFPG_ANY,
                    match=match_rev_old
                )
                dp.send_msg(mod_del)

            # Clean up active sessions and connection-specific priority 160 flows for this drained target
            expired_sessions = [(ip, pt) for (ip, pt), s_tid in list(self.active_sessions.items()) if s_tid == tid]
            for ip, pt in expired_sessions:
                self.release_session(ip, pt, controller=controller)

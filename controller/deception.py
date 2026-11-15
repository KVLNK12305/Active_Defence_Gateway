"""
deception.py

Active Defense Gateway - Phase 3 Deception State & Target Management
Encapsulates DeceptionTarget, DeceptionManager, and connection-tracking state.
"""

import logging
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple
from policy import DeceptionConfig, DeceptionScopeConfig

logger = logging.getLogger("ADG-Deception")


@dataclass
class DeceptionTarget:
    target_id: str
    hp_ip: str
    hp_mac: str
    hp_port: int
    protected_ip: str = DeceptionConfig.PROTECTED_IP
    protected_port: int = DeceptionConfig.PROTECTED_PORT
    protected_mac: str = "00:00:00:00:00:01"


class DeceptionManager:
    """Manages active and draining deception targets, and active connection mappings."""

    def __init__(self):
        self.active_target = DeceptionTarget(
            target_id="target-default",
            hp_ip=DeceptionConfig.HONEYPOT_IP,
            hp_mac=DeceptionConfig.HONEYPOT_MAC,
            hp_port=DeceptionConfig.HONEYPOT_PORT,
            protected_ip=DeceptionConfig.PROTECTED_IP,
            protected_port=DeceptionConfig.PROTECTED_PORT,
            protected_mac="00:00:00:00:00:01",
        )
        # Old targets currently in draining phase: target_id -> DeceptionTarget
        self.draining_targets: Dict[str, DeceptionTarget] = {}
        # Active connections: (client_ip, client_port) -> target_id
        self.active_connections: Dict[Tuple[str, int], str] = {}
        # Rotation history for evaluation
        self.rotation_history = []

    def get_target_info(self, client_port: Optional[int] = None, hp_out_port: int = 3, client_out_port: int = 2) -> dict:
        """Returns target dictionary required by FlowInstaller."""
        t = self.active_target
        if client_port is not None and (t.hp_ip, client_port) in self.active_connections:
            tid = self.active_connections[(t.hp_ip, client_port)]
            if tid in self.draining_targets:
                t = self.draining_targets[tid]

        return {
            "target_id": t.target_id,
            "protected_ip": t.protected_ip,
            "protected_port": t.protected_port,
            "protected_mac": t.protected_mac,
            "hp_ip": t.hp_ip,
            "hp_mac": t.hp_mac,
            "hp_port": t.hp_port,
            "hp_out_port": hp_out_port,
            "client_out_port": client_out_port,
        }

    def register_connection(self, client_ip: str, client_port: int, target_id: Optional[str] = None):
        """Records an established connection mapped to a target for MTD connection preservation."""
        tid = target_id or self.active_target.target_id
        self.active_connections[(client_ip, client_port)] = tid
        logger.debug("Registered deception connection: (%s, %s) -> %s", client_ip, client_port, tid)

    def release_connection(self, client_ip: str, client_port: int):
        """Releases a finished connection and reaps drained targets if no connections remain."""
        tid = self.active_connections.pop((client_ip, client_port), None)
        if tid and tid in self.draining_targets:
            # Check if any connections remain for this draining target
            remaining = [k for k, v in self.active_connections.items() if v == tid]
            if not remaining:
                logger.info("[MTD DRAIN] Target %s completely drained; reaped.", tid)
                del self.draining_targets[tid]

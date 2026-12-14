from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from os_ken.controller.handler import set_ev_cls
from os_ken.ofproto import ofproto_v1_3
from os_ken.lib.packet import packet
from os_ken.lib.packet import ethernet
from os_ken.lib.packet import ipv4
from os_ken.lib.packet import tcp
from os_ken.lib.packet import udp
import os
import time
import json
import socket
import struct
from os_ken.lib import hub
from policy import Action, PolicyEngine, DeceptionScopeConfig
from deception import DeceptionManager
from mtd import MTDManager, MTDRollbackError
from trust import TrustStore
from risk import RiskStore
from flow import FlowInstaller, ADG_IP_POLICY_COOKIE, IP_POLICY_PRIORITY
from detector import TrustChangeDetector
from telemetry import TelemetryMonitor
from utils import get_logger, debug_packet

logger = get_logger("ADG")

_MAX_STATE_ENTRIES = 4096


def _set_bounded_lru(mapping: dict, key, value, max_entries: int = _MAX_STATE_ENTRIES) -> None:
    """Insert or refresh `key` in an insertion-ordered dict, evicting LRU if full."""
    if key in mapping:
        mapping.pop(key)
    elif len(mapping) >= max_entries:
        mapping.pop(next(iter(mapping)))
    mapping[key] = value


def _evict_oldest_half(mapping: dict) -> None:
    """Drop the oldest half of `mapping` entries instead of wiping all keys."""
    evict_n = len(mapping) // 2
    for old_key in list(mapping.keys())[:evict_n]:
        mapping.pop(old_key, None)


def _prune_bypass_window(timestamps, now: float, window_s: float = 1.0) -> list:
    """Return timestamps strictly within the active sliding window."""
    cutoff = now - window_s
    return [ts for ts in timestamps if ts > cutoff]


def _allow_bypass_packetout(
    host_windows: dict,
    global_window: list,
    src_ip: str,
    host_pps: int,
    global_pps: int,
    max_hosts: int = _MAX_STATE_ENTRIES,
) -> bool:
    """Enforce bounded per-source and aggregate sliding-window rate limits on out-of-scope PacketOut."""
    if host_pps <= 0 or global_pps <= 0:
        return False

    now = time.monotonic()
    host_key = src_ip or ""
    host_win = _prune_bypass_window(host_windows.get(host_key, ()), now)
    if len(host_win) >= host_pps:
        if host_key in host_windows:
            _set_bounded_lru(host_windows, host_key, host_win, max_hosts)
        return False

    global_win = _prune_bypass_window(global_window, now)
    global_window[:] = global_win
    if len(global_window) >= global_pps:
        return False

    host_win.append(now)
    _set_bounded_lru(host_windows, host_key, host_win, max_hosts)
    global_window.append(now)
    return True


class MirrorInspector:
    """Rate-limited inline IDS consumer for sampled MIRROR Packet-In copies.

    Inspects up to 128-byte switch mirror slices without re-injecting frames,
    learning MACs, or mutating the deduplication cache.
    """

    SUSPICIOUS_PATTERNS = (b"/../", b"union select", b"/etc/passwd", b"<script", b"cmd.exe")

    def __init__(self, max_samples_per_sec: float = 20.0):
        self.max_samples_per_sec = max_samples_per_sec
        self._window_start = time.monotonic()
        self._window_count = 0
        self.inspected_count = 0
        self.rate_skipped = 0
        self.alerts = {}  # src_ip -> int
        self.last_src_ip = None

    def inspect(self, raw_data: bytes):
        self.last_src_ip = None
        now = time.monotonic()
        if (now - self._window_start) >= 1.0:
            self._window_start = now
            self._window_count = 0
        if self._window_count >= self.max_samples_per_sec:
            self.rate_skipped += 1
            return None
        self._window_count += 1
        self.inspected_count += 1

        try:
            pkt = packet.Packet(raw_data)
            ip_pkt = pkt.get_protocol(ipv4.ipv4)
            if not ip_pkt:
                return None
            tcp_pkt = pkt.get_protocol(tcp.tcp)
            findings = []
            if tcp_pkt:
                bits = tcp_pkt.bits & 0x3F
                if bits == 0:
                    findings.append("TCP_NULL_SCAN")
                elif (bits & 0x29) == 0x29:
                    findings.append("TCP_XMAS_SCAN")
                elif (bits & 0x03) == 0x03:
                    findings.append("TCP_SYN_FIN")
                if tcp_pkt.dst_port in (22, 23, 445, 3389):
                    findings.append(f"SENSITIVE_PORT_{tcp_pkt.dst_port}")
            lower = raw_data.lower()
            for sig in self.SUSPICIOUS_PATTERNS:
                if sig in lower:
                    findings.append("PAYLOAD_SIG")
                    break
            if findings:
                self.last_src_ip = ip_pkt.src
                self.alerts[ip_pkt.src] = self.alerts.get(ip_pkt.src, 0) + 1
                logger.warning("[MIRROR IDS ALERT] src=%s dst=%s findings=%s",
                               ip_pkt.src, ip_pkt.dst, ",".join(findings))
                return findings
        except Exception:
            return None
        return None


class ADGController(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    

    def __init__(self, *args, **kwargs):
        super(ADGController, self).__init__(*args, **kwargs)
        self.controller_id = os.environ.get("ADG_CONTROLLER_ID", "C?")
        self.mac_to_port = {}
        self.policy_engine = PolicyEngine()
        self.trust_store = TrustStore()
        self.risk_store = RiskStore()
        # Per-signal freshness of HOST_TRUST / HOST_RISK (checked every cycle); drives the hold policy
        self.telemetry = TelemetryMonitor({"trust": self.trust_store, "risk": self.risk_store})
        self.flow_installer = FlowInstaller(self.logger)
        self.datapaths = {}
        self.detector = TrustChangeDetector(self)
        # Classify telemetry before the first PacketIn instead of waiting for the first cycle
        self.telemetry.check()
        self.pkt_seen = {}
        self.mirror_copies = 0
        self.packet_in_received = 0
        self.packet_in_dedup_dropped = 0
        self.packet_in_processed = 0
        self.inst_enabled = os.environ.get("ADG_EXPERIMENT_INSTRUMENTATION") == "1"
        self._inst_path = f"/tmp/instrumentation_{self.controller_id}.log"
        self.mirror_inspector = MirrorInspector()
        self.ip_to_mac = {}
        try:
            self.bypass_packetout_pps = max(0, int(os.environ.get("ADG_BYPASS_PACKETOUT_PPS", "10")))
        except ValueError:
            self.bypass_packetout_pps = 10
        global_cap_default = max(100, self.bypass_packetout_pps)
        try:
            self.bypass_global_pps = max(0, int(os.environ.get("ADG_BYPASS_GLOBAL_PPS", str(global_cap_default))))
        except ValueError:
            self.bypass_global_pps = global_cap_default
        self.bypass_windows = {}
        self.bypass_global_window = []
        self.bypass_rate_dropped = 0
        self.deception_manager = DeceptionManager()
        self.mtd_manager = MTDManager()
        self._start_ipc_server()

    def _start_ipc_server(self):
        """Starts a secure local Unix domain socket IPC server for dynamic MTD control."""
        sock_path = "/tmp/adg_mtd_ctrl.sock"
        if os.path.islink(sock_path) or os.path.exists(sock_path):
            try:
                os.unlink(sock_path)
            except OSError:
                pass

        self._last_rotation_time = 0.0

        def _ipc_loop():
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(sock_path)
            # Restrict permissions: read/write only by owner/root (0600)
            os.chmod(sock_path, 0o600)
            server.listen(5)
            server.settimeout(1.0)
            while True:
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                except Exception:
                    break
                try:
                    # Authenticate caller identity via kernel SO_PEERCRED
                    try:
                        cred = conn.getsockopt(socket.SOL_SOCKET, 17, struct.calcsize("3i"))  # SO_PEERCRED = 17
                        c_pid, c_uid, c_gid = struct.unpack("3i", cred)
                        if c_uid != 0 and c_uid != os.getuid():
                            logger.warning("[MTD IPC] Unauthorized caller rejected: UID %s (PID %s)", c_uid, c_pid)
                            conn.sendall(json.dumps({"status": "error", "error": f"unauthorized UID: {c_uid}"}).encode("utf-8") + b"\n")
                            conn.close()
                            continue
                    except Exception as auth_err:
                        logger.debug("[MTD IPC] SO_PEERCRED check skipped: %s", auth_err)

                    raw = conn.recv(2048)
                    if not raw:
                        conn.close()
                        continue
                    try:
                        req = json.loads(raw.decode("utf-8").strip())
                    except Exception:
                        conn.sendall(json.dumps({"status": "error", "error": "malformed JSON payload"}).encode("utf-8") + b"\n")
                        conn.close()
                        continue

                    if not isinstance(req, dict):
                        conn.sendall(json.dumps({"status": "error", "error": "payload must be a JSON object"}).encode("utf-8") + b"\n")
                        conn.close()
                        continue

                    cmd = req.get("cmd")
                    allowed_cmds = {"rotate", "register_session", "release_session", "status", "drain_check"}
                    if cmd not in allowed_cmds:
                        conn.sendall(json.dumps({"status": "error", "error": f"unknown command: {cmd}"}).encode("utf-8") + b"\n")
                        conn.close()
                        continue

                    resp = {"status": "error", "msg": f"unhandled cmd: {cmd}"}
                    now = time.time()

                    if cmd == "rotate":
                        # Cooldown protection against rapid target thrashing / starvation
                        if (now - self._last_rotation_time) < 1.0:
                            resp = {"status": "error", "error": "rotation cooldown active (min interval 1.0s)"}
                        else:
                            try:
                                old_t, new_t = self.mtd_manager.rotate_target(self)
                                self._last_rotation_time = now
                                resp = {
                                    "status": "ok",
                                    "state": "CONSISTENT",
                                    "old_target": old_t.target_id,
                                    "new_target": new_t.target_id,
                                    "old_port": old_t.hp_port,
                                    "new_port": new_t.hp_port,
                                }
                            except MTDRollbackError as rbe:
                                resp = {
                                    "status": "degraded",
                                    "state": "INCONSISTENT",
                                    "error": str(rbe)
                                }
                            except Exception as rot_err:
                                resp = {
                                    "status": "error",
                                    "state": "CONSISTENT",
                                    "error": str(rot_err)
                                }
                    elif cmd in ("register_session", "release_session"):
                        client_ip = req.get("ip")
                        client_port_raw = req.get("port")
                        # Validate IPv4 format
                        try:
                            socket.inet_aton(str(client_ip))
                            if len(str(client_ip).split(".")) != 4:
                                raise ValueError("Invalid IPv4 octet count")
                            client_port = int(client_port_raw)
                            if not (1 <= client_port <= 65535):
                                raise ValueError("Port out of range")
                        except Exception as val_err:
                            conn.sendall(json.dumps({"status": "error", "error": f"invalid ip/port: {val_err}"}).encode("utf-8") + b"\n")
                            conn.close()
                            continue

                        if cmd == "register_session":
                            self.mtd_manager.register_session(str(client_ip), client_port)
                            resp = {"status": "ok", "active_sessions": len(self.mtd_manager.active_sessions)}
                        else:
                            self.mtd_manager.release_session(str(client_ip), client_port, controller=self)
                            resp = {"status": "ok"}
                    elif cmd == "status":
                        resp = {
                            "status": "degraded" if self.mtd_manager.is_degraded else "ok",
                            "state": "INCONSISTENT" if self.mtd_manager.is_degraded else "CONSISTENT",
                            "is_degraded": self.mtd_manager.is_degraded,
                            "current_target": self.mtd_manager.current_target.target_id,
                            "current_port": self.mtd_manager.current_target.hp_port,
                            "active_sessions": [f"{ip}:{pt}" for (ip, pt) in self.mtd_manager.active_sessions.keys()],
                            "draining_targets": list(self.mtd_manager.draining_targets.keys()),
                        }
                    elif cmd == "drain_check":
                        self.mtd_manager.check_drain_expiry(self)
                        resp = {"status": "ok"}

                    conn.sendall(json.dumps(resp).encode("utf-8") + b"\n")
                except Exception as e:
                    try:
                        conn.sendall(json.dumps({"status": "error", "error": str(e)}).encode("utf-8") + b"\n")
                    except Exception:
                        pass
                finally:
                    conn.close()

        hub.spawn(_ipc_loop)

    def get_deception_target_info(self, ip=None):
        client_out = None
        hp_out = 3
        for dpid, port_map in self.mac_to_port.items():
            if "00:00:00:00:00:03" in port_map:
                hp_out = port_map["00:00:00:00:00:03"]
            if ip and ip in self.ip_to_mac:
                c_mac = self.ip_to_mac[ip]
                if c_mac in port_map:
                    client_out = port_map[c_mac]
        if hasattr(self, "mtd_manager"):
            t = self.mtd_manager.current_target
            return {
                "target_id": t.target_id,
                "protected_ip": t.protected_ip,
                "protected_port": t.protected_port,
                "protected_mac": t.protected_mac,
                "hp_ip": t.hp_ip,
                "hp_mac": t.hp_mac,
                "hp_port": t.hp_port,
                "hp_out_port": hp_out,
                "client_out_port": client_out or 2,
            }
        return self.deception_manager.get_target_info(hp_out_port=hp_out, client_out_port=client_out or 2)

    # pyrefly: ignore [missing-attribute]
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        self.datapaths[datapath.id] = datapath
        self.detector.forget_datapath(datapath.id)
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Claim EQUAL role so this controller can write flows
        # and receive async messages (PacketIn, PortStatus, etc.)
        role_request = parser.OFPRoleRequest(
            datapath, ofproto.OFPCR_ROLE_EQUAL, 0
        )
        datapath.send_msg(role_request)
        self.logger.info(
            "CONTROLLER=%s SWITCH_FEATURES DPID=%s Requested EQUAL role",
            self.controller_id, datapath.id
        )

        match = parser.OFPMatch()
        actions = [
            parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER,
                ofproto.OFPCML_NO_BUFFER
            )
        ]
        self.flow_installer.install_default_flow(datapath, match, actions)

        # Proactive ARP broadcast rule: flood ARP directly in hardware (prevents multi-controller amplification)
        match_arp = parser.OFPMatch(eth_dst="ff:ff:ff:ff:ff:ff")
        actions_arp = [parser.OFPActionOutput(ofproto.OFPP_FLOOD)]
        self.flow_installer.install_default_flow(datapath, match_arp, actions_arp, priority=10)

    def _log_inst(self, event_name: str):
        if not self.inst_enabled:
            return
        try:
            with open(self._inst_path, "a") as f:
                f.write(f"{time.monotonic_ns()},{self.controller_id},{event_name}\n")
        except OSError:
            pass

    # pyrefly: ignore [missing-attribute]
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        dpid = datapath.id

        # Copy produced by an ADG MIRROR rule (actions=NORMAL,CONTROLLER:128). The switch already
        # forwarded the original, so a copy must never be packet-out'd (it would be a duplicate,
        # or truncated to 128 bytes), MAC-learned, re-evaluated, or entered in the dedup cache
        # (where it would suppress a genuine table-miss PacketIn for the same flow).
        if msg.cookie == ADG_IP_POLICY_COOKIE:
            self.mirror_copies += 1
            findings = self.mirror_inspector.inspect(msg.data)
            if findings and self.mirror_inspector.last_src_ip and hasattr(self.detector, "record_ids_alert"):
                self.detector.record_ids_alert(self.mirror_inspector.last_src_ip, findings)
            self.logger.debug("CONTROLLER=%s MIRROR_COPY Switch=%s IN=%s LEN=%s",
                              self.controller_id, dpid, msg.match.get("in_port"), len(msg.data))
            return

        self._log_inst("PACKET_IN")
        self.packet_in_received += 1
        if os.environ.get("ADG_PACKETIN_SUMMARY") == "1" and (
            self.packet_in_received == 1 or self.packet_in_received % 250 == 0
        ):
            self.logger.info(
                "CONTROLLER=%s PACKETIN_COUNTS received=%d dedup_dropped=%d processed=%d",
                self.controller_id, self.packet_in_received, self.packet_in_dedup_dropped, self.packet_in_processed
            )

        self.mac_to_port.setdefault(dpid, {})

        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        if eth is None:
            return

        dst = eth.dst
        src = eth.src
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp) if ip_pkt else None
        udp_pkt = pkt.get_protocol(udp.udp) if ip_pkt and not tcp_pkt else None
        dst_port = tcp_pkt.dst_port if tcp_pkt else (udp_pkt.dst_port if udp_pkt else None)
        src_port = tcp_pkt.src_port if tcp_pkt else (udp_pkt.src_port if udp_pkt else None)

        # PacketIn Deduplication Cache for EQUAL-mode Multi-Controller setups:
        # Key includes L3/L4 destination tuple so distinct services (e.g. :80 vs :443)
        # between the same hosts are never suppressed within the 1s window.
        if os.environ.get("ADG_DISABLE_DEDUP") != "1":
            now = time.time()
            l3_src = ip_pkt.src if ip_pkt else None
            l3_dst = ip_pkt.dst if ip_pkt else None
            proto = ip_pkt.proto if ip_pkt else None
            pkt_key = (dpid, in_port, src, dst, eth.ethertype, l3_src, l3_dst, proto, dst_port)
            is_dup = pkt_key in self.pkt_seen and (now - self.pkt_seen[pkt_key]) < 1.0
            self._log_inst("T1a_AFTER_DEDUP_LOOKUP")
            if is_dup:
                self.packet_in_dedup_dropped += 1
                return
            if len(self.pkt_seen) >= _MAX_STATE_ENTRIES:
                self.pkt_seen = {k: ts for k, ts in self.pkt_seen.items() if (now - ts) < 2.0}
                if len(self.pkt_seen) >= _MAX_STATE_ENTRIES:
                    _evict_oldest_half(self.pkt_seen)
            _set_bounded_lru(self.pkt_seen, pkt_key, now)
            self._log_inst("T1b_AFTER_DEDUP_UPDATE")

        self.packet_in_processed += 1

        # Learn source MAC
        _set_bounded_lru(self.mac_to_port[dpid], src, in_port)

        # Determine output port
        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        def _log_packet_in():
            self.logger.info(
                "CONTROLLER=%s PACKET_IN Switch=%s SRC=%s DST=%s IN=%s",
                self.controller_id,
                dpid,
                src,
                dst,
                in_port
            )

        src_ip = None
        if ip_pkt:
            src_ip = ip_pkt.src  # type: ignore
            dst_ip = ip_pkt.dst  # type: ignore

            _set_bounded_lru(self.ip_to_mac, src_ip, src)

            # Register with detector for background monitoring
            self.detector.register_host(src_ip)
            
            # Same decision function as the background reconciler (trust AND risk, with holds)
            assessment = self.detector.assess(src_ip)
            trust, risk, decision = assessment.trust.value, assessment.risk.value, assessment.action
            self._log_inst("T1c_AFTER_POLICY")
            priority = IP_POLICY_PRIORITY.get(decision, 1)

            def _log_policy():
                _log_packet_in()
                logger.info("[POLICY]")
                logger.info(f"Host : {src_ip}")
                logger.info(f"Trust : {trust}")
                logger.info(f"Risk : {risk}")
                logger.info(f"Telemetry : trust={assessment.trust.quality.name} risk={assessment.risk.quality.name}")
                logger.info(f"Decision : {decision.name}")
                logger.info(f"Priority : {priority}")

            if decision == Action.REDIRECT:
                t_info = self.get_deception_target_info(src_ip)
                in_scope = DeceptionScopeConfig.is_in_scope(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    ip_proto=ip_pkt.proto,
                    dst_port=dst_port
                ) and DeceptionScopeConfig.is_protected_target(
                    dst_ip=dst_ip,
                    ip_proto=ip_pkt.proto,
                    dst_port=dst_port,
                    protected_ip=t_info.get("protected_ip"),
                    protected_port=t_info.get("protected_port"),
                )
                if in_scope:
                    _log_policy()
                    logger.info("[DECEPTION REDIRECT] Client %s -> Target %s:%s redirected to Honeypot %s:%s",
                                src_ip, dst_ip, dst_port, t_info["hp_ip"], t_info["hp_port"])

                    # Register session with MTD manager before wildcard flow enforcement
                    if src_port is not None and hasattr(self, "mtd_manager") and self.mtd_manager:
                        self.mtd_manager.register_session(src_ip, src_port, t_info.get("target_id"))

                    self.detector.enforce(datapath, src_ip, Action.REDIRECT, target_info=t_info)

                    # Forward first packet out to honeypot
                    hp_out = t_info.get("hp_out_port", 3)
                    actions = [
                        parser.OFPActionSetField(eth_dst=t_info["hp_mac"]),
                        parser.OFPActionSetField(ipv4_dst=t_info["hp_ip"]),
                        parser.OFPActionSetField(tcp_dst=t_info["hp_port"]),
                        parser.OFPActionOutput(hp_out)
                    ]
                    out = parser.OFPPacketOut(
                        datapath=datapath,
                        buffer_id=msg.buffer_id,
                        in_port=in_port,
                        actions=actions,
                        data=msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
                    )
                    datapath.send_msg(out)
                    return
                else:
                    host_pps = getattr(self, "bypass_packetout_pps", 10)
                    global_pps = getattr(self, "bypass_global_pps", max(100, host_pps))
                    if not _allow_bypass_packetout(
                        self.bypass_windows,
                        self.bypass_global_window,
                        src_ip,
                        host_pps,
                        global_pps,
                    ):
                        self.bypass_rate_dropped += 1
                        logger.debug("Rate-limited out-of-scope REDIRECT PacketOut for %s:%s", src_ip, dst_port)
                        return
                    _log_policy()
                    logger.debug("Client %s in REDIRECT tier but packet to %s:%s is outside deception scope",
                                 src_ip, dst_ip, dst_port)
            else:
                _log_policy()
        else:
            decision = Action.ALLOW
            _log_packet_in()

        match = parser.OFPMatch(in_port=in_port, eth_src=src, eth_dst=dst)

        if src_ip:
            # Idempotent: only sends FlowMods when this host's ADG rule on this switch must change
            if decision != Action.REDIRECT:
                self.detector.enforce(datapath, src_ip, decision)
        if decision == Action.DROP:
            return

        # ALLOW path (or forwarding for first PacketIn of MIRROR)
        if decision == Action.ALLOW and out_port != ofproto.OFPP_FLOOD:
            self._log_inst("T1d_BEFORE_FLOWMOD")
            self.flow_installer.install_policy_flow(datapath, match, Action.ALLOW, msg.buffer_id, out_port=out_port)
            self._log_inst("FLOW_MOD_SEND")

        # Send current packet out
        actions = [parser.OFPActionOutput(out_port)]
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data
        )
        datapath.send_msg(out)

    # pyrefly: ignore [missing-attribute]
    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def flow_removed_handler(self, ev):
        msg = ev.msg
        if msg.cookie != ADG_IP_POLICY_COOKIE:
            return
        ip = msg.match.get("ipv4_src")
        if ip:
            self.detector.on_rule_removed(msg.datapath.id, ip, msg.priority)

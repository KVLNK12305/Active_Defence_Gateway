import unittest
from unittest.mock import MagicMock, patch
import sys
import os

# Add controller dir to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../controller')))

from adg_controller import ADGController
from policy import Action, PolicyEngine, Quality, Resolved
from telemetry import Reading, LookupStatus
from flow import ADG_IP_POLICY_COOKIE
from os_ken.lib.packet import packet, ethernet, ipv4, tcp

class TestADGController(unittest.TestCase):
    def setUp(self):
        # Create controller instance
        self.controller = ADGController()
        # Mock TrustStore, PolicyEngine, logger, FlowInstaller as MagicMocks
        self.trust_store_mock = MagicMock()
        self.risk_store_mock = MagicMock()
        self.policy_engine_mock = MagicMock()
        self.logger_mock = MagicMock()
        self.flow_installer_mock = MagicMock()

        self.controller.trust_store = self.trust_store_mock  # type: ignore
        self.controller.risk_store = self.risk_store_mock  # type: ignore
        self.controller.policy_engine = self.policy_engine_mock  # type: ignore
        self.controller.logger = self.logger_mock  # type: ignore
        self.controller.flow_installer = self.flow_installer_mock  # type: ignore
        self.controller.telemetry = None  # type: ignore  # telemetry states covered in test_telemetry.py
        self.risk_store_mock.read.return_value = Reading(0, LookupStatus.OK)

    def _create_mock_event(self, src_ip='10.0.0.1', dst_ip='10.0.0.2', src_mac='00:00:00:00:00:01', dst_mac='00:00:00:00:00:02'):
        ev = MagicMock()
        ev.msg.datapath.id = 1
        ev.msg.datapath.ofproto = MagicMock()
        ev.msg.datapath.ofproto.OFP_NO_BUFFER = 0xffffffff
        ev.msg.datapath.ofproto.OFPP_FLOOD = 0xfffffffb
        ev.msg.match = {"in_port": 1}
        ev.msg.buffer_id = 0xffffffff
        ev.msg.cookie = 0  # table-miss rule
        
        pkt = packet.Packet()
        eth = ethernet.ethernet(dst=dst_mac, src=src_mac, ethertype=0x0800)
        ip = ipv4.ipv4(src=src_ip, dst=dst_ip)
        pkt.add_protocol(eth)
        pkt.add_protocol(ip)
        pkt.serialize()
        ev.msg.data = pkt.data
        return ev

    def test_packet_in_handler_allow(self):
        ev = self._create_mock_event()
        self.trust_store_mock.read.return_value = Reading(100, LookupStatus.OK)
        self.policy_engine_mock.decide_resolved.return_value = Action.ALLOW

        # Pre-populate dst MAC in mac_to_port so out_port != FLOOD
        self.controller.mac_to_port[1] = {'00:00:00:00:00:02': 2}

        self.controller.packet_in_handler(ev)

        self.trust_store_mock.read.assert_called_with('10.0.0.1')
        self.risk_store_mock.read.assert_called_with('10.0.0.1')
        self.policy_engine_mock.decide_resolved.assert_called_with(Resolved(100, Quality.VALID), Resolved(0, Quality.VALID))
        self.flow_installer_mock.install_policy_flow.assert_called_once()
        # Unknown prior state: one ALLOW reconciliation (strict removal of stale ADG tiers) ...
        self.flow_installer_mock.install_ip_policy_flow.assert_called_once_with(
            ev.msg.datapath, '10.0.0.1', Action.ALLOW
        )
        # ... and none on the next PacketIn for the same host and switch
        self.controller.pkt_seen.clear()
        self.controller.packet_in_handler(self._create_mock_event())
        self.flow_installer_mock.install_ip_policy_flow.assert_called_once()

    def test_packet_in_high_risk_escalates_with_real_policy(self):
        # Real PolicyEngine and integer risk (not MagicMock): trust 100 + risk 80 -> MIRROR
        self.controller.policy_engine = PolicyEngine()
        self.trust_store_mock.read.return_value = Reading(100, LookupStatus.OK)
        self.risk_store_mock.read.return_value = Reading(80, LookupStatus.OK)
        ev = self._create_mock_event()

        self.controller.packet_in_handler(ev)

        self.flow_installer_mock.install_ip_policy_flow.assert_called_once_with(
            ev.msg.datapath, '10.0.0.1', Action.MIRROR
        )
        self.flow_installer_mock.install_policy_flow.assert_not_called()

    def test_packet_in_low_trust_high_risk_stays_drop(self):
        self.controller.policy_engine = PolicyEngine()
        self.trust_store_mock.read.return_value = Reading(39, LookupStatus.OK)
        self.risk_store_mock.read.return_value = Reading(100, LookupStatus.OK)
        ev = self._create_mock_event()

        self.controller.packet_in_handler(ev)

        self.flow_installer_mock.install_ip_policy_flow.assert_called_once_with(
            ev.msg.datapath, '10.0.0.1', Action.DROP
        )
        ev.msg.datapath.send_msg.assert_not_called()

    def test_mirror_copy_is_never_reinjected(self):
        # PacketIn sent by an ADG MIRROR rule (cookie set): original already forwarded by NORMAL
        ev = self._create_mock_event()
        ev.msg.cookie = ADG_IP_POLICY_COOKIE

        self.controller.packet_in_handler(ev)

        ev.msg.datapath.send_msg.assert_not_called()          # no PacketOut (no duplicate/truncation)
        self.flow_installer_mock.install_ip_policy_flow.assert_not_called()
        self.flow_installer_mock.install_policy_flow.assert_not_called()
        self.trust_store_mock.read.assert_not_called()          # no per-copy re-evaluation
        self.risk_store_mock.read.assert_not_called()
        self.assertEqual(self.controller.pkt_seen, {})
        self.assertNotIn(1, self.controller.mac_to_port)
        self.assertEqual(self.controller.mirror_copies, 1)

    def test_mirror_copy_does_not_suppress_table_miss_packet_in(self):
        self.trust_store_mock.read.return_value = Reading(50, LookupStatus.OK)
        self.policy_engine_mock.decide_resolved.return_value = Action.MIRROR
        copy = self._create_mock_event()
        copy.msg.cookie = ADG_IP_POLICY_COOKIE
        self.controller.packet_in_handler(copy)

        ev = self._create_mock_event()                         # same (dpid, in_port, src, dst)
        self.controller.packet_in_handler(ev)

        self.trust_store_mock.read.assert_called_once_with('10.0.0.1')
        ev.msg.datapath.send_msg.assert_called_once()          # table-miss original is forwarded once

    def test_flow_removed_forgets_active_adg_rule(self):
        self.controller.detector.installed[(1, '10.0.0.1')] = Action.MIRROR
        ev = MagicMock()
        ev.msg.cookie = ADG_IP_POLICY_COOKIE
        ev.msg.match = {'eth_type': 0x0800, 'ipv4_src': '10.0.0.1'}
        ev.msg.priority = 120
        ev.msg.datapath.id = 1

        self.controller.flow_removed_handler(ev)
        self.assertNotIn((1, '10.0.0.1'), self.controller.detector.installed)

    def test_flow_removed_ignores_foreign_cookie(self):
        self.controller.detector.installed[(1, '10.0.0.1')] = Action.MIRROR
        ev = MagicMock()
        ev.msg.cookie = 0
        ev.msg.match = {'eth_type': 0x0800, 'ipv4_src': '10.0.0.1'}
        ev.msg.priority = 120
        ev.msg.datapath.id = 1

        self.controller.flow_removed_handler(ev)
        self.assertEqual(self.controller.detector.installed[(1, '10.0.0.1')], Action.MIRROR)

    def test_packet_in_handler_mirror(self):
        ev = self._create_mock_event()
        self.trust_store_mock.read.return_value = Reading(50, LookupStatus.OK)
        self.policy_engine_mock.decide_resolved.return_value = Action.MIRROR

        self.controller.packet_in_handler(ev)

        self.trust_store_mock.read.assert_called_with('10.0.0.1')
        self.risk_store_mock.read.assert_called_with('10.0.0.1')
        self.policy_engine_mock.decide_resolved.assert_called_with(Resolved(50, Quality.VALID), Resolved(0, Quality.VALID))
        self.flow_installer_mock.install_ip_policy_flow.assert_called_once_with(
            ev.msg.datapath, '10.0.0.1', Action.MIRROR
        )
        self.flow_installer_mock.install_policy_flow.assert_not_called()

    def test_packet_in_handler_drop(self):
        ev = self._create_mock_event()
        self.trust_store_mock.read.return_value = Reading(10, LookupStatus.OK)
        self.policy_engine_mock.decide_resolved.return_value = Action.DROP

        self.controller.packet_in_handler(ev)

        self.trust_store_mock.read.assert_called_with('10.0.0.1')
        self.risk_store_mock.read.assert_called_with('10.0.0.1')
        self.policy_engine_mock.decide_resolved.assert_called_with(Resolved(10, Quality.VALID), Resolved(0, Quality.VALID))
        self.flow_installer_mock.install_ip_policy_flow.assert_called_once_with(
            ev.msg.datapath, '10.0.0.1', Action.DROP
        )
        self.flow_installer_mock.install_policy_flow.assert_not_called()
        ev.msg.datapath.send_msg.assert_not_called()

    def test_switch_features_handler_requests_equal_role(self):
        """Verify switch_features_handler sends EQUAL role request and table-miss flow"""
        ev = MagicMock()
        ev.msg.datapath.id = 1
        ev.msg.datapath.ofproto = MagicMock()
        ev.msg.datapath.ofproto.OFPCR_ROLE_EQUAL = 2
        ev.msg.datapath.ofproto_parser = MagicMock()

        self.controller.switch_features_handler(ev)

        dp = ev.msg.datapath
        parser = dp.ofproto_parser

        # Verify OFPRoleRequest was constructed with EQUAL role
        parser.OFPRoleRequest.assert_called_once_with(dp, 2, 0)

        # Verify the role request was sent to the switch
        role_msg = parser.OFPRoleRequest.return_value
        dp.send_msg.assert_any_call(role_msg)

        # Verify default flows were installed (table-miss and proactive ARP broadcast rule)
        self.assertEqual(self.flow_installer_mock.install_default_flow.call_count, 2)

        # Verify datapath was registered
        self.assertIn(1, self.controller.datapaths)

    def _create_tcp_event(self, src_ip='10.0.0.1', dst_ip='10.0.0.2', src_port=40000, dst_port=80, bits=0x02):
        ev = MagicMock()
        ev.msg.datapath.id = 1
        ev.msg.datapath.ofproto = MagicMock()
        ev.msg.datapath.ofproto.OFP_NO_BUFFER = 0xffffffff
        ev.msg.datapath.ofproto.OFPP_FLOOD = 0xfffffffb
        ev.msg.match = {"in_port": 1}
        ev.msg.buffer_id = 0xffffffff
        ev.msg.cookie = 0
        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(dst='00:00:00:00:00:02', src='00:00:00:00:00:01', ethertype=0x0800))
        pkt.add_protocol(ipv4.ipv4(src=src_ip, dst=dst_ip, proto=6))
        pkt.add_protocol(tcp.tcp(src_port=src_port, dst_port=dst_port, bits=bits))
        pkt.serialize()
        ev.msg.data = pkt.data
        return ev

    def test_dedup_does_not_suppress_distinct_dst_ports(self):
        self.trust_store_mock.read.return_value = Reading(100, LookupStatus.OK)
        self.policy_engine_mock.decide_resolved.return_value = Action.ALLOW

        self.controller.packet_in_handler(self._create_tcp_event(dst_port=80))
        self.controller.packet_in_handler(self._create_tcp_event(dst_port=443))
        # Both distinct ports within 1s must be processed
        self.assertEqual(self.trust_store_mock.read.call_count, 2)

        # Identical repeat to :80 within 1s must be deduplicated
        self.controller.packet_in_handler(self._create_tcp_event(dst_port=80))
        self.assertEqual(self.trust_store_mock.read.call_count, 2)

    def test_mirror_inspector_detects_xmas_and_rate_limits(self):
        ev = self._create_tcp_event(dst_port=22, bits=0x29)  # FIN|PSH|URG on SSH
        ev.msg.cookie = ADG_IP_POLICY_COOKIE
        self.controller.packet_in_handler(ev)
        self.assertEqual(self.controller.mirror_copies, 1)
        self.assertEqual(self.controller.mirror_inspector.alerts.get('10.0.0.1'), 1)

        # Exceed per-second cap (20/s)
        for _ in range(25):
            self.controller.packet_in_handler(ev)
        self.assertGreater(self.controller.mirror_inspector.rate_skipped, 0)
        self.assertEqual(self.controller.pkt_seen, {})

    def test_mirror_inspector_escalates_detector_on_severe_signature(self):
        self.controller.policy_engine = PolicyEngine()
        self.trust_store_mock.read.return_value = Reading(100, LookupStatus.OK)
        self.risk_store_mock.read.return_value = Reading(0, LookupStatus.OK)

        # Baseline clean traffic -> ALLOW
        self.assertEqual(self.controller.detector.assess('10.0.0.1').action, Action.ALLOW)

        # Simulated MIRROR slice carrying TCP XMAS scan (FIN|PSH|URG) -> escalates detector to DROP
        ev = self._create_tcp_event(dst_port=22, bits=0x29)
        ev.msg.cookie = ADG_IP_POLICY_COOKIE
        self.controller.packet_in_handler(ev)
        self.assertEqual(self.controller.detector.assess('10.0.0.1').action, Action.DROP)

    def test_dedup_cache_bounded_under_randomized_mac_port_flood(self):
        self.trust_store_mock.read.return_value = Reading(100, LookupStatus.OK)
        self.policy_engine_mock.decide_resolved.return_value = Action.ALLOW

        for idx in range(4500):
            mac = f"02:00:00:00:{(idx >> 8) & 0xff:02x}:{idx & 0xff:02x}"
            ev = self._create_tcp_event(
                src_ip='10.0.0.9',
                dst_ip='10.0.0.2',
                dst_port=10000 + idx,
                bits=0x02,
            )
            # Mutate Ethernet source in serialized bytes using fresh event helper
            pkt = packet.Packet()
            pkt.add_protocol(ethernet.ethernet(dst='00:00:00:00:00:02', src=mac, ethertype=0x0800))
            pkt.add_protocol(ipv4.ipv4(src='10.0.0.9', dst='10.0.0.2', proto=6))
            pkt.add_protocol(tcp.tcp(src_port=40000, dst_port=10000 + idx, bits=0x02))
            pkt.serialize()
            ev.msg.data = pkt.data
            self.controller.packet_in_handler(ev)

        self.assertLessEqual(len(self.controller.pkt_seen), 4096)
        self.assertEqual(self.controller.packet_in_received, 4500)
        self.assertEqual(self.controller.packet_in_processed, 4500)

        # Subsequent distinct port is processed normally without cache stall
        self.controller.packet_in_handler(self._create_tcp_event(src_ip='10.0.0.9', dst_port=8443))
        self.assertEqual(self.controller.packet_in_processed, 4501)

    def test_redirect_tier_in_scope_vs_out_of_scope_actual_behavior(self):
        # Verify production ADGController semantics when trust in [40, 69] and deception is enabled:
        # in-scope TCP installs REDIRECT via enforce(); out-of-scope falls through without MIRROR or ALLOW FlowMod.
        self.controller.policy_engine = PolicyEngine(deception_enabled=True)
        self.trust_store_mock.read.return_value = Reading(50, LookupStatus.OK)
        self.risk_store_mock.read.return_value = Reading(0, LookupStatus.OK)

        in_scope_ev = self._create_tcp_event(src_ip='10.0.0.2', dst_ip='10.0.0.1', dst_port=80, bits=0x02)
        self.controller.packet_in_handler(in_scope_ev)
        self.flow_installer_mock.install_ip_policy_flow.assert_called_once()
        self.assertEqual(self.flow_installer_mock.install_ip_policy_flow.call_args[0][2], Action.REDIRECT)

        self.flow_installer_mock.reset_mock()
        self.controller.pkt_seen.clear()
        out_of_scope_ev = self._create_tcp_event(src_ip='10.0.0.2', dst_ip='10.0.0.254', dst_port=6653, bits=0x02)
        self.controller.packet_in_handler(out_of_scope_ev)
        # Out-of-scope REDIRECT packet forwards once via PacketOut without installing MIRROR/ALLOW rules
        self.flow_installer_mock.install_ip_policy_flow.assert_not_called()
        self.flow_installer_mock.install_policy_flow.assert_not_called()
        out_of_scope_ev.msg.datapath.send_msg.assert_called_once()
        out_of_scope_ev.msg.datapath.ofproto_parser.OFPActionOutput.assert_called_with(
            out_of_scope_ev.msg.datapath.ofproto.OFPP_FLOOD
        )
        self.assertEqual(self.controller.packet_in_processed, 2)

        # Repeated identical out-of-scope packet within 1.0 s is dropped by dedup without OFPPacketOut
        dup_ev = self._create_tcp_event(src_ip='10.0.0.2', dst_ip='10.0.0.254', dst_port=6653, bits=0x02)
        self.controller.packet_in_handler(dup_ev)
        dup_ev.msg.datapath.send_msg.assert_not_called()
        self.assertEqual(self.controller.packet_in_dedup_dropped, 1)

        # Distinct out-of-scope ports bypass dedup, generating repeated PacketIn + PacketOut and still no FlowMod
        port2_ev = self._create_tcp_event(src_ip='10.0.0.2', dst_ip='10.0.0.254', dst_port=6654, bits=0x02)
        self.controller.packet_in_handler(port2_ev)
        port2_ev.msg.datapath.send_msg.assert_called_once()
        self.flow_installer_mock.install_ip_policy_flow.assert_not_called()
        self.flow_installer_mock.install_policy_flow.assert_not_called()
        self.assertEqual(self.controller.packet_in_processed, 3)

    def _make_shared_datapath(self):
        dp = MagicMock()
        dp.id = 1
        dp.ofproto = MagicMock()
        dp.ofproto.OFP_NO_BUFFER = 0xffffffff
        dp.ofproto.OFPP_FLOOD = 0xfffffffb
        dp.ofproto_parser = MagicMock()
        return dp

    def _make_tcp_packet_event(
        self,
        dp,
        src_ip='10.0.0.1',
        dst_ip='10.0.0.254',
        src_mac='00:00:00:00:00:01',
        dst_mac='00:00:00:00:00:fe',
        in_port=1,
        src_port=40000,
        dst_port=6653,
        bits=0x02,
    ):
        ev = MagicMock()
        ev.msg.datapath = dp
        ev.msg.match = {"in_port": in_port}
        ev.msg.buffer_id = 0xffffffff
        ev.msg.cookie = 0
        pkt = packet.Packet()
        pkt.add_protocol(ethernet.ethernet(dst=dst_mac, src=src_mac, ethertype=0x0800))
        pkt.add_protocol(ipv4.ipv4(src=src_ip, dst=dst_ip, proto=6))
        pkt.add_protocol(tcp.tcp(src_port=src_port, dst_port=dst_port, bits=bits))
        pkt.serialize()
        ev.msg.data = pkt.data
        return ev

    def test_bypass_packetout_identical_tuple_deduplicated(self):
        import adg_controller
        self.controller.bypass_packetout_pps = 10
        self.trust_store_mock.read.return_value = Reading(55, LookupStatus.OK)
        self.policy_engine_mock.decide_resolved.return_value = Action.REDIRECT

        mock_time = MagicMock()
        mock_time.time.return_value = 1000.0
        mock_time.monotonic.return_value = 1000.0
        mock_time.monotonic_ns.return_value = 1000_000_000_000

        dp = self._make_shared_datapath()
        with patch.object(adg_controller, 'time', mock_time):
            for _ in range(20):
                ev = self._make_tcp_packet_event(dp, src_ip='10.0.0.1', dst_ip='10.0.0.254', dst_port=6653)
                self.controller.packet_in_handler(ev)

        self.assertEqual(dp.send_msg.call_count, 1)
        self.assertEqual(self.controller.packet_in_processed, 1)
        self.assertEqual(self.controller.packet_in_dedup_dropped, 19)
        self.assertEqual(self.controller.bypass_rate_dropped, 0)

    def test_bypass_packetout_sequential_port_scan_rate_limited(self):
        import adg_controller
        self.controller.bypass_packetout_pps = 10
        self.controller.bypass_global_pps = 100
        self.trust_store_mock.read.return_value = Reading(55, LookupStatus.OK)
        self.policy_engine_mock.decide_resolved.return_value = Action.REDIRECT

        mock_time = MagicMock()
        mock_time.time.return_value = 1000.0
        mock_time.monotonic.return_value = 1000.0
        mock_time.monotonic_ns.return_value = 1000_000_000_000

        dp = self._make_shared_datapath()
        with patch.object(adg_controller, 'time', mock_time):
            for dport in range(1000, 1050):
                ev = self._make_tcp_packet_event(dp, src_ip='10.0.0.1', dst_ip='10.0.0.254', dst_port=dport)
                self.controller.packet_in_handler(ev)

        self.assertEqual(self.controller.packet_in_processed, 50)
        self.assertEqual(self.controller.packet_in_dedup_dropped, 0)
        self.assertEqual(dp.send_msg.call_count, 10)
        self.assertEqual(self.controller.bypass_rate_dropped, 40)
        self.flow_installer_mock.install_ip_policy_flow.assert_not_called()

    def test_bypass_packetout_randomized_dst_ports_rate_limited(self):
        import random
        import adg_controller
        self.controller.bypass_packetout_pps = 10
        self.controller.bypass_global_pps = 100
        self.trust_store_mock.read.return_value = Reading(55, LookupStatus.OK)
        self.policy_engine_mock.decide_resolved.return_value = Action.REDIRECT

        mock_time = MagicMock()
        mock_time.time.return_value = 1000.0
        mock_time.monotonic.return_value = 1000.0
        mock_time.monotonic_ns.return_value = 1000_000_000_000

        rng = random.Random(42)
        ports = rng.sample(range(1024, 65000), 100)
        dp = self._make_shared_datapath()
        with patch.object(adg_controller, 'time', mock_time):
            for dport in ports:
                ev = self._make_tcp_packet_event(dp, src_ip='10.0.0.1', dst_ip='10.0.0.254', dst_port=dport)
                self.controller.packet_in_handler(ev)

        self.assertEqual(dp.send_msg.call_count, 10)
        self.assertEqual(self.controller.bypass_rate_dropped, 90)

    def test_bypass_packetout_high_cardinality_tuples_bounds_state_caches(self):
        import adg_controller
        self.controller.bypass_packetout_pps = 10
        self.controller.bypass_global_pps = 100
        self.trust_store_mock.read.return_value = Reading(55, LookupStatus.OK)
        self.policy_engine_mock.decide_resolved.return_value = Action.REDIRECT

        mock_time = MagicMock()
        mock_time.time.return_value = 1000.0
        mock_time.monotonic.return_value = 1000.0
        mock_time.monotonic_ns.return_value = 1000_000_000_000

        dp = self._make_shared_datapath()
        with patch.object(adg_controller, 'time', mock_time):
            for idx in range(4600):
                octet3 = (idx // 250) + 1
                octet4 = (idx % 250) + 1
                src_ip = f"10.1.{octet3}.{octet4}"
                src_mac = f"02:00:00:{(idx >> 16) & 0xff:02x}:{(idx >> 8) & 0xff:02x}:{idx & 0xff:02x}"
                ev = self._make_tcp_packet_event(
                    dp,
                    src_ip=src_ip,
                    dst_ip='10.0.0.254',
                    src_mac=src_mac,
                    dst_port=2000 + (idx % 1000),
                )
                self.controller.packet_in_handler(ev)

        self.assertLessEqual(len(self.controller.pkt_seen), 4096)
        self.assertLessEqual(len(self.controller.mac_to_port[1]), 4096)
        self.assertLessEqual(len(self.controller.ip_to_mac), 4096)
        self.assertLessEqual(len(self.controller.bypass_windows), 4096)
        self.assertEqual(dp.send_msg.call_count, 100)
        self.assertEqual(self.controller.bypass_rate_dropped, 4500)

    def test_dedup_cache_partial_eviction_preserves_unrelated_active_host(self):
        import adg_controller
        self.trust_store_mock.read.return_value = Reading(100, LookupStatus.OK)
        self.policy_engine_mock.decide_resolved.return_value = Action.ALLOW
        dp = self._make_shared_datapath()

        mock_time = MagicMock()
        mock_time.time.return_value = 1000.0
        mock_time.monotonic.return_value = 1000.0
        mock_time.monotonic_ns.return_value = 1000_000_000_000

        with patch.object(adg_controller, 'time', mock_time):
            # First 2,500 spoofed entries
            for idx in range(2500):
                ev = self._make_tcp_packet_event(
                    dp,
                    src_ip='10.0.0.1',
                    dst_ip='10.0.0.2',
                    src_mac='00:00:00:00:00:01',
                    dst_port=10000 + idx,
                )
                self.controller.packet_in_handler(ev)

            # Unrelated active host B registers at index ~2501 (newer half)
            host_b_ev1 = self._make_tcp_packet_event(
                dp,
                src_ip='10.0.0.99',
                dst_ip='10.0.0.2',
                src_mac='00:00:00:00:00:99',
                in_port=2,
                dst_port=443,
            )
            self.controller.packet_in_handler(host_b_ev1)
            proc_before = self.controller.packet_in_processed

            # Overflow past 4,096 so _evict_oldest_half triggers (~2,048 oldest evicted)
            for idx in range(2500, 4500):
                ev = self._make_tcp_packet_event(
                    dp,
                    src_ip='10.0.0.1',
                    dst_ip='10.0.0.2',
                    src_mac='00:00:00:00:00:01',
                    dst_port=10000 + idx,
                )
                self.controller.packet_in_handler(ev)

            self.assertLessEqual(len(self.controller.pkt_seen), 4096)
            drops_before = self.controller.packet_in_dedup_dropped

            # Host B's recent key MUST still be cached and deduplicated!
            host_b_ev2 = self._make_tcp_packet_event(
                dp,
                src_ip='10.0.0.99',
                dst_ip='10.0.0.2',
                src_mac='00:00:00:00:00:99',
                in_port=2,
                dst_port=443,
            )
            self.controller.packet_in_handler(host_b_ev2)
        self.assertEqual(self.controller.packet_in_dedup_dropped, drops_before + 1)
        self.assertEqual(self.controller.packet_in_processed, proc_before + 2000)

    def test_bypass_packetout_multi_host_isolation_and_global_cap(self):
        import adg_controller
        self.controller.bypass_packetout_pps = 5
        self.controller.bypass_global_pps = 20
        self.trust_store_mock.read.return_value = Reading(55, LookupStatus.OK)
        self.policy_engine_mock.decide_resolved.return_value = Action.REDIRECT

        mock_time = MagicMock()
        mock_time.time.return_value = 1000.0
        mock_time.monotonic.return_value = 1000.0
        mock_time.monotonic_ns.return_value = 1000_000_000_000

        dp = self._make_shared_datapath()

        with patch.object(adg_controller, 'time', mock_time):
            # Host A blasts 50 ports: capped at 5 PacketOut, does NOT exhaust global cap
            for dport in range(1000, 1050):
                ev = self._make_tcp_packet_event(dp, src_ip='10.0.0.10', dst_ip='10.0.0.254', dst_port=dport)
                self.controller.packet_in_handler(ev)
            self.assertEqual(dp.send_msg.call_count, 5)

            # Unrelated legitimate host B sends 4 out-of-scope flows: all 4 succeed
            for dport in range(6653, 6657):
                ev = self._make_tcp_packet_event(
                    dp,
                    src_ip='10.0.0.20',
                    dst_ip='10.0.0.254',
                    src_mac='00:00:00:00:00:20',
                    in_port=2,
                    dst_port=dport,
                )
                self.controller.packet_in_handler(ev)
            self.assertEqual(dp.send_msg.call_count, 9)

            # Multiple noisy hosts push total up to global_pps=20 cap and stop there
            for h in range(30, 36):
                for dport in range(3000, 3010):
                    ev = self._make_tcp_packet_event(
                        dp,
                        src_ip=f'10.0.0.{h}',
                        dst_ip='10.0.0.254',
                        src_mac=f'00:00:00:00:00:{h:02x}',
                        dst_port=dport,
                    )
                    self.controller.packet_in_handler(ev)
        self.assertEqual(dp.send_msg.call_count, 20)
        self.assertGreater(self.controller.bypass_rate_dropped, 0)

    def test_legitimate_out_of_scope_forwarding_within_cap_and_window_recovery(self):
        import adg_controller
        self.controller.bypass_packetout_pps = 5
        self.controller.bypass_global_pps = 50

        dp = self._make_shared_datapath()

        # Teach gateway MAC on port 2 via a benign ALLOW packet
        self.trust_store_mock.read.return_value = Reading(100, LookupStatus.OK)
        self.policy_engine_mock.decide_resolved.return_value = Action.ALLOW
        gw_ev = self._make_tcp_packet_event(
            dp,
            src_ip='10.0.0.254',
            dst_ip='10.0.0.1',
            src_mac='00:00:00:00:00:fe',
            dst_mac='00:00:00:00:00:01',
            in_port=2,
            dst_port=50000,
        )
        self.controller.packet_in_handler(gw_ev)
        dp.send_msg.reset_mock()
        dp.ofproto_parser.OFPActionOutput.reset_mock()

        # Client drops to REDIRECT tier; legitimate out-of-scope gateway traffic <= cap forwards to port 2
        self.trust_store_mock.read.return_value = Reading(55, LookupStatus.OK)
        self.policy_engine_mock.decide_resolved.return_value = Action.REDIRECT

        fake_mono = [100.0]
        with patch.object(adg_controller.time, 'monotonic', side_effect=lambda: fake_mono[0]):
            for idx in range(5):
                ev = self._make_tcp_packet_event(
                    dp,
                    src_ip='10.0.0.1',
                    dst_ip='10.0.0.254',
                    src_mac='00:00:00:00:00:01',
                    dst_mac='00:00:00:00:00:fe',
                    in_port=1,
                    dst_port=6653 + idx,
                )
                self.controller.packet_in_handler(ev)

            self.assertEqual(dp.send_msg.call_count, 5)
            self.assertEqual(self.controller.bypass_rate_dropped, 0)
            dp.ofproto_parser.OFPActionOutput.assert_called_with(2)

            # 6th distinct flow within same 1s window is dropped cleanly
            fake_mono[0] = 100.5
            extra_ev = self._make_tcp_packet_event(
                dp,
                src_ip='10.0.0.1',
                dst_ip='10.0.0.254',
                src_mac='00:00:00:00:00:01',
                dst_mac='00:00:00:00:00:fe',
                in_port=1,
                dst_port=6690,
            )
            self.controller.packet_in_handler(extra_ev)
            self.assertEqual(dp.send_msg.call_count, 5)
            self.assertEqual(self.controller.bypass_rate_dropped, 1)

            # After 1.0s sliding window advances, legitimate traffic recovers immediately
            fake_mono[0] = 101.1
            rec_ev = self._make_tcp_packet_event(
                dp,
                src_ip='10.0.0.1',
                dst_ip='10.0.0.254',
                src_mac='00:00:00:00:00:01',
                dst_mac='00:00:00:00:00:fe',
                in_port=1,
                dst_port=6691,
            )
            self.controller.packet_in_handler(rec_ev)
            self.assertEqual(dp.send_msg.call_count, 6)
            dp.ofproto_parser.OFPActionOutput.assert_called_with(2)

    def test_redirect_non_protected_target_routes_to_rate_limited_bypass(self):
        """Non-protected TCP ports, non-protected hosts, and UDP must NOT hit honeypot rewrite."""
        import adg_controller
        from os_ken.lib.packet import udp
        self.controller.policy_engine = PolicyEngine(deception_enabled=True)
        self.controller.bypass_packetout_pps = 3
        self.controller.bypass_global_pps = 20
        self.trust_store_mock.read.return_value = Reading(55, LookupStatus.OK)
        self.risk_store_mock.read.return_value = Reading(0, LookupStatus.OK)

        dp = self._make_shared_datapath()
        mock_time = MagicMock()
        mock_time.time.return_value = 1000.0
        mock_time.monotonic.return_value = 1000.0
        mock_time.monotonic_ns.return_value = 1000_000_000_000

        def _make_udp_event(dst_ip='10.0.0.1', dst_port=53):
            ev = MagicMock()
            ev.msg.datapath = dp
            ev.msg.match = {"in_port": 1}
            ev.msg.buffer_id = 0xffffffff
            ev.msg.cookie = 0
            pkt = packet.Packet()
            pkt.add_protocol(ethernet.ethernet(dst='00:00:00:00:00:01', src='00:00:00:00:00:02', ethertype=0x0800))
            pkt.add_protocol(ipv4.ipv4(src='10.0.0.2', dst=dst_ip, proto=17))
            pkt.add_protocol(udp.udp(src_port=41000, dst_port=dst_port))
            pkt.serialize()
            ev.msg.data = pkt.data
            return ev

        with patch.object(adg_controller, 'time', mock_time), patch.object(adg_controller.logger, 'info') as policy_info:
            # 1) TCP to non-protected port 443 on 10.0.0.1
            self.controller.packet_in_handler(self._make_tcp_packet_event(dp, src_ip='10.0.0.2', dst_ip='10.0.0.1', dst_port=443))
            # 2) TCP to non-protected host 10.0.0.4:80
            self.controller.packet_in_handler(self._make_tcp_packet_event(dp, src_ip='10.0.0.2', dst_ip='10.0.0.4', dst_port=80))
            # 3) UDP to 10.0.0.1:53
            self.controller.packet_in_handler(_make_udp_event(dst_ip='10.0.0.1', dst_port=53))
            # 4..6) Further non-protected ports exceed host_pps=3 and must be rate-dropped cleanly
            for dport in (8000, 8001, 8002):
                self.controller.packet_in_handler(self._make_tcp_packet_event(dp, src_ip='10.0.0.2', dst_ip='10.0.0.4', dst_port=dport))

        self.flow_installer_mock.install_ip_policy_flow.assert_not_called()
        dp.ofproto_parser.OFPActionSetField.assert_not_called()
        self.assertEqual(dp.send_msg.call_count, 3)
        self.assertEqual(self.controller.bypass_rate_dropped, 3)
        self.assertEqual(self.controller.packet_in_processed, 6)
        # Rate-dropped packets must not emit [POLICY] INFO log spam
        self.assertEqual(self.logger_mock.info.call_count, 3)
        policy_headers = [c for c in policy_info.call_args_list if c.args and c.args[0] == "[POLICY]"]
        self.assertEqual(len(policy_headers), 3)

if __name__ == '__main__':
    unittest.main()

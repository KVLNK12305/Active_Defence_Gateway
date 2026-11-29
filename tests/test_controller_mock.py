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

if __name__ == '__main__':
    unittest.main()

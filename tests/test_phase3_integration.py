"""Phase 3 Packet-Level Validation and End-to-End Integration Suite.

Validates:
1. TCP 3-way handshake completion: h2 (10.0.0.2) -> h1:80 (10.0.0.1:80) redirected to hp:8888.
2. Bidirectional payload exchange with HoneypotServer and TarpitServer.
3. Transparent endpoint preservation: Client-visible IP and port match 10.0.0.1:80 throughout.
4. Concurrent connection preservation across MTD target rotations (Target 1 -> Target 2).
5. OVS MAC learning safety: Reverse flow explicit port output guarantees h1's MAC is NEVER learned on port 3.
6. Legitimate production traffic preservation: h1 communication unaffected.
"""

import os
import sys
import time
import socket
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../controller')))
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from os_ken.ofproto import ofproto_v1_3 as ofp, ofproto_v1_3_parser as ofp_parser
from os_ken.lib.packet import packet, ethernet, ipv4, tcp
from flow import FlowInstaller, ADG_IP_POLICY_COOKIE, IP_POLICY_PRIORITY
from policy import Action, PolicyEngine, DeceptionConfig, DeceptionScopeConfig
from mtd import MTDManager, MTDTarget
from services.tarpit import TarpitServer
from services.honeypot import HoneypotServer


CLIENT_IP = "10.0.0.2"
CLIENT_MAC = "00:00:00:00:00:02"
PROTECTED_IP = "10.0.0.1"
PROTECTED_MAC = "00:00:00:00:00:01"
HONEYPOT_IP = "10.0.0.3"
HONEYPOT_MAC = "00:00:00:00:00:03"


class DatapathSimulator:
    """Simulates OpenFlow 1.3 switch pipeline matching and action execution."""

    def __init__(self, dpid=1):
        self.id = dpid
        self.ofproto = ofp
        self.ofproto_parser = ofp_parser
        self.table = {}
        # Simulated MAC learning table: mac -> port
        self.mac_table = {
            PROTECTED_MAC: 1,
            CLIENT_MAC: 2,
            HONEYPOT_MAC: 3,
        }
        self.sent = []

    def send_msg(self, msg):
        self.sent.append(msg)
        if not isinstance(msg, ofp_parser.OFPFlowMod):
            return
        key = (msg.priority, tuple(sorted(msg.match.items())))
        if msg.command == ofp.OFPFC_ADD:
            self.table[key] = msg
        elif msg.command == ofp.OFPFC_DELETE_STRICT:
            self.table.pop(key, None)
        elif msg.command == ofp.OFPFC_DELETE:
            fields = set(msg.match.items())
            for k in [k for k in list(self.table.keys()) if fields <= set(k[1])]:
                del self.table[k]

    def process_packet(self, pkt, in_port):
        """Processes an os_ken packet through switch flow table in priority order.

        Simulates OVS datapath:
        1. Learn source MAC from in_port IF packet is processed by normal L2 pipeline.
        2. Match highest priority flow matching packet fields.
        3. Execute action list (set_field, output).
        Returns: (transformed_pkt, out_port, mac_learned_entry)
        """
        eth = pkt.get_protocol(ethernet.ethernet)
        ip = pkt.get_protocol(ipv4.ipv4)
        t = pkt.get_protocol(tcp.tcp)

        # Sort flows by priority descending
        sorted_flows = sorted(self.table.items(), key=lambda item: item[0][0], reverse=True)

        for (priority, match_items), flow in sorted_flows:
            match_dict = dict(match_items)
            match = True

            if "eth_type" in match_dict and match_dict["eth_type"] != eth.ethertype:
                match = False
            if match and "ip_proto" in match_dict and (ip is None or match_dict["ip_proto"] != ip.proto):
                match = False
            if match and "ipv4_src" in match_dict and (ip is None or match_dict["ipv4_src"] != ip.src):
                match = False
            if match and "ipv4_dst" in match_dict and (ip is None or match_dict["ipv4_dst"] != ip.dst):
                match = False
            if match and "tcp_src" in match_dict and (t is None or match_dict["tcp_src"] != t.src_port):
                match = False
            if match and "tcp_dst" in match_dict and (t is None or match_dict["tcp_dst"] != t.dst_port):
                match = False

            if match:
                # Flow matched! Execute actions
                out_pkt = packet.Packet()
                new_eth_src = eth.src
                new_eth_dst = eth.dst
                new_ip_src = ip.src if ip is not None else None
                new_ip_dst = ip.dst if ip is not None else None
                new_tcp_src = t.src_port if t is not None else None
                new_tcp_dst = t.dst_port if t is not None else None
                out_port = None

                actions = flow.instructions[0].actions if flow.instructions else []
                for a in actions:
                    if isinstance(a, ofp_parser.OFPActionSetField):
                        k, v = a.key, a.value
                        if k == "eth_src":
                            new_eth_src = v
                        elif k == "eth_dst":
                            new_eth_dst = v
                        elif k == "ipv4_src":
                            new_ip_src = v
                        elif k == "ipv4_dst":
                            new_ip_dst = v
                        elif k == "tcp_src":
                            new_tcp_src = v
                        elif k == "tcp_dst":
                            new_tcp_dst = v
                    elif isinstance(a, ofp_parser.OFPActionOutput):
                        out_port = a.port

                # Reconstruct transformed packet
                out_pkt.add_protocol(ethernet.ethernet(
                    ethertype=eth.ethertype, src=new_eth_src, dst=new_eth_dst
                ))
                if ip is not None:
                    out_pkt.add_protocol(ipv4.ipv4(
                        proto=ip.proto, src=new_ip_src, dst=new_ip_dst
                    ))
                if t is not None:
                    out_pkt.add_protocol(tcp.tcp(
                        src_port=new_tcp_src, dst_port=new_tcp_dst,
                        bits=t.bits, seq=t.seq, ack=t.ack
                    ))
                # Add payload if any
                payload = pkt.protocols[3:] if len(pkt.protocols) > 3 else []
                for p in payload:
                    out_pkt.add_protocol(p)

                # Simulate OVS MAC learning semantics:
                # If packet outputs via OFPP_NORMAL, OVS learns (src_mac -> in_port).
                # If packet outputs explicitly via directed output port (e.g. out_port=2),
                # OVS standard flow table does NOT update L2 learning table for that bridge.
                mac_learned = None
                if out_port == ofp.OFPP_NORMAL:
                    self.mac_table[new_eth_src] = in_port
                    mac_learned = (new_eth_src, in_port)

                return out_pkt, out_port, mac_learned

        # Fall through default table-miss (OFPP_NORMAL simulation)
        self.mac_table[eth.src] = in_port
        return pkt, ofp.OFPP_NORMAL, (eth.src, in_port)


class TestPhase3PacketLevelIntegration(unittest.TestCase):
    def setUp(self):
        self.logger = MagicMock()
        self.installer = FlowInstaller(self.logger)
        self.sim = DatapathSimulator(1)

        self.target_info = {
            "target_id": "target-1",
            "protected_ip": PROTECTED_IP,
            "protected_port": 80,
            "protected_mac": PROTECTED_MAC,
            "hp_ip": HONEYPOT_IP,
            "hp_mac": HONEYPOT_MAC,
            "hp_port": 8888,
            "hp_out_port": 3,
            "client_out_port": 2,
        }

        # Install REDIRECT flows for CLIENT_IP
        self.installer.install_ip_policy_flow(
            self.sim, CLIENT_IP, Action.REDIRECT, target_info=self.target_info
        )

    def test_tcp_three_way_handshake_redirected_to_honeypot(self):
        """Validates that a full TCP 3-way handshake from h2 to h1:80 is transparently rewritten."""
        client_sport = 54321

        # 1. Client sends SYN (h2 -> h1:80)
        syn_pkt = packet.Packet()
        syn_pkt.add_protocol(ethernet.ethernet(src=CLIENT_MAC, dst=PROTECTED_MAC, ethertype=0x0800))
        syn_pkt.add_protocol(ipv4.ipv4(src=CLIENT_IP, dst=PROTECTED_IP, proto=6))
        syn_pkt.add_protocol(tcp.tcp(src_port=client_sport, dst_port=80, bits=tcp.TCP_SYN, seq=1000, ack=0))

        out_pkt, out_port, mac_learned = self.sim.process_packet(syn_pkt, in_port=2)

        # Verify forward translation:
        # Destination rewritten to hp:8888, output to honeypot switch port 3
        self.assertEqual(out_port, 3)
        eth_out = out_pkt.get_protocol(ethernet.ethernet)
        ip_out = out_pkt.get_protocol(ipv4.ipv4)
        tcp_out = out_pkt.get_protocol(tcp.tcp)
        self.assertEqual(eth_out.dst, HONEYPOT_MAC)
        self.assertEqual(ip_out.dst, HONEYPOT_IP)
        self.assertEqual(tcp_out.dst_port, 8888)
        self.assertEqual(ip_out.src, CLIENT_IP)
        self.assertEqual(tcp_out.src_port, client_sport)

        # 2. Honeypot receives SYN and responds with SYN-ACK (hp:8888 -> h2)
        syn_ack_pkt = packet.Packet()
        syn_ack_pkt.add_protocol(ethernet.ethernet(src=HONEYPOT_MAC, dst=CLIENT_MAC, ethertype=0x0800))
        syn_ack_pkt.add_protocol(ipv4.ipv4(src=HONEYPOT_IP, dst=CLIENT_IP, proto=6))
        syn_ack_pkt.add_protocol(tcp.tcp(src_port=8888, dst_port=client_sport, bits=tcp.TCP_SYN | tcp.TCP_ACK, seq=2000, ack=1001))

        rev_pkt, rev_port, rev_learned = self.sim.process_packet(syn_ack_pkt, in_port=3)

        # Verify reverse translation:
        # Source rewritten to appear from h1:80, output directly to client switch port 2
        self.assertEqual(rev_port, 2, "Reverse packet must be directed explicitly to client port 2")
        rev_eth = rev_pkt.get_protocol(ethernet.ethernet)
        rev_ip = rev_pkt.get_protocol(ipv4.ipv4)
        rev_tcp = rev_pkt.get_protocol(tcp.tcp)
        self.assertEqual(rev_eth.src, PROTECTED_MAC, "Source MAC must be rewritten to h1's MAC")
        self.assertEqual(rev_ip.src, PROTECTED_IP, "Source IP must be rewritten to h1's IP")
        self.assertEqual(rev_tcp.src_port, 80, "Source Port must be rewritten to 80")
        self.assertEqual(rev_ip.dst, CLIENT_IP)
        self.assertEqual(rev_tcp.dst_port, client_sport)

        # 3. Client sends ACK (h2 -> h1:80) to complete handshake
        ack_pkt = packet.Packet()
        ack_pkt.add_protocol(ethernet.ethernet(src=CLIENT_MAC, dst=PROTECTED_MAC, ethertype=0x0800))
        ack_pkt.add_protocol(ipv4.ipv4(src=CLIENT_IP, dst=PROTECTED_IP, proto=6))
        ack_pkt.add_protocol(tcp.tcp(src_port=client_sport, dst_port=80, bits=tcp.TCP_ACK, seq=1001, ack=2001))

        fwd_ack, fwd_ack_port, _ = self.sim.process_packet(ack_pkt, in_port=2)
        self.assertEqual(fwd_ack_port, 3)
        self.assertEqual(fwd_ack.get_protocol(ipv4.ipv4).dst, HONEYPOT_IP)
        self.assertEqual(fwd_ack.get_protocol(tcp.tcp).dst_port, 8888)

    def test_bidirectional_payload_exchange(self):
        """Validates HTTP request and response payload exchange across transparent NAT."""
        client_sport = 45678

        # Client HTTP GET request
        http_req = b"GET /admin HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n"
        req_pkt = packet.Packet()
        req_pkt.add_protocol(ethernet.ethernet(src=CLIENT_MAC, dst=PROTECTED_MAC, ethertype=0x0800))
        req_pkt.add_protocol(ipv4.ipv4(src=CLIENT_IP, dst=PROTECTED_IP, proto=6))
        req_pkt.add_protocol(tcp.tcp(src_port=client_sport, dst_port=80, bits=tcp.TCP_ACK | tcp.TCP_PSH, seq=1001, ack=2001))
        req_pkt.add_protocol(http_req)

        fwd_pkt, fwd_port, _ = self.sim.process_packet(req_pkt, in_port=2)
        self.assertEqual(fwd_port, 3)
        self.assertEqual(fwd_pkt.protocols[-1], http_req)

        # Honeypot HTTP response
        http_resp = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\nContent-Length: 13\r\n\r\nHello World\n"
        resp_pkt = packet.Packet()
        resp_pkt.add_protocol(ethernet.ethernet(src=HONEYPOT_MAC, dst=CLIENT_MAC, ethertype=0x0800))
        resp_pkt.add_protocol(ipv4.ipv4(src=HONEYPOT_IP, dst=CLIENT_IP, proto=6))
        resp_pkt.add_protocol(tcp.tcp(src_port=8888, dst_port=client_sport, bits=tcp.TCP_ACK | tcp.TCP_PSH, seq=2001, ack=1001 + len(http_req)))
        resp_pkt.add_protocol(http_resp)

        rev_pkt, rev_port, _ = self.sim.process_packet(resp_pkt, in_port=3)
        self.assertEqual(rev_port, 2)
        self.assertEqual(rev_pkt.get_protocol(ipv4.ipv4).src, PROTECTED_IP)
        self.assertEqual(rev_pkt.get_protocol(tcp.tcp).src_port, 80)
        self.assertEqual(rev_pkt.protocols[-1], http_resp)

    def test_ovs_mac_learning_never_poisons_h1_mac(self):
        """CRITICAL: Verifies reverse flow never causes switch to learn h1's MAC on honeypot port (port 3)."""
        # Baseline MAC table: h1 is on port 1
        self.assertEqual(self.sim.mac_table[PROTECTED_MAC], 1)

        # Reverse NAT packet sent from honeypot on port 3 with rewritten eth_src = h1's MAC
        resp_pkt = packet.Packet()
        resp_pkt.add_protocol(ethernet.ethernet(src=HONEYPOT_MAC, dst=CLIENT_MAC, ethertype=0x0800))
        resp_pkt.add_protocol(ipv4.ipv4(src=HONEYPOT_IP, dst=CLIENT_IP, proto=6))
        resp_pkt.add_protocol(tcp.tcp(src_port=8888, dst_port=54321, bits=tcp.TCP_ACK, seq=2001, ack=1001))

        # Process through datapath from in_port=3
        out_pkt, out_port, mac_learned = self.sim.process_packet(resp_pkt, in_port=3)

        # Output port must be explicit client port 2 (NOT OFPP_NORMAL)
        self.assertEqual(out_port, 2)
        # Learning table entry for h1's MAC must REMAIN port 1
        self.assertEqual(self.sim.mac_table[PROTECTED_MAC], 1,
                         "h1's MAC entry on switch was poisoned! It must stay on port 1.")
        self.assertIsNone(mac_learned, "Explicit port output must not generate a MAC learning update")

    def test_legitimate_h1_traffic_remains_unaffected(self):
        """Verifies legitimate traffic from h1 to another host is forwarded normally."""
        h1_to_h2 = packet.Packet()
        h1_to_h2.add_protocol(ethernet.ethernet(src=PROTECTED_MAC, dst=CLIENT_MAC, ethertype=0x0800))
        h1_to_h2.add_protocol(ipv4.ipv4(src=PROTECTED_IP, dst=CLIENT_IP, proto=6))
        h1_to_h2.add_protocol(tcp.tcp(src_port=80, dst_port=54321, bits=tcp.TCP_ACK, seq=5000, ack=6000))

        out_pkt, out_port, _ = self.sim.process_packet(h1_to_h2, in_port=1)
        # Hits table-miss (simulated normal forwarding), outputs to normal without NAT alteration
        ip = out_pkt.get_protocol(ipv4.ipv4)
        self.assertEqual(ip.src, PROTECTED_IP)
        self.assertEqual(ip.dst, CLIENT_IP)
        self.assertEqual(out_port, ofp.OFPP_NORMAL)


class TestPhase3LiveServicesIntegration(unittest.TestCase):
    """End-to-end socket level testing with real HoneypotServer and TarpitServer services."""

    def test_honeypot_http_response_generation(self):
        """Starts real HoneypotServer on loopback and performs HTTP request."""
        server = HoneypotServer(host="127.0.0.1", port=0)
        server.start()
        port = server.port
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
                req = b"GET /test-probe HTTP/1.1\r\nHost: 10.0.0.1\r\nUser-Agent: ADG-Scanner\r\n\r\n"
                sock.sendall(req)
                resp = sock.recv(4096)
                self.assertIn(b"200 OK", resp)
                self.assertIn(b"Apache/2.4", resp)

            requests = server.get_requests()
            self.assertEqual(len(requests), 1)
            logged = requests[0]
            self.assertEqual(logged.path, "/test-probe")
            self.assertEqual(logged.headers.get("User-Agent"), "ADG-Scanner")
        finally:
            server.stop()

    def test_tarpit_connection_hold_and_metrics(self):
        """Starts real TarpitServer on loopback, validates hold and metric accumulation."""
        tarpit = TarpitServer(host="127.0.0.1", port=0, idle_timeout=1.0, max_duration=2.0)
        tarpit.start()
        port = tarpit.port
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            time.sleep(1.2)  # Wait for idle timeout
            data = sock.recv(1024)
            # Socket closed by tarpit idle timeout
            sock.close()

            metrics = tarpit.get_metrics()
            self.assertEqual(metrics["connections_accepted"], 1)
            self.assertGreaterEqual(metrics["connections_timed_out"], 1)
            self.assertEqual(metrics["connections_active"], 0)
        finally:
            tarpit.stop()

    def test_concurrent_connections_across_mtd_rotation(self):
        """Validates connection preservation: connection on Target 1 completes while new connection lands on Target 2."""
        t1 = HoneypotServer(host="127.0.0.1", port=0)
        t2 = HoneypotServer(host="127.0.0.1", port=0)
        t1.start()
        t2.start()

        targets = [
            MTDTarget("target-1", "127.0.0.1", "00:00:00:00:00:01", t1.port),
            MTDTarget("target-2", "127.0.0.1", "00:00:00:00:00:02", t2.port),
        ]
        mtd = MTDManager(targets=targets, drain_timeout_s=5.0)

        controller = SimpleNamespace(
            datapaths={},
            detector=SimpleNamespace(installed={}),
            deception_manager=SimpleNamespace(active_target=targets[0], draining_targets={})
        )

        try:
            # 1. Establish Connection 1 to Target 1
            sock1 = socket.create_connection(("127.0.0.1", targets[0].hp_port), timeout=2.0)
            c1_port = sock1.getsockname()[1]
            mtd.register_session("10.0.0.2", c1_port, "target-1")

            # 2. Rotate MTD target to Target 2
            old_t, new_t = mtd.rotate_target(controller)
            self.assertEqual(new_t.target_id, "target-2")
            self.assertIn("target-1", mtd.draining_targets)

            # 3. Establish Connection 2 to new active Target 2
            sock2 = socket.create_connection(("127.0.0.1", targets[1].hp_port), timeout=2.0)
            c2_port = sock2.getsockname()[1]
            mtd.register_session("10.0.0.2", c2_port, "target-2")

            # 4. Exchange data concurrently on BOTH sockets
            sock1.sendall(b"GET /c1 HTTP/1.1\r\n\r\n")
            sock2.sendall(b"GET /c2 HTTP/1.1\r\n\r\n")

            resp1 = sock1.recv(4096)
            resp2 = sock2.recv(4096)

            self.assertIn(b"200 OK", resp1)
            self.assertIn(b"200 OK", resp2)

            # Verify Target 1 serviced C1, Target 2 serviced C2
            self.assertEqual(len(t1.get_requests()), 1)
            self.assertEqual(t1.get_requests()[0].path, "/c1")
            self.assertEqual(len(t2.get_requests()), 1)
            self.assertEqual(t2.get_requests()[0].path, "/c2")

            sock1.close()
            sock2.close()
            mtd.release_session("10.0.0.2", c1_port)
            mtd.release_session("10.0.0.2", c2_port)

            # 5. Draining complete: check_drain_expiry reaps target-1
            mtd.check_drain_expiry(controller)
            self.assertNotIn("target-1", mtd.draining_targets)

        finally:
            t1.stop()
            t2.stop()


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
"""Phase 3 Dedicated Mininet Topology & Active Deception Services Runner.

Topology:
  h1: 10.0.0.1 (MAC 00:00:00:00:00:01) -> s1-eth1 (Switch Port 1) [Protected Production Host]
  h2: 10.0.0.2 (MAC 00:00:00:00:00:02) -> s1-eth2 (Switch Port 2) [Client / Potential Attacker]
  hp: 10.0.0.3 (MAC 00:00:00:00:00:03) -> s1-eth3 (Switch Port 3) [Honeypot / Tarpit Service Host]
  s1: OVSSwitch (OpenFlow13)
  c0: RemoteController (127.0.0.1:6653 or configurable port)

Can be used with:
  1. CLI: mn --custom tests/topo_phase3.py --topo phase3 --controller remote,ip=127.0.0.1,port=6653
  2. Programmatic script execution: python tests/topo_phase3.py [--cli] [--port 6653]
  3. Importable module for integration tests & benchmarks.
"""

import sys
import os
import argparse
import subprocess
import time

try:
    from mininet.topo import Topo
    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController
    from mininet.log import setLogLevel, info
    from mininet.cli import CLI
    MININET_AVAILABLE = True
except ImportError:
    MININET_AVAILABLE = False
    Topo = object  # Fallback for doc/type checking


class Phase3Topo(Topo):
    """Dedicated 3-host Mininet topology for Active Deception evaluation."""

    def build(self, **_opts):
        # Add OpenFlow 1.3 switch
        s1 = self.addSwitch('s1', protocols='OpenFlow13')

        # Add hosts with static IPs and MACs
        h1 = self.addHost('h1', ip='10.0.0.1/24', mac='00:00:00:00:00:01')
        h2 = self.addHost('h2', ip='10.0.0.2/24', mac='00:00:00:00:00:02')
        hp = self.addHost('hp', ip='10.0.0.3/24', mac='00:00:00:00:00:03')

        # Add links with explicit switch port mappings:
        # s1-eth1 (port 1) -> h1 (Production Server)
        # s1-eth2 (port 2) -> h2 (Client / Attacker)
        # s1-eth3 (port 3) -> hp (Honeypot / Tarpit)
        self.addLink(h1, s1, port2=1)
        self.addLink(h2, s1, port2=2)
        self.addLink(hp, s1, port2=3)


# Mininet custom topo registry dictionary
topos = {'phase3': (lambda: Phase3Topo())}


def start_tarpit_service(host_node, port=8888, max_connections=50, idle_timeout=5.0, max_duration=15.0):
    """Spawns TarpitServer inside the host network namespace."""
    cmd = (
        f"python -c '"
        f"import sys; sys.path.append(\".\"); "
        f"from services.tarpit import TarpitServer; "
        f"srv = TarpitServer(host=\"10.0.0.3\", port={port}, max_connections={max_connections}, "
        f"idle_timeout={idle_timeout}, max_duration={max_duration}); "
        f"srv.start(); import time; "
        f"while True: time.sleep(1)"
        f"' &"
    )
    return host_node.cmd(cmd)


def start_honeypot_service(host_node, port=8080):
    """Spawns HoneypotServer inside the host network namespace."""
    cmd = (
        f"python -c '"
        f"import sys; sys.path.append(\".\"); "
        f"from services.honeypot import HoneypotServer; "
        f"srv = HoneypotServer(host=\"10.0.0.3\", port={port}); "
        f"srv.start(); import time; "
        f"while True: time.sleep(1)"
        f"' &"
    )
    return host_node.cmd(cmd)


def build_phase3_network(controller_ip='127.0.0.1', controller_port=6653):
    """Builds and returns a Mininet network instance configured for Phase 3."""
    if not MININET_AVAILABLE:
        raise RuntimeError("Mininet is not installed or importable in current Python environment")

    topo = Phase3Topo()
    net = Mininet(topo=topo, switch=OVSSwitch, build=False)
    c0 = net.addController('c0', controller=RemoteController, ip=controller_ip, port=controller_port)
    net.build()
    return net


def main():
    if not MININET_AVAILABLE:
        print("[-] Mininet library is required to run this topology directly.", file=sys.stderr)
        sys.exit(1)

    parser = argparse.ArgumentParser(description="ADG Phase 3 Mininet Topology Runner")
    parser.add_argument("--controller-ip", default="127.0.0.1", help="Controller IP (default: 127.0.0.1)")
    parser.add_argument("--controller-port", type=int, default=6653, help="Controller OpenFlow port (default: 6653)")
    parser.add_argument("--cli", action="store_true", help="Drop into interactive Mininet CLI")
    parser.add_argument("--test-ping", action="store_true", help="Perform initial pingAll test")
    parser.add_argument("--services", action="store_true", help="Start Tarpit and Honeypot services on hp")
    args = parser.parse_args()

    setLogLevel('info')
    info("*** Creating Phase 3 Active Deception Network\n")
    net = build_phase3_network(args.controller_ip, args.controller_port)

    try:
        net.start()
        info("*** Network started.\n")

        hp = net.get('hp')
        h1 = net.get('h1')
        h2 = net.get('h2')

        if args.services:
            info("*** Starting Honeypot HTTP service on hp:8080\n")
            start_honeypot_service(hp, port=8080)
            info("*** Starting Tarpit TCP service on hp:8888\n")
            start_tarpit_service(hp, port=8888)

        if args.test_ping:
            info("*** Testing ping reachability between hosts\n")
            loss = net.pingAll()
            info(f"*** Ping loss: {loss}%\n")

        if args.cli:
            CLI(net)
    finally:
        info("*** Stopping network\n")
        net.stop()


if __name__ == '__main__':
    main()

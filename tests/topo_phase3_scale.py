#!/usr/bin/env python3
"""Phase 3 Scaled Multi-Switch Mininet Topology Generator.

Allows scaling Mininet SDN topologies for Phase 3 Active Deception across:
- Arbitrary number of OpenFlow 1.3 switches (linear backbone or spine-leaf)
- Scaled numbers of client / attacker hosts
- Scaled numbers of protected production servers
- Dedicated honeypot / tarpit deception hosts

Usage:
  1. Mininet CLI:
     sudo mn --custom tests/topo_phase3_scale.py --topo phase3_scale,switches=4,attackers=8,servers=2,honeypots=2 --controller remote,ip=127.0.0.1,port=6653
  2. Programmatic CLI execution:
     sudo python tests/topo_phase3_scale.py --switches 8 --attackers 16 --servers 4 --honeypots 4
"""

import sys
import os
import argparse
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
    Topo = object


class Phase3ScaleTopo(Topo):
    """Dynamically scalable multi-switch topology for Phase 3 Active Deception."""

    def build(self, num_switches=4, num_attackers=8, num_servers=2, num_honeypots=2, topo_type='linear', **_opts):
        num_switches = int(num_switches)
        num_attackers = int(num_attackers)
        num_servers = int(num_servers)
        num_honeypots = int(num_honeypots)

        switches = []
        for i in range(1, num_switches + 1):
            sw = self.addSwitch(f"s{i}", protocols='OpenFlow13')
            switches.append(sw)

        # Switch interconnects
        if topo_type == 'linear' or num_switches <= 2:
            for i in range(len(switches) - 1):
                self.addLink(switches[i], switches[i+1])
        elif topo_type == 'spine_leaf':
            half = max(1, num_switches // 2)
            spines = switches[:half]
            leaves = switches[half:]
            for s in spines:
                for l in leaves:
                    self.addLink(s, l)

        # Distribute Protected Servers (e.g. s1, s2...)
        for i in range(1, num_servers + 1):
            ip = f"10.0.0.{i}"
            mac = f"00:00:00:00:00:{i:02x}"
            h_srv = self.addHost(f"srv{i}", ip=f"{ip}/24", mac=mac)
            sw_idx = (i - 1) % len(switches)
            self.addLink(h_srv, switches[sw_idx])

        # Distribute Honeypots (dedicated deception hosts)
        for i in range(1, num_honeypots + 1):
            ip = f"10.0.100.{i}"
            mac = f"00:00:00:00:64:{i:02x}"
            h_hp = self.addHost(f"hp{i}", ip=f"{ip}/24", mac=mac)
            sw_idx = (i - 1) % len(switches)
            self.addLink(h_hp, switches[sw_idx])

        # Distribute Attackers / Clients
        for i in range(1, num_attackers + 1):
            ip = f"10.0.1.{i}"
            mac = f"00:00:00:00:01:{i:02x}"
            h_cli = self.addHost(f"cli{i}", ip=f"{ip}/24", mac=mac)
            sw_idx = (i - 1) % len(switches)
            self.addLink(h_cli, switches[sw_idx])


topos = {
    'phase3_scale': (lambda switches=4, attackers=8, servers=2, honeypots=2, topo_type='linear':
                     Phase3ScaleTopo(num_switches=switches, num_attackers=attackers,
                                     num_servers=servers, num_honeypots=honeypots, topo_type=topo_type))
}


def main():
    if not MININET_AVAILABLE:
        print("[-] Error: Mininet is not available in current environment.", file=sys.stderr)
        sys.exit(1)

    parser = argparse.ArgumentParser(description="Phase 3 Scaled Mininet Topology Runner")
    parser.add_argument("--switches", type=int, default=4, help="Number of OpenFlow switches (default: 4)")
    parser.add_argument("--attackers", type=int, default=8, help="Number of client/attacker hosts (default: 8)")
    parser.add_argument("--servers", type=int, default=2, help="Number of protected servers (default: 2)")
    parser.add_argument("--honeypots", type=int, default=2, help="Number of deception honeypots (default: 2)")
    parser.add_argument("--topo", choices=['linear', 'spine_leaf'], default='linear', help="Topology interconnect")
    parser.add_argument("--controller-ip", default="127.0.0.1", help="Controller IP (default: 127.0.0.1)")
    parser.add_argument("--controller-port", type=int, default=6653, help="Controller OpenFlow port (default: 6653)")
    parser.add_argument("--cli", action="store_true", help="Drop into interactive Mininet CLI")
    parser.add_argument("--pingall", action="store_true", help="Run pingall test and exit")
    args = parser.parse_args()

    setLogLevel('info')
    print(f"\n[+] Building Scaled Phase 3 Mininet Topology: {args.switches} Switches, {args.attackers} Attackers, {args.servers} Servers, {args.honeypots} Honeypots ({args.topo})...")
    
    topo = Phase3ScaleTopo(
        num_switches=args.switches,
        num_attackers=args.attackers,
        num_servers=args.servers,
        num_honeypots=args.honeypots,
        topo_type=args.topo
    )

    net = Mininet(topo=topo, switch=OVSSwitch, build=False)
    net.addController('c0', controller=RemoteController, ip=args.controller_ip, port=args.controller_port)
    net.build()
    net.start()

    print("[+] Scaled network started successfully.")
    try:
        if args.pingall:
            print("[+] Running pingall...")
            loss = net.pingAll()
            print(f"[+] PingAll complete. Loss: {loss}%")
        elif args.cli:
            CLI(net)
        else:
            print("[+] Network running. Press Ctrl+C to exit.")
            while True:
                time.sleep(1)
    finally:
        print("[+] Stopping network...")
        net.stop()


if __name__ == "__main__":
    main()

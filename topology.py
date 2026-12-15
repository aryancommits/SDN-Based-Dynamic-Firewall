#!/usr/bin/env python3
"""
topology.py
Mininet Topology Definition for SDN Dynamic Firewall Demonstration.

Topology Layout:
        [ h2 (Client) ] ---+
                           |
        [ h3 (Attacker) ] -+--- [ s1 (Open vSwitch) ] --- [ h1 (Echo Server) ]
                           |              |
        [ h4 (Client) ] ---+              | (OpenFlow 1.3)
                                          v
                              [ Ryu Controller: 6653 ]

Hosts:
  h1: 10.0.0.1 (MAC: 00:00:00:00:00:01) -> Runs tcp_server.py
  h2: 10.0.0.2 (MAC: 00:00:00:00:00:02) -> Normal TCP client
  h3: 10.0.0.3 (MAC: 00:00:00:00:00:03) -> Attack TCP client
  h4: 10.0.0.4 (MAC: 00:00:00:00:00:04) -> Additional client
Switch:
  s1: OpenFlow 1.3 enabled Open vSwitch
"""

import sys
import os
import time

try:
    from mininet.topo import Topo
    from mininet.net import Mininet
    from mininet.node import RemoteController, OVSSwitch
    from mininet.cli import CLI
    from mininet.log import setLogLevel, info
    HAVE_MININET = True
except ImportError:
    HAVE_MININET = False
    # Fallback dummy class if inspecting on non-Linux
    class Topo:
        def addHost(self, *args, **kwargs): pass
        def addSwitch(self, *args, **kwargs): pass
        def addLink(self, *args, **kwargs): pass


class SDNFirewallTopo(Topo):
    """Custom Mininet Topology with 4 hosts, 1 switch, and 1 remote controller."""

    def build(self):
        info("[*] Building SDN Dynamic Firewall Topology...\n")

        # 1. Add Open vSwitch (s1) configured for OpenFlow 1.3
        s1 = self.addSwitch("s1", protocols="OpenFlow13", dpid="0000000000000001")

        # 2. Add Server (h1)
        h1 = self.addHost("h1", ip="10.0.0.1/24", mac="00:00:00:00:00:01")

        # 3. Add Clients (h2, h3, h4)
        h2 = self.addHost("h2", ip="10.0.0.2/24", mac="00:00:00:00:00:02")
        h3 = self.addHost("h3", ip="10.0.0.3/24", mac="00:00:00:00:00:03")
        h4 = self.addHost("h4", ip="10.0.0.4/24", mac="00:00:00:00:00:04")

        # 4. Add Links with 100Mbps bandwidth
        self.addLink(h1, s1)
        self.addLink(h2, s1)
        self.addLink(h3, s1)
        self.addLink(h4, s1)


def run_mininet():
    if not HAVE_MININET:
        print("[!] Mininet is only available on Linux (Ubuntu / WSL2).")
        print("[*] To run this topology on Ubuntu:")
        print("    sudo python3 topology.py")
        sys.exit(1)

    setLogLevel('info')
    topo = SDNFirewallTopo()
    
    # Connect to local Ryu Controller listening on port 6653
    controller = RemoteController('c0', ip='127.0.0.1', port=6653)
    net = Mininet(
        topo=topo,
        controller=controller,
        switch=OVSSwitch,
        autoSetMacs=True,
        autoStaticArp=True
    )

    info("[*] Starting network and controller connection...\n")
    net.start()

    # Ensure s1 uses OpenFlow 1.3
    net.get('s1').cmd('ovs-vsctl set bridge s1 protocols=OpenFlow13')

    info("[*] Starting TCP Echo Server on h1 (10.0.0.1:9999)...\n")
    h1 = net.get('h1')
    h1.cmd('python3 tcp_server.py --host 10.0.0.1 --port 9999 > /tmp/tcp_server.log 2>&1 &')
    time.sleep(1)

    # Write host PID files for external scripts to execute commands via mnexec
    for hname in ['h1', 'h2', 'h3', 'h4']:
        try:
            h = net.get(hname)
            with open(f"/tmp/mininet_{hname}.pid", "w") as f:
                f.write(str(h.pid))
        except Exception as e:
            info(f"[!] Warning: Could not write PID file for {hname}: {e}\n")

    info("=" * 65 + "\n")
    info("[*] Network successfully started!\n")
    info("[*] Run tests in Mininet CLI:\n")
    info("    - Normal client (h2):  h2 python3 tcp_client.py --server-ip 10.0.0.1 --server-port 9999 --mode normal --count 5\n")
    info("    - Attack burst (h3):   h3 python3 tcp_client.py --server-ip 10.0.0.1 --server-port 9999 --mode attack --rate 20 --count 20\n")
    info("    - Check switch flows:  sh ovs-ofctl -O OpenFlow13 dump-flows s1\n")
    info("=" * 65 + "\n")

    if "--non-interactive" in sys.argv:
        info("[*] Running in non-interactive daemon mode (press Ctrl+C to terminate)...\n")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
    else:
        CLI(net)

    info("[*] Stopping network and cleaning up...\n")
    for hname in ['h1', 'h2', 'h3', 'h4']:
        try:
            os.remove(f"/tmp/mininet_{hname}.pid")
        except OSError:
            pass
    net.stop()


# Mininet CLI hook for `mn --custom topology.py --topo sdnfirewall`
topos = {'sdnfirewall': (lambda: SDNFirewallTopo())}

if __name__ == '__main__':
    run_mininet()

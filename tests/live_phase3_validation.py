#!/usr/bin/env python3
"""ADG Phase 3 Live Integration Validation Suite.

Executes live end-to-end acceptance testing of Phase 3 Active Deception:
1. Orderly shutdown of previous processes (OS-Ken -> adg-xdp -> Mininet).
2. Start dedicated 3-host topology (h1: 10.0.0.1, h2: 10.0.0.2, hp: 10.0.0.3, s1).
3. Start Tarpit and Honeypot services on hp.
4. Attach adg-xdp to s1-eth1.
5. Start OS-Ken controller with ADG_DECEPTION_ENABLED=1.
6. Live scenario validations:
   - Transparent redirection of h2 -> h1:80 to hp:8888.
   - TCP 3-way handshake completion.
   - Bidirectional HTTP payload exchange.
   - Preservation of client-visible server identity (10.0.0.1:80).
   - Ordinary production traffic unaffected (h1 isolation).
   - OVS MAC learning safety (h1 MAC never learned on port 3).
   - Multiple concurrent client connections.
   - MTD target rotation with session preservation.
   - Honeypot and tarpit metrics verification.
7. Collect evidence: OVS flow dumps, pcaps, controller logs, daemon logs, metrics.
"""

import os
import sys
import time
import json
import signal
import struct
import socket
import subprocess
import threading
from pathlib import Path
from datetime import datetime

# Ensure python paths
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "controller"))
sys.path.insert(0, str(ROOT_DIR))

# Ensure execution in .venv where mininet and os-ken are installed
_venv_python = ROOT_DIR / ".venv" / "bin" / "python"
if _venv_python.exists() and os.path.abspath(sys.executable) != str(_venv_python):
    try:
        import mininet.net
    except ImportError:
        os.execv(str(_venv_python), [str(_venv_python)] + sys.argv)


RUN_TIMESTAMP = datetime.now().strftime("%Y%m%d_%H%M%S")
EVAL_DIR = ROOT_DIR / "results" / "phase3_evaluation" / f"live_run_{RUN_TIMESTAMP}"
EVAL_DIR.mkdir(parents=True, exist_ok=True)

XDP_BIN = ROOT_DIR / "adg-xdp" / "target" / "release" / "adg-xdp"
OF_PORT = 6653
PIN_TRUST = Path("/sys/fs/bpf/HOST_TRUST")
PIN_RISK = Path("/sys/fs/bpf/HOST_RISK")
HB_PATH = EVAL_DIR / "heartbeat.json"

H1_IP, H1_MAC = "10.0.0.1", "00:00:00:00:00:01"
H2_IP, H2_MAC = "10.0.0.2", "00:00:00:00:00:02"
HP_IP, HP_MAC = "10.0.0.3", "00:00:00:00:00:03"


def sh(cmd, check=False, timeout=30):
    """Executes a shell command capturing stdout/stderr."""
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"Command '{cmd}' failed (code {r.returncode}): {r.stderr}")
    return r


def log_step(title):
    print(f"\n{'='*70}\n  {title}\n{'='*70}", flush=True)


def ip_key_hex(ip_str):
    v = struct.unpack("!I", bytes(int(x) for x in ip_str.split(".")))[0]
    return " ".join("%02x" % b for b in struct.pack("<I", v))


def set_host_trust_bpf(ip_str, trust_val, risk_val=0):
    """Directly updates pinned BPF maps via bpftool to simulate telemetry scoring."""
    k = ip_key_hex(ip_str)
    # Update HOST_RISK
    sh(f"bpftool map update pinned {PIN_RISK} key hex {k} value hex " +
       " ".join("%02x" % b for b in struct.pack("<I", risk_val)), check=True)
    # Update HOST_TRUST: struct host_trust { trust: u8, level: u8, valid: u8, _pad: u8 }
    level = 3 if trust_val >= 90 else 2 if trust_val >= 70 else 1 if trust_val >= 40 else 0
    sh(f"bpftool map update pinned {PIN_TRUST} key hex {k} value hex {trust_val:02x} {level:02x} 01 00", check=True)


def send_controller_mtd_cmd(cmd_dict: dict, timeout=5.0) -> dict:
    """Sends IPC command to controller's actual MTDManager and returns JSON response."""
    sock_path = "/tmp/adg_mtd_ctrl.sock"
    t0 = time.time()
    while not Path(sock_path).exists():
        time.sleep(0.1)
        if time.time() - t0 > timeout:
            raise TimeoutError("Controller MTD socket (/tmp/adg_mtd_ctrl.sock) not available")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.sendall(json.dumps(cmd_dict).encode("utf-8") + b"\n")
    data = s.recv(4096).decode("utf-8").strip()
    s.close()
    return json.loads(data)


def safe_terminate_process(pid: int, expected_bin_substring: str = None, exact_bin_path: str = None, expected_cmdline_substring: str = None, sig=signal.SIGTERM):
    """Terminates process only after strictly verifying its identity via /proc/<pid>/."""
    proc_dir = Path(f"/proc/{pid}")
    if not proc_dir.exists():
        return
    try:
        if exact_bin_path:
            exe_target = os.path.realpath(str(proc_dir / "exe"))
            if exe_target != os.path.realpath(exact_bin_path):
                print(f"  Preserving PID {pid}: exe '{exe_target}' != expected '{exact_bin_path}'")
                return

        elif expected_bin_substring:
            exe_target = os.path.realpath(str(proc_dir / "exe"))
            if expected_bin_substring not in exe_target:
                print(f"  Preserving PID {pid}: exe '{exe_target}' does not match expected '{expected_bin_substring}'")
                return

        if expected_cmdline_substring:
            with open(proc_dir / "cmdline", "rb") as f:
                cmdline = f.read().replace(b"\x00", b" ").decode("utf-8", errors="replace")
            if expected_cmdline_substring not in cmdline:
                print(f"  Preserving PID {pid}: cmdline does not contain '{expected_cmdline_substring}'")
                return

        os.kill(pid, sig)
        print(f"  Terminated verified process PID {pid} (sig={sig})")
    except (OSError, ProcessLookupError, PermissionError):
        pass


def safe_cleanup_adg_bridge(bridge_name="s1"):
    """Deletes OVS bridge only if it exists, connects to ADG controller, and belongs strictly to ADG / Mininet."""
    if sh(f"ovs-vsctl br-exists {bridge_name}").returncode != 0:
        return
    ports_out = sh(f"ovs-vsctl list-ports {bridge_name}").stdout
    existing_ports = set(ports_out.split())
    # Reject deletion if bridge has foreign ports not belonging to s1/ADG
    foreign_ports = [p for p in existing_ports if not (p.startswith("s1-eth") or p.startswith("tap"))]
    if foreign_ports:
        print(f"  Warning: Bridge {bridge_name} contains foreign ports {foreign_ports}; preserving bridge.")
        return
    sh(f"ovs-vsctl del-br {bridge_name}")
    print(f"  Safely removed verified ADG bridge {bridge_name}")


def dump_ovs_flows():
    r = sh("ovs-ofctl -O OpenFlow13 dump-flows s1")
    return r.stdout


def dump_ovs_mac_table():
    r = sh("ovs-appctl fdb/show s1")
    return r.stdout


class LivePhase3Validator:
    def __init__(self):
        self.procs = {}
        self.results = {}
        self.evidence = {}
        self.net = None
        self.h1 = None
        self.h2 = None
        self.hp = None

    def record_result(self, scenario_id, name, status, evidence_details):
        self.results[scenario_id] = {
            "name": name,
            "status": status,
            "timestamp": datetime.now().isoformat(),
            "details": evidence_details,
        }
        print(f"[{status}] {scenario_id}: {name}")

    def step_orderly_shutdown(self):
        log_step("STEP 1: ORDERLY SHUTDOWN OF PRIOR PROCESSES")

        # 1. Stop OS-Ken controller (validate cmdline contains adg_controller.py and repo path)
        pids = sh("pgrep -f '[o]sken-manager.*adg_controller.py'").stdout.split()
        for p in pids:
            safe_terminate_process(int(p), expected_cmdline_substring="adg_controller.py", sig=signal.SIGTERM)
        time.sleep(1)

        # 2. Stop Rust ADG daemon (validate exact ADG binary path)
        pids = sh("pgrep -x adg-xdp").stdout.split()
        for p in pids:
            safe_terminate_process(int(p), exact_bin_path=str(XDP_BIN), sig=signal.SIGTERM)
        time.sleep(1)

        # 3. Stop Mininet ADG processes
        pids = sh("pgrep -f '[m]n --topo'").stdout.split()
        for p in pids:
            safe_terminate_process(int(p), expected_cmdline_substring="mn", sig=signal.SIGINT)

        pids = sh("pgrep -f 'mininet:'").stdout.split()
        for p in pids:
            safe_terminate_process(int(p), expected_cmdline_substring="mininet:", sig=signal.SIGTERM)
        time.sleep(2)

        # Clean up s1 bridge safely if lingering
        safe_cleanup_adg_bridge("s1")

        print("  Orderly shutdown complete.")

    def step_start_phase3_network(self):
        log_step("STEP 2: START THREE-HOST PHASE 3 MININET TOPOLOGY")
        from mininet.net import Mininet
        from mininet.node import OVSSwitch, RemoteController
        from mininet.log import setLogLevel
        setLogLevel("info")

        net = Mininet(controller=None, switch=OVSSwitch, autoSetMacs=False, build=False)
        self.net = net
        c0 = net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=OF_PORT)
        s1 = net.addSwitch("s1", protocols="OpenFlow13")

        self.h1 = net.addHost("h1", ip=f"{H1_IP}/24", mac=H1_MAC)
        self.h2 = net.addHost("h2", ip=f"{H2_IP}/24", mac=H2_MAC)
        self.hp = net.addHost("hp", ip=f"{HP_IP}/24", mac=HP_MAC)

        # Port mapping: s1-eth1 -> h1 (port 1), s1-eth2 -> h2 (port 2), s1-eth3 -> hp (port 3)
        net.addLink(self.h1, s1, port2=1)
        net.addLink(self.h2, s1, port2=2)
        net.addLink(self.hp, s1, port2=3)

        net.build()
        net.start()

        # Verify interfaces and ports
        for iface in ("s1-eth1", "s1-eth2", "s1-eth3"):
            sh(f"ip link set {iface} up", check=True)
            print(f"  Interface {iface} configured and UP")

        # Start packet capture on all interfaces
        self.procs["tcpdump"] = subprocess.Popen(
            ["tcpdump", "-i", "any", "-nn", "-U", "-w", str(EVAL_DIR / "capture_all.pcap")],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        print("  Started tcpdump capture on all interfaces")

    def step_start_hp_services(self):
        log_step("STEP 3: START DECEPTION SERVICES ON HP (10.0.0.3)")
        runner = ROOT_DIR / "tests" / "helpers" / "hp_services_runner.py"
        ready_file = EVAL_DIR / "hp_services.ready"
        if ready_file.exists():
            ready_file.unlink()
        hp_cmd = (
            f"{_venv_python} {runner} --ip {HP_IP} --hp-port 8080 "
            f"--tarpit-ports 8888,8889,8890 --max-connections 50 "
            f"--idle-timeout 10.0 --max-duration 30.0 --ready-file {ready_file} "
            f"> {EVAL_DIR}/hp_services.log 2>&1 & echo $!"
        )
        pid_out = self.hp.cmd(hp_cmd).strip()
        for _ in range(50):
            if ready_file.exists():
                break
            time.sleep(0.1)
        else:
            log_txt = (EVAL_DIR / "hp_services.log").read_text(errors="replace") if (EVAL_DIR / "hp_services.log").exists() else ""
            raise RuntimeError(f"Deception services on hp failed to become ready: {log_txt}")
        print(f"  Started Honeypot (8080) and Tarpits (8888, 8889, 8890) on hp (PID {pid_out})")

    def step_start_xdp_and_controller(self):
        log_step("STEP 4: START OBSERVATION (ADG-XDP) & ENFORCEMENT (OS-KEN)")

        # 1. Start adg-xdp attached to s1-eth1
        xdp_log = open(EVAL_DIR / "adg_xdp.log", "w")
        xdp_cmd = [str(XDP_BIN), "--iface", "s1-eth1", "--heartbeat-path", str(HB_PATH)]
        self.procs["adg-xdp"] = subprocess.Popen(xdp_cmd, stdout=xdp_log, stderr=subprocess.STDOUT)
        print(f"  Started adg-xdp (PID {self.procs['adg-xdp'].pid}) attached to s1-eth1")

        # Wait for BPF maps and heartbeat
        for _ in range(40):
            if PIN_TRUST.exists() and HB_PATH.exists():
                print("  BPF maps pinned and heartbeat initialized")
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("adg-xdp failed to pin BPF maps within timeout")

        # 2. Start OS-Ken controller with ADG_DECEPTION_ENABLED=1
        ctrl_log = open(EVAL_DIR / "controller.log", "w")
        ctrl_env = dict(os.environ, ADG_DECEPTION_ENABLED="1", ADG_CONTROLLER_ID="C1",
                        PYTHONUNBUFFERED="1", ADG_HEARTBEAT_PATH=str(HB_PATH))
        osken_bin = str(ROOT_DIR / ".venv" / "bin" / "osken-manager")
        if not os.path.exists(osken_bin):
            osken_bin = "osken-manager"
        ctrl_cmd = [osken_bin, "controller/adg_controller.py", "--ofp-tcp-listen-port", str(OF_PORT)]
        self.procs["controller"] = subprocess.Popen(ctrl_cmd, stdout=ctrl_log, stderr=subprocess.STDOUT, env=ctrl_env, cwd=str(ROOT_DIR))
        print(f"  Started OS-Ken controller (PID {self.procs['controller'].pid}) with ADG_DECEPTION_ENABLED=1")

        # Wait for switch handshake
        for _ in range(50):
            flows = dump_ovs_flows()
            if "actions=CONTROLLER" in flows:
                print("  Controller connected to switch s1; default flows installed")
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("Switch s1 failed to establish OpenFlow session with controller")

    def run_validations(self):
        log_step("STEP 5: EXECUTING LIVE INTEGRATION VALIDATION SCENARIOS")

        # --- Baseline Ping (warm up MAC/IP learning on h1, h2, hp) ---
        print("\n[Baseline] Testing normal connectivity & warming up host learning...")
        ping_res = self.h1.cmd(f"ping -c 2 {H2_IP}")
        self.h2.cmd(f"ping -c 1 {H1_IP}")
        self.hp.cmd(f"ping -c 1 {H2_IP}")
        if "0% packet loss" in ping_res:
            self.record_result("BASELINE_PING", "Legitimate h1 <-> h2 Ping", "PASS", "0% packet loss observed")
        else:
            self.record_result("BASELINE_PING", "Legitimate h1 <-> h2 Ping", "FAIL", ping_res)

        # --- Trigger REDIRECT policy for h2 ---
        print("\n[Policy Trigger] Setting h2 (10.0.0.2) trust to 50 (Suspicious Range [40..69])...")
        set_host_trust_bpf(H2_IP, 50, 0)
        flows_after = ""
        has_fwd = False
        has_rev = False
        for _ in range(30):
            flows_after = dump_ovs_flows()
            has_fwd = "nw_dst=10.0.0.1,tp_dst=80" in flows_after and "set_field:10.0.0.3->ip_dst" in flows_after
            has_rev = "nw_src=10.0.0.3" in flows_after and "tp_src=8888" in flows_after and "output:2" in flows_after
            if has_fwd and has_rev:
                break
            time.sleep(0.25)
        (EVAL_DIR / "ovs_flows_redirect_installed.txt").write_text(flows_after)

        if has_fwd and has_rev:
            self.record_result("FLOW_REDIRECT_RULES", "OpenFlow Forward and Reverse NAT Rules Installed", "PASS",
                               "Forward NAT (prio 150) and Reverse NAT with explicit output:2 verified")
        else:
            self.record_result("FLOW_REDIRECT_RULES", "OpenFlow Forward and Reverse NAT Rules Installed", "FAIL", flows_after)

        # --- Scenario 4: TCP 3-Way Handshake & Payload Redirection ---
        print("\n[Scenario 4] h2 connecting to h1:80 (Redirected to hp:8888)...")
        # Run socket probe inside h2 connecting to 10.0.0.1:80
        probe_cmd = (
            f"python3 -c '"
            f"import socket; "
            f"s = socket.create_connection((\"10.0.0.1\", 80), timeout=3.0); "
            f"s_ip, s_port = s.getsockname(); "
            f"p_ip, p_port = s.getpeername(); "
            f"data = s.recv(1024); "
            f"s.close(); "
            f"print(f\"CONNECTED|src={{s_ip}}:{{s_port}}|peer={{p_ip}}:{{p_port}}|banner={{data[:15]}}\")"
            f"'"
        )
        probe_out = self.h2.cmd(probe_cmd).strip()
        print(f"  h2 connection output: {probe_out}")

        if "CONNECTED|src=10.0.0.2" in probe_out and "peer=10.0.0.1:80" in probe_out:
            self.record_result("SCENARIO_4_REDIRECT_HANDSHAKE",
                               "Transparent TCP Redirection & Identity Preservation (h2 -> h1:80)", "PASS",
                               f"Connected to 10.0.0.1:80; peer seen as production server; output: {probe_out}")
        else:
            self.record_result("SCENARIO_4_REDIRECT_HANDSHAKE",
                               "Transparent TCP Redirection & Identity Preservation (h2 -> h1:80)", "FAIL", probe_out)

        # --- Honeypot Direct HTTP Test (hp:8080) ---
        print("\n[Honeypot HTTP Test] Testing HTTP Honeypot service directly at hp:8080 via standalone helper...")
        hp_probe = ROOT_DIR / "tests" / "helpers" / "honeypot_probe.py"
        hp_cmd = f"{_venv_python} {hp_probe} --url http://10.0.0.3:8080/"
        hp_out = self.h2.cmd(hp_cmd).strip()
        print(f"  Honeypot HTTP response: {hp_out}")
        try:
            hp_data = json.loads(hp_out)
            if hp_data.get("success"):
                self.record_result("HONEYPOT_HTTP_SERVICE", "Honeypot HTTP Emulation on hp:8080", "PASS", hp_data)
            else:
                self.record_result("HONEYPOT_HTTP_SERVICE", "Honeypot HTTP Emulation on hp:8080", "FAIL", hp_data)
        except Exception as e:
            self.record_result("HONEYPOT_HTTP_SERVICE", "Honeypot HTTP Emulation on hp:8080", "FAIL", f"JSON error {e}: {hp_out}")

        # --- Scenario 5: Ordinary Production Traffic Unaffected & MAC Table Safety ---
        print("\n[Scenario 5] Verifying h1 ordinary traffic unaffected and MAC table intact...")
        h1_probe = self.h1.cmd(f"ping -c 2 {H2_IP}")
        mac_table = dump_ovs_mac_table()
        (EVAL_DIR / "ovs_mac_table.txt").write_text(mac_table)

        # Verify OVS never poisons h1 MAC onto port 3 (either via FDB when NORMAL is used,
        # or via explicit OpenFlow unicast forwarding rules pointing h1 traffic to port 1).
        h1_mac_on_port1 = False
        h1_mac_on_port3 = False
        for line in mac_table.splitlines():
            if H1_MAC in line:
                if " 1 " in line or line.startswith("  1") or line.strip().startswith("1"):
                    h1_mac_on_port1 = True
                if " 3 " in line or line.startswith("  3") or line.strip().startswith("3"):
                    h1_mac_on_port3 = True

        flows_s5 = dump_ovs_flows()
        explicit_h1_port1 = any(
            f"dl_dst={H1_MAC}" in ln and "actions=output:1" in ln for ln in flows_s5.splitlines()
        )
        explicit_h1_port3 = any(
            f"dl_dst={H1_MAC}" in ln and "actions=output:3" in ln for ln in flows_s5.splitlines()
        )

        if "0% packet loss" in h1_probe and (h1_mac_on_port1 or explicit_h1_port1) and not h1_mac_on_port3 and not explicit_h1_port3:
            self.record_result("SCENARIO_5_MAC_LEARNING_SAFETY",
                               "OVS MAC Learning Safety (h1 MAC on port 1, never on port 3)", "PASS",
                               "Explicit output:2 prevented MAC table poisoning; h1 flows map strictly to port 1.")
        else:
            self.record_result("SCENARIO_5_MAC_LEARNING_SAFETY",
                               "OVS MAC Learning Safety (h1 MAC on port 1, never on port 3)", "FAIL",
                               f"fdb_p1={h1_mac_on_port1}, explicit_p1={explicit_h1_port1}, p3={h1_mac_on_port3 or explicit_h1_port3}\n{mac_table}\n{flows_s5}")

        # --- Scenario 6: Multiple Simultaneous Clients ---
        print("\n[Scenario 6] Testing multiple simultaneous connections via standalone helper...")
        conc_helper = ROOT_DIR / "tests" / "helpers" / "concurrent_client.py"
        conc_cmd = f"{_venv_python} {conc_helper} --target {H1_IP} --port 80 --concurrency 5"
        conc_out = self.h2.cmd(conc_cmd).strip()
        print(f"  Concurrency test output: {conc_out}")
        try:
            conc_data = json.loads(conc_out)
            if conc_data.get("success") == 5:
                self.record_result("SCENARIO_6_CONCURRENT_CLIENTS", "Multiple Simultaneous Client Redirections", "PASS", conc_data)
            else:
                self.record_result("SCENARIO_6_CONCURRENT_CLIENTS", "Multiple Simultaneous Client Redirections", "FAIL", conc_data)
        except Exception as e:
            self.record_result("SCENARIO_6_CONCURRENT_CLIENTS", "Multiple Simultaneous Client Redirections", "FAIL", f"JSON error {e}: {conc_out}")

        # --- Scenario 7 & 8: MTD Dynamic Rotation & Session Preservation ---
        print("\n[Scenarios 7 & 8] MTD Dynamic Rotation & Active Session Preservation...")
        rendezvous_file = EVAL_DIR / "c1_port.txt"
        trigger_file = EVAL_DIR / "c1_trigger.txt"
        if rendezvous_file.exists():
            rendezvous_file.unlink()
        if trigger_file.exists():
            trigger_file.unlink()

        # 1. Start persistent connection C1 in background on h2
        mtd_helper = ROOT_DIR / "tests" / "helpers" / "mtd_session_client.py"
        c1_cmd = (
            f"{_venv_python} {mtd_helper} --mode c1 --target {H1_IP} --port 80 "
            f"--rendezvous {rendezvous_file} --trigger {trigger_file} > {EVAL_DIR}/c1_out.json 2>&1 &"
        )
        self.h2.cmd(c1_cmd)

        # 2. Await C1 connection establishment and port discovery
        t0 = time.time()
        while not rendezvous_file.exists():
            time.sleep(0.05)
            if time.time() - t0 > 5.0:
                raise TimeoutError("C1 failed to connect and establish port")

        c1_port = int(rendezvous_file.read_text().strip())
        print(f"  Session C1 established from 10.0.0.2:{c1_port} to 10.0.0.1:80 (mapped to initial target 8888)")

        # 3. Register C1 session in controller's actual MTDManager
        reg_res = send_controller_mtd_cmd({"cmd": "register_session", "ip": H2_IP, "port": c1_port})
        print(f"  Registered session C1 in controller MTDManager: {reg_res}")

        # 4. Trigger target rotation on controller's actual MTDManager
        print("  Triggering dynamic target rotation via controller MTDManager IPC...")
        rot_res = send_controller_mtd_cmd({"cmd": "rotate"})
        print(f"  Controller MTDManager rotated target: {rot_res}")
        time.sleep(0.5)

        # 5. Snapshot OVS flows after MTDManager rotation
        flows_mtd = dump_ovs_flows()
        (EVAL_DIR / "ovs_flows_mtd_rotation.txt").write_text(flows_mtd)

        # 6. Signal C1 to transmit application payload post-rotation
        trigger_file.write_text("GO\n")

        # 7. Concurrently launch session C2 on h2 (post-rotation)
        c2_cmd = f"{_venv_python} {mtd_helper} --mode c2 --target {H1_IP} --port 80"
        c2_out = self.h2.cmd(c2_cmd).strip()

        # 8. Wait for C1 completion and parse JSON outputs
        time.sleep(1.0)
        c1_out = (EVAL_DIR / "c1_out.json").read_text().strip()

        try:
            res_c1 = json.loads(c1_out)
            res_c2 = json.loads(c2_out)
        except Exception as e:
            res_c1 = {"success": False, "raw": c1_out, "error": str(e)}
            res_c2 = {"success": False, "raw": c2_out, "error": str(e)}

        print(f"  C1 result (established before rotation): {res_c1}")
        print(f"  C2 result (initiated after rotation): {res_c2}")

        c1_ok = res_c1.get("success", False) and "ACK_8888" in res_c1.get("response_received", "")
        c2_ok = res_c2.get("success", False) and "ACK_8889" in res_c2.get("response_received", "")
        prio160_flow = f"tp_src={c1_port}" in flows_mtd and "8888->tcp_dst" in flows_mtd
        prio150_flow = ("8889->tcp_dst" in flows_mtd or "tp_dst=8889" in flows_mtd) and "tp_src=8889" in flows_mtd

        # PCAP verification of live session survival across rotation
        pcap_proof = {}
        try:
            r_c1_pcap = sh(f"tcpdump -nn -r {EVAL_DIR}/capture_all.pcap 'tcp port {c1_port} and host 10.0.0.3 and port 8888'")
            c1_pkts = len([ln for ln in r_c1_pcap.stdout.splitlines() if ln.strip()])
            c2_port = res_c2.get("client_port")
            c2_pkts = 0
            if c2_port:
                r_c2_pcap = sh(f"tcpdump -nn -r {EVAL_DIR}/capture_all.pcap 'tcp port {c2_port} and host 10.0.0.3 and port 8889'")
                c2_pkts = len([ln for ln in r_c2_pcap.stdout.splitlines() if ln.strip()])
            pcap_proof = {"c1_port_to_8888_packets": c1_pkts, "c2_port_to_8889_packets": c2_pkts}
            (EVAL_DIR / "mtd_pcap_proof.json").write_text(json.dumps(pcap_proof, indent=2))
        except Exception as pe:
            pcap_proof = {"error": str(pe)}

        if c1_ok and c2_ok and prio160_flow and prio150_flow:
            self.record_result("SCENARIO_7_8_MTD_ROTATION",
                               "MTD Dynamic Target Rotation with Active Session Preservation", "PASS",
                               {"c1": res_c1, "c2": res_c2, "prio160_installed": prio160_flow, "prio150_updated": prio150_flow, "pcap_proof": pcap_proof})
        else:
            self.record_result("SCENARIO_7_8_MTD_ROTATION",
                               "MTD Dynamic Target Rotation with Active Session Preservation", "FAIL",
                               {"c1": res_c1, "c2": res_c2, "prio160_installed": prio160_flow, "prio150_updated": prio150_flow, "pcap_proof": pcap_proof})

        # --- Scenario 9: Honeypot & Tarpit Metrics ---
        print("\n[Scenario 9] Verifying Honeypot & Tarpit Metrics...")
        hp_log = (EVAL_DIR / "hp_services.log").read_text(errors="replace")
        tarpit_8888_active = "8888" in hp_log and ("TARPIT ACCEPT" in hp_log or "TARPIT CLOSED" in hp_log)
        tarpit_8889_active = "8889" in hp_log and ("TARPIT ACCEPT" in hp_log or "TARPIT CLOSED" in hp_log)
        honeypot_active = "HONEYPOT" in hp_log and ("CAPTURE" in hp_log or "HTTP" in hp_log)

        if tarpit_8888_active and tarpit_8889_active and honeypot_active:
            self.record_result("SCENARIO_9_METRICS_LOGS", "Honeypot and Tarpit Actual Metrics Logging", "PASS",
                               {"tarpit_8888": tarpit_8888_active, "tarpit_8889": tarpit_8889_active, "honeypot_8080": honeypot_active})
        else:
            self.record_result("SCENARIO_9_METRICS_LOGS", "Honeypot and Tarpit Actual Metrics Logging", "FAIL",
                               f"Missing required records: 8888={tarpit_8888_active}, 8889={tarpit_8889_active}, hp_8080={honeypot_active}")

    def cleanup(self):
        log_step("STEP 6: CLEAN TEARDOWN")
        for name, p in self.procs.items():
            try:
                p.terminate()
                p.wait(timeout=3)
                print(f"  Stopped {name} (PID {p.pid})")
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass

        if self.net:
            try:
                self.net.stop()
                print("  Mininet network stopped")
            except Exception as e:
                print(f"  Error stopping Mininet: {e}")

        # Final flow and interface check - safely clean only ADG bridge s1
        safe_cleanup_adg_bridge("s1")

        # Write summary
        summary = {
            "run_timestamp": RUN_TIMESTAMP,
            "evidence_dir": str(EVAL_DIR),
            "results": self.results,
        }
        with open(EVAL_DIR / "live_summary.json", "w") as f:
            json.dump(summary, f, indent=2)

        print(f"\nLive Evidence saved in: {EVAL_DIR}")


def main():
    if os.geteuid() != 0:
        print("[-] Error: live_phase3_validation.py must be run as root (use: sudo .venv/bin/python tests/live_phase3_validation.py)", file=sys.stderr)
        sys.exit(1)

    validator = LivePhase3Validator()
    try:
        validator.step_orderly_shutdown()
        validator.step_start_phase3_network()
        validator.step_start_hp_services()
        validator.step_start_xdp_and_controller()
        validator.run_validations()
    finally:
        validator.cleanup()


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""
scripts/run_ieee_live_eval.py

Unified reproducible live Mininet / OVS / eBPF evaluation harness for IEEE revision.
Run as root:
    sudo .venv/bin/python scripts/run_ieee_live_eval.py

Supports partial runs via `--stages exp1,exp2,exp3,exp4,exp5,phase3` and `--trials 10`.
Outputs artifacts + consolidated JSON summary under `results/ieee_live_eval/`.
"""

import argparse
import json
import math
import os
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "controller"))
sys.path.insert(0, str(ROOT_DIR))

VENV_PY = str(ROOT_DIR / ".venv" / "bin" / "python")
XDP_BIN = ROOT_DIR / "adg-xdp" / "target" / "release" / "adg-xdp"
HELPER = ROOT_DIR / "tests" / "ni_v2_helpers.py"
OUT_DIR = ROOT_DIR / "results" / "ieee_live_eval"


def sh(cmd, timeout=30):
    return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)


def summary_stats(vals):
    if not vals:
        return {"n": 0, "mean": None, "sd": None, "ci95": None, "min": None, "max": None}
    n = len(vals)
    mean = statistics.mean(vals)
    sd = statistics.stdev(vals) if n > 1 else 0.0
    half = 1.96 * (sd / math.sqrt(n)) if n > 1 else 0.0
    return {
        "n": n,
        "mean": round(mean, 3),
        "sd": round(sd, 3),
        "ci95": [round(mean - half, 3), round(mean + half, 3)],
        "min": round(min(vals), 3),
        "max": round(max(vals), 3),
    }


def wait_for(pred, timeout=15.0, step=0.05):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if pred():
            return True
        time.sleep(step)
    return False


def stop_proc(p):
    if p is None or p.poll() is not None:
        return
    try:
        p.terminate()
        p.wait(timeout=3)
    except Exception:
        try:
            p.kill()
            p.wait(timeout=2)
        except Exception:
            pass


def read_proc_cpu_ticks(pid: int) -> int:
    try:
        parts = Path(f"/proc/{pid}/stat").read_text().split(")")[1].split()
        # utime (idx 11 after ')') + stime (idx 12 after ')')
        return int(parts[11]) + int(parts[12])
    except Exception:
        return 0


def reset_env():
    sh("pkill -f '[o]sken-manager.*adg_controller.py'")
    sh("pkill -x adg-xdp")
    sh("mn -c")
    sh("ovs-vsctl --if-exists del-br s1")
    for p in ("/sys/fs/bpf/HOST_TRUST", "/sys/fs/bpf/HOST_RISK", "/sys/fs/bpf/EXTENDED_HOST_STATS"):
        if os.path.exists(p):
            try:
                os.unlink(p)
            except OSError:
                pass
    time.sleep(0.5)


def start_pair(run_dir: Path, extra_ctrl_env=None):
    hb_path = run_dir / "heartbeat.json"
    xdp_log = open(run_dir / "adg_xdp.log", "wb")
    ctrl_log = open(run_dir / "controller.log", "wb")

    dp = subprocess.Popen(
        [str(XDP_BIN), "--iface", "s1-eth1", "--heartbeat-path", str(hb_path)],
        stdout=xdp_log, stderr=subprocess.STDOUT, cwd=str(ROOT_DIR),
    )
    if not wait_for(lambda: Path("/sys/fs/bpf/HOST_TRUST").exists() and hb_path.exists(), 15.0):
        stop_proc(dp)
        raise RuntimeError("adg-xdp failed to pin maps")

    cenv = {k: v for k, v in os.environ.items() if k != "ADG_MOCK_TRUST"}
    cenv["ADG_CONTROLLER_ID"] = "C1"
    cenv["ADG_HEARTBEAT_PATH"] = str(hb_path)
    cenv["PYTHONUNBUFFERED"] = "1"
    if extra_ctrl_env:
        cenv.update(extra_ctrl_env)
    cp = subprocess.Popen(
        [str(Path(VENV_PY).parent / "osken-manager"), "controller/adg_controller.py", "--ofp-tcp-listen-port", "6653"],
        stdout=ctrl_log, stderr=subprocess.STDOUT, cwd=str(ROOT_DIR), env=cenv,
    )
    if not wait_for(lambda: "priority=0" in sh("ovs-ofctl -O OpenFlow13 dump-flows s1").stdout, 15.0):
        stop_proc(cp)
        stop_proc(dp)
        raise RuntimeError("controller handshake failed")
    return dp, cp, hb_path, (xdp_log, ctrl_log)


def parse_iperf_like(h_srv, h_cli, target_ip="10.0.0.2", port=9001, duration_s=3.0):
    """Pure Python TCP throughput benchmark (avoids external iperf3 dependency)."""
    srv_code = (
        "import socket, time; "
        f"s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', {port})); s.listen(4); s.settimeout(10); "
        "c, _ = s.accept(); tot = 0\n"
        "while True:\n"
        "    d = c.recv(65536)\n"
        "    if not d: break\n"
        "    tot += len(d)\n"
        "c.close(); s.close(); print(tot)"
    )
    cli_code = (
        "import socket, time; "
        f"c = socket.create_connection(('{target_ip}', {port}), timeout=5); "
        "buf = b'x' * 65536; sent = 0; t0 = time.monotonic()\n"
        f"while time.monotonic() - t0 < {duration_s}:\n"
        "    sent += c.send(buf)\n"
        "dt = max(1e-6, time.monotonic() - t0); c.close(); print(f'{sent},{dt:.6f}')"
    )
    sp = h_srv.popen([VENV_PY, "-c", srv_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(0.25)
    out = h_cli.cmd(f"{VENV_PY} -c \"{cli_code}\"").strip()
    sp.wait(timeout=10)
    parts = out.splitlines()[-1].split(",")
    sent_bytes = int(parts[0])
    dt = float(parts[1])
    mbps = (sent_bytes * 8.0) / (dt * 1e6)
    return round(mbps, 2), sent_bytes, round(dt, 3)


def exp1_xdp_ovs_overhead(trials: int):
    """Measures XDP attachment mode, throughput/RTT/CPU with vs without XDP, and OVS rule scaling."""
    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController
    from mininet.log import setLogLevel
    setLogLevel("error")

    print("\n=== EXP 1: XDP MODE, DATA-PLANE OVERHEAD & OVS RULE DEPTH SCALING ===")
    reset_env()
    d = OUT_DIR / "exp1_overhead"
    d.mkdir(parents=True, exist_ok=True)

    net = Mininet(controller=None, switch=OVSSwitch, autoSetMacs=True, build=False)
    net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6653)
    s1 = net.addSwitch("s1", protocols="OpenFlow13")
    h1 = net.addHost("h1", ip="10.0.0.1/24")
    h2 = net.addHost("h2", ip="10.0.0.2/24")
    net.addLink(h1, s1)
    net.addLink(h2, s1)
    net.start()
    dp = cp = None
    files = ()
    try:
        # Start controller alone (NO XDP) for baseline throughput & RTT
        cenv = dict(os.environ, ADG_CONTROLLER_ID="C1", ADG_DEGRADED_ACTION="ALLOW",
                    ADG_TRUST_UNAVAILABLE_ACTION="ALLOW", ADG_RISK_UNAVAILABLE_ACTION="ALLOW", PYTHONUNBUFFERED="1")
        ctrl_log = open(d / "baseline_ctrl.log", "wb")
        cp = subprocess.Popen(
            [str(Path(VENV_PY).parent / "osken-manager"), "controller/adg_controller.py", "--ofp-tcp-listen-port", "6653"],
            stdout=ctrl_log, stderr=subprocess.STDOUT, cwd=str(ROOT_DIR), env=cenv,
        )
        wait_for(lambda: "priority=0" in sh("ovs-ofctl -O OpenFlow13 dump-flows s1").stdout, 15.0)
        h1.cmd("ping -c 2 10.0.0.2")

        base_mbps, base_rtts = [], []
        for idx in range(trials):
            mbps, _, _ = parse_iperf_like(h2, h1, port=9100 + idx, duration_s=2.0)
            base_mbps.append(mbps)
            p_out = h1.cmd("ping -c 10 -i 0.05 10.0.0.2")
            m = re.search(r"rtt [^=]+= [\d.]+/([\d.]+)/", p_out)
            if m:
                base_rtts.append(float(m.group(1)))

        stop_proc(cp); ctrl_log.close()

        # Now start FULL ADG (adg-xdp + controller)
        dp, cp, _, files = start_pair(d)
        xdp_link = sh("ip -d link show s1-eth1").stdout
        (d / "xdp_link.txt").write_text(xdp_link)
        xdp_mode = "xdpgeneric" if "xdpgeneric" in xdp_link else ("xdpdrv" if "xdp" in xdp_link else "unknown")

        h1.cmd("ping -c 2 10.0.0.2")
        xdp_mbps, xdp_rtts, cpu_ticks_delta = [], [], []
        clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        for idx in range(trials):
            t_start = time.monotonic()
            c_before = read_proc_cpu_ticks(dp.pid)
            mbps, _, dt = parse_iperf_like(h2, h1, port=9200 + idx, duration_s=2.0)
            c_after = read_proc_cpu_ticks(dp.pid)
            wall = time.monotonic() - t_start
            xdp_mbps.append(mbps)
            cpu_ticks_delta.append(((c_after - c_before) / clk_tck) / max(wall, 1e-6) * 100.0)
            p_out = h1.cmd("ping -c 10 -i 0.05 10.0.0.2")
            m = re.search(r"rtt [^=]+= [\d.]+/([\d.]+)/", p_out)
            if m:
                xdp_rtts.append(float(m.group(1)))

        # OVS rule depth overhead on real OVS datapath (N = 10, 100, 1000, 5000)
        ovs_depth_res = []
        for depth in (10, 100, 1000, 5000):
            flow_lines = [
                f"priority=50,ip,nw_src=10.1.{i // 254}.{(i % 254) + 1},actions=drop"
                for i in range(depth)
            ]
            fp = d / f"bulk_flows_{depth}.txt"
            fp.write_text("\n".join(flow_lines) + "\n")
            t0 = time.perf_counter()
            sh(f"ovs-ofctl -O OpenFlow13 add-flows s1 {fp}", timeout=60)
            install_ms = (time.perf_counter() - t0) * 1000.0
            mbps, _, _ = parse_iperf_like(h2, h1, port=9300 + depth, duration_s=2.0)
            p_out = h1.cmd("ping -c 10 -i 0.05 10.0.0.2")
            m = re.search(r"rtt [^=]+= [\d.]+/([\d.]+)/", p_out)
            rtt = float(m.group(1)) if m else None
            ovs_depth_res.append({"rules_added": depth, "bulk_install_ms": round(install_ms, 2),
                                  "tcp_mbps": mbps, "ping_rtt_ms": rtt})
            sh("ovs-ofctl -O OpenFlow13 del-flows s1 priority=50")

        res = {
            "xdp_attach_mode": xdp_mode,
            "baseline_no_xdp": {"tcp_mbps": summary_stats(base_mbps), "rtt_ms": summary_stats(base_rtts)},
            "with_adg_xdp": {
                "tcp_mbps": summary_stats(xdp_mbps),
                "rtt_ms": summary_stats(xdp_rtts),
                "xdp_daemon_cpu_pct": summary_stats(cpu_ticks_delta),
            },
            "ovs_rule_depth": ovs_depth_res,
        }
        (d / "exp1_results.json").write_text(json.dumps(res, indent=2))
        print(f"  XDP Mode={xdp_mode} | Base Mbps={res['baseline_no_xdp']['tcp_mbps']['mean']} | With XDP Mbps={res['with_adg_xdp']['tcp_mbps']['mean']}")
        return res
    finally:
        stop_proc(cp); stop_proc(dp)
        for f in files:
            try: f.close()
            except Exception: pass
        net.stop()
        reset_env()


def exp2_live_detection_matrix(trials: int):
    """Live n=trials detection, FPR/TPR, time-to-detect, and time-to-mitigate."""
    from trust import TrustStore
    from risk import RiskStore
    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController
    from mininet.log import setLogLevel
    setLogLevel("error")

    print(f"\n=== EXP 2: LIVE DETECTION & MITIGATION LATENCY (n={trials} per class) ===")
    workloads = ["benign_bulk_F", "benign_health", "hping_syn_flood", "port_scan_100", "pulsing_syn_gap", "frag_flood"]
    all_res = {}

    for wl in workloads:
        w_dir = OUT_DIR / "exp2_detection" / wl
        w_dir.mkdir(parents=True, exist_ok=True)
        detected = 0
        ttd_s, ttm_s, trusts, risks = [], [], [], []

        for t_idx in range(trials):
            reset_env()
            tr_dir = w_dir / f"t{t_idx}"
            tr_dir.mkdir(parents=True, exist_ok=True)
            net = Mininet(controller=None, switch=OVSSwitch, autoSetMacs=True, build=False)
            net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6653)
            s1 = net.addSwitch("s1", protocols="OpenFlow13")
            h1 = net.addHost("h1", ip="10.0.0.1/24")
            h2 = net.addHost("h2", ip="10.0.0.2/24")
            net.addLink(h1, s1); net.addLink(h2, s1)
            net.start()
            dp = cp = h2_srv = None
            files = ()
            try:
                dp, cp, _, files = start_pair(tr_dir)
                ts, rs = TrustStore(), RiskStore()
                # Listener on h2
                www = tr_dir / "www"; www.mkdir(exist_ok=True)
                (www / "big.bin").write_bytes(b"\0" * (1024 * 1024))
                if wl == "benign_bulk_F":
                    h2_srv = h2.popen([VENV_PY, "-m", "http.server", "8080", "--bind", "10.0.0.2", "--directory", str(www)],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                else:
                    h2_srv = h2.popen([VENV_PY, str(HELPER), "listen", "--ip", "10.0.0.2", "--ports", "80,8001-8020"],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(0.5)
                h1.cmd("ping -c 2 10.0.0.2")
                time.sleep(2.5)  # Warm initial ALLOW entry

                t0 = time.monotonic()
                if wl == "benign_bulk_F":
                    h1.cmd(f"{VENV_PY} {HELPER} bulk --target 10.0.0.2 --port 8080")
                    eval_end = t0 + 4.0
                elif wl == "benign_health":
                    for _ in range(4):
                        h1.cmd("python3 -c \"import socket; s=socket.create_connection(('10.0.0.2', 80), timeout=1); s.sendall(b'GET /\\r\\n'); s.close()\"")
                        time.sleep(0.6)
                    eval_end = t0 + 4.0
                elif wl == "hping_syn_flood":
                    p_atk = h1.popen(["hping3", "-S", "-p", "80", "-c", "150", "-i", "u10000", "10.0.0.2"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    eval_end = t0 + 8.0
                elif wl == "port_scan_100":
                    p_atk = h1.popen([VENV_PY, str(HELPER), "scan", "--target", "10.0.0.2", "--ports", "1-100", "--timeout", "0.2"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    eval_end = t0 + 8.0
                elif wl == "pulsing_syn_gap":
                    h1.cmd("hping3 -S -p 80 -c 60 -i u10000 10.0.0.2")
                    time.sleep(4.0)  # Observe silent gap
                    eval_end = time.monotonic() + 2.0
                else:  # frag_flood
                    p_atk = h1.popen(["ping", "-s", "3000", "-i", "0.05", "-c", "80", "10.0.0.2"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    eval_end = t0 + 8.0

                min_t, max_r = 100, 0
                t_det = t_mit = None
                while time.monotonic() < eval_end:
                    tv = ts.get("10.0.0.1")
                    rv = rs.get("10.0.0.1")
                    min_t = min(min_t, tv)
                    max_r = max(max_r, rv)
                    if (tv < 70 or rv >= 80) and t_det is None:
                        t_det = time.monotonic() - t0
                    flows = sh("ovs-ofctl -O OpenFlow13 dump-flows s1").stdout
                    if ("priority=120" in flows or "priority=200" in flows) and t_mit is None:
                        t_mit = time.monotonic() - t0
                    time.sleep(0.1)

                if wl in ("hping_syn_flood", "port_scan_100", "frag_flood"):
                    stop_proc(p_atk)

                # For pulsing_syn_gap specifically inspect trust AT t0+4s silent gap
                is_flagged = (t_det is not None) or (t_mit is not None)
                if wl == "pulsing_syn_gap":
                    tv_now = ts.get("10.0.0.1")
                    is_flagged = tv_now < 70
                    min_t = tv_now
                if is_flagged:
                    detected += 1
                trusts.append(min_t)
                risks.append(max_r)
                if t_det is not None:
                    ttd_s.append(t_det)
                if t_mit is not None:
                    ttm_s.append(t_mit)
            finally:
                stop_proc(h2_srv)
                stop_proc(cp); stop_proc(dp)
                for f in files:
                    try: f.close()
                    except Exception: pass
                net.stop()
                reset_env()

        all_res[wl] = {
            "trials": trials,
            "flagged_count": detected,
            "flag_rate_pct": round((detected / trials) * 100.0, 1),
            "min_trust": summary_stats(trusts),
            "max_risk": summary_stats(risks),
            "time_to_detect_s": summary_stats(ttd_s),
            "time_to_mitigate_s": summary_stats(ttm_s),
        }
        print(f"  {wl:18s}: flagged={detected}/{trials} ({all_res[wl]['flag_rate_pct']}%) | T_min={all_res[wl]['min_trust']['mean']} | R_max={all_res[wl]['max_risk']['mean']} | TTM={all_res[wl]['time_to_mitigate_s']['mean']}s")

    (OUT_DIR / "exp2_detection" / "exp2_results.json").write_text(json.dumps(all_res, indent=2))
    return all_res


def exp3_spoof_quota():
    """Live spoofed-source flood test verifying OVS ADG rule cap stays bounded."""
    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController
    from mininet.log import setLogLevel
    setLogLevel("error")

    print("\n=== EXP 3: LIVE SPOOFED-IP RULE QUOTA PROTECTION ===")
    reset_env()
    d = OUT_DIR / "exp3_spoof_quota"
    d.mkdir(parents=True, exist_ok=True)
    net = Mininet(controller=None, switch=OVSSwitch, autoSetMacs=True, build=False)
    net.addController("c0", controller=RemoteController, ip="127.0.0.1", port=6653)
    s1 = net.addSwitch("s1", protocols="OpenFlow13")
    h1 = net.addHost("h1", ip="10.0.0.1/24")
    h2 = net.addHost("h2", ip="10.0.0.2/24")
    net.addLink(h1, s1); net.addLink(h2, s1)
    net.start()
    dp = cp = None
    files = ()
    try:
        # Send 15 pure SYNs per spoofed IP across 80 distinct sources so each hits Aggressive SYN penalty
        # while ADG_MAX_IP_RULES_PER_DP=50 caps installed non-ALLOW switch rules.
        dp, cp, _, files = start_pair(d, extra_ctrl_env={"ADG_MAX_IP_RULES_PER_DP": "50"})
        for idx in range(1, 81):
            src = f"10.2.0.{idx}"
            h1.cmd(f"hping3 -a {src} -S -p 80 -c 15 -i u1000 10.0.0.2 >/dev/null 2>&1")
        time.sleep(3.5)
        flows = sh("ovs-ofctl -O OpenFlow13 dump-flows s1").stdout
        (d / "flows_after_spoof.txt").write_text(flows)
        adg_rule_cnt = sum(1 for ln in flows.splitlines() if "0xad60001" in ln)
        ctrl_log_txt = (d / "controller.log").read_text(errors="replace")
        quota_triggered = "MAX_ADG_IP_RULES_PER_DP=50" in ctrl_log_txt
        res = {"cap": 50, "observed_adg_flows": adg_rule_cnt, "quota_log_seen": quota_triggered}
        (d / "exp3_results.json").write_text(json.dumps(res, indent=2))
        print(f"  Spoofed flood (cap=50): OVS ADG rules={adg_rule_cnt}, quota_log_seen={quota_triggered}")
        return res
    finally:
        stop_proc(cp); stop_proc(dp)
        for f in files:
            try: f.close()
            except Exception: pass
        net.stop()
        reset_env()


def exp4_multictl_real_takeover(trials: int):
    """Measures real controller kill -> surviving EQUAL controller flow re-assertion latency."""
    from mininet.net import Mininet
    from mininet.node import OVSSwitch, RemoteController
    from mininet.log import setLogLevel
    setLogLevel("error")

    print(f"\n=== EXP 4: REAL MULTI-CONTROLLER TAKEOVER LATENCY (n={trials}) ===")
    d = OUT_DIR / "exp4_takeover"
    d.mkdir(parents=True, exist_ok=True)
    takeover_ms = []
    for t_idx in range(trials):
        reset_env()
        td = d / f"t{t_idx}"
        td.mkdir(parents=True, exist_ok=True)
        net = Mininet(controller=None, switch=OVSSwitch, autoSetMacs=True, build=False)
        net.addController("c1", controller=RemoteController, ip="127.0.0.1", port=6653)
        net.addController("c2", controller=RemoteController, ip="127.0.0.1", port=6654)
        s1 = net.addSwitch("s1", protocols="OpenFlow13")
        h1 = net.addHost("h1", ip="10.0.0.1/24")
        h2 = net.addHost("h2", ip="10.0.0.2/24")
        net.addLink(h1, s1); net.addLink(h2, s1)
        net.start()
        dp = cp1 = cp2 = None
        flogs = []
        try:
            hb_path = td / "heartbeat.json"
            xl = open(td / "adg_xdp.log", "wb"); flogs.append(xl)
            dp = subprocess.Popen([str(XDP_BIN), "--iface", "s1-eth1", "--heartbeat-path", str(hb_path)],
                                  stdout=xl, stderr=subprocess.STDOUT, cwd=str(ROOT_DIR))
            wait_for(lambda: Path("/sys/fs/bpf/HOST_TRUST").exists() and hb_path.exists(), 15.0)
            osken_bin = str(Path(VENV_PY).parent / "osken-manager")
            c1l = open(td / "c1.log", "wb"); c2l = open(td / "c2.log", "wb"); flogs.extend([c1l, c2l])
            env1 = dict(os.environ, ADG_CONTROLLER_ID="C1", ADG_HEARTBEAT_PATH=str(hb_path), PYTHONUNBUFFERED="1")
            env2 = dict(os.environ, ADG_CONTROLLER_ID="C2", ADG_HEARTBEAT_PATH=str(hb_path), PYTHONUNBUFFERED="1")
            cp1 = subprocess.Popen([osken_bin, "controller/adg_controller.py", "--ofp-tcp-listen-port", "6653"],
                                   stdout=c1l, stderr=subprocess.STDOUT, cwd=str(ROOT_DIR), env=env1)
            cp2 = subprocess.Popen([osken_bin, "controller/adg_controller.py", "--ofp-tcp-listen-port", "6654"],
                                   stdout=c2l, stderr=subprocess.STDOUT, cwd=str(ROOT_DIR), env=env2)
            wait_for(lambda: sh("ovs-ofctl -O OpenFlow13 dump-flows s1").stdout.count("priority=0") >= 1, 15.0)
            time.sleep(1.5)
            h1.cmd("ping -c 2 10.0.0.2")
            # Force MIRROR (120) so we track ADG IP-level re-assertion cleanly via FlowRemoved
            sh("bpftool map update pinned /sys/fs/bpf/HOST_TRUST key hex 0a 00 00 01 value hex 32 01 01 00")
            # Wait for priority=120 installed by controllers
            wait_for(lambda: "priority=120" in sh("ovs-ofctl -O OpenFlow13 dump-flows s1").stdout, 10.0)
            # Kill C1 and trigger rule eviction -> measure exact C2 re-assertion latency via FlowRemoved/reconcile
            os.kill(cp1.pid, signal.SIGKILL)
            cp1.wait(timeout=3)
            cp1 = None
            t_del = time.perf_counter()
            sh("ovs-ofctl -O OpenFlow13 del-flows s1 priority=120,ip,nw_src=10.0.0.1")
            if wait_for(lambda: "priority=120" in sh("ovs-ofctl -O OpenFlow13 dump-flows s1").stdout, 10.0, step=0.025):
                takeover_ms.append((time.perf_counter() - t_del) * 1000.0)
        finally:
            stop_proc(cp1); stop_proc(cp2); stop_proc(dp)
            for f in flogs:
                try: f.close()
                except Exception: pass
            net.stop()
            reset_env()

    res = {"takeover_reassertion_ms": summary_stats(takeover_ms), "note": "Controllers co-located on shared Linux bpffs kernel"}
    (d / "exp4_results.json").write_text(json.dumps(res, indent=2))
    print(f"  Real C2 re-assertion latency after C1 SIGKILL: {res['takeover_reassertion_ms']}")
    return res


def clean_old_results():
    """Removes all stale historical results, CSVs, and legacy PNG images before recapturing fresh runs."""
    res_dir = ROOT_DIR / "results"
    print("\n=== CLEANING OLD RESULTS & LEGACY IMAGES ===")
    dir_targets = [
        res_dir / "ni_live_v2",
        res_dir / "ni_live_v2_fixed",
        OUT_DIR,
    ]
    for p in dir_targets:
        if p.exists():
            shutil.rmtree(p, ignore_errors=True)
    for parent_glob in (
        (res_dir / "live_acceptance", "*"),
        (res_dir / "risk_enforcement_isolation", "*"),
        (res_dir / "phase3_evaluation", "live_run_*"),
    ):
        if parent_glob[0].exists():
            for child in parent_glob[0].glob(parent_glob[1]):
                if child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    child.unlink(missing_ok=True)
    file_globs = [
        "cpu_benchmark_*", "sprint8_*", "case_*.csv", "experiment_data.csv",
        "network_intelligence_results.md", "risk_threshold_limitation.md",
        "current_project_status.md", "*.png", "Images/live_*.png", "Images/dedup_*.png",
    ]
    for pat in file_globs:
        for f in res_dir.glob(pat):
            if f.is_file():
                f.unlink(missing_ok=True)
    print("  Clean complete.")


def venv_env(extra=None):
    env = os.environ.copy()
    env["PATH"] = f"{Path(VENV_PY).parent}:{env.get('PATH', '')}"
    env["PYTHONUNBUFFERED"] = "1"
    env.pop("ADG_MOCK_TRUST", None)
    if extra:
        env.update(extra)
    return env


def run_sync(cmd, log_path=None, extra_env=None):
    env = venv_env(extra_env)
    if log_path:
        with open(log_path, "wb") as lf:
            return subprocess.run(cmd, cwd=str(ROOT_DIR), env=env, stdout=lf, stderr=subprocess.STDOUT, check=False)
    return subprocess.run(cmd, cwd=str(ROOT_DIR), env=env, check=False)


def main():
    if os.geteuid() != 0:
        sys.exit("Must run as root: sudo .venv/bin/python scripts/run_ieee_live_eval.py")

    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=10, help="Trials per benchmark arm (exp1, exp2, exp4)")
    ap.add_argument("--clean-all", action="store_true", help="Remove all prior results & images before re-running")
    ap.add_argument(
        "--stages",
        default="acceptance,cpu,risk_iso,sprint8,exp1,exp2,exp3,exp4,ni,phase3,plots",
        help="Comma-separated stages to execute",
    )
    args = ap.parse_args()

    if args.clean_all:
        clean_old_results()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stages = {s.strip() for s in args.stages.split(",") if s.strip()}
    summary = {"trials": args.trials, "stages": {}}

    if "acceptance" in stages:
        print("\n=== LIVE ACCEPTANCE: RESTART & SIGKILL OUTAGE (~2 min total) ===", flush=True)
        print("  [Note] Mininet prints 'Unable to contact remote controller' before controller startup; this is normal.", flush=True)
        # Force synchronous execution inside live_harness (ADG_HARNESS_SESSION=1)
        run_sync([VENV_PY, str(ROOT_DIR / "tests" / "live_restart_during_drop.py")],
                 extra_env={"ADG_HARNESS_SESSION": "1"})
        run_sync([VENV_PY, str(ROOT_DIR / "tests" / "live_sigkill_outage.py")],
                 extra_env={"ADG_HARNESS_SESSION": "1"})
        summary["stages"]["acceptance_dir"] = str(ROOT_DIR / "results" / "live_acceptance")

    if "cpu" in stages:
        print("\n=== CPU DEDUPLICATION BENCHMARK ===")
        run_sync([VENV_PY, str(ROOT_DIR / "tests" / "run_cpu_benchmark.py")],
                 log_path=OUT_DIR / "cpu_benchmark_console.log")
        summary["stages"]["cpu_csv"] = str(ROOT_DIR / "results" / "cpu_benchmark_raw.csv")

    if "risk_iso" in stages:
        print("\n=== SYNTHETIC 24-CELL RISK ISOLATION CHECK ===")
        run_sync([VENV_PY, str(ROOT_DIR / "tests" / "run_risk_isolation.py")],
                 log_path=OUT_DIR / "risk_isolation_console.log")
        summary["stages"]["risk_isolation_dir"] = str(ROOT_DIR / "results" / "risk_enforcement_isolation")

    if "sprint8" in stages:
        print("\n=== MULTI-CONTROLLER SCALE & TAKEOVER SCRIPTS ===")
        run_sync([VENV_PY, str(ROOT_DIR / "tests" / "run_sprint8_scale.py")],
                 log_path=OUT_DIR / "sprint8_scale.log")
        run_sync([VENV_PY, str(ROOT_DIR / "tests" / "run_sprint8_failover_instrumented.py")],
                 log_path=OUT_DIR / "sprint8_failover_instrumented.log")
        run_sync([VENV_PY, str(ROOT_DIR / "tests" / "run_sprint8_newflow_takeover.py")],
                 log_path=OUT_DIR / "sprint8_newflow_takeover.log")
        summary["stages"]["sprint8_logs"] = str(OUT_DIR)

    if "exp1" in stages:
        summary["stages"]["exp1_overhead"] = exp1_xdp_ovs_overhead(args.trials)
    if "exp2" in stages:
        summary["stages"]["exp2_detection"] = exp2_live_detection_matrix(args.trials)
    if "exp3" in stages:
        summary["stages"]["exp3_spoof_quota"] = exp3_spoof_quota()
    if "exp4" in stages:
        summary["stages"]["exp4_takeover"] = exp4_multictl_real_takeover(args.trials)
    if "ni" in stages:
        print("\n=== CALIBRATED LIVE NI VALIDATION V2 ===")
        ni_out = ROOT_DIR / "results" / "ni_live_v2_calibrated"
        run_sync([VENV_PY, str(ROOT_DIR / "tests" / "run_ni_validation_v2.py"),
                  "--configs", "A,B,C,D1,D2,F", "--trials", "5", "--out", str(ni_out)])
        summary["stages"]["ni_out_dir"] = str(ni_out)
    if "phase3" in stages:
        print("\n=== LIVE PHASE 3 DECEPTION + MTD PCAP PROOF ===")
        run_sync([VENV_PY, str(ROOT_DIR / "tests" / "live_phase3_validation.py")])
        summary["stages"]["phase3_eval_dir"] = str(ROOT_DIR / "results" / "phase3_evaluation")

    (OUT_DIR / "master_summary.json").write_text(json.dumps(summary, indent=2))

    # Fix non-root ownership on newly created results files where helpful and regenerate non-privileged + plots
    if "plots" in stages:
        print("\n=== RE-RUNNING NON-PRIVILEGED SUITES & REGENERATING ALL FIGURES ===")
        run_sync([VENV_PY, str(ROOT_DIR / "tests" / "run_offline_calibration.py")])
        run_sync([VENV_PY, str(ROOT_DIR / "tests" / "run_phase3_eval.py")])
        run_sync([VENV_PY, str(ROOT_DIR / "tests" / "run_phase3_scale_benchmark.py")])
        run_sync([VENV_PY, str(ROOT_DIR / "results" / "plot_live_figures.py")])
        run_sync([VENV_PY, str(ROOT_DIR / "tests" / "run_all_tests.py")], log_path=OUT_DIR / "unit_tests.log")

    print(f"\n[DONE] Consolidated live results saved to {OUT_DIR / 'master_summary.json'}")


if __name__ == "__main__":
    main()

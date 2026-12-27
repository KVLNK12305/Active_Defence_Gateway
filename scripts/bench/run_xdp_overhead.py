#!/usr/bin/env python3
"""
run_xdp_overhead.py  (requires root)

Decomposes the veth throughput cost of attaching adg-xdp, on an isolated veth pair
between two network namespaces (no Mininet, OVS, or controller in the path):

  A  no XDP                       baseline
  B  XDP_PASS, native (xdpdrv)    cost of *any* native XDP program on veth
  C  adg-xdp, native (xdpdrv)     ADG per-packet parsing/map updates on top of B
  D  adg-xdp, generic (xdpgeneric) native vs generic attach
  E  no XDP, rx GRO flipped       GRO set opposite to the veth default (recorded), to test
                                  whether the GRO/NAPI receive path explains B/C

Workloads (iperf2): TCP 1 stream, TCP 4 streams, and UDP 64-byte packets (packet rate
measured from rx_packets on the XDP interface; a single iperf2 UDP sender is
CPU-bound near ~0.5 Mpps, so this shows rx loss and softirq cost under XDP, not the
receiver's maximum rate). Every repetition runs all arms in a
fresh random order so drift is spread across arms. Offload state (`ethtool -k`),
the attach mode reported by `ip -d link`, softirq+system CPU, and adg-xdp daemon CPU
are recorded for every run.

Usage:
  cd adg-xdp && cargo build --release && cd ..
  sudo .venv/bin/python scripts/bench/run_xdp_overhead.py --reps 10

Outputs: results/xdp_overhead/{xdp_overhead.json, summary.md, xdp_overhead.png}
"""

import argparse
import json
import math
import os
import random
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ADG_BIN = ROOT / "adg-xdp" / "target" / "release" / "adg-xdp"
PASS_SRC = Path(__file__).resolve().parent / "xdp_pass.c"
OUT_DIR = ROOT / "results" / "xdp_overhead"

NS_TX, NS_RX = "adgb_tx", "adgb_rx"
IF_TX, IF_RX = "adgb0", "adgb1"
IP_TX, IP_RX = "10.99.0.1", "10.99.0.2"
TCP_PORT, UDP_PORT = 5201, 5202

ARMS = {
    "A_no_xdp": "No XDP (baseline)",
    "B_xdp_pass_drv": "XDP_PASS, native",
    "C_adg_drv": "adg-xdp, native",
    "D_adg_skb": "adg-xdp, generic",
    "E_no_xdp_gro_off": "No XDP, GRO flipped",
}
# Two-sided 95% t critical values for small n (df = n - 1).
T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306,
       9: 2.262, 10: 2.228, 11: 2.201, 12: 2.179, 14: 2.145, 19: 2.093, 29: 2.045}


def sh(cmd, check=True, **kw):
    r = subprocess.run(cmd, shell=True, text=True, capture_output=True, **kw)
    if check and r.returncode != 0:
        raise RuntimeError(f"command failed ({r.returncode}): {cmd}\n{r.stderr.strip()}")
    return r


def nsx(ns, cmd, **kw):
    return sh(f"ip netns exec {ns} {cmd}", **kw)


# ------------------------------------------------------------------ topology
def setup_topology():
    teardown_topology()
    sh(f"ip netns add {NS_TX}")
    sh(f"ip netns add {NS_RX}")
    sh(f"ip link add {IF_TX} netns {NS_TX} type veth peer name {IF_RX} netns {NS_RX}")
    nsx(NS_TX, f"ip addr add {IP_TX}/24 dev {IF_TX}")
    nsx(NS_RX, f"ip addr add {IP_RX}/24 dev {IF_RX}")
    for ns, ifc in ((NS_TX, IF_TX), (NS_RX, IF_RX)):
        nsx(ns, f"ip link set {ifc} up")
        nsx(ns, "ip link set lo up")
    nsx(NS_TX, f"ping -c 2 -W 1 {IP_RX}")


GRO_DEFAULT = {"rx": "off"}


def record_gro_default():
    m = re.search(r"^generic-receive-offload: (on|off)", nsx(NS_RX, f"ethtool -k {IF_RX}").stdout, re.M)
    GRO_DEFAULT["rx"] = m.group(1) if m else "off"


def teardown_topology():
    for ns in (NS_TX, NS_RX):
        sh(f"ip netns pids {ns} 2>/dev/null | xargs -r kill -9", check=False)
        sh(f"ip netns del {ns}", check=False)


def rx_offloads():
    out = nsx(NS_RX, f"ethtool -k {IF_RX}").stdout
    keep = ("generic-receive-offload", "rx-gro-hw", "tcp-segmentation-offload",
            "generic-segmentation-offload", "rx-checksumming", "tx-checksumming")
    return {k: v for k, v in re.findall(r"^([\w-]+): (\w+)", out, re.M) if k in keep}


def attach_mode():
    out = nsx(NS_RX, f"ip -d link show {IF_RX}").stdout
    if "xdpgeneric" in out:
        return "xdpgeneric"
    if re.search(r"\bxdp\b|xdpdrv", out) and "prog/xdp" in out:
        return "xdpdrv"
    return "none"


# ------------------------------------------------------------------ arms
class Arm:
    def __init__(self, name, pass_obj, tmp):
        self.name, self.pass_obj, self.tmp = name, pass_obj, tmp
        self.daemon = None
        self.log = None

    def __enter__(self):
        if self.name == "E_no_xdp_gro_off":
            flipped = "on" if GRO_DEFAULT["rx"] == "off" else "off"
            nsx(NS_RX, f"ethtool -K {IF_RX} gro {flipped}")
        elif self.name == "B_xdp_pass_drv":
            nsx(NS_RX, f"ip link set dev {IF_RX} xdpdrv obj {self.pass_obj} sec xdp")
        elif self.name in ("C_adg_drv", "D_adg_skb"):
            mode = "drv" if self.name == "C_adg_drv" else "skb"
            self.log = open(self.tmp / f"adg_{mode}.log", "ab")
            # `ip netns exec` gives each command a private mount namespace with a fresh
            # /sys and no bpffs, and adg-xdp refuses to pin its maps without one. Mount a
            # private bpffs there: the host's /sys/fs/bpf pins are left untouched.
            daemon_cmd = (f"mount -t bpf bpf /sys/fs/bpf && exec {ADG_BIN} --iface {IF_RX} "
                          f"--xdp-mode {mode} --heartbeat-path {self.tmp / 'heartbeat.json'}")
            self.daemon = subprocess.Popen(
                ["ip", "netns", "exec", NS_RX, "sh", "-c", daemon_cmd],
                stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)
            deadline = time.time() + 15
            while attach_mode() == "none":
                if self.daemon.poll() is not None or time.time() > deadline:
                    self.log.flush()
                    tail = Path(self.log.name).read_text(errors="replace")[-2000:]
                    raise RuntimeError(f"adg-xdp failed to attach in {mode} mode; daemon log:\n{tail}")
                time.sleep(0.2)
            time.sleep(1.0)  # let the daemon finish map pinning and its first poll cycle
        self.mode = attach_mode()
        self.offloads = rx_offloads()
        return self

    def daemon_cpu_ticks(self):
        if not self.daemon:
            return None
        try:
            pids = sh(f"pgrep -f '{ADG_BIN} --iface {IF_RX}'", check=False).stdout.split()
            total = 0
            for pid in pids:
                fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
                total += int(fields[11]) + int(fields[12])  # utime + stime
            return total
        except (OSError, IndexError, ValueError):
            return None

    def __exit__(self, *exc):
        if self.daemon and self.daemon.poll() is None:
            try:
                os.killpg(self.daemon.pid, signal.SIGINT)
                self.daemon.wait(timeout=10)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                os.killpg(self.daemon.pid, signal.SIGKILL)
        if self.log:
            self.log.close()
        nsx(NS_RX, f"ip link set dev {IF_RX} xdpgeneric off", check=False)
        nsx(NS_RX, f"ip link set dev {IF_RX} xdpdrv off", check=False)
        # Restore the veth's original GRO state (recorded after setup), not a fixed "on".
        nsx(NS_RX, f"ethtool -K {IF_RX} gro {GRO_DEFAULT['rx']}", check=False)
        if attach_mode() != "none":
            raise RuntimeError("XDP program still attached after arm teardown")


# ------------------------------------------------------------------ measurement
def proc_stat_cpu():
    f = Path("/proc/stat").read_text().splitlines()[0].split()[1:]
    user, nice, system, idle, iowait, irq, softirq = (int(x) for x in f[:7])
    return {"system": system, "softirq": softirq, "irq": irq, "total": sum(int(x) for x in f[:8])}


def rx_packets():
    return int(nsx(NS_RX, f"cat /sys/class/net/{IF_RX}/statistics/rx_packets").stdout)


def run_workload(kind, duration, arm, pin):
    taskset = f"taskset -c {pin} " if pin else ""
    if kind == "tcp1":
        cmd = f"{taskset}iperf -c {IP_RX} -p {TCP_PORT} -t {duration} -y C"
    elif kind == "tcp4":
        cmd = f"{taskset}iperf -c {IP_RX} -p {TCP_PORT} -t {duration} -P 4 -y C"
    else:
        cmd = f"{taskset}iperf -c {IP_RX} -p {UDP_PORT} -u -l 64 -b 10G -t {duration} -y C"
    c0, p0, d0 = proc_stat_cpu(), rx_packets(), arm.daemon_cpu_ticks()
    t0 = time.monotonic()
    r = nsx(NS_TX, cmd, check=False, timeout=duration + 30)
    el = time.monotonic() - t0
    c1, p1, d1 = proc_stat_cpu(), rx_packets(), arm.daemon_cpu_ticks()
    if r.returncode != 0:
        raise RuntimeError(f"iperf failed in {arm.name}/{kind}: {r.stderr.strip()}")
    rows = [l.split(",") for l in r.stdout.strip().splitlines() if l.count(",") >= 8]
    if kind == "tcp4" and len(rows) > 1:
        rows = [x for x in rows if x[5] == "-1"] or rows  # iperf2 [SUM] row has ID -1
    bps = float(rows[-1][8]) if rows else float("nan")
    hz = os.sysconf("SC_CLK_TCK")
    dt_total = max(1, c1["total"] - c0["total"])
    out = {
        "gbps": round(bps / 1e9, 4),
        "rx_pps": round((p1 - p0) / el),
        "softirq_pct": round(100 * (c1["softirq"] - c0["softirq"]) / dt_total * os.cpu_count(), 2),
        "system_pct": round(100 * (c1["system"] - c0["system"]) / dt_total * os.cpu_count(), 2),
    }
    if d0 is not None and d1 is not None:
        out["adg_daemon_cpu_pct"] = round(100 * (d1 - d0) / hz / el, 3)
    return out


def stats(vals):
    vals = [v for v in vals if v is not None and not math.isnan(v)]
    if not vals:
        return None
    n, m = len(vals), statistics.fmean(vals)
    sd = statistics.stdev(vals) if n > 1 else 0.0
    t = T95.get(n - 1, 1.96) if n > 1 else 0.0
    h = t * sd / math.sqrt(n) if n > 1 else 0.0
    return {"n": n, "mean": round(m, 4), "sd": round(sd, 4), "ci95": [round(m - h, 4), round(m + h, 4)]}


# ------------------------------------------------------------------ report
def write_report(res, out_dir):
    kinds = [("tcp1", "gbps", "TCP 1 stream [Gbps]"), ("tcp4", "gbps", "TCP 4 streams [Gbps]"),
             ("udp64", "rx_pps", "UDP 64 B [kpps rx]")]
    lines = ["# veth XDP overhead decomposition", "",
             f"{res['meta']['reps']} interleaved repetitions, {res['meta']['duration_s']} s each; "
             "mean ± 95% CI.", "",
             "| Arm | Attach | GRO (rx) | " + " | ".join(k[2] for k in kinds) + " | softirq % (TCP1) |",
             "|---|---|---|" + "---|" * (len(kinds) + 1)]
    for arm, label in ARMS.items():
        a = res["arms"][arm]
        cells = []
        for kind, metric, _ in kinds:
            s = a["summary"][kind][metric]
            scale = 1e-3 if metric == "rx_pps" else 1
            cells.append(f"{s['mean']*scale:.2f} ± {(s['ci95'][1]-s['mean'])*scale:.2f}" if s else "n/a")
        sirq = a["summary"]["tcp1"]["softirq_pct"]
        lines.append(f"| {label} | {a['attach_mode']} | {a['offloads'].get('generic-receive-offload', '?')} | "
                     + " | ".join(cells) + f" | {sirq['mean']:.1f} |")
    base = res["arms"]["A_no_xdp"]["summary"]
    lines += ["", "Relative to baseline (A):", ""]
    for arm, label in ARMS.items():
        if arm == "A_no_xdp":
            continue
        s = res["arms"][arm]["summary"]
        rel = [f"{kind} {100*(s[kind][m]['mean']/base[kind][m]['mean']-1):+.1f}%"
               for kind, m, _ in kinds if s[kind][m] and base[kind][m] and base[kind][m]['mean']]
        lines.append(f"- {label}: " + ", ".join(rel))
    (out_dir / "summary.md").write_text("\n".join(lines) + "\n")

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return
    fig, axes = plt.subplots(1, 3, figsize=(14, 3.8))
    names = list(ARMS)
    for ax, (kind, metric, title) in zip(axes, kinds):
        scale = 1e-3 if metric == "rx_pps" else 1
        ms, es = [], []
        for arm in names:
            s = res["arms"][arm]["summary"][kind][metric]
            ms.append(s["mean"] * scale if s else 0)
            es.append((s["ci95"][1] - s["mean"]) * scale if s else 0)
        ax.bar(range(len(names)), ms, yerr=es, capsize=3, color=["#4c72b0", "#8c8c8c", "#dd8452", "#c44e52", "#55a868"])
        ax.set_xticks(range(len(names)))
        ax.set_xticklabels([ARMS[a] for a in names], rotation=30, ha="right", fontsize=8)
        ax.set_title(title, fontsize=10)
        ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(out_dir / "xdp_overhead.png", dpi=200)


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--duration", type=int, default=5, help="seconds per run")
    ap.add_argument("--pin", default="", help="CPU list for the iperf client, e.g. 2 (default: unpinned)")
    ap.add_argument("--arms", default=",".join(ARMS), help="subset of arms")
    ap.add_argument("--seed", type=int, default=2026)
    args = ap.parse_args()

    if os.geteuid() != 0:
        sys.exit("run as root: sudo .venv/bin/python scripts/bench/run_xdp_overhead.py")
    for tool in ("iperf", "ethtool", "clang", "ip", "taskset"):
        if not shutil.which(tool):
            sys.exit(f"missing tool: {tool}")
    if not ADG_BIN.exists():
        sys.exit(f"missing {ADG_BIN}; build with: cd adg-xdp && cargo build --release")
    if "--xdp-mode" not in sh(f"{ADG_BIN} --help").stdout:
        sys.exit("adg-xdp binary predates --xdp-mode; rebuild with: cd adg-xdp && cargo build --release")
    if sh("pgrep -x adg-xdp", check=False).stdout.strip():
        sys.exit("an adg-xdp daemon is already running (it owns the pinned maps); stop it first")

    arms = [a for a in args.arms.split(",") if a in ARMS]
    rng = random.Random(args.seed)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="adg_xdp_bench_"))
    pass_obj = tmp / "xdp_pass.o"
    sh(f"clang -O2 -g -target bpf -c {PASS_SRC} -o {pass_obj}")

    res = {"meta": {
        "started_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "kernel": os.uname().release, "cpus": os.cpu_count(), "reps": args.reps,
        "duration_s": args.duration, "pin": args.pin or None, "seed": args.seed,
        "iperf": sh("iperf -v 2>&1", check=False).stdout.strip() or sh("iperf -v", check=False).stderr.strip(),
        "cpu_model": next((l.split(":", 1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines()
                           if l.startswith("model name")), "?"),
        "topology": f"{NS_TX}/{IF_TX} <-> {NS_RX}/{IF_RX} veth, XDP on {IF_RX} ingress",
    }, "arms": {a: {"label": ARMS[a], "runs": []} for a in arms}}

    servers = []
    try:
        setup_topology()
        record_gro_default()
        res["meta"]["rx_gro_default"] = GRO_DEFAULT["rx"]
        servers.append(subprocess.Popen(["ip", "netns", "exec", NS_RX, "iperf", "-s", "-p", str(TCP_PORT)],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        servers.append(subprocess.Popen(["ip", "netns", "exec", NS_RX, "iperf", "-s", "-u", "-p", str(UDP_PORT)],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(1.0)
        # Warm-up (discarded).
        with Arm("A_no_xdp", pass_obj, tmp) as arm:
            run_workload("tcp1", 2, arm, args.pin)

        for rep in range(args.reps):
            order = arms[:]
            rng.shuffle(order)
            for name in order:
                with Arm(name, pass_obj, tmp) as arm:
                    run = {"rep": rep, "attach_mode": arm.mode, "offloads": arm.offloads}
                    for kind in ("tcp1", "tcp4", "udp64"):
                        run[kind] = run_workload(kind, args.duration, arm, args.pin)
                    res["arms"][name]["runs"].append(run)
                    print(f"rep {rep+1}/{args.reps} {name:18} [{arm.mode:10}] "
                          f"tcp1={run['tcp1']['gbps']:.2f} Gbps  tcp4={run['tcp4']['gbps']:.2f} Gbps  "
                          f"udp64={run['udp64']['rx_pps']/1e3:.0f} kpps", flush=True)
    finally:
        for s in servers:
            s.kill()
        teardown_topology()
        shutil.rmtree(tmp, ignore_errors=True)

    for name, a in res["arms"].items():
        runs = a["runs"]
        a["attach_mode"] = runs[0]["attach_mode"] if runs else None
        a["offloads"] = runs[0]["offloads"] if runs else {}
        a["summary"] = {kind: {m: stats([r[kind].get(m) for r in runs])
                               for m in ("gbps", "rx_pps", "softirq_pct", "system_pct", "adg_daemon_cpu_pct")}
                        for kind in ("tcp1", "tcp4", "udp64")}
    (OUT_DIR / "xdp_overhead.json").write_text(json.dumps(res, indent=2))
    if set(arms) == set(ARMS):
        write_report(res, OUT_DIR)
        print((OUT_DIR / "summary.md").read_text())
    print(f"wrote {OUT_DIR}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
plot_live_figures.py -- regenerate publication figures exclusively from current results on disk.

Outputs under results/Images/:
  - adg_architecture.png             (updated ADG system architecture schematic)
  - detection_baseline_comparison.png (compiled-Rust offline replay: ADG vs baselines)
  - phase3_scaling_limits.png        (selectors tarpit, MTD rotation, ThreadingHTTPServer scaling)
  - live_frag_drop.png               (newest live restart_drop_* acceptance capture)
  - live_telemetry_hold.png          (newest live restart_drop_* + sigkill_outage_* holds)
  - dedup_cpu_comparison.png         (cpu_benchmark_raw.csv steady-state comparison)
  - live_xdp_overhead.png            (ieee_live_eval exp1_results.json XDP + OVS rule scaling)
"""

import csv
import json
import re
import statistics as st
import subprocess
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

RES = Path(__file__).resolve().parent
OUT = RES / "Images"
LIVE = RES / "live_acceptance"
H1, H2 = "10.0.0.1", "10.0.0.2"


def latest_dir(parent: Path, prefix: str):
    if not parent.exists():
        return None
    dirs = sorted(
        [d for d in parent.iterdir() if d.is_dir() and d.name.startswith(prefix) and (d / "summary.json").exists()],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return dirs[0] if dirs else None


def pcap_times(pcap: Path, bpf: str):
    out = subprocess.run(
        ["tcpdump", "-r", str(pcap), "-nn", "-tt", bpf],
        capture_output=True, text=True, check=True,
    ).stdout
    return [float(ln.split()[0]) for ln in out.splitlines() if ln[:1].isdigit()]


def read_timeline(run: Path):
    rows = []
    with open(run / "timeline.csv") as f:
        for r in csv.DictReader(f):
            rows.append(
                dict(
                    t=float(r["t"]),
                    prio200=r["prio200"] == "True",
                    prio120=r["prio120"] == "True",
                    state=r["hb_state"],
                    wall_ms=int(r["hb_wall_ms"] or 0),
                )
            )
    return rows


def ctrl_event(run: Path, pattern: str):
    with open(run / "controller_stamped.log") as f:
        for ln in f:
            if re.search(pattern, ln):
                return float(ln.split()[0])
    return None


def hist_bins(times, t0: float, t1: float, width: float):
    n = max(1, int((t1 - t0) / width) + 1)
    counts = [0] * n
    for t in times:
        if t0 <= t <= t1:
            idx = min(n - 1, max(0, int((t - t0) / width)))
            counts[idx] += 1
    return [i * width for i in range(n)], counts


def fig_architecture():
    """Schematic of the hardened ADG pipeline (current codebase)."""
    fig, ax = plt.subplots(figsize=(8.4, 4.8))
    ax.set_xlim(0, 110)
    ax.set_ylim(0, 68)
    ax.axis("off")

    def box(x, y, w, h, text, fc="white", ec="#222", fs=6.9, weight="normal", lw=1.0):
        ax.add_patch(
            FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.25,rounding_size=0.8", fc=fc, ec=ec, lw=lw)
        )
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, fontweight=weight, linespacing=1.25)

    def arrow(x1, y1, x2, y2, text="", tx=None, ty=None, dashed=False, rad=0.0, ha="center"):
        ax.annotate(
            "", xy=(x2, y2), xytext=(x1, y1),
            arrowprops=dict(
                arrowstyle="-|>", lw=1.0, color="#222", mutation_scale=9,
                linestyle=(0, (3, 2)) if dashed else "-",
                connectionstyle=f"arc3,rad={rad}",
            ),
        )
        if text:
            ax.text(
                tx if tx is not None else (x1 + x2) / 2,
                ty if ty is not None else (y1 + y2) / 2,
                text, ha=ha, va="center", fontsize=6.4, linespacing=1.2,
            )

    # Control Plane
    ax.add_patch(
        FancyBboxPatch((15.5, 39.0), 93.5, 27.5, boxstyle="round,pad=0.3,rounding_size=1", fc="#f2f2f2", ec="#222", lw=1.2)
    )
    ax.text(62.2, 64.0, "Control Plane (User-Space Daemon + Co-Located OpenFlow Controllers)", ha="center", va="center", fontsize=9.2, fontweight="bold")
    box(17.5, 41.5, 31.0, 19.0,
        "Rust / Aya Daemon (2s Cycle)\n"
        "- Sample guard (TCP>=20, Frag>=10)\n"
        "- EWMA Trust + Noisy-OR Risk\n"
        "- Evict idle trusted IPs (>=80% full)",
        fc="#fff2cc", fs=6.8)
    box(54.5, 43.0, 17.0, 16.0,
        "Pinned BPF Maps\n& Heartbeat\nHOST_TRUST\nHOST_RISK\nheartbeat.json",
        fc="#ffffff", fs=7.0)
    box(77.5, 41.5, 29.5, 19.0,
        "OS-Ken Controller (ROLE_EQUAL)\n"
        "- L3/L4 dedup + MIRROR IDS\n"
        "- 30s hold + fail-closed DROP\n"
        "- Rule/pin quotas + NAT / MTD",
        fc="#e2f0d9", fs=6.8)

    arrow(49.0, 51.0, 54.0, 51.0, "write", ty=53.4, dashed=True)
    arrow(72.0, 51.0, 77.0, 51.0, "bpf()", ty=53.4, dashed=True)

    # Data Plane
    ax.text(36, 1.8, "Data Plane (NIC XDP + Open vSwitch 1.3)", ha="center", va="center", fontsize=9.2, fontweight="bold")
    box(0.5, 20.5, 11.0, 6.2, "Benign Host", fc="#dbe9f7", fs=7.2)
    box(0.5, 6.5, 11.0, 6.2, "Scanner /\nAttacker", fc="#f6d5d5", fs=7.2)
    box(16.0, 9.5, 19.5, 14.5,
        "XDP Hook (Passive)\nSYN && !ACK + Frags\nHOST_STATS (8 fields)\nFLOW_EVENTS stream",
        fc="#fff2cc", fs=6.9)
    box(44.5, 6.5, 19.5, 21.5,
        "Open vSwitch (s1)\nEnforces OpenFlow 1.3\nper-IP & 5-tuple\npinned NAT rules",
        fc="#ffffff", fs=7.2)

    arrow(11.8, 23.5, 15.7, 19.0, rad=-0.12)
    arrow(11.8, 9.5, 15.7, 14.0, rad=0.12)
    arrow(36.0, 17.0, 44.0, 17.0, "XDP_PASS", ty=19.2)
    arrow(25.8, 24.4, 25.8, 41.0, "BPF Maps &\nPerfEvents", tx=26.9, ty=32.5, dashed=True, ha="left")
    arrow(88.0, 41.0, 55.5, 28.4, "OpenFlow 1.3 FlowMod", tx=60.5, ty=34.8, dashed=True, rad=0.05)

    # Enforcement Tiers
    ax.add_patch(FancyBboxPatch((72.0, 2.0), 37.0, 28.0, boxstyle="round,pad=0.2,rounding_size=0.8", fc="none", ec="#555", lw=0.9, ls=(0, (3, 2))))
    ax.text(90.5, 31.8, "OVS Enforcement & Deception Targets", ha="center", va="center", fontsize=7.5, style="italic")
    box(73.5, 23.2, 34.0, 5.4, "ALLOW (Prio 1 L2): T >= 70, R < 80", fc="#d9ead3", fs=6.9)
    box(73.5, 16.4, 34.0, 5.4, "MIRROR (Prio 120): sampled IDS inspect", fc="#fde9c8", fs=6.9)
    box(73.5, 9.6, 34.0, 5.4, "REDIRECT (150 / MTD 160): Tarpit / HTTP HP", fc="#fff0b3", fs=6.9)
    box(73.5, 2.8, 34.0, 5.4, "DROP (Prio 200): T < 40 or unavailable", fc="#f6d5d5", fs=6.9)

    arrow(64.4, 24.0, 73.1, 25.8)
    arrow(64.4, 19.5, 73.1, 19.1)
    arrow(64.4, 14.5, 73.1, 12.3)
    arrow(64.4, 10.0, 73.1, 5.5)

    fig.tight_layout(pad=0.2)
    fig.savefig(OUT / "adg_architecture.png", dpi=300)
    plt.close(fig)


def fig_frag_drop():
    run = latest_dir(LIVE, "restart_drop_")
    if run is None:
        print("[SKIP] live_frag_drop.png (no restart_drop_* under results/live_acceptance)")
        return
    ev = json.loads((run / "events.json").read_text())
    t0, t1 = ev["p1_start"] - 2.0, ev["daemon1_stop"] + 2.0
    pcap = run / "s1-eth1.pcap"
    frags = pcap_times(pcap, f"src {H1} and (ip[6:2] & 0x3fff != 0)")
    reqs = pcap_times(pcap, f"src {H1} and dst {H2} and icmp and icmp[0] == 8")
    reps = pcap_times(pcap, f"src {H2} and dst {H1} and icmp and icmp[0] == 0")
    w = 0.5
    x, fc = hist_bins(frags, t0, t1, w)
    _, qc = hist_bins(reqs, t0, t1, w)
    _, pc = hist_bins(reps, t0, t1, w)
    rows = [r for r in read_timeline(run) if t0 <= r["t"] <= t1]

    fig, ax = plt.subplots(figsize=(7.0, 3.6))
    for r in rows:
        if r["prio200"]:
            ax.axvspan(r["t"] - t0 - 0.125, r["t"] - t0 + 0.125, color="#d62728", alpha=0.15, lw=0)
    ax.step(x, fc, where="post", color="#7f7f7f", label="IPv4 fragments (h1)")
    ax.step(x, qc, where="post", color="#1f77b4", label="ICMP echo requests (h1->h2)")
    ax.step(x, pc, where="post", color="#2ca02c", lw=2, label="ICMP echo replies (h2->h1)")
    ymax = max(max(fc + qc + pc, default=1) * 1.05, 5)
    for key, lab in (("p1_start", "attack start"), ("drop_installed", "DROP rule observed"), ("daemon1_stop", "daemon #1 stopped")):
        ax.axvline(ev[key] - t0, color="k", ls="--", lw=0.8)
        ax.text(ev[key] - t0 + 0.1, ymax * 0.92, lab, fontsize=7, rotation=90, va="top")
    ax.set_xlabel("Time [s] (0.5 s bins)")
    ax.set_ylabel("Packets per bin on s1-eth1")
    ax.set_title("Fragmented ICMP flood triggers priority-200 DROP (shaded: OVS DROP active)", fontsize=8.5)
    ax.legend(fontsize=7, loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=3)
    fig.tight_layout()
    fig.savefig(OUT / "live_frag_drop.png", dpi=200)
    plt.close(fig)


def fig_telemetry_hold():
    restart_run = latest_dir(LIVE, "restart_drop_")
    sigkill_run = latest_dir(LIVE, "sigkill_outage_")
    if restart_run is None or sigkill_run is None:
        print("[SKIP] live_telemetry_hold.png (missing live_acceptance runs)")
        return
    runs = (
        (restart_run, "daemon1_stop", "daemon #1 stopped (SIGINT)",
         "Graceful daemon restart: fresh heartbeat, host hold via missing map entry"),
        (sigkill_run, "daemon1_sigkill_time", "daemon #1 SIGKILL",
         "Abrupt daemon kill: heartbeat goes stale before restart"),
    )
    events = (
        (r"trust HELD", "trust HELD (15)", "#ff7f0e", "-."),
        (r"Host=10\.0\.0\.1 trust unavailable", "hold expired -> degraded DROP", "#d62728", "-"),
        (r"trust recovered", "fresh score -> ALLOW", "#2ca02c", "-"),
    )
    fig, axes = plt.subplots(2, 1, figsize=(7.0, 5.4))
    for ax, (run, stop_key, stop_label, title) in zip(axes, runs):
        ev = json.loads((run / "events.json").read_text())
        tref = ev[stop_key]
        rows = [r for r in read_timeline(run) if r["t"] >= ev["drop_installed"] - 3]
        xs = [r["t"] - tref for r in rows]
        age = [(r["t"] - r["wall_ms"] / 1000.0) if r["wall_ms"] else float("nan") for r in rows]
        for r, xv in zip(rows, xs):
            if r["prio200"]:
                ax.axvspan(xv - 0.125, xv + 0.125, color="#d62728", alpha=0.12, lw=0)
        ax.plot(xs, age, color="#1f77b4", lw=1.2, label="heartbeat age [s]")
        ax.axhline(5, color="#1f77b4", ls=":", lw=0.8, label="5 s freshness limit")
        ax.axvline(0, color="k", ls="--", lw=0.8, label=stop_label)
        ax.axvline(ev["daemon2_ready"] - tref, color="#9467bd", ls="--", lw=0.8, label="daemon #2 ready")
        ax.axvline(ev["p3_start"] - tref, color="#8c564b", ls=":", lw=1.0, label="benign traffic resumed")
        for pat, lab, col, ls in events:
            t = ctrl_event(run, pat)
            if t:
                ax.axvline(t - tref, color=col, ls=ls, lw=1.1, label="ctrl: " + lab)
        valid_age = [a for a in age if a == a]
        ax.set_ylim(0, max(6.0, max(valid_age, default=6.0) * 1.1))
        ax.set_title(title, fontsize=8.0)
        ax.set_ylabel("Heartbeat age [s]", fontsize=8)
        ax.set_xlabel("Time relative to daemon #1 stop [s]", fontsize=8)
        ax.tick_params(labelsize=7)
        ax.legend(fontsize=6.0, loc="upper right", ncol=2)
    fig.tight_layout()
    fig.savefig(OUT / "live_telemetry_hold.png", dpi=200)
    plt.close(fig)


def fig_dedup_cpu():
    csv_path = RES / "cpu_benchmark_raw.csv"
    if not csv_path.exists():
        print("[SKIP] dedup_cpu_comparison.png (no results/cpu_benchmark_raw.csv)")
        return
    rows = [r for r in csv.DictReader(open(csv_path)) if r["trial"] != "0"]
    if not rows:
        print("[SKIP] dedup_cpu_comparison.png (no non-zero trials)")
        return
    stats = {}
    for cfg in ("DEDUP_DISABLED", "DEDUP_ENABLED"):
        rs = [r for r in rows if r["config"] == cfg]
        cpu = [float(r["per_ctl_mean_cpu"]) for r in rs]
        rate = [float(r["rate_pkt_s"]) for r in rs]
        stats[cfg] = (st.mean(cpu), st.stdev(cpu) if len(cpu) > 1 else 0.0,
                      st.mean(rate), st.stdev(rate) if len(rate) > 1 else 0.0, len(rs))
    labels = ["Dedup disabled", "Dedup enabled (1.0 s)"]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.0, 3.0))
    for ax, idx, ylab in ((a1, 0, "Mean CPU per controller [%]"), (a2, 2, "Logged PacketIn rate [pkt/s]")):
        vals = [stats[c][idx] for c in stats]
        errs = [stats[c][idx + 1] for c in stats]
        bars = ax.bar(labels, vals, yerr=errs, capsize=4, color=["#d62728", "#2ca02c"])
        for b, v, e in zip(bars, vals, errs):
            ax.text(b.get_x() + b.get_width() / 2, v + e, f"{v:.2f}" if idx == 0 else f"{v:.0f}",
                    ha="center", va="bottom", fontsize=7.5)
        ax.set_ylabel(ylab, fontsize=8)
        ax.tick_params(labelsize=7.5)
    a1.set_ylim(0, 115)
    a2.set_ylim(0, max(stats[c][2] + stats[c][3] for c in stats) * 1.15)
    n = stats["DEDUP_DISABLED"][4]
    fig.suptitle(f"3 EQUAL controllers, 8 OVS switches, 1,000 pkt/s unknown-MAC UDP (30 s, n={n}/arm)", fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "dedup_cpu_comparison.png", dpi=200)
    plt.close(fig)


def fig_detection_baseline_comparison():
    cal_path = RES / "offline_calibration_results.json"
    if not cal_path.exists():
        print("[SKIP] detection_baseline_comparison.png (no offline_calibration_results.json)")
        return
    data = json.loads(cal_path.read_text())
    dets = data["detectors"]
    names = ["ADG\n(Updated)", "Stateless\nRaw-Ratio", "Packet-Rate\nThreshold"]
    keys = ["adg", "stateless_raw", "rate_limiter"]
    tpr = [dets[k]["tpr_pct"] for k in keys]
    fpr = [dets[k]["fpr_pct"] for k in keys]
    f1 = [dets[k]["f1"] * 100.0 for k in keys]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.4, 3.1))
    x = list(range(len(names)))
    w = 0.25
    b1 = ax1.bar([i - w for i in x], tpr, width=w, color="#2ca02c", label="TPR (%)")
    b2 = ax1.bar(x, fpr, width=w, color="#d62728", label="FPR (%)")
    b3 = ax1.bar([i + w for i in x], f1, width=w, color="#1f77b4", label="F1 x 100")
    for bars in (b1, b2, b3):
        for b in bars:
            h = b.get_height()
            ax1.text(b.get_x() + b.get_width() / 2, h + 1.5, f"{h:.0f}", ha="center", va="bottom", fontsize=6.5)
    ax1.set_xticks(x)
    ax1.set_xticklabels(names, fontsize=7.5)
    ax1.set_ylim(0, 118)
    ax1.set_ylabel("Percentage / Score [%]", fontsize=8)
    ax1.set_title(f"Aggregate Classification (n={data['total_trials']} traces)", fontsize=8.2)
    ax1.legend(fontsize=6.8, loc="upper right")

    pc = data["per_class"]
    edge_cls = [
        ("B_benign_bulk_F", "Bulk F\n(FP test)"),
        ("C_benign_healthcheck", "Healthchk\n(FP test)"),
        ("E_benign_server_synack", "SYN-ACK\n(FP test)"),
        ("D_benign_udp_quic", "UDP/QUIC\n(FP test)"),
        ("H_attack_pulsing_scan", "Pulsing\n(FN test)"),
        ("F_attack_syn_scan", "100-Port\nScan"),
    ]
    ex = list(range(len(edge_cls)))
    ew = 0.25
    adg_r = [pc[c[0]]["flag_rate_pct"]["adg"] for c in edge_cls]
    raw_r = [pc[c[0]]["flag_rate_pct"]["stateless_raw"] for c in edge_cls]
    rat_r = [pc[c[0]]["flag_rate_pct"]["rate_limiter"] for c in edge_cls]
    ax2.bar([i - ew for i in ex], adg_r, width=ew, color="#2ca02c", label="ADG")
    ax2.bar(ex, raw_r, width=ew, color="#ff7f0e", label="Raw-Ratio")
    ax2.bar([i + ew for i in ex], rat_r, width=ew, color="#7f7f7f", label="Rate-Limit")
    ax2.set_xticks(ex)
    ax2.set_xticklabels([c[1] for c in edge_cls], fontsize=6.5)
    ax2.set_ylim(0, 122)
    ax2.set_ylabel("Flag Rate [%]", fontsize=8)
    ax2.set_title("False-Positive (cols 1-4) & Evasion (cols 5-6) Ablation", fontsize=8.2)
    ax2.legend(fontsize=6.5, loc="upper left", ncol=3)

    fig.tight_layout()
    fig.savefig(OUT / "detection_baseline_comparison.png", dpi=240)
    plt.close(fig)


def fig_phase3_scaling():
    sc_path = RES / "phase3_evaluation" / "phase3_scale_benchmark_results.json"
    if not sc_path.exists():
        print("[SKIP] phase3_scaling_limits.png (no phase3_scale_benchmark_results.json)")
        return
    arr = json.loads(sc_path.read_text())
    tp = arr[0]["tiers"]
    mtd = arr[1]["tiers"]
    hp = arr[3]["tiers"]

    fig, (a1, a2, a3) = plt.subplots(1, 3, figsize=(7.6, 2.7))

    caps = [r["max_connections_limit"] for r in tp]
    acc = [r["connections_accepted"] for r in tp]
    peak = [r["connections_peak_active"] for r in tp]
    a1.plot(caps, caps, "k--", lw=0.9, label="C_max bound")
    a1.plot(caps, peak, "o-", color="#2ca02c", lw=1.5, markersize=3.5, label="Peak active")
    a1.plot(caps, acc, "s:", color="#1f77b4", lw=1.2, markersize=3, label="Accepted")
    a1.set_xlabel("Configured C_max [conns]", fontsize=7)
    a1.set_ylabel("Connections", fontsize=7)
    a1.set_title("Event-Loop Tarpit Cap", fontsize=7.8)
    a1.tick_params(labelsize=6.5)
    a1.legend(fontsize=6)

    sess = [r["active_sessions"] for r in mtd]
    rot = [r["rotation_latency_ms"] for r in mtd]
    rb = [r["rollback_latency_ms"] for r in mtd]
    a2.plot(sess, rot, "o-", color="#1f77b4", lw=1.5, markersize=3.5, label="Rotate")
    a2.plot(sess, rb, "x--", color="#d62728", lw=1.2, markersize=3.5, label="Rollback")
    a2.set_xscale("log")
    a2.set_yscale("log")
    a2.set_xlabel("Active MTD sessions", fontsize=7)
    a2.set_ylabel("Latency [ms]", fontsize=7)
    a2.set_title("MTD Rotation (MockSwitch)", fontsize=7.8)
    a2.tick_params(labelsize=6.5)
    a2.legend(fontsize=6)

    wk = [r["concurrency_level"] for r in hp]
    rps = [r["throughput_req_per_sec"] for r in hp]
    a3.plot(wk, rps, "o-", color="#9467bd", lw=1.5, markersize=3.5)
    a3.set_xlabel("Concurrent workers", fontsize=7)
    a3.set_ylabel("Throughput [req/s]", fontsize=7)
    a3.set_title("Honeypot HTTP (Loopback)", fontsize=7.8)
    a3.tick_params(labelsize=6.5)

    fig.tight_layout()
    fig.savefig(OUT / "phase3_scaling_limits.png", dpi=240)
    plt.close(fig)


def fig_live_xdp_overhead():
    exp1_path = RES / "ieee_live_eval" / "exp1_overhead" / "exp1_results.json"
    if not exp1_path.exists():
        print("[SKIP] live_xdp_overhead.png (no results/ieee_live_eval/exp1_overhead/exp1_results.json)")
        return
    d = json.loads(exp1_path.read_text())
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.0, 2.9))

    labels = ["No XDP\n(OVS only)", f"With ADG\n({d['xdp_attach_mode']})"]
    mbps = [d["baseline_no_xdp"]["tcp_mbps"]["mean"], d["with_adg_xdp"]["tcp_mbps"]["mean"]]
    sd = [d["baseline_no_xdp"]["tcp_mbps"]["sd"] or 0.0, d["with_adg_xdp"]["tcp_mbps"]["sd"] or 0.0]
    bars = a1.bar(labels, mbps, yerr=sd, capsize=4, color=["#1f77b4", "#ff7f0e"])
    for b, v, s in zip(bars, mbps, sd):
        a1.text(b.get_x() + b.get_width() / 2, v + s, f"{v:.1f}", ha="center", va="bottom", fontsize=7)
    a1.set_ylabel("TCP Throughput [Mbps]", fontsize=8)
    a1.set_title("XDP Datapath Throughput Overhead", fontsize=8.2)
    a1.tick_params(labelsize=7)

    ovs = d["ovs_rule_depth"]
    depths = [r["rules_added"] for r in ovs]
    om = [r["tcp_mbps"] for r in ovs]
    a2.plot(depths, om, "o-", color="#2ca02c", lw=1.6, markersize=4)
    a2.set_xscale("log")
    a2.set_xlabel("Installed OpenFlow Rules (N)", fontsize=8)
    a2.set_ylabel("OVS TCP Throughput [Mbps]", fontsize=8)
    a2.set_title("OVS Throughput vs. Rule Depth", fontsize=8.2)
    a2.tick_params(labelsize=7)

    fig.tight_layout()
    fig.savefig(OUT / "live_xdp_overhead.png", dpi=240)
    plt.close(fig)


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    fig_architecture()
    fig_detection_baseline_comparison()
    fig_phase3_scaling()
    fig_frag_drop()
    fig_telemetry_hold()
    fig_dedup_cpu()
    fig_live_xdp_overhead()
    print("generated:", sorted(p.name for p in OUT.glob("*.png")))

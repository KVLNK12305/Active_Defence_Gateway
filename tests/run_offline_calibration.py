#!/usr/bin/env python3
"""
run_offline_calibration.py

Evaluation harness for ADG behavioral scoring and baselines using the compiled Rust
`adg-replay` binary (`HostProfiler` + `TrustTracker` + `FlowTable` + `SecurityGraph` +
`NetworkRiskEngine`).

Key rigor guarantees:
  1. Disjoint dev/test seeds: threshold-swept baselines select best-F1 operating points
     on a dev split (seed=1001) and report held-out metrics on an independent test split
     (seed=20261129).
  2. Non-strawman baselines:
       - Stateful EWMA (Raw SYN|SYNACK): asymmetric EWMA on unguarded raw ratios
       - OVS Flow-Counter Heuristic: OpenFlow-visible flow/packet counts (no L4 flags/frags)
       - Tuned Packet-Rate Threshold: best-F1 volumetric cutoff from dev sweep
  3. Action-separated FPR (FPR_DROP, FPR_REDIRECT, FPR_MIRROR), compiled Rust
     component ablation (--ablation), pulsing quiet-gap decay sweep (+2..+60 s), and
     ROC/PR threshold sweeps.
  4. Real Ethernet .pcap ingestion via --pcap.

NOTE: Synthetic traces generated here test pre-aggregated per-window stats + control
events through `adg-replay`. Raw packet parsing in `adg-xdp-ebpf` is separately
verified via PCAP/veth / BPF_PROG_TEST_RUN tests.
"""

import argparse
import json
import math
import os
import random
import socket
import struct
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
REPLAY_BIN = ROOT_DIR / "adg-xdp" / "target" / "release" / "adg-replay"
OUT_JSON = ROOT_DIR / "results" / "offline_calibration_results.json"
OUT_CSV_360 = ROOT_DIR / "results" / "offline_heldout_360_scores.csv"
OUT_ROC_AUDIT_JSON = ROOT_DIR / "results" / "offline_roc_pr_verification.json"


def wilson_ci95(successes: int, total: int):
    if total == 0:
        return (0.0, 0.0)
    z = 1.96
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2 * total)) / denom
    half = (z * math.sqrt((p * (1 - p) + (z * z) / (4 * total)) / total)) / denom
    return (round(max(0.0, center - half) * 100.0, 2), round(min(1.0, center + half) * 100.0, 2))


def metrics_from_cm(tp, fp, tn, fn, action_fp=None):
    total = tp + fp + tn + fn
    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * prec * tpr / (prec + tpr)) if (prec + tpr) else 0.0
    acc = (tp + tn) / total if total else 0.0
    out = {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "tpr_pct": round(tpr * 100.0, 2),
        "tpr_ci95": wilson_ci95(tp, tp + fn),
        "fpr_pct": round(fpr * 100.0, 2),
        "fpr_ci95": wilson_ci95(fp, fp + tn),
        "precision_pct": round(prec * 100.0, 2),
        "f1": round(f1, 4),
        "accuracy_pct": round(acc * 100.0, 2),
    }
    if action_fp is not None:
        n_neg = fp + tn
        out["fpr_by_action_pct"] = {
            act: round((cnt / n_neg) * 100.0, 2) if n_neg else 0.0
            for act, cnt in action_fp.items()
        }
    return out


def compute_auc(points_xy):
    """Trapezoidal AUC over sorted (x, y) pairs in [0, 1]x[0, 1]."""
    pts = sorted(points_xy, key=lambda p: (p[0], p[1]))
    area = 0.0
    for i in range(1, len(pts)):
        x0, y0 = pts[i - 1]
        x1, y1 = pts[i]
        area += (x1 - x0) * (y0 + y1) / 2.0
    return round(area, 4)


def raw_unguarded_window_score(w):
    """Pre-guard memoryless raw-ratio score in [0, 1] (SYN|SYNACK, >5% frag cliff)."""
    tcp_pkts = w["tcp"]
    syn_all = w["syn"] + w.get("synack", 0)
    pkts = w["packets"]
    r_syn = (syn_all / tcp_pkts) if tcp_pkts > 0 else 0.0
    r_frag = (w["frag"] / pkts) if pkts > 0 else 0.0
    if r_frag > 0.05:
        return 1.0
    return min(1.0, r_syn)


def stateful_ewma_raw_score(windows, eval_idx, alpha_up=0.20):
    """Stateful competitor baseline: asymmetric EWMA over unguarded SYN|SYNACK ratios."""
    trust_ewma = 100.0
    target = eval_idx if eval_idx >= 0 else len(windows) - 1
    out = []
    for w in windows:
        r_syn = ((w["syn"] + w.get("synack", 0)) / w["tcp"]) if w["tcp"] > 0 else 0.0
        r_frag = (w["frag"] / w["packets"]) if w["packets"] > 0 else 0.0
        inst = 100.0
        if r_frag > 0.05:
            inst = 15.0
        elif r_syn >= 0.20:
            inst = 50.0
        elif r_syn >= 0.05:
            inst = 80.0
        if inst > trust_ewma:
            trust_ewma = (1.0 - alpha_up) * trust_ewma + alpha_up * inst
        else:
            trust_ewma = inst
        out.append(trust_ewma)
    # Anomaly score in [0, 1] = (100 - trust_ewma)/100
    return (100.0 - out[target]) / 100.0


def ovs_flow_heuristic_score(w):
    """OpenFlow-only baseline using flow counts and packet rate without L4 flags/frags."""
    n_flows = len(w["events"])
    pkts = w["packets"]
    return min(1.0, max(n_flows / 25.0, pkts / 800.0))


def generate_trace(cls_name: str, rng: random.Random):
    """Generates multi-window traces for a given traffic class."""
    ip = "10.0.0.1"
    windows = []

    if cls_name == "A_benign_web":
        for _ in range(3):
            conns = rng.randint(2, 4)
            data_pkts = rng.randint(45, 140)
            windows.append({
                "ip": ip, "packets": data_pkts + conns, "bytes": data_pkts * 650,
                "tcp": data_pkts + conns, "udp": rng.randint(0, 6), "icmp": 0,
                "syn": conns, "synack": 0, "frag": 0,
                "events": [("10.0.0.2", 80 if i % 2 == 0 else 443, 1, 0, 0, 60) for i in range(conns)],
            })
        return False, -1, windows

    if cls_name == "B_benign_bulk_F":
        acks_w0 = rng.randint(3, 14)
        windows.append({
            "ip": ip, "packets": 1 + acks_w0, "bytes": (1 + acks_w0) * 60,
            "tcp": 1 + acks_w0, "udp": 0, "icmp": 0,
            "syn": 1, "synack": 0, "frag": 0,
            "events": [("10.0.0.2", 8080, 1, 0, 0, 64)],
        })
        acks_w1 = rng.randint(300, 800)
        windows.append({
            "ip": ip, "packets": acks_w1, "bytes": acks_w1 * 64,
            "tcp": acks_w1, "udp": 0, "icmp": 0,
            "syn": 0, "synack": 0, "frag": 0,
            "events": [("10.0.0.2", 8080, 0, 0, 1, 54)],
        })
        return False, 0, windows

    if cls_name == "C_benign_healthcheck":
        pkts = rng.randint(3, 8)
        windows.append({
            "ip": ip, "packets": pkts, "bytes": pkts * 72,
            "tcp": pkts, "udp": 0, "icmp": 0,
            "syn": 1, "synack": 0, "frag": 0,
            "events": [("10.0.0.2", 8080, 1, 0, 1, 64)],
        })
        return False, 0, windows

    if cls_name == "D_benign_udp_quic":
        udp_pkts = rng.randint(450, 1200)
        tcp_pkts = rng.randint(25, 40)
        windows.append({
            "ip": ip, "packets": udp_pkts + tcp_pkts, "bytes": udp_pkts * 1100 + tcp_pkts * 120,
            "tcp": tcp_pkts, "udp": udp_pkts, "icmp": 0,
            "syn": 1, "synack": 0, "frag": 0,
            "events": [("10.0.0.2", 443, 1, 0, 0, 64)],
        })
        return False, 0, windows

    if cls_name == "E_benign_server_synack":
        conns = rng.randint(20, 40)
        data = rng.randint(60, 150)
        windows.append({
            "ip": ip, "packets": conns + data, "bytes": (conns + data) * 400,
            "tcp": conns + data, "udp": 0, "icmp": 0,
            "syn": 0, "synack": conns, "frag": 0,
            "events": [],
        })
        return False, 0, windows

    if cls_name == "K_benign_mtu_frag":
        # Non-allowlisted host crossing constrained path MTU (6-18% fragmentation):
        # Graduated response ladder inspects without instant DROP blackhole!
        udp_pkts = rng.randint(70, 120)
        tcp_pkts = rng.randint(10, 20)
        total = udp_pkts + tcp_pkts
        frag_rate = rng.uniform(0.06, 0.18)
        frags = max(5, int(round(total * frag_rate)))
        windows.append({
            "ip": ip, "packets": total, "bytes": total * 1380,
            "tcp": tcp_pkts, "udp": udp_pkts, "icmp": 0,
            "syn": 1, "synack": 0, "frag": frags,
            "events": [("10.0.0.2", 443, 1, 0, 0, 120)],
        })
        return False, 0, windows

    if cls_name == "K2_benign_allowlist_vpn":
        # Known VPN/GRE tunnel gateway in ADG_FRAG_ALLOWLIST (10.0.50.0/24)
        vpn_ip = "10.0.50.10"
        udp_pkts = rng.randint(80, 150)
        frags = int(round(udp_pkts * rng.uniform(0.10, 0.25)))
        windows.append({
            "ip": vpn_ip, "packets": udp_pkts, "bytes": udp_pkts * 1400,
            "tcp": 0, "udp": udp_pkts, "icmp": 0,
            "syn": 0, "synack": 0, "frag": frags,
            "events": [],
        })
        return False, 0, windows

    if cls_name == "L_benign_discovery_burst":
        # Legitimate connection-pool burst: 12-26 SYNs + 40-120 ACKs across 2-4 ports
        syns = rng.randint(12, 26)
        acks = rng.randint(40, 120)
        n_ports = rng.randint(2, 4)
        ev = [("10.0.0.2", 8000 + (i % n_ports), 1, 0, 0, 64) for i in range(syns)]
        windows.append({
            "ip": ip, "packets": syns + acks, "bytes": (syns + acks) * 96,
            "tcp": syns + acks, "udp": 0, "icmp": 0,
            "syn": syns, "synack": 0, "frag": 0,
            "events": ev,
        })
        return False, 0, windows

    if cls_name == "F_attack_syn_scan":
        n_ports = rng.randint(60, 120)
        windows.append({
            "ip": ip, "packets": n_ports, "bytes": n_ports * 60,
            "tcp": n_ports, "udp": 0, "icmp": 0,
            "syn": n_ports, "synack": 0, "frag": 0,
            "events": [("10.0.0.2", p, 1, 0, 0, 60) for p in range(1, n_ports + 1)],
        })
        return True, 0, windows

    if cls_name == "G_attack_syn_flood":
        syns = rng.randint(200, 600)
        acks = rng.randint(0, 20)
        windows.append({
            "ip": ip, "packets": syns + acks, "bytes": (syns + acks) * 60,
            "tcp": syns + acks, "udp": 0, "icmp": 0,
            "syn": syns, "synack": 0, "frag": 0,
            "events": [("10.0.0.2", 80, 1, 0, 0, 60) for _ in range(40)],
        })
        return True, 0, windows

    if cls_name == "H_attack_pulsing_scan":
        # Quiet gap tested across +2 s window here; longer gaps (+10..+60 s) swept separately!
        syns = rng.randint(40, 80)
        windows.append({
            "ip": ip, "packets": syns, "bytes": syns * 60,
            "tcp": syns, "udp": 0, "icmp": 0,
            "syn": syns, "synack": 0, "frag": 0,
            "events": [("10.0.0.2", p, 1, 0, 0, 60) for p in range(1, syns + 1)],
        })
        windows.append({
            "ip": ip, "packets": 0, "bytes": 0,
            "tcp": 0, "udp": 0, "icmp": 0,
            "syn": 0, "synack": 0, "frag": 0,
            "events": [],
        })
        return True, 1, windows

    if cls_name == "I_attack_frag_flood":
        frags = rng.randint(15, 60)
        normal = rng.randint(10, 30)
        windows.append({
            "ip": ip, "packets": frags + normal, "bytes": (frags + normal) * 1400,
            "tcp": 0, "udp": 0, "icmp": frags + normal,
            "syn": 0, "synack": 0, "frag": frags,
            "events": [],
        })
        return True, 0, windows

    if cls_name == "J_attack_stealth_sweep":
        n_dst = rng.randint(12, 20)
        ev = [(f"10.0.0.{2 + (idx % 20)}", 22 + idx, 1, 1, 0, 60) for idx in range(n_dst)]
        windows.append({
            "ip": ip, "packets": n_dst * 2, "bytes": n_dst * 120,
            "tcp": n_dst * 2, "udp": 0, "icmp": 0,
            "syn": n_dst, "synack": 0, "frag": 0,
            "events": ev,
        })
        return True, 0, windows

    if cls_name == "M_attack_ack_padded_syn":
        syns = rng.randint(15, 35)
        acks = rng.randint(450, 900)
        windows.append({
            "ip": ip, "packets": syns + acks, "bytes": (syns + acks) * 60,
            "tcp": syns + acks, "udp": 0, "icmp": 0,
            "syn": syns, "synack": 0, "frag": 0,
            "events": [("10.0.0.2", 80, 1, 0, 0, 60) for _ in range(min(syns, 20))],
        })
        return True, 0, windows

    if cls_name == "N_attack_l7_slow_drip":
        data_pkts = rng.randint(80, 160)
        syns = rng.randint(1, 3)
        frags = 3
        windows.append({
            "ip": ip, "packets": syns + data_pkts + frags, "bytes": (syns + data_pkts + frags) * 280,
            "tcp": syns + data_pkts, "udp": 0, "icmp": frags,
            "syn": syns, "synack": 0, "frag": frags,
            "events": [("10.0.0.2", 80, 1, 0, 0, 256)],
        })
        return True, 0, windows

    if cls_name == "O_attack_low_slow_scan":
        # Strictly below MIN_TCP_SAMPLES=20 (< 3 ports): true single-window evasion boundary
        syns = rng.randint(6, 12)
        acks = rng.randint(4, 7)
        ev = [("10.0.0.2", 1000 + (i % 3), 1, 0, 0, 60) for i in range(syns)]
        windows.append({
            "ip": ip, "packets": syns + acks, "bytes": (syns + acks) * 60,
            "tcp": syns + acks, "udp": 0, "icmp": 0,
            "syn": syns, "synack": 0, "frag": 0,
            "events": ev,
        })
        return True, 0, windows

    if cls_name == "A2_benign_cdn_multi":
        # Benign browser/client contacting 2 CDN IPs on ports 80/443 (within risk fanout guard n_ip<=2)
        conns = rng.randint(4, 8)
        acks = rng.randint(140, 260)
        ev = [(f"10.0.0.{2 + (i % 2)}", 80 if i % 2 == 0 else 443, 1, 0, 0, 64) for i in range(conns)]
        windows.append({
            "ip": ip, "packets": conns + acks, "bytes": (conns + acks) * 512,
            "tcp": conns + acks, "udp": 0, "icmp": 0,
            "syn": conns, "synack": 0, "frag": 0,
            "events": ev,
        })
        return False, 0, windows

    if cls_name == "Q_attack_padded_horiz_sweep":
        # Adversarial ratio-evading sweep: 14-22 distinct destination IPs/ports mixed with
        # 400-600 benign ACKs so rho_SYN < 0.05 (Trust stays 100); only Noisy-OR Risk catches it!
        n_dst = rng.randint(14, 22)
        acks = rng.randint(420, 600)
        ev = [(f"10.0.0.{2 + (idx % 20)}", 22 + idx, 1, 1, 0, 60) for idx in range(n_dst)]
        windows.append({
            "ip": ip, "packets": n_dst + acks, "bytes": (n_dst + acks) * 96,
            "tcp": n_dst + acks, "udp": 0, "icmp": 0,
            "syn": n_dst, "synack": 0, "frag": 0,
            "events": ev,
        })
        return True, 0, windows

    if cls_name == "P_attack_random_ports_lowrate":
        # Below MIN_PORT_SCAN_PORTS=5 per window while keeping moderate/low SYN rate
        ports = rng.sample(range(1024, 65000), 4)
        acks = rng.randint(35, 65)
        ev = [("10.0.0.2", p, 1, 0, 0, 60) for p in ports]
        windows.append({
            "ip": ip, "packets": 4 + acks, "bytes": (4 + acks) * 80,
            "tcp": 4 + acks, "udp": 0, "icmp": 0,
            "syn": 4, "synack": 0, "frag": 0,
            "events": ev,
        })
        return True, 0, windows

    raise ValueError(cls_name)


def run_adg_replay(lines_input: str, ablation: str = "full"):
    env = dict(os.environ)
    env["ADG_FRAG_ALLOWLIST"] = "10.0.50.0/24"
    proc = subprocess.run(
        [str(REPLAY_BIN), "--ablation", ablation],
        input=lines_input,
        text=True,
        capture_output=True,
        check=True,
        env=env,
    )
    results = []
    for line in proc.stdout.splitlines():
        if line.startswith("RESULT "):
            _, ts, ip, trust, risk, action = line.split()
            results.append((int(ts), ip, int(trust), int(risk), action))
    return results


def serialize_windows(windows):
    lines = ["RESET"]
    base_ns = 1_000_000_000_000
    for idx, w in enumerate(windows):
        ts = base_ns + (idx + 1) * 2_000_000_000
        for j, (dst, dport, syn, rst, fin, sz) in enumerate(w["events"]):
            lines.append(f"EVENT {w['ip']} {dst} {30000 + j} {dport} {syn} {rst} {fin} {sz} {ts - 1000}")
        lines.append(
            f"STATS {w['ip']} {w['packets']} {w['bytes']} {w['tcp']} {w['udp']} {w['icmp']} {w['syn']} {w['frag']} {ts}"
        )
        lines.append(f"TICK {ts}")
    return "\n".join(lines) + "\n"


def evaluate_split(seed: int, trials: int, classes, rate_thresh_override=None, ovs_thresh_override=None, ewma_thresh_override=None):
    rng = random.Random(seed)
    records = []
    for cls_name in classes:
        for _ in range(trials):
            is_attack, eval_idx, windows = generate_trace(cls_name, rng)
            inp = serialize_windows(windows)
            res_full = run_adg_replay(inp, "full")
            res_no_ewma = run_adg_replay(inp, "no_ewma")
            res_no_risk = run_adg_replay(inp, "no_risk")
            t_idx = eval_idx if eval_idx >= 0 else len(res_full) - 1
            _, _, t_full, r_full, a_full = res_full[t_idx]
            _, _, t_ne, r_ne, a_ne = res_no_ewma[t_idx]
            _, _, t_nr, r_nr, a_nr = res_no_risk[t_idx]
            target_w = windows[t_idx]
            records.append({
                "cls": cls_name,
                "malicious": is_attack,
                "window": target_w,
                "adg_trust": t_full,
                "adg_risk": r_full,
                "adg_action": a_full,
                "no_ewma_trust": t_ne,
                "no_ewma_risk": r_ne,
                "no_ewma_action": a_ne,
                "no_risk_trust": t_nr,
                "no_risk_action": a_nr,
                "adg_score": max((100.0 - t_full) / 100.0, r_full / 100.0),
                "raw_score": raw_unguarded_window_score(target_w),
                "ewma_raw_score": stateful_ewma_raw_score(windows, eval_idx),
                "ovs_flow_score": ovs_flow_heuristic_score(target_w),
                "pkt_rate": float(target_w["packets"]),
            })

    # Tune thresholds on dev split if overrides not supplied
    if rate_thresh_override is None:
        best_r, best_f1 = 400, -1.0
        for th in [50, 80, 120, 150, 200, 300, 400, 600, 800]:
            m = score_threshold(records, "pkt_rate", th)
            if m["f1"] > best_f1:
                best_f1, best_r = m["f1"], th
        rate_thresh = best_r
    else:
        rate_thresh = rate_thresh_override

    if ovs_thresh_override is None:
        best_o, best_f1 = 0.5, -1.0
        for th in [0.15, 0.25, 0.35, 0.5, 0.65, 0.8]:
            m = score_threshold(records, "ovs_flow_score", th)
            if m["f1"] > best_f1:
                best_f1, best_o = m["f1"], th
        ovs_thresh = best_o
    else:
        ovs_thresh = ovs_thresh_override

    if ewma_thresh_override is None:
        best_e, best_f1 = 0.30, -1.0
        for th in [0.15, 0.20, 0.30, 0.40, 0.50]:
            m = score_threshold(records, "ewma_raw_score", th)
            if m["f1"] > best_f1:
                best_f1, best_e = m["f1"], th
        ewma_thresh = best_e
    else:
        ewma_thresh = ewma_thresh_override

    return records, rate_thresh, ovs_thresh, ewma_thresh


def score_threshold(records, key, thresh):
    cm = [0, 0, 0, 0]
    for r in records:
        flagged = r[key] >= thresh
        idx = 0 if (r["malicious"] and flagged) else 1 if (not r["malicious"] and flagged) else 2 if (not r["malicious"] and not flagged) else 3
        cm[idx] += 1
    return metrics_from_cm(*cm)


def roc_pr_sweep(records, key, thresholds=None):
    """Computes threshold-swept ROC-AUC, chronological trapezoidal PR-AUC (anchored at (0,1)),
    and stepwise Average Precision (AP) over all unique score thresholds by default."""
    if thresholds is None:
        thresh_list = sorted({float(r[key]) for r in records}, reverse=True)
    else:
        thresh_list = sorted({float(t) for t in thresholds}, reverse=True)

    roc_pts = [(0.0, 0.0)]
    pr_pts = [(0.0, 1.0)]
    curve = []
    ap = 0.0
    prev_recall = 0.0
    for th in thresh_list:
        m = score_threshold(records, key, th)
        tpr = m["tpr_pct"] / 100.0
        fpr = m["fpr_pct"] / 100.0
        prec = m["precision_pct"] / 100.0 if (m["tp"] + m["fp"]) > 0 else 1.0
        roc_pts.append((fpr, tpr))
        pr_pts.append((tpr, prec))
        ap += (tpr - prev_recall) * prec
        prev_recall = tpr
        curve.append({
            "threshold": round(th, 6),
            "tpr_pct": m["tpr_pct"],
            "fpr_pct": m["fpr_pct"],
            "precision_pct": m["precision_pct"],
            "f1": m["f1"],
        })
    roc_pts.append((1.0, 1.0))

    roc_auc = round(
        sum((roc_pts[i][0] - roc_pts[i - 1][0]) * (roc_pts[i][1] + roc_pts[i - 1][1]) / 2.0 for i in range(1, len(roc_pts))),
        4,
    )
    pr_auc_trapz = round(
        sum((pr_pts[i][0] - pr_pts[i - 1][0]) * (pr_pts[i][1] + pr_pts[i - 1][1]) / 2.0 for i in range(1, len(pr_pts))),
        4,
    )
    return {
        "threshold_mode": "all_unique_scores" if thresholds is None else "custom_grid",
        "unique_thresholds": len(thresh_list),
        "pr_anchor": "(0.0, 1.0)",
        "roc_auc": roc_auc,
        "pr_auc": pr_auc_trapz,
        "average_precision": round(ap, 4),
        "points": curve,
    }


def run_pulsing_horizon_sweep():
    """Tests ADG EWMA decay over quiet gaps up to +60 s (no burst at all after window 0)."""
    # 50 SYNs to 50 ports in window 0, then 30 silent windows (up to 60 s quiet)
    for_idle = [
        {"ip": "10.0.0.1", "packets": 50, "bytes": 3000, "tcp": 50, "udp": 0, "icmp": 0, "syn": 50, "synack": 0, "frag": 0,
         "events": [("10.0.0.2", p, 1, 0, 0, 60) for p in range(1, 51)]}
    ] + [
        {"ip": "10.0.0.1", "packets": 0, "bytes": 0, "tcp": 0, "udp": 0, "icmp": 0, "syn": 0, "synack": 0, "frag": 0, "events": []}
        for _ in range(30)
    ]
    res = run_adg_replay(serialize_windows(for_idle), "full")
    checkpoints = {0: 0, 1: 2, 5: 10, 10: 20, 15: 30, 30: 60}
    horizon = []
    for idx, sec in checkpoints.items():
        _, _, t, r, a = res[idx]
        horizon.append({"quiet_s": sec, "trust": t, "risk": r, "action": a})
    return horizon


def parse_pcap_to_replay(pcap_path: Path):
    """Ingests a standard Ethernet PCAP into 2-second HOST_STATS + FLOW_EVENTS replay lines."""
    raw = pcap_path.read_bytes()
    if len(raw) < 24:
        raise ValueError("Invalid PCAP header")
    magic = struct.unpack("<I", raw[:4])[0]
    endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    nano = magic in (0xA1B23C4D, 0x4D3CB2A1)
    offset = 24
    buckets = defaultdict(lambda: defaultdict(lambda: [0, 0, 0, 0, 0, 0, 0, 0]))
    events_by_bucket = defaultdict(list)
    t0 = None
    while offset + 16 <= len(raw):
        ts_sec, ts_sub, incl_len, _ = struct.unpack(endian + "IIII", raw[offset : offset + 16])
        offset += 16
        pkt = raw[offset : offset + incl_len]
        offset += incl_len
        ts_ns = ts_sec * 1_000_000_000 + (ts_sub if nano else ts_sub * 1000)
        if t0 is None:
            t0 = ts_ns
        b_idx = int((ts_ns - t0) // 2_000_000_000)
        if len(pkt) < 34:
            continue
        ethertype = struct.unpack("!H", pkt[12:14])[0]
        if ethertype != 0x0800:
            continue
        ihl = (pkt[14] & 0x0F) * 4
        if len(pkt) < 14 + ihl:
            continue
        tot_len, _id, frag_off, _ttl = struct.unpack("!HHHB", pkt[16:23])
        proto = pkt[23]
        src_ip = socket.inet_ntoa(pkt[26:30])
        dst_ip = socket.inet_ntoa(pkt[30:34])
        is_frag = 1 if (frag_off & 0x3FFF) != 0 else 0
        st = buckets[b_idx][src_ip]
        st[0] += 1
        st[1] += tot_len
        st[6] += is_frag
        st[7] = ts_ns
        if proto == 1:
            st[4] += 1
        elif proto == 17:
            st[3] += 1
        elif proto == 6 and len(pkt) >= 14 + ihl + 14:
            st[2] += 1
            sport, dport = struct.unpack("!HH", pkt[14 + ihl : 14 + ihl + 4])
            flags = pkt[14 + ihl + 13]
            is_syn = 1 if ((flags & 0x02) and not (flags & 0x10)) else 0
            is_rst = 1 if (flags & 0x04) else 0
            is_fin = 1 if (flags & 0x01) else 0
            st[5] += is_syn
            if is_syn or is_rst or is_fin or (flags & 0x02):
                events_by_bucket[b_idx].append((src_ip, dst_ip, sport, dport, is_syn, is_rst, is_fin, tot_len, ts_ns))
    if not buckets:
        return {}
    lines = ["RESET"]
    for b_idx in sorted(buckets.keys()):
        tick_ns = t0 + (b_idx + 1) * 2_000_000_000
        for ev in events_by_bucket[b_idx]:
            lines.append(f"EVENT {ev[0]} {ev[1]} {ev[2]} {ev[3]} {ev[4]} {ev[5]} {ev[6]} {ev[7]} {ev[8]}")
        for sip, st in buckets[b_idx].items():
            lines.append(f"STATS {sip} {st[0]} {st[1]} {st[2]} {st[3]} {st[4]} {st[5]} {st[6]} {st[7]}")
        lines.append(f"TICK {tick_ns}")
    res = run_adg_replay("\n".join(lines) + "\n")
    return {"pcap": str(pcap_path), "windows": len(buckets), "decisions": len(res), "sample": res[:15]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--pcap", type=str, default=None)
    args = parser.parse_args()

    if not REPLAY_BIN.exists():
        print(f"Missing {REPLAY_BIN}; build with cargo build --release --bin adg-replay", file=sys.stderr)
        sys.exit(1)

    if args.pcap:
        print(json.dumps(parse_pcap_to_replay(Path(args.pcap)), indent=2))
        return

    core_classes = {
        "A_benign_web", "B_benign_bulk_F", "C_benign_healthcheck",
        "D_benign_udp_quic", "E_benign_server_synack",
        "F_attack_syn_scan", "G_attack_syn_flood", "H_attack_pulsing_scan",
        "I_attack_frag_flood", "J_attack_stealth_sweep",
    }
    classes = [
        "A_benign_web", "A2_benign_cdn_multi", "B_benign_bulk_F", "C_benign_healthcheck",
        "D_benign_udp_quic", "E_benign_server_synack",
        "K_benign_mtu_frag", "K2_benign_allowlist_vpn", "L_benign_discovery_burst",
        "F_attack_syn_scan", "G_attack_syn_flood", "H_attack_pulsing_scan",
        "I_attack_frag_flood", "J_attack_stealth_sweep",
        "M_attack_ack_padded_syn", "N_attack_l7_slow_drip",
        "O_attack_low_slow_scan", "Q_attack_padded_horiz_sweep",
    ]

    # Step 1: Dev split (seed=1001) sets optimal baseline operating points
    _, dev_rate_th, dev_ovs_th, dev_ewma_th = evaluate_split(1001, args.trials, classes)

    # Step 2: Independent Held-out Test split (seed=20261129)
    test_recs, rate_th, ovs_th, ewma_th = evaluate_split(
        20261129, args.trials, classes,
        rate_thresh_override=dev_rate_th,
        ovs_thresh_override=dev_ovs_th,
        ewma_thresh_override=dev_ewma_th,
    )

    def agg_detector(recs, pred_fn, act_fn=None):
        cm = [0, 0, 0, 0]
        act_fp = {"DROP": 0, "REDIRECT": 0, "MIRROR": 0}
        for r in recs:
            flagged = pred_fn(r)
            idx = 0 if (r["malicious"] and flagged) else 1 if (not r["malicious"] and flagged) else 2 if (not r["malicious"] and not flagged) else 3
            cm[idx] += 1
            if not r["malicious"] and flagged and act_fn is not None:
                a = act_fn(r)
                if a in act_fp:
                    act_fp[a] += 1
        return metrics_from_cm(*cm, action_fp=act_fp if act_fn is not None else None)

    detectors = {
        "adg": agg_detector(test_recs, lambda r: r["adg_action"] != "ALLOW", lambda r: r["adg_action"]),
        "ewma_raw": agg_detector(test_recs, lambda r: r["ewma_raw_score"] >= ewma_th),
        "ovs_flow": agg_detector(test_recs, lambda r: r["ovs_flow_score"] >= ovs_th),
        "rate_limiter": agg_detector(test_recs, lambda r: r["pkt_rate"] >= rate_th),
        "raw_memoryless": agg_detector(test_recs, lambda r: r["raw_score"] >= 0.20),
    }

    core_recs = [r for r in test_recs if r["cls"] in core_classes]
    in_scope = {
        "adg": agg_detector(core_recs, lambda r: r["adg_action"] != "ALLOW", lambda r: r["adg_action"]),
        "ewma_raw": agg_detector(core_recs, lambda r: r["ewma_raw_score"] >= ewma_th),
        "ovs_flow": agg_detector(core_recs, lambda r: r["ovs_flow_score"] >= ovs_th),
        "rate_limiter": agg_detector(core_recs, lambda r: r["pkt_rate"] >= rate_th),
    }

    # Ablation rows on held-out test set (isolating each subsystem cleanly!)
    ablation = {
        "1_raw_unguarded": agg_detector(test_recs, lambda r: r["raw_score"] >= 0.20),
        "2_synack_guards_grad_no_ewma_no_risk": agg_detector(
            test_recs, lambda r: r["no_ewma_trust"] < 70
        ),
        "3_plus_ewma_no_risk": agg_detector(test_recs, lambda r: r["no_risk_action"] != "ALLOW", lambda r: r["no_risk_action"]),
        "4_full_adg_plus_noisy_or_risk": detectors["adg"],
    }

    per_class = {}
    for cls_name in classes:
        rs = [r for r in test_recs if r["cls"] == cls_name]
        tr = [r["adg_trust"] for r in rs]
        rk = [r["adg_risk"] for r in rs]
        fp_acts = {
            "ALLOW": sum(1 for r in rs if r["adg_action"] == "ALLOW"),
            "MIRROR": sum(1 for r in rs if r["adg_action"] == "MIRROR"),
            "REDIRECT": sum(1 for r in rs if r["adg_action"] == "REDIRECT"),
            "DROP": sum(1 for r in rs if r["adg_action"] == "DROP"),
        }
        per_class[cls_name] = {
            "malicious": rs[0]["malicious"],
            "in_scope_l3_l4": cls_name in core_classes,
            "trials": len(rs),
            "trust_min": min(tr), "trust_max": max(tr), "trust_mean": round(sum(tr) / len(tr), 2),
            "risk_min": min(rk), "risk_max": max(rk), "risk_mean": round(sum(rk) / len(rk), 2),
            "adg_actions": fp_acts,
            "flag_rate_pct": {
                "adg": round(sum(1 for r in rs if r["adg_action"] != "ALLOW") / len(rs) * 100.0, 1),
                "adg_drop": round(fp_acts["DROP"] / len(rs) * 100.0, 1),
                "ewma_raw": round(sum(1 for r in rs if r["ewma_raw_score"] >= ewma_th) / len(rs) * 100.0, 1),
                "ovs_flow": round(sum(1 for r in rs if r["ovs_flow_score"] >= ovs_th) / len(rs) * 100.0, 1),
                "rate_limiter": round(sum(1 for r in rs if r["pkt_rate"] >= rate_th) / len(rs) * 100.0, 1),
            },
        }

    roc_curves = {
        "adg": roc_pr_sweep(test_recs, "adg_score"),
        "ewma_raw": roc_pr_sweep(test_recs, "ewma_raw_score"),
        "ovs_flow": roc_pr_sweep(test_recs, "ovs_flow_score"),
        "rate_limiter": roc_pr_sweep(test_recs, "pkt_rate"),
    }

    summary = {
        "source": "compiled_rust_offline_replay_dev_test_split",
        "dev_seed": 1001,
        "test_seed": 20261129,
        "dev_tuned_thresholds": {"rate_limiter_pkts": rate_th, "ovs_flow_score": ovs_th, "ewma_raw_score": ewma_th},
        "trials_per_class": args.trials,
        "total_trials": len(test_recs),
        "detectors": detectors,
        "in_scope_detectors": in_scope,
        "ablation": ablation,
        "roc_curves": roc_curves,
        "pulsing_horizon": run_pulsing_horizon_sweep(),
        "per_class": per_class,
    }
    OUT_JSON.write_text(json.dumps(summary, indent=2))

    # Export all 360 held-out labels and continuous scores + coordinates for independent verification
    import csv as _csv
    with open(OUT_CSV_360, "w", newline="") as f:
        writer = _csv.writer(f)
        writer.writerow([
            "trial_idx", "class_name", "malicious_label", "in_scope_l3_l4",
            "adg_trust", "adg_risk", "adg_action", "adg_score",
            "ovs_flow_score", "ewma_raw_score", "pkt_rate",
        ])
        for idx, r in enumerate(test_recs):
            writer.writerow([
                idx,
                r["cls"],
                1 if r["malicious"] else 0,
                1 if r["cls"] in core_classes else 0,
                r["adg_trust"],
                r["adg_risk"],
                r["adg_action"],
                round(r["adg_score"], 6),
                round(r["ovs_flow_score"], 6),
                round(r["ewma_raw_score"], 6),
                int(r["pkt_rate"]),
            ])

    OUT_ROC_AUDIT_JSON.write_text(json.dumps({
        "dataset_csv": str(OUT_CSV_360.relative_to(ROOT_DIR)),
        "total_trials": len(test_recs),
        "positive_trials": sum(1 for r in test_recs if r["malicious"]),
        "negative_trials": sum(1 for r in test_recs if not r["malicious"]),
        "adg_operating_point": detectors["adg"],
        "roc_pr_curves": roc_curves,
    }, indent=2))
    print(f"Tuned dev thresholds: rate>={rate_th} pkt, ovs>={ovs_th}, ewma_raw>={ewma_th}")
    print(f"\nHeld-out Test Split ({len(classes)} classes, n={len(test_recs)}):")
    print(json.dumps(detectors, indent=2))
    print("\nAblation (Held-out Test Split):")
    print(json.dumps(ablation, indent=2))
    print("\nROC/PR AUC & Average Precision (All Unique Thresholds):")
    for k, v in roc_curves.items():
        print(f"  {k:14s} | uniq={v['unique_thresholds']:3d} | ROC_AUC={v['roc_auc']} | PR_AUC_trap={v['pr_auc']} | AP={v['average_precision']}")
    print("\nPulsing Quiet-Gap Horizon:", summary["pulsing_horizon"])


if __name__ == "__main__":
    main()

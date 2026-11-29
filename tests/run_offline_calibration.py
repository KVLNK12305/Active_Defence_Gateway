#!/usr/bin/env python3
"""
run_offline_calibration.py

Runs labeled synthetic network traces (or real .pcap files via --pcap) through the
compiled Rust `adg-replay` binary (`HostProfiler` + `TrustTracker` + `FlowTable` +
`SecurityGraph` + `NetworkRiskEngine`), computing confusion matrices, TPR, FPR,
Precision, Recall, F1, 95% confidence intervals, and comparisons against two
baselines:
  1. Stateless Raw-Ratio Detector (no min-sample guard, no EWMA hysteresis, uncalibrated risk)
  2. Volumetric Packet-Rate Limiter (> 400 pkts / 2s window)

Explicitly tags outputs as `compiled_rust_offline_replay` (not live Mininet).
Saves JSON summary to results/offline_calibration_results.json.
"""

import argparse
import json
import math
import random
import socket
import struct
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
REPLAY_BIN = ROOT_DIR / "adg-xdp" / "target" / "release" / "adg-replay"
OUT_JSON = ROOT_DIR / "results" / "offline_calibration_results.json"


def wilson_ci95(successes: int, total: int):
    if total == 0:
        return (0.0, 0.0)
    z = 1.96
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2 * total)) / denom
    half = (z * math.sqrt((p * (1 - p) + (z * z) / (4 * total)) / total)) / denom
    return (round(max(0.0, center - half) * 100.0, 2), round(min(1.0, center + half) * 100.0, 2))


def metrics_from_cm(tp, fp, tn, fn):
    total = tp + fp + tn + fn
    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * prec * tpr / (prec + tpr)) if (prec + tpr) else 0.0
    acc = (tp + tn) / total if total else 0.0
    return {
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


def raw_stateless_baseline(w):
    """Pre-fix baseline: counts SYN|SYNACK, no min-sample guard, 2s memoryless reset."""
    tcp_pkts = w["tcp"]
    syn_including_synack = w["syn"] + w.get("synack", 0)
    pkts = w["packets"]
    frag = w["frag"]
    r_syn = (syn_including_synack / tcp_pkts) if tcp_pkts > 0 else 0.0
    r_frag = (frag / pkts) if pkts > 0 else 0.0
    if r_frag > 0.05:
        return "DROP"
    if r_syn >= 0.20:
        return "MIRROR"
    return "ALLOW"


def rate_limiter_baseline(w, pkt_threshold=400):
    """Volumetric baseline typical of stateless XDP/OVS pps-threshold mitigation."""
    if w["packets"] >= pkt_threshold:
        return "DROP"
    return "ALLOW"


def generate_trace(cls_name: str, rng: random.Random):
    """Generates multi-window (t=0,2,4,6,8s) realistic trace for a traffic class."""
    ip = "10.0.0.1"
    windows = []
    # Return (label_malicious: bool, check_window_idx: int, windows: list)
    if cls_name == "A_benign_web":
        for t_idx in range(3):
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
        # Window 0: TCP client sends 1 SYN + 3..14 ACKs on bulk download start (triggered Workload F FP before!)
        acks_w0 = rng.randint(3, 14)
        windows.append({
            "ip": ip, "packets": 1 + acks_w0, "bytes": (1 + acks_w0) * 60,
            "tcp": 1 + acks_w0, "udp": 0, "icmp": 0,
            "syn": 1, "synack": 0, "frag": 0,
            "events": [("10.0.0.2", 8080, 1, 0, 0, 64)],
        })
        # Window 1: Full bulk ACK stream (300..800 ACKs)
        acks_w1 = rng.randint(300, 800)
        windows.append({
            "ip": ip, "packets": acks_w1, "bytes": acks_w1 * 64,
            "tcp": acks_w1, "udp": 0, "icmp": 0,
            "syn": 0, "synack": 0, "frag": 0,
            "events": [("10.0.0.2", 8080, 0, 0, 1, 54)],
        })
        return False, 0, windows  # Check hardest window (startup handshake window 0)

    if cls_name == "C_benign_healthcheck":
        # Microservice short-lived TCP checks: 3-8 packets with 1 SYN per 2s window
        pkts = rng.randint(3, 8)
        windows.append({
            "ip": ip, "packets": pkts, "bytes": pkts * 72,
            "tcp": pkts, "udp": 0, "icmp": 0,
            "syn": 1, "synack": 0, "frag": 0,
            "events": [("10.0.0.2", 8080, 1, 0, 1, 64)],
        })
        return False, 0, windows

    if cls_name == "D_benign_udp_quic":
        # High-rate UDP/QUIC media stream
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
        # Server accepting client connections: emits SYN+ACK packets!
        conns = rng.randint(20, 40)
        data = rng.randint(60, 150)
        windows.append({
            "ip": ip, "packets": conns + data, "bytes": (conns + data) * 400,
            "tcp": conns + data, "udp": 0, "icmp": 0,
            "syn": 0, "synack": conns, "frag": 0,  # Note: eBPF SYN&&!ACK keeps syn=0
            "events": [],
        })
        return False, 0, windows

    if cls_name == "F_attack_syn_scan":
        # Single-target 100-port SYN scan (Workload B)
        n_ports = rng.randint(60, 120)
        windows.append({
            "ip": ip, "packets": n_ports, "bytes": n_ports * 60,
            "tcp": n_ports, "udp": 0, "icmp": 0,
            "syn": n_ports, "synack": 0, "frag": 0,
            "events": [("10.0.0.2", p, 1, 0, 0, 60) for p in range(1, n_ports + 1)],
        })
        return True, 0, windows

    if cls_name == "G_attack_syn_flood":
        # High-rate SYN flood mixed with minor data packets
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
        # Window 0: short 1.5s SYN burst; Window 1: complete silence (attacker pauses to evade!);
        # Evaluation checks Window 1 (t+4s post-burst) where stateless detector resets!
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
        # Multi-destination sweep across 12-20 internal hosts + abortive RSTs + 1-2 probe ports
        n_dst = rng.randint(12, 20)
        ev = []
        for idx in range(n_dst):
            dst = f"10.0.0.{2 + (idx % 20)}"
            ev.append((dst, 22 + idx, 1, 1, 0, 60))
        windows.append({
            "ip": ip, "packets": n_dst * 2, "bytes": n_dst * 120,
            "tcp": n_dst * 2, "udp": 0, "icmp": 0,
            "syn": n_dst, "synack": 0, "frag": 0,
            "events": ev,
        })
        return True, 0, windows

    raise ValueError(cls_name)


def run_adg_replay(lines_input: str):
    proc = subprocess.run(
        [str(REPLAY_BIN)],
        input=lines_input,
        text=True,
        capture_output=True,
        check=True,
    )
    results = []
    for line in proc.stdout.splitlines():
        if line.startswith("RESULT "):
            _, ts, ip, trust, risk, action = line.split()
            results.append((int(ts), ip, int(trust), int(risk), action))
    return results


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
        ts_sec, ts_sub, incl_len, _orig_len = struct.unpack(endian + "IIII", raw[offset : offset + 16])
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
        tot_len, _id, frag_off, _ttl, proto = struct.unpack("!HHHB", pkt[16:21])[0:4] + (pkt[23],)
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
    parser.add_argument("--trials", type=int, default=20, help="Trials per workload class")
    parser.add_argument("--pcap", type=str, default=None, help="Optional PCAP file to replay")
    args = parser.parse_args()

    if not REPLAY_BIN.exists():
        print(f"Missing {REPLAY_BIN}; build with cargo build --release --bin adg-replay", file=sys.stderr)
        sys.exit(1)

    if args.pcap:
        out = parse_pcap_to_replay(Path(args.pcap))
        print(json.dumps(out, indent=2))
        return

    rng = random.Random(20261129)
    classes = [
        "A_benign_web",
        "B_benign_bulk_F",
        "C_benign_healthcheck",
        "D_benign_udp_quic",
        "E_benign_server_synack",
        "F_attack_syn_scan",
        "G_attack_syn_flood",
        "H_attack_pulsing_scan",
        "I_attack_frag_flood",
        "J_attack_stealth_sweep",
    ]

    cm = {
        "adg": [0, 0, 0, 0],  # tp, fp, tn, fn
        "stateless_raw": [0, 0, 0, 0],
        "rate_limiter": [0, 0, 0, 0],
    }
    per_class = {}

    for cls_name in classes:
        cls_trusts = []
        cls_risks = []
        cls_hits = {"adg": 0, "stateless_raw": 0, "rate_limiter": 0}
        is_attack = False

        for _ in range(args.trials):
            is_attack, eval_idx, windows = generate_trace(cls_name, rng)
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

            res = run_adg_replay("\n".join(lines) + "\n")
            target_idx = eval_idx if eval_idx >= 0 else len(res) - 1
            _, _, trust_val, risk_val, adg_act = res[target_idx]
            cls_trusts.append(trust_val)
            cls_risks.append(risk_val)

            target_w = windows[target_idx]
            raw_act = raw_stateless_baseline(target_w)
            rate_act = rate_limiter_baseline(target_w)

            for name, act in (("adg", adg_act), ("stateless_raw", raw_act), ("rate_limiter", rate_act)):
                flagged = act != "ALLOW"
                if flagged:
                    cls_hits[name] += 1
                if is_attack and flagged:
                    cm[name][0] += 1
                elif not is_attack and flagged:
                    cm[name][1] += 1
                elif not is_attack and not flagged:
                    cm[name][2] += 1
                else:
                    cm[name][3] += 1

        per_class[cls_name] = {
            "malicious": is_attack,
            "trials": args.trials,
            "trust_min": min(cls_trusts),
            "trust_max": max(cls_trusts),
            "trust_mean": round(sum(cls_trusts) / len(cls_trusts), 2),
            "risk_min": min(cls_risks),
            "risk_max": max(cls_risks),
            "risk_mean": round(sum(cls_risks) / len(cls_risks), 2),
            "flag_rate_pct": {k: round((v / args.trials) * 100.0, 1) for k, v in cls_hits.items()},
        }

    summary = {
        "source": "compiled_rust_offline_replay",
        "trials_per_class": args.trials,
        "total_trials": args.trials * len(classes),
        "detectors": {k: metrics_from_cm(*v) for k, v in cm.items()},
        "per_class": per_class,
    }
    OUT_JSON.write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary["detectors"], indent=2))
    print("\nPer-class summary:")
    for k, v in per_class.items():
        print(
            f"  {k:24s} | mal={str(v['malicious']):5s} | T=[{v['trust_min']:3d}..{v['trust_max']:3d}] | "
            f"R=[{v['risk_min']:3d}..{v['risk_max']:3d}] | flag% ADG={v['flag_rate_pct']['adg']:5.1f} "
            f"Raw={v['flag_rate_pct']['stateless_raw']:5.1f} Rate={v['flag_rate_pct']['rate_limiter']:5.1f}"
        )


if __name__ == "__main__":
    main()

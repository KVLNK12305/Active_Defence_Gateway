#!/usr/bin/env python3
"""
run_cic_eval.py

Evaluates the compiled ADG scorer (`adg-replay`, unmodified paper defaults) on a public
labelled capture such as CIC-IDS2017.

Pipeline
  1. pcap_to_replay.convert() streams the PCAP(s) into adg-replay; RESULT lines are
     collected per (monitored host, 2 s window).
  2. Flow-level ground truth is read from CICFlowMeter CSVs (original "TrafficLabelling"
     / GeneratedLabelledFlows files or the corrected Engelen et al. release). Every
     non-BENIGN flow marks its source host as malicious for each window it overlaps.
  3. CSV timestamps are local time with inconsistent formats, so the CSV->PCAP clock
     offset is estimated automatically (whole hours, with a 12-hour AM/PM repair) by
     maximising the share of attack flows that land on windows where the source host
     actually sent traffic. The chosen offset and its runner-up are reported.
  4. Metrics per host-window (TPR/FPR/precision/F1, FPR by action, ROC-AUC on the
     continuous score) and per attack episode (detected?, latency), for ADG and two
     switch-counter baselines computed from the same windows. Baseline thresholds
     are the dev-tuned values from the synthetic calibration, so nothing is tuned on
     the evaluation data.

Example (CIC-IDS2017 Friday):
  .venv/bin/python tests/run_cic_eval.py \
      --pcap Friday-WorkingHours.pcap \
      --labels Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv \
               Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv \
               Friday-WorkingHours-Morning.pcap_ISCX.csv \
      --name friday
"""

import argparse
import csv
import json
import math
import os
import random
import subprocess
import sys
import threading
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pcap_to_replay as p2r  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REPLAY_BIN = ROOT / "adg-xdp" / "target" / "release" / "adg-replay"
OUT_ROOT = ROOT / "results" / "cic_ids2017"
TCP_FLOOR = 20  # ADG's N_tcp sample floor (pr::MIN_TCP_SAMPLES_FOR_SYN_RATIO)
WINDOW_NS = p2r.WINDOW_NS
# CIC-IDS2017 victim LAN and the firewall-NAT address that external attackers appear as.
DEFAULT_MONITOR = "192.168.10.0/24,172.16.0.1/32"
# Dev-tuned operating points from tests/run_offline_calibration.py (seed=1001).
PKT_RATE_THRESH = 50
OVS_FLOW_THRESH = 0.35
EPISODE_GAP_NS = 10 * 1_000_000_000

TS_FORMATS = [
    "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
    "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%d/%m/%Y %I:%M:%S %p", "%d/%m/%Y %I:%M %p",
    "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M",
]


# --------------------------------------------------------------------------- replay
def run_replay(pcaps, monitor, windows_csv, sample_n=1, start_ns=None, tune=None):
    if not REPLAY_BIN.exists():
        sys.exit(f"Missing {REPLAY_BIN}; run: cd adg-xdp && cargo build --release")
    env = dict(os.environ)
    for k in list(env):
        if k.startswith("ADG_TUNE_"):
            del env[k]  # paper defaults unless --tune is given explicitly
    for name, value in (tune or {}).items():
        env[f"ADG_TUNE_{name}"] = value
    proc = subprocess.Popen([str(REPLAY_BIN), "--ablation", "full"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True, bufsize=1 << 20, env=env)
    results = {}

    def reader():
        for line in proc.stdout:
            if line.startswith("RESULT "):
                _, ts, ip, trust, risk, action = line.split()
                results[(ip, int(ts))] = (int(trust), int(risk), action)

    th = threading.Thread(target=reader, daemon=True)
    th.start()
    summary = p2r.convert(pcaps, monitor, proc.stdin, windows_csv, start_ns=start_ns, sample_n=sample_n, seed=sample_n)
    proc.stdin.close()
    th.join()
    if proc.wait() != 0:
        sys.exit(f"adg-replay exited with {proc.returncode}")
    return summary, results


# --------------------------------------------------------------------------- labels
def _norm(h):
    return h.strip().lower().replace(" ", "").replace("_", "")


def _parse_ts(s, fmt_cache):
    """Returns (datetime, has_seconds) or (None, False)."""
    s = s.strip()
    fmt = fmt_cache.get("fmt")
    if fmt:
        try:
            return datetime.strptime(s, fmt), "%S" in fmt
        except ValueError:
            pass
    for fmt in TS_FORMATS:
        try:
            dt = datetime.strptime(s, fmt)
            fmt_cache["fmt"] = fmt
            return dt, "%S" in fmt
        except ValueError:
            continue
    return None, False


def load_labels(csv_paths, monitor, attempted="attack"):
    """Returns list of (src, naive_start_datetime, duration_ns, label, has_seconds) for
    non-BENIGN flows from monitored sources, plus per-label raw flow counts.

    The corrected labels of Engelen et al. mark attack flows that carried no malicious
    payload as "<attack> - Attempted". attempted="attack" folds them into their parent
    attack; attempted="benign" treats them as benign traffic."""
    flows, counts = [], defaultdict(int)
    for path in csv_paths:
        with open(path, newline="", encoding="utf-8", errors="replace") as f:
            rdr = csv.reader(f)
            header = [_norm(h) for h in next(rdr)]
            col = lambda *names: next((header.index(n) for n in names if n in header), None)
            i_src, i_ts, i_dur, i_lab = col("sourceip", "srcip"), col("timestamp"), col("flowduration"), col("label")
            if None in (i_src, i_ts, i_lab):
                sys.exit(f"{path}: need Source IP / Timestamp / Label columns, got {header[:12]}...")
            cache = {}
            for row in rdr:
                if len(row) <= max(i_src, i_ts, i_lab):
                    continue
                label = row[i_lab].strip()
                counts[label] += 1
                if label.upper() == "BENIGN" or not label:
                    continue
                if label.endswith(" - Attempted"):
                    if attempted == "benign":
                        continue
                    label = label[: -len(" - Attempted")]
                src = row[i_src].strip()
                if src not in monitor:
                    continue
                dt, has_sec = _parse_ts(row[i_ts], cache)
                if dt is None:
                    continue
                try:
                    dur_ns = max(0, int(float(row[i_dur]))) * 1000 if i_dur is not None else 0
                except ValueError:
                    dur_ns = 0
                flows.append((src, dt, dur_ns, label, has_sec))
    return flows, dict(counts)


def to_epoch_ns(dt, offset_h, pm_fix):
    if pm_fix and dt.hour < 8:  # 12-hour times without AM/PM in the original CSVs
        dt = dt.replace(hour=dt.hour + 12)
    return int(dt.replace(tzinfo=timezone.utc).timestamp() * 1e9) - offset_h * 3_600_000_000_000


def align_offset(flows, active, t0):
    """Pick (offset_h, pm_fix) maximising the share of attack flows whose source sent
    traffic in the window containing the flow start."""
    rng = random.Random(0)
    sample = flows if len(flows) <= 20000 else rng.sample(flows, 20000)
    scores = []
    for pm_fix in (False, True):
        for off in range(-14, 15):
            hit = 0
            for src, dt, _dur, _lab, _sec in sample:
                w = (to_epoch_ns(dt, off, pm_fix) - t0) // WINDOW_NS
                # minute-resolution timestamps: accept any active window in that minute
                if any((src, w + k) in active for k in range(0, 30)):
                    hit += 1
            scores.append((hit / max(1, len(sample)), off, pm_fix))
    # Highest hit rate first; on ties prefer no AM/PM repair, then the smallest offset.
    scores.sort(key=lambda t: (-t[0], t[2], abs(t[1])))
    return scores


def build_window_labels(flows, offset_h, pm_fix, t0):
    """(src, window) -> set of attack labels; plus episodes per (src, label)."""
    labels = defaultdict(set)
    spans = defaultdict(list)
    for src, dt, dur, lab, has_sec in flows:
        start = to_epoch_ns(dt, offset_h, pm_fix)
        # Minute-resolution timestamps: the flow may start anywhere in that minute.
        end = start + dur + (0 if has_sec else 60 * 1_000_000_000)
        spans[(src, lab)].append((start, end))
        for w in range((start - t0) // WINDOW_NS, (end - t0) // WINDOW_NS + 1):
            labels[(src, w)].add(lab)
    episodes = []
    for (src, lab), iv in spans.items():
        iv.sort()
        cs, ce = iv[0]
        for s, e in iv[1:]:
            if s - ce <= EPISODE_GAP_NS:
                ce = max(ce, e)
            else:
                episodes.append((src, lab, cs, ce))
                cs, ce = s, e
        episodes.append((src, lab, cs, ce))
    return labels, episodes


# --------------------------------------------------------------------------- metrics
def confusion(recs, flag_key):
    tp = sum(1 for r in recs if r["y"] and r[flag_key])
    fp = sum(1 for r in recs if not r["y"] and r[flag_key])
    fn = sum(1 for r in recs if r["y"] and not r[flag_key])
    tn = len(recs) - tp - fp - fn
    tpr = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    prec = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * prec * tpr / (prec + tpr) if prec + tpr else 0.0
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "tpr_pct": round(100 * tpr, 2),
            "fpr_pct": round(100 * fpr, 3), "precision_pct": round(100 * prec, 2), "f1": round(f1, 4)}


def roc_auc(recs, score_key):
    """Tie-aware Mann-Whitney U."""
    pos = sum(1 for r in recs if r["y"])
    neg = len(recs) - pos
    if not pos or not neg:
        return None
    ordered = sorted(recs, key=lambda r: r[score_key])
    rank_sum, i = 0.0, 0
    while i < len(ordered):
        j = i
        while j < len(ordered) and ordered[j][score_key] == ordered[i][score_key]:
            j += 1
        avg = (i + 1 + j) / 2.0
        rank_sum += avg * sum(1 for r in ordered[i:j] if r["y"])
        i = j
    return round((rank_sum - pos * (pos + 1) / 2.0) / (pos * neg), 4)


def wilson(k, n):
    if n == 0:
        return [0.0, 0.0]
    z, p = 1.96, k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(100 * (c - h), 1), round(100 * (c + h), 1)]


def episode_metrics(episodes, recs_by_key, t0, flag_key):
    per_label = defaultdict(lambda: {"episodes": 0, "detected": 0, "latency_s": []})
    for src, lab, start, end in episodes:
        d = per_label[lab]
        d["episodes"] += 1
        first = None
        for w in range((start - t0) // WINDOW_NS, (end - t0) // WINDOW_NS + 1):
            r = recs_by_key.get((src, w))
            if r is not None and r[flag_key]:
                first = w
                break
        if first is not None:
            d["detected"] += 1
            d["latency_s"].append(max(0.0, (t0 + (first + 1) * WINDOW_NS - start) / 1e9))
    out = {}
    for lab, d in sorted(per_label.items()):
        lat = sorted(d["latency_s"])
        out[lab] = {"episodes": d["episodes"], "detected": d["detected"],
                    "detection_pct": round(100 * d["detected"] / d["episodes"], 1),
                    "detection_ci95": wilson(d["detected"], d["episodes"]),
                    "median_latency_s": round(lat[len(lat) // 2], 2) if lat else None}
    return out


# --------------------------------------------------------------------------- main
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pcap", nargs="+", type=Path, required=True)
    ap.add_argument("--labels", nargs="+", type=Path, required=True, help="CICFlowMeter CSV(s) with Source IP")
    ap.add_argument("--monitor", default=DEFAULT_MONITOR)
    ap.add_argument("--tune", action="append", default=[], metavar="NAME=VALUE",
                    help="diagnostic only: pass ADG_TUNE_NAME=VALUE to the scorer (recorded in summary.json)")
    ap.add_argument("--attempted", choices=("attack", "benign"), default="attack",
                    help='corrected-label "<attack> - Attempted" flows: fold into the attack, or treat as benign')
    ap.add_argument("--name", required=True, help="output folder under results/cic_ids2017/")
    ap.add_argument("--out-dir", type=Path, help="override the output folder")
    ap.add_argument("--offset-hours", type=int, default=None, help="skip auto-alignment")
    ap.add_argument("--pm-fix", action="store_true", help="with --offset-hours: repair 12-hour CSV times")
    ap.add_argument("--include-idle", action="store_true",
                    help="also score windows where the host sent no packets (default: active windows only)")
    ap.add_argument("--sflow", default="64,256,1024",
                    help="comma-separated 1-in-N sampling rates for the sFlow baseline "
                         "(same ADG scorer fed sampled telemetry); empty to skip")
    ap.add_argument("--grace-windows", type=int, default=0,
                    help="exclude N benign windows after each attack episode of the same host "
                         "(EWMA recovery); 0 = strict, report both")
    args = ap.parse_args(argv)

    out_dir = args.out_dir or (OUT_ROOT / args.name)
    out_dir.mkdir(parents=True, exist_ok=True)
    monitor = p2r.Monitor(args.monitor.split(","))

    print(f"[1/4] replaying {', '.join(p.name for p in args.pcap)} through adg-replay ...", file=sys.stderr)
    windows_csv = out_dir / "windows.csv"
    tune = dict(kv.split("=", 1) for kv in args.tune)
    if tune:
        print(f"      DIAGNOSTIC: non-default scorer parameters {tune}", file=sys.stderr)
    conv, results = run_replay(args.pcap, monitor, windows_csv, tune=tune)
    t0 = conv["t0_ns"]
    print(f"      {conv}", file=sys.stderr)
    sflow_rates = [int(x) for x in args.sflow.split(",") if x.strip()]
    sflow = {}
    for n in sflow_rates:
        print(f"      sFlow baseline 1:{n} ...", file=sys.stderr)
        sconv, sres = run_replay(args.pcap, monitor, None, sample_n=n, start_ns=t0, tune=tune)
        if sconv["t0_ns"] != t0:
            sys.exit("internal error: sampled replay window grid differs from full replay")
        sflow[n] = (sconv, sres)

    counters = {}
    with open(windows_csv) as f:
        for row in csv.DictReader(f):
            counters[(row["src"], int(row["window"]))] = (int(row["packets"]), int(row["nflows"]), int(row["tcp"]))
    active = {k for k, v in counters.items() if v[0] > 0}

    print("[2/4] loading labels ...", file=sys.stderr)
    flows, label_counts = load_labels(args.labels, monitor, args.attempted)
    benign_only = not flows and set(label_counts) <= {"BENIGN"}
    if not flows and not benign_only:
        sys.exit("no attack flows from monitored sources found in the label CSVs")
    if benign_only:
        print("      benign-only capture (every CSV label is BENIGN): reporting false positives only",
              file=sys.stderr)

    print("[3/4] aligning CSV clock to PCAP ...", file=sys.stderr)
    if benign_only:
        offset_h, pm_fix, align = 0, False, None  # nothing to align
    elif args.offset_hours is not None:
        offset_h, pm_fix, align = args.offset_hours, args.pm_fix, None
    else:
        align = align_offset(flows, active, t0)
        _, offset_h, pm_fix = align[0]
        print(f"      best offset {offset_h:+d} h pm_fix={pm_fix} (hit {align[0][0]:.1%}); "
              f"runner-up {align[1][1]:+d} h pm_fix={align[1][2]} ({align[1][0]:.1%})", file=sys.stderr)
        if align[0][0] < 0.5:
            print("      WARNING: <50% of attack flows align with observed traffic; check --monitor "
                  "and that the CSVs belong to this PCAP", file=sys.stderr)
    win_labels, episodes = build_window_labels(flows, offset_h, pm_fix, t0)

    print("[4/4] scoring ...", file=sys.stderr)
    grace = set()
    if args.grace_windows:
        for src, _lab, _s, end in episodes:
            we = (end - t0) // WINDOW_NS
            grace.update((src, we + k) for k in range(1, args.grace_windows + 1))

    recs = []
    for (ip, tick), (trust, risk, action) in results.items():
        w = (tick - t0) // WINDOW_NS - 1
        labs = win_labels.get((ip, w))
        if not labs and (ip, w) in grace:
            continue
        pkts, nflows, tcp = counters.get((ip, w), (0, 0, 0))
        # Score only windows in which the host sent traffic, attack and benign alike: a
        # long labelled flow (e.g. one Heartbleed TLS session) otherwise contributes
        # hundreds of silent "attack" windows that no traffic-based detector can see.
        if pkts == 0 and not args.include_idle:
            continue
        ovs = min(1.0, max(nflows / 25.0, pkts / 800.0))
        recs.append({
            "ip": ip, "w": w, "y": bool(labs), "labels": sorted(labs) if labs else [], "tcp": tcp,
            "action": action, "adg_flag": action != "ALLOW",
            "adg_score": max((100 - trust) / 100.0, risk / 100.0),
            "rate_flag": pkts >= PKT_RATE_THRESH, "rate_score": float(pkts),
            "ovs_flag": ovs >= OVS_FLOW_THRESH, "ovs_score": ovs,
        })
        for n, (_sc, sres) in sflow.items():
            st, sr, sa = sres.get((ip, tick), (100, 0, "ALLOW"))  # host never sampled -> ALLOW
            recs[-1][f"sflow{n}_flag"] = sa != "ALLOW"
            recs[-1][f"sflow{n}_score"] = max((100 - st) / 100.0, sr / 100.0)
    by_key = {(r["ip"], r["w"]): r for r in recs}

    neg = [r for r in recs if not r["y"]]
    fpr_by_action = {a: round(100 * sum(1 for r in neg if r["action"] == a) / max(1, len(neg)), 3)
                     for a in ("DROP", "REDIRECT", "MIRROR")}
    flag_keys = {"adg": "adg_flag", "packet_rate": "rate_flag", "ovs_flow_counter": "ovs_flag",
                 **{f"adg_on_sflow_1in{n}": f"sflow{n}_flag" for n in sflow}}
    # Attack windows per label, split by ADG's SYN-ratio sample floor (N_tcp >= 20).
    by_label = {}
    for lab in sorted({l for r in recs for l in r["labels"]}):
        rows = [r for r in recs if lab in r["labels"]]
        cell = {}
        for part, sel in (("all", rows), ("tcp_ge_floor", [r for r in rows if r["tcp"] >= TCP_FLOOR]),
                          ("tcp_below_floor", [r for r in rows if r["tcp"] < TCP_FLOOR])):
            cell[part] = {"windows": len(sel), **{d: round(100 * sum(r[k] for r in sel) / len(sel), 1) if sel else None
                                                  for d, k in flag_keys.items()}}
        by_label[lab] = cell
    fp_hosts = defaultdict(lambda: {"benign_windows": 0, "DROP": 0, "REDIRECT": 0, "MIRROR": 0})
    for r in neg:
        h = fp_hosts[r["ip"]]
        h["benign_windows"] += 1
        if r["action"] != "ALLOW":
            h[r["action"]] += 1
    fp_by_host = dict(sorted(fp_hosts.items(), key=lambda kv: -(kv[1]["MIRROR"] + kv[1]["REDIRECT"] + kv[1]["DROP"])))
    summary = {
        "pcaps": [p.name for p in args.pcap], "label_csvs": [p.name for p in args.labels],
        "monitor": args.monitor, "conversion": conv, "csv_label_counts": label_counts,
        "clock_alignment": {"offset_hours": offset_h, "pm_fix": pm_fix,
                            "candidates_top5": [{"hit": round(h, 4), "offset_h": o, "pm_fix": p}
                                                for h, o, p in (align or [])[:5]]},
        "non_default_tuning": tune,
        "benign_only": benign_only,
        "grace_windows": args.grace_windows, "include_idle": args.include_idle, "attempted": args.attempted,
        "minute_resolution_attack_flows": sum(1 for f in flows if not f[4]),
        "host_windows": {"total": len(recs), "attack": len(recs) - len(neg), "benign": len(neg)},
        "detectors": {
            "adg": {**confusion(recs, "adg_flag"), "roc_auc": roc_auc(recs, "adg_score"),
                    "fpr_by_action_pct": fpr_by_action},
            f"packet_rate_ge{PKT_RATE_THRESH}": {**confusion(recs, "rate_flag"), "roc_auc": roc_auc(recs, "rate_score")},
            f"ovs_flow_counter_ge{OVS_FLOW_THRESH}": {**confusion(recs, "ovs_flag"), "roc_auc": roc_auc(recs, "ovs_score")},
            **{f"adg_on_sflow_1in{n}": {**confusion(recs, f"sflow{n}_flag"), "roc_auc": roc_auc(recs, f"sflow{n}_score"),
                                        "sampled_packets": sflow[n][0]["sampled_packets"]}
               for n in sflow},
        },
        "attack_windows_by_label_pct_flagged": by_label,
        "adg_false_positives_by_host": fp_by_host,
        "episodes": {
            "adg": episode_metrics(episodes, by_key, t0, "adg_flag"),
            "packet_rate": episode_metrics(episodes, by_key, t0, "rate_flag"),
            "ovs_flow_counter": episode_metrics(episodes, by_key, t0, "ovs_flag"),
            **{f"adg_on_sflow_1in{n}": episode_metrics(episodes, by_key, t0, f"sflow{n}_flag") for n in sflow},
        },
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2))
    with open(out_dir / "host_windows.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ip", "window", "attack", "labels", "action", "adg_score", "rate_score", "ovs_score"])
        for r in sorted(recs, key=lambda r: (r["w"], r["ip"])):
            w.writerow([r["ip"], r["w"], int(r["y"]), "|".join(r["labels"]), r["action"],
                        round(r["adg_score"], 4), r["rate_score"], round(r["ovs_score"], 4)])

    print(f"\nhost-windows: {summary['host_windows']}")
    for name, m in summary["detectors"].items():
        print(f"  {name:28} TPR={m['tpr_pct']:6.2f}%  FPR={m['fpr_pct']:7.3f}%  F1={m['f1']:.4f}  AUC={m['roc_auc']}")
    print(f"  ADG FPR by action: {fpr_by_action}")
    print("\nepisode detection (ADG vs packet-rate vs OVS flow-counter):")
    for lab, m in summary["episodes"]["adg"].items():
        pr, ov = summary["episodes"]["packet_rate"][lab], summary["episodes"]["ovs_flow_counter"][lab]
        sf = "".join(f"   sflow1:{n} {summary['episodes'][f'adg_on_sflow_1in{n}'][lab]['detection_pct']:5.1f}%" for n in sflow)
        print(f"  {lab:32} {m['detected']:>3}/{m['episodes']:<3} ({m['detection_pct']:5.1f}%, "
              f"median {m['median_latency_s']} s)   rate {pr['detection_pct']:5.1f}%   ovs {ov['detection_pct']:5.1f}%{sf}")
    print(f"\nwrote {out_dir}")
    return summary


if __name__ == "__main__":
    main()

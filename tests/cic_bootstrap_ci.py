#!/usr/bin/env python3
"""Time-block bootstrap confidence intervals for the CIC-IDS2017 host-window results.

Host-windows are not independent: a host's consecutive windows are correlated,
and attacks arrive in bursts that span many windows and sometimes several
hosts. Resampling individual windows would therefore understate the
uncertainty. This script resamples contiguous *time blocks* instead: each
block holds every monitored host for `block_minutes` of consecutive 2 s
windows, and a bootstrap replicate draws as many blocks as the day has, with
replacement.

It reads only the per-window outputs of the frozen evaluation
(results/cic_ids2017/final/<day>/host_windows.csv) and recomputes, for each
replicate, the same statistics as tests/run_cic_eval.py: TPR, FPR, F1 and the
tie-aware Mann-Whitney ROC-AUC, for ADG and the two threshold baselines, plus
the paired differences between ADG and each baseline. It changes nothing in
the scorer or in the evaluation; it is analysis of results already produced.

Usage:
    python tests/cic_bootstrap_ci.py                      # 5-minute blocks
    python tests/cic_bootstrap_ci.py --block-minutes 1 15 # sensitivity
"""
import argparse
import csv
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
FINAL = ROOT / "results" / "cic_ids2017" / "final"
DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday"]
WINDOW_S = 2.0
PKT_RATE_THRESH = 50       # tests/run_cic_eval.py PKT_RATE_THRESH
OVS_FLOW_THRESH = 0.35     # tests/run_cic_eval.py OVS_FLOW_THRESH
DETECTORS = ("adg", "packet_rate", "flow_counter")
SUMMARY_KEYS = {"adg": "adg", "packet_rate": f"packet_rate_ge{PKT_RATE_THRESH}",
                "flow_counter": f"ovs_flow_counter_ge{OVS_FLOW_THRESH}"}


def load_day(day):
    path = FINAL / day / "host_windows.csv"
    window, y, adg_flag, scores = [], [], [], {d: [] for d in DETECTORS}
    with path.open() as f:
        for r in csv.DictReader(f):
            window.append(int(r["window"]))
            y.append(r["attack"] == "1")
            adg_flag.append(r["action"] != "ALLOW")
            scores["adg"].append(float(r["adg_score"]))
            scores["packet_rate"].append(float(r["rate_score"]))
            scores["flow_counter"].append(float(r["ovs_score"]))
    y = np.array(y)
    scores = {d: np.array(v) for d, v in scores.items()}
    flags = {"adg": np.array(adg_flag),
             "packet_rate": scores["packet_rate"] >= PKT_RATE_THRESH,
             "flow_counter": scores["flow_counter"] >= OVS_FLOW_THRESH}
    return np.array(window), y, flags, scores


class WeightedAUC:
    """Tie-aware Mann-Whitney AUC under integer row weights, with the sort done once."""

    def __init__(self, score, y):
        uniq, self.group = np.unique(score, return_inverse=True)
        self.n_groups = len(uniq)
        self.y = y

    def __call__(self, w):
        pos = np.bincount(self.group, weights=w * self.y, minlength=self.n_groups)
        neg = np.bincount(self.group, weights=w * ~self.y, minlength=self.n_groups)
        P, N = pos.sum(), neg.sum()
        if P == 0 or N == 0:
            return np.nan
        neg_below = np.cumsum(neg) - neg
        return float((pos * (neg_below + 0.5 * neg)).sum() / (P * N))


def rates(flag, y, w):
    tp = (w * (flag & y)).sum()
    fp = (w * (flag & ~y)).sum()
    P = (w * y).sum()
    N = (w * ~y).sum()
    tpr = tp / P if P else np.nan
    fpr = fp / N if N else np.nan
    prec = tp / (tp + fp) if tp + fp else 0.0
    f1 = 2 * prec * tpr / (prec + tpr) if P and prec + tpr else (np.nan if not P else 0.0)
    return tpr, fpr, f1


def stats(y, flags, aucs, w):
    out = {}
    for d in DETECTORS:
        tpr, fpr, f1 = rates(flags[d], y, w)
        out[d] = {"tpr_pct": 100 * tpr, "fpr_pct": 100 * fpr, "f1": f1, "roc_auc": aucs[d](w)}
    return out


def ci(values):
    v = np.asarray(values, dtype=float)
    v = v[~np.isnan(v)]
    if not len(v):
        return None
    lo, hi = np.percentile(v, [2.5, 97.5])
    return [round(float(lo), 4), round(float(hi), 4)]


def bootstrap_day(day, block_minutes, n_boot, rng):
    window, y, flags, scores = load_day(day)
    has_attacks = bool(y.any())
    aucs = {d: WeightedAUC(scores[d], y) for d in DETECTORS}
    point = stats(y, flags, aucs, np.ones(len(y)))

    block_w = max(1, int(round(block_minutes * 60 / WINDOW_S)))
    block_of_row = (window - window.min()) // block_w
    blocks, block_idx = np.unique(block_of_row, return_inverse=True)
    n_blocks = len(blocks)

    reps = {d: {m: [] for m in ("tpr_pct", "fpr_pct", "f1", "roc_auc")} for d in DETECTORS}
    diffs = {b: {"fpr_pct": [], "f1": [], "roc_auc": []} for b in DETECTORS[1:]}
    for _ in range(n_boot):
        counts = np.bincount(rng.integers(0, n_blocks, n_blocks), minlength=n_blocks)
        w = counts[block_idx].astype(float)
        s = stats(y, flags, aucs, w)
        for d in DETECTORS:
            for m, v in s[d].items():
                reps[d][m].append(v)
        for b in DETECTORS[1:]:
            diffs[b]["fpr_pct"].append(s[b]["fpr_pct"] - s["adg"]["fpr_pct"])
            diffs[b]["f1"].append(s["adg"]["f1"] - s[b]["f1"])
            diffs[b]["roc_auc"].append(s["adg"]["roc_auc"] - s[b]["roc_auc"])

    metrics = ("tpr_pct", "fpr_pct", "f1", "roc_auc") if has_attacks else ("fpr_pct",)
    res = {"rows": int(len(y)), "attack_rows": int(y.sum()), "blocks": int(n_blocks),
           "block_windows": block_w, "detectors": {}}
    for d in DETECTORS:
        res["detectors"][d] = {m: {"point": round(float(point[d][m]), 4), "ci95": ci(reps[d][m])}
                               for m in metrics}
    res["adg_vs_baseline"] = {}
    for b in DETECTORS[1:]:
        entry = {}
        for m in (("fpr_pct", "f1", "roc_auc") if has_attacks else ("fpr_pct",)):
            v = np.asarray(diffs[b][m], dtype=float)
            v = v[~np.isnan(v)]
            # Share of replicates in which ADG is NOT better (difference <= 0).
            entry[m] = {"ci95": ci(v), "share_adg_not_better": round(float((v <= 0).mean()), 4)}
        res["adg_vs_baseline"][b] = entry
    return res, point


def check_against_summary(day, point):
    """The point estimates must equal those in the frozen summary.json."""
    summ = json.loads((FINAL / day / "summary.json").read_text())["detectors"]
    problems = []
    for d, key in SUMMARY_KEYS.items():
        ref = summ[key]
        for m, tol in (("tpr_pct", 0.006), ("fpr_pct", 0.0006), ("f1", 0.00006), ("roc_auc", 0.00006)):
            if ref.get(m) is None:
                continue
            got = point[d][m]
            if not np.isnan(got) and abs(got - ref[m]) > tol:
                problems.append(f"{day} {d} {m}: recomputed {got:.4f}, summary {ref[m]}")
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--block-minutes", type=float, nargs="+", default=[5.0])
    ap.add_argument("--n-boot", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=20261227)
    ap.add_argument("--out", type=Path, default=FINAL / "bootstrap_ci.json")
    args = ap.parse_args(argv)

    out = {"method": "time-block bootstrap over all monitored hosts; percentile 95% intervals",
           "n_boot": args.n_boot, "seed": args.seed, "window_s": WINDOW_S, "by_block_minutes": {}}
    for bm in args.block_minutes:
        rng = np.random.default_rng(args.seed)
        per_day = {}
        for day in DAYS:
            res, point = bootstrap_day(day, bm, args.n_boot, rng)
            problems = check_against_summary(day, point)
            if problems:
                sys.exit("point estimates do not reproduce summary.json:\n  " + "\n  ".join(problems))
            per_day[day] = res
            a = res["detectors"]["adg"]
            line = f"[{bm:g} min] {day:9} blocks={res['blocks']:3d}  ADG FPR {a['fpr_pct']['point']:.3f} {a['fpr_pct']['ci95']}"
            if "roc_auc" in a:
                line += f"  AUC {a['roc_auc']['point']:.3f} {a['roc_auc']['ci95']}  F1 {a['f1']['point']:.3f} {a['f1']['ci95']}"
            print(line)
        out["by_block_minutes"][f"{bm:g}"] = per_day
    args.out.write_text(json.dumps(out, indent=2))
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()

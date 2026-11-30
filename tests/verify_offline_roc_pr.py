#!/usr/bin/env python3
"""
verify_offline_roc_pr.py -- Independent verification of ADG held-out ROC-AUC,
trapezoidal PR-AUC, stepwise Average Precision (AP), and tie handling directly
from results/offline_heldout_360_scores.csv (zero shared helpers with calibration).
"""
import csv
import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSV_PATH = ROOT / "results" / "offline_heldout_360_scores.csv"
AUDIT_OUT = ROOT / "results" / "offline_roc_pr_verification.json"


def audit_detector(rows, score_col: str):
    pairs = [(float(r[score_col]), int(r["malicious_label"])) for r in rows]
    n_pos = sum(y for _, y in pairs)
    n_neg = len(pairs) - n_pos
    assert n_pos == 180 and n_neg == 180 and len(pairs) == 360

    # Group by exact unique score threshold (permutation-invariant across tied scores)
    grouped = defaultdict(lambda: [0, 0])  # score -> [pos_cnt, neg_cnt]
    for s, y in pairs:
        grouped[s][0 if y == 1 else 1] += 1
    unique_desc = sorted(grouped.keys(), reverse=True)

    tp = fp = 0
    roc_pts = [(0.0, 0.0)]
    pr_pts = [(0.0, 1.0)]  # standard precision=1 anchor at recall=0
    ap = 0.0
    prev_r = 0.0
    tie_groups = 0
    mixed_tie_groups = 0

    for th in unique_desc:
        dp, dn = grouped[th]
        if dp + dn > 1:
            tie_groups += 1
        if dp > 0 and dn > 0:
            mixed_tie_groups += 1
        tp += dp
        fp += dn
        tpr = tp / n_pos
        fpr = fp / n_neg
        prec = tp / (tp + fp)
        roc_pts.append((fpr, tpr))
        pr_pts.append((tpr, prec))
        ap += (tpr - prev_r) * prec
        prev_r = tpr

    roc_pts.append((1.0, 1.0))

    trap_roc = sum((roc_pts[i][0] - roc_pts[i - 1][0]) * (roc_pts[i][1] + roc_pts[i - 1][1]) / 2.0 for i in range(1, len(roc_pts)))
    trap_pr = sum((pr_pts[i][0] - pr_pts[i - 1][0]) * (pr_pts[i][1] + pr_pts[i - 1][1]) / 2.0 for i in range(1, len(pr_pts)))

    # Independent Mann-Whitney U rank verification (exact average rank for ties)
    pos_scores = [s for s, y in pairs if y == 1]
    neg_scores = [s for s, y in pairs if y == 0]
    mw = 0.0
    for sp in pos_scores:
        for sn in neg_scores:
            if sp > sn:
                mw += 1.0
            elif sp == sn:
                mw += 0.5
    mw_auc = mw / (n_pos * n_neg)
    assert abs(trap_roc - mw_auc) < 1e-12, f"ROC trap {trap_roc} != MW {mw_auc}"

    # Tie sensitivity bounds: optimistic ordering (positives first inside mixed ties) vs pessimistic (negatives first)
    def pr_bounds(positives_first: bool):
        tp_b = fp_b = 0
        pts_b = [(0.0, 1.0)]
        ap_b = 0.0
        pr_prev = 0.0
        for th in unique_desc:
            dp, dn = grouped[th]
            order = ([1] * dp + [0] * dn) if positives_first else ([0] * dn + [1] * dp)
            for y in order:
                if y == 1:
                    tp_b += 1
                else:
                    fp_b += 1
                r_b = tp_b / n_pos
                p_b = tp_b / (tp_b + fp_b)
                pts_b.append((r_b, p_b))
                ap_b += (r_b - pr_prev) * p_b
                pr_prev = r_b
        trap_b = sum((pts_b[i][0] - pts_b[i - 1][0]) * (pts_b[i][1] + pts_b[i - 1][1]) / 2.0 for i in range(1, len(pts_b)))
        return round(trap_b, 4), round(ap_b, 4)

    return {
        "unique_thresholds": len(unique_desc),
        "tie_groups": tie_groups,
        "mixed_label_tie_groups": mixed_tie_groups,
        "roc_auc": round(trap_roc, 4),
        "mann_whitney_roc_auc": round(mw_auc, 6),
        "pr_auc_trapezoidal": round(trap_pr, 4),
        "average_precision_stepwise": round(ap, 4),
        "tie_sensitivity_pr_trap_min_max": [pr_bounds(False)[0], pr_bounds(True)[0]],
        "tie_sensitivity_ap_min_max": [pr_bounds(False)[1], pr_bounds(True)[1]],
        "roc_coordinates": [[round(x, 6), round(y, 6)] for x, y in roc_pts],
        "pr_coordinates": [[round(x, 6), round(y, 6)] for x, y in pr_pts],
    }


def main():
    with open(CSV_PATH) as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 360

    # Independent discrete operating-point confusion matrix
    tp = fp = tn = fn = fp_drop = fp_redir = fp_mirror = 0
    for r in rows:
        y = int(r["malicious_label"])
        act = r["adg_action"]
        pred = act != "ALLOW"
        if y == 1 and pred:
            tp += 1
        elif y == 0 and pred:
            fp += 1
            if act == "DROP":
                fp_drop += 1
            elif act == "REDIRECT":
                fp_redir += 1
            elif act == "MIRROR":
                fp_mirror += 1
        elif y == 0 and not pred:
            tn += 1
        else:
            fn += 1
    tpr = tp / (tp + fn)
    fpr = fp / (fp + tn)
    prec = tp / (tp + fp)
    f1 = 2 * prec * tpr / (prec + tpr)
    op = {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "tpr_pct": round(tpr * 100.0, 2),
        "fpr_pct": round(fpr * 100.0, 2),
        "drop_fpr_pct": round(fp_drop / (fp + tn) * 100.0, 2),
        "redirect_fpr_pct": round(fp_redir / (fp + tn) * 100.0, 2),
        "mirror_fpr_pct": round(fp_mirror / (fp + tn) * 100.0, 2),
        "precision_pct": round(prec * 100.0, 2),
        "f1": round(f1, 4),
    }

    report = {
        "csv_source": str(CSV_PATH.relative_to(ROOT)),
        "total_traces": len(rows),
        "operating_point": op,
        "detectors": {
            "adg": audit_detector(rows, "adg_score"),
            "ovs_flow": audit_detector(rows, "ovs_flow_score"),
            "ewma_raw": audit_detector(rows, "ewma_raw_score"),
            "rate_limiter": audit_detector(rows, "pkt_rate"),
        },
    }
    print(json.dumps({"operating_point": op, "summary": {
        k: {m: v[m] for m in ("unique_thresholds", "mixed_label_tie_groups", "roc_auc", "pr_auc_trapezoidal", "average_precision_stepwise", "tie_sensitivity_ap_min_max")}
        for k, v in report["detectors"].items()
    }}, indent=2))
    # Persist full coordinates alongside verification summary
    AUDIT_OUT.write_text(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

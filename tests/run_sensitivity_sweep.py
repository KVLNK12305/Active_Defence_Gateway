#!/usr/bin/env python3
"""
run_sensitivity_sweep.py

One-at-a-time parameter sensitivity analysis for the ADG scoring pipeline, plus
stratified bootstrap confidence intervals for the default operating point.

The traces are regenerated exactly as in run_offline_calibration.py (same seeds,
class order, and RNG consumption), so the default configuration reproduces the
paper's held-out numbers. Each swept configuration changes a single parameter via
the ADG_TUNE_* environment variables read by adg-xdp/src/tuning.rs; everything
else stays at its paper default.

Outputs (results/sensitivity/):
  sensitivity_results.json   all configs x {dev, test} metrics + bootstrap CIs
  sensitivity_results.csv    flat table of the same
  sensitivity_table.tex      LaTeX table (held-out test split) for the paper
  sensitivity_sweep.png      per-parameter ROC-AUC / F1 / FPR curves
"""

import argparse
import csv
import json
import os
import random
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_offline_calibration as cal  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "results" / "sensitivity"
DEV_SEED, TEST_SEED = 1001, 20261129

CLASSES = [
    "A_benign_web", "A2_benign_cdn_multi", "B_benign_bulk_F", "C_benign_healthcheck",
    "D_benign_udp_quic", "E_benign_server_synack",
    "K_benign_mtu_frag", "K2_benign_allowlist_vpn", "L_benign_discovery_burst",
    "F_attack_syn_scan", "G_attack_syn_flood", "H_attack_pulsing_scan",
    "I_attack_frag_flood", "J_attack_stealth_sweep",
    "M_attack_ack_padded_syn", "N_attack_l7_slow_drip",
    "O_attack_low_slow_scan", "Q_attack_padded_horiz_sweep",
]

DEFAULTS = {
    "MIN_TCP_SAMPLES": 20, "MIN_PKTS_FOR_FRAG": 10, "MIN_FRAG_BURST": 5,
    "GAMMA_SCALE": 1.0,
    "OMEGA_DEST": 0.85, "OMEGA_PORT": 0.88, "OMEGA_FAIL": 0.82, "OMEGA_CENT": 0.40,
    "CENT_NORM_BYTES": 12000, "MIN_DEST_FANOUT": 2, "MIN_PORT_SCAN_PORTS": 5,
    "MIN_RST_SAMPLES": 5,
}
GAMMA_DEFAULTS = {"GAMMA_HIGH": 0.35, "GAMMA_LOW": 0.20, "GAMMA_IDLE": 0.12}

# (parameter, paper symbol, values). GAMMA_SCALE scales all three EWMA rates jointly.
GRID = [
    ("MIN_TCP_SAMPLES", r"$N_{\mathrm{tcp}}$ floor", [5, 10, 15, 20, 25, 30, 40]),
    ("GAMMA_SCALE", r"$\gamma_{\mathrm{up}}$ scale", [0.5, 0.75, 1.0, 1.5, 2.0]),
    ("OMEGA_DEST", r"$\omega_{\mathrm{dest}}$", [0.70, 0.75, 0.80, 0.85, 0.90, 0.95]),
    ("OMEGA_PORT", r"$\omega_{\mathrm{port}}$", [0.70, 0.75, 0.80, 0.88, 0.90, 0.95]),
    ("OMEGA_FAIL", r"$\omega_{\mathrm{fail}}$", [0.70, 0.75, 0.80, 0.82, 0.90, 0.95]),
    ("OMEGA_CENT", r"$\omega_{\mathrm{cent}}$", [0.20, 0.30, 0.40, 0.50, 0.60, 0.80]),
    ("CENT_NORM_BYTES", r"$D_{\mathrm{out}}$ norm (B)", [6000, 9000, 12000, 18000, 24000]),
    ("MIN_DEST_FANOUT", r"$n_{\mathrm{ip}}$ gate", [1, 2, 3, 4]),
    ("MIN_PORT_SCAN_PORTS", r"$n_{\mathrm{port}}$ gate", [3, 4, 5, 6, 8]),
    ("MIN_RST_SAMPLES", r"$n_{\mathrm{rst}}$ gate", [3, 5, 8]),
    ("MIN_PKTS_FOR_FRAG", r"$N_{\mathrm{pkt}}$ frag floor", [5, 10, 20]),
    ("MIN_FRAG_BURST", r"$N_{\mathrm{frag}}$ burst", [3, 5, 8]),
]


def build_traces(seed, trials):
    """Mirror evaluate_split(): identical RNG consumption -> identical traces."""
    rng = random.Random(seed)
    traces = []
    for cls_name in CLASSES:
        for _ in range(trials):
            is_attack, eval_idx, windows = cal.generate_trace(cls_name, rng)
            traces.append((cls_name, is_attack, eval_idx, cal.serialize_windows(windows)))
    return traces


def env_for(param, value):
    env = dict(os.environ)
    env["ADG_FRAG_ALLOWLIST"] = "10.0.50.0/24"
    for k in list(env):
        if k.startswith("ADG_TUNE_"):
            del env[k]
    if param == "GAMMA_SCALE":
        for k, v in GAMMA_DEFAULTS.items():
            env[f"ADG_TUNE_{k}"] = repr(min(1.0, v * value))
    elif param is not None:
        env[f"ADG_TUNE_{param}"] = str(value)
    return env


def replay(inp, env):
    proc = subprocess.run([str(cal.REPLAY_BIN), "--ablation", "full"], input=inp, text=True,
                          capture_output=True, check=True, env=env)
    out = []
    for line in proc.stdout.splitlines():
        if line.startswith("RESULT "):
            _, _ts, _ip, trust, risk, action = line.split()
            out.append((int(trust), int(risk), action))
    return out


def assert_overrides_reach_binary():
    """Guard against a silent no-op sweep: one trust and one risk override must
    each change the replay output on a trace that exercises that path."""
    rng = random.Random(5)
    probes = [("Q_attack_padded_horiz_sweep", "OMEGA_PORT", 0.3),
              ("F_attack_syn_scan", "MIN_TCP_SAMPLES", 1000)]
    for cls_name, param, value in probes:
        _, eval_idx, windows = cal.generate_trace(cls_name, rng)
        inp = cal.serialize_windows(windows)
        base = replay(inp, env_for(None, None))[eval_idx]
        tuned = replay(inp, env_for(param, value))[eval_idx]
        if base == tuned:
            sys.exit(f"ADG_TUNE_{param} had no effect on {cls_name} ({base}); "
                     "rebuild adg-replay (cargo build --release) before sweeping.")


def score_traces(traces, env, pool):
    results = list(pool.map(lambda t: replay(t[3], env), traces))
    recs = []
    for (cls_name, is_attack, eval_idx, _), res in zip(traces, results):
        t_idx = eval_idx if eval_idx >= 0 else len(res) - 1
        trust, risk, action = res[t_idx]
        recs.append({
            "cls": cls_name, "malicious": is_attack, "action": action,
            "flag": action != "ALLOW",
            "score": max((100.0 - trust) / 100.0, risk / 100.0),
        })
    return recs


def summarize(recs):
    tp = sum(r["malicious"] and r["flag"] for r in recs)
    fp = sum((not r["malicious"]) and r["flag"] for r in recs)
    tn = sum((not r["malicious"]) and not r["flag"] for r in recs)
    fn = sum(r["malicious"] and not r["flag"] for r in recs)
    m = cal.metrics_from_cm(tp, fp, tn, fn)
    neg = fp + tn
    drop_fp = sum((not r["malicious"]) and r["action"] == "DROP" for r in recs)
    roc = cal.roc_pr_sweep(recs, "score")
    return {
        "tpr_pct": m["tpr_pct"], "fpr_pct": m["fpr_pct"], "precision_pct": m["precision_pct"],
        "f1": m["f1"], "drop_fpr_pct": round(100.0 * drop_fp / neg, 2) if neg else 0.0,
        "roc_auc": roc["roc_auc"], "pr_auc": roc["pr_auc"], "ap": roc["average_precision"],
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
    }


def bootstrap_ci(recs, n_boot, seed=7):
    """Stratified (by label) percentile bootstrap for ROC-AUC, AP, F1, TPR, FPR."""
    rng = random.Random(seed)
    pos = [r for r in recs if r["malicious"]]
    neg = [r for r in recs if not r["malicious"]]
    draws = {k: [] for k in ("roc_auc", "ap", "f1", "tpr_pct", "fpr_pct")}
    for _ in range(n_boot):
        sample = [rng.choice(pos) for _ in pos] + [rng.choice(neg) for _ in neg]
        s = summarize(sample)
        for k in draws:
            draws[k].append(s[k])
    ci = {}
    for k, vals in draws.items():
        vals.sort()
        lo, hi = vals[int(0.025 * n_boot)], vals[min(n_boot - 1, int(0.975 * n_boot))]
        ci[k] = [round(lo, 4), round(hi, 4)]
    return ci


def write_tex(rows, path):
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{One-at-a-time parameter sensitivity on the held-out test split ($n=360$). "
        r"Each row varies one parameter, all others at defaults (bold). Ranges give min--max over the swept values.}",
        r"\label{tab:sensitivity}",
        r"\footnotesize",
        r"\begin{tabular}{@{}llccc@{}}",
        r"\toprule",
        r"Parameter & Swept values & ROC-AUC & F1 & FPR [\%] \\",
        r"\midrule",
    ]
    for param, sym, values in GRID:
        sub = [r for r in rows if r["param"] == param and r["split"] == "test"]
        vals = ", ".join((rf"\textbf{{{v:g}}}" if v == DEFAULTS[param] else f"{v:g}") for v in values)
        rng = lambda k, fmt: f"{min(r[k] for r in sub):{fmt}}--{max(r[k] for r in sub):{fmt}}"
        lines.append(f"{sym} & {vals} & {rng('roc_auc', '.3f')} & {rng('f1', '.3f')} & {rng('fpr_pct', '.1f')} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}", ""]
    path.write_text("\n".join(lines))


def plot(rows, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    n = len(GRID)
    cols = 4
    fig, axes = plt.subplots((n + cols - 1) // cols, cols, figsize=(14, 3.0 * ((n + cols - 1) // cols)))
    for ax, (param, sym, values) in zip(axes.flat, GRID):
        sub = sorted((r for r in rows if r["param"] == param and r["split"] == "test"), key=lambda r: r["value"])
        xs = [r["value"] for r in sub]
        ax.plot(xs, [r["roc_auc"] for r in sub], "o-", label="ROC-AUC")
        ax.plot(xs, [r["f1"] for r in sub], "s-", label="F1")
        ax.plot(xs, [r["fpr_pct"] / 100.0 for r in sub], "^-", label="FPR")
        ax.axvline(DEFAULTS[param], color="grey", ls=":", lw=1)
        ax.set_title(sym, fontsize=10)
        ax.set_ylim(0, 1)
        ax.grid(alpha=0.3)
    for ax in list(axes.flat)[n:]:
        ax.axis("off")
    axes.flat[0].legend(fontsize=8, loc="lower right")
    fig.suptitle("ADG one-at-a-time parameter sensitivity (held-out test, n=360; dotted = default)")
    fig.tight_layout()
    fig.savefig(path, dpi=200)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=20)
    ap.add_argument("--bootstrap", type=int, default=2000)
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 4)
    args = ap.parse_args()

    if not cal.REPLAY_BIN.exists():
        sys.exit(f"Missing {cal.REPLAY_BIN}; run: cd adg-xdp && cargo build --release")

    assert_overrides_reach_binary()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    splits ={"dev": build_traces(DEV_SEED, args.trials), "test": build_traces(TEST_SEED, args.trials)}

    rows = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        base = {s: score_traces(t, env_for(None, None), pool) for s, t in splits.items()}
        baseline = {s: summarize(r) for s, r in base.items()}
        print(f"default test: {baseline['test']}")
        for param, _sym, values in GRID:
            for v in values:
                for s, traces in splits.items():
                    m = baseline[s] if v == DEFAULTS[param] else summarize(score_traces(traces, env_for(param, v), pool))
                    rows.append({"param": param, "value": v, "split": s, "is_default": v == DEFAULTS[param], **m})
                t = rows[-1]
                print(f"{param:>20}={v:<8g} test AUC={t['roc_auc']:.4f} F1={t['f1']:.4f} "
                      f"TPR={t['tpr_pct']:.1f} FPR={t['fpr_pct']:.1f} DROP-FPR={t['drop_fpr_pct']:.1f}")

    ci = {s: bootstrap_ci(base[s], args.bootstrap) for s in base}

    (OUT_DIR / "sensitivity_results.json").write_text(json.dumps({
        "dev_seed": DEV_SEED, "test_seed": TEST_SEED, "trials_per_class": args.trials,
        "bootstrap_resamples": args.bootstrap, "defaults": DEFAULTS, "gamma_defaults": GAMMA_DEFAULTS,
        "baseline": baseline, "baseline_ci95": ci, "rows": rows,
    }, indent=2))
    with open(OUT_DIR / "sensitivity_results.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    write_tex(rows, OUT_DIR / "sensitivity_table.tex")
    plot(rows, OUT_DIR / "sensitivity_sweep.png")
    print("bootstrap 95% CI (test):", ci["test"])
    print(f"wrote {OUT_DIR}")


if __name__ == "__main__":
    main()

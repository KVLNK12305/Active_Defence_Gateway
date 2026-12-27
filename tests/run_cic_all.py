#!/usr/bin/env python3
"""
run_cic_all.py

Runs the frozen ADG scorer over all five CIC-IDS2017 days with pre- and post-run
checks, and writes one manifest describing exactly what was run.

Protocol (see docs/cic_ids2017_eval.md):
  * Wednesday and Friday are development days: the initiator-attributed reset rule
    was designed after seeing them.
  * Monday (benign only), Tuesday, and Thursday are held out. The scorer was frozen
    at git tag `cic-holdout-freeze` before they were evaluated; this script refuses
    to run if the scorer sources differ from that tag.

Checks before any run:
  * scorer sources (adg-xdp/) and the PCAP converter identical to the freeze tag;
    release binary rebuilt;
  * each capture exists, is pcap/pcapng, and its first packet falls on the date of
    its label file; size and SHA-256 are recorded.
Checks after each run:
  * the capture covers the labelled day (last window ends after the last labelled
    flow starts), so a truncated download cannot pass silently;
  * on attack days, >= 99% of attack flows align with traffic from their source;
  * Wednesday/Friday packet counts equal those of the earlier development runs.

Usage:
  .venv/bin/python tests/run_cic_all.py                    # all five days
  .venv/bin/python tests/run_cic_all.py --days monday thursday
  .venv/bin/python tests/run_cic_all.py --days monday --check-only   # verify a download
"""

import argparse
import contextlib
import csv
import hashlib
import io
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import pcap_to_replay as p2r  # noqa: E402
import run_cic_eval as cic  # noqa: E402

FREEZE_TAG = "cic-holdout-freeze"
FROZEN_PATHS = ("adg-xdp/", "tests/pcap_to_replay.py")
DAYS = {
    # day: (pcap file name, label csv, UTC date, role, expected packets or None)
    "monday": ("Monday-WorkingHours.pcap", "monday.csv", "2017-07-03", "held-out", None),
    "tuesday": ("Tuesday-WorkingHours.pcap", "tuesday.csv", "2017-07-04", "held-out", None),
    "wednesday": ("Wednesday-workingHours.pcap", "wednesday.csv", "2017-07-05", "development", 13_788_878),
    "thursday": ("Thursday-WorkingHours.pcap", "thursday.csv", "2017-07-06", "held-out", None),
    "friday": ("Friday-WorkingHours.pcap", "friday.csv", "2017-07-07", "development", 9_997_874),
}


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)


def check_frozen():
    if git("rev-parse", "-q", "--verify", f"refs/tags/{FREEZE_TAG}").returncode != 0:
        sys.exit(f"tag {FREEZE_TAG} not found")
    # The scorer and the converter that produces its input are both frozen.
    diff = git("diff", "--stat", FREEZE_TAG, "--", *FROZEN_PATHS).stdout.strip()
    if diff:
        sys.exit(f"scorer sources differ from {FREEZE_TAG}; refusing to run held-out days:\n{diff}")
    build = subprocess.run(["cargo", "build", "--release"], cwd=ROOT / "adg-xdp",
                           capture_output=True, text=True)
    if build.returncode != 0:
        sys.exit(f"cargo build --release failed:\n{build.stderr[-2000:]}")
    return {"freeze_tag": FREEZE_TAG,
            "freeze_commit": git("rev-list", "-n", "1", FREEZE_TAG).stdout.strip(),
            "head_commit": git("rev-parse", "HEAD").stdout.strip()}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 24), b""):
            h.update(chunk)
    return h.hexdigest()


def label_span(csv_path):
    """(first, last) labelled flow start as UTC datetimes, and whether any attack labels exist."""
    first = last = None
    attacks = False
    with open(csv_path, newline="", encoding="utf-8", errors="replace") as f:
        rdr = csv.DictReader(f)
        for row in rdr:
            ts = datetime.strptime(row["Timestamp"], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
            first = ts if first is None or ts < first else first
            last = ts if last is None or ts > last else last
            attacks = attacks or row["Label"] != "BENIGN"
    return first, last, attacks


def preflight(day, pcap_dir, label_dir, do_hash):
    name, labels, date, role, _ = DAYS[day]
    pcap, csv_path = pcap_dir / name, label_dir / labels
    for p in (pcap, csv_path):
        if not p.exists():
            sys.exit(f"[{day}] missing {p}")
    with open(pcap, "rb") as f:
        magic = f.read(4)
    if magic != p2r.PCAPNG_SHB and magic not in p2r.PCAP_MAGICS:
        sys.exit(f"[{day}] {pcap} is not a pcap/pcapng file (magic {magic.hex()})")
    first_ts, _ = next(iter(p2r.read_packets(pcap)))
    first_date = datetime.fromtimestamp(first_ts / 1e9, timezone.utc).date().isoformat()
    if first_date != date:
        sys.exit(f"[{day}] first packet is on {first_date}, labels are for {date}: wrong file?")
    lab_first, lab_last, attacks = label_span(csv_path)
    if lab_first.date().isoformat() != date:
        sys.exit(f"[{day}] label file starts on {lab_first.date()}, expected {date}")
    info = {"role": role, "pcap": _repo_rel(pcap), "pcap_bytes": pcap.stat().st_size,
            "labels": _repo_rel(csv_path), "first_packet_utc": datetime.fromtimestamp(first_ts / 1e9, timezone.utc).isoformat(),
            "labels_first_flow_utc": lab_first.isoformat(), "labels_last_flow_utc": lab_last.isoformat(),
            "has_attack_labels": attacks}
    if do_hash:
        print(f"[{day}] hashing {pcap.name} ...", file=sys.stderr)
        info["pcap_sha256"] = sha256(pcap)
    return info


def _repo_rel(path):
    """Path relative to the repository root when it lies inside it, so the
    manifest does not record the machine's home directory."""
    path = Path(path).absolute()
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def run_one(day, info, out_root, extra):
    out_dir = out_root / f"{day}{extra.get('suffix', '')}"
    argv = ["--pcap", str(ROOT / info["pcap"]), "--labels", str(ROOT / info["labels"]), "--name", day, "--out-dir", str(out_dir),
            *extra.get("args", [])]
    print(f"[{day}] run_cic_eval {' '.join(extra.get('args', [])) or '(defaults)'}", file=sys.stderr)
    log = io.StringIO()
    with contextlib.redirect_stdout(log):
        summary = cic.main(argv)
    (out_dir / "console.txt").write_text(log.getvalue())
    return summary


def postcheck(day, info, summary):
    problems = []
    conv = summary["conversion"]
    end_ns = conv["t0_ns"] + conv["windows"] * cic.WINDOW_NS
    last_flow_ns = int(datetime.fromisoformat(info["labels_last_flow_utc"]).timestamp() * 1e9)
    if end_ns < last_flow_ns:
        problems.append(f"capture ends {(last_flow_ns - end_ns) / 1e9:.0f} s before the last labelled flow (truncated?)")
    expected = DAYS[day][4]
    if expected is not None and conv["packets"] != expected:
        problems.append(f"packet count {conv['packets']} != {expected} from the development runs")
    if not summary.get("benign_only"):
        hit = (summary["clock_alignment"]["candidates_top5"] or [{}])[0].get("hit", 0)
        if hit < 0.99:
            problems.append(f"only {hit:.1%} of attack flows align with traffic")
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--days", nargs="+", choices=list(DAYS), default=list(DAYS))
    ap.add_argument("--pcap-dir", type=Path, default=ROOT / "data" / "cic-ids2017" / "pcap")
    ap.add_argument("--label-dir", type=Path, default=ROOT / "data" / "cic-ids2017" / "improved")
    ap.add_argument("--out", type=Path, default=ROOT / "results" / "cic_ids2017" / "final")
    ap.add_argument("--no-hash", action="store_true", help="skip SHA-256 of the captures")
    ap.add_argument("--check-only", action="store_true", help="verify the captures and exit without running")
    args = ap.parse_args(argv)

    code = check_frozen()
    print(f"scorer frozen at {code['freeze_commit'][:10]} ({FREEZE_TAG}); HEAD {code['head_commit'][:10]}",
          file=sys.stderr)
    inputs = {d: preflight(d, args.pcap_dir, args.label_dir, not args.no_hash) for d in args.days}
    for d, info in inputs.items():
        print(f"[{d}] OK  {info['role']:11} {info['pcap_bytes'] / 1e9:6.2f} GB  first packet {info['first_packet_utc']}",
              file=sys.stderr)

    if args.check_only:
        print("check only: all requested captures look right", file=sys.stderr)
        return 0
    args.out.mkdir(parents=True, exist_ok=True)
    manifest_path = args.out / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {"days": {}}
    manifest["code"] = code
    failed = False
    for d, info in inputs.items():
        runs = {"default": run_one(d, info, args.out, {})}
        if info["has_attack_labels"]:
            runs["attempted_benign"] = run_one(d, info, args.out, {"suffix": "_attempted_benign",
                                                                   "args": ["--attempted", "benign", "--sflow", ""]})
        problems = postcheck(d, info, runs["default"])
        failed = failed or bool(problems)
        manifest["days"][d] = {**info, "postcheck_problems": problems,
                               "run_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                               "outputs": sorted(str(p.relative_to(ROOT)) for p in args.out.glob(f"{d}*/summary.json"))}
        a = runs["default"]["detectors"]["adg"]
        print(f"[{d}] ADG TPR={a['tpr_pct']}% FPR={a['fpr_pct']}% AUC={a['roc_auc']}  "
              f"{'POSTCHECK FAILED: ' + '; '.join(problems) if problems else 'postcheck OK'}", file=sys.stderr)
        manifest_path.write_text(json.dumps(manifest, indent=2))
    print(f"wrote {manifest_path}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

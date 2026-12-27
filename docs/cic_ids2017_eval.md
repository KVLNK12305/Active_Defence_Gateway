# Evaluating ADG on CIC-IDS2017

This runs the unmodified ADG scorer (`adg-replay`, paper defaults) over the public
CIC-IDS2017 captures and scores it against the dataset's flow labels.

## 1. Get the data

Register at the UNB CIC site (CIC-IDS2017 page) and download:

- `PCAPs/` — `Monday-WorkingHours.pcap` … `Friday-WorkingHours.pcap` (~50 GB total;
  Wednesday and Friday are the most useful).
- `GeneratedLabelledFlows.zip` (the "TrafficLabelling" CSVs). These include
  `Source IP` and `Timestamp`. The `MachineLearningCSV` files do **not** contain IPs
  and cannot be used.

Optionally use the corrected labels from Engelen et al., "Troubleshooting an
intrusion detection dataset: the CICIDS2017 case study" (IEEE SPW/WTMC 2021). They
fix known CICFlowMeter labelling errors and give full-resolution timestamps. Reviewers
know about the original labels' problems, so citing and using the corrected set helps.

The improved version (Engelen et al., CNS 2022) needs no registration:

```bash
mkdir -p data/cic-ids2017/improved && cd data/cic-ids2017/improved
curl -LO https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip
unzip CICIDS2017_improved.zip wednesday.csv friday.csv
```

Its timestamps have microsecond resolution (UTC), and attack flows without a malicious
payload are labelled `<attack> - Attempted`. `--attempted attack` (default) folds them
into their attack; `--attempted benign` treats them as benign. Report both.

The PCAPs themselves are only distributed by UNB, behind its registration form.

Put everything under `data/cic-ids2017/` (git-ignored).

## 2. Run

```bash
cd adg-xdp && cargo build --release && cd ..
.venv/bin/python tests/run_cic_eval.py \
  --pcap data/cic-ids2017/Friday-WorkingHours.pcap \
  --labels data/cic-ids2017/TrafficLabelling/Friday-*.csv \
  --name friday
```

About 1–2 minutes per day. Outputs go to `results/cic_ids2017/<name>/`:
`summary.json` (tracked), plus `host_windows.csv` and `windows.csv` (ignored).

## 3. What the numbers mean

- **Unit of evaluation:** one monitored host in one 2 s window. A window is an attack
  if any non-BENIGN flow from that source overlaps it. By default only windows in
  which the host sent traffic are scored (`--include-idle` to change).
- **Monitored hosts:** the victim LAN `192.168.10.0/24` and `172.16.0.1`, the
  firewall address the external attackers appear as.
- **Clock alignment:** CSV times are local and inconsistently formatted, so the
  offset is estimated automatically and printed with its runner-up. If the best
  candidate aligns <50 % of attack flows, the script warns. Check it before trusting
  results.
- **Episodes:** contiguous attack flows per (source, label), merged across gaps of
  ≤10 s. An episode counts as detected if any of its windows is flagged; latency is
  measured from episode start.
- **Baselines:** packet-rate (≥50 pkts/2 s) and OVS flow-counter (≥0.35), with the
  thresholds dev-tuned on the synthetic split. Nothing is tuned on CIC data.
- **`--grace-windows N`:** drops N benign windows after each episode, so EWMA recovery
  is not counted as a false positive. Report strict (0) and graced results side by side.

## Known behaviour to expect

- Hosts *under* attack reply with RSTs, which raise their noisy-OR failure term, so
  victims (e.g. `192.168.10.50`) are escalated to `MIRROR` during scans and floods.
  These count as false positives against CIC labels. Report them separately.
- L7 attacks (web brute force, XSS, SQLi, Heartbleed, slow HTTP) are outside ADG's
  L3/L4 telemetry and are expected to be missed, as the paper's limitations say.

## Final protocol (all five days)

Wednesday and Friday are **development** days: the initiator-attributed reset rule
(commit 92549f1) was designed after seeing them. Monday (benign only), Tuesday and
Thursday are **held out**: the scorer and the PCAP converter were frozen at git tag
`cic-holdout-freeze` before those captures were evaluated.

Put the five captures in `data/cic-ids2017/pcap/` (git-ignored) and run:

```bash
.venv/bin/python tests/run_cic_all.py --days monday --check-only   # verify one download
.venv/bin/python tests/run_cic_all.py                               # all five days
```

`run_cic_all.py` refuses to run if `adg-xdp/` or `tests/pcap_to_replay.py` differ from
the tag, checks that each capture's first packet falls on its label day, records size
and SHA-256, and after each run checks that the capture covers the labelled day, that
attack flows align, and that Wednesday/Friday packet counts match the development runs.
Results and `manifest.json` go to `results/cic_ids2017/final/`.

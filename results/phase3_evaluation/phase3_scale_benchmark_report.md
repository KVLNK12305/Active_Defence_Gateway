# ADG Phase 3: Active Deception Scaling & Stress Benchmark Report

## 1. Executive Summary
This report documents measured micro-benchmark and loopback scaling characteristics across four Phase 3 benchmarks (`services/tarpit.py`, `controller/mtd.py`, `MockSwitch`, and `services/honeypot.py`) on 2026-12-27 07:15:14.

## 2. Empirical Scaling Summary

- **TCP Tarpit (`selectors` single-thread event loop):** Enforced strict concurrency (`peak_active <= max_connections` and `accepted <= max_connections`) across all tested caps up to `1000` concurrent connections (peak active `1000`, accepted `1000/1000`).
- **MTD Session Rotation (`MockSwitch`):** Rotated `10` sessions (40 rules: 20 Priority-160 + 20 Priority-150) in `2.167` ms, `100` sessions in `34.157` ms, `500` sessions in `143.983` ms, up to `5000` sessions (20000 rules) in `4170.521` ms (rollback `6071.777` ms).
- **MockSwitch Table Depth:** Mean lookup `5296.29` us (p95 `6160.61` us) at `25001` rules (controller dict simulation, not hardware ASIC TCAM).
- **Honeypot (`ThreadingHTTPServer`, loopback):** `2550.6` req/s at `200` workers (`18.44` ms mean, `100.0%` success).

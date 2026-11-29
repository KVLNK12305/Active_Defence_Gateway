# ADG Phase 3: Active Deception Scaling & Stress Benchmark Report

## 1. Executive Summary
This report documents measured micro-benchmark and loopback scaling characteristics across four Phase 3 benchmarks (`services/tarpit.py`, `controller/mtd.py`, `MockSwitch`, and `services/honeypot.py`) on 2026-11-29 15:56:59.

## 2. Empirical Scaling Summary

- **TCP Tarpit (`selectors` single-thread event loop):** Enforced strict concurrency (`peak_active <= max_connections` and `accepted <= max_connections`) across all tested caps up to `1000` concurrent connections (peak active `1000`, accepted `1000/1000`).
- **MTD Session Rotation (`MockSwitch`):** Rotated `10` sessions (40 rules: 20 Priority-160 + 20 Priority-150) in `2.060` ms, `100` sessions in `28.487` ms, `500` sessions in `146.174` ms, up to `5000` sessions (20000 rules) in `3313.509` ms (rollback `5547.651` ms).
- **MockSwitch Table Depth:** Mean lookup `0.51` us (p95 `0.82` us) at `25001` rules (controller dict simulation, not hardware ASIC TCAM).
- **Honeypot (`ThreadingHTTPServer`, loopback):** `2607.6` req/s at `200` workers (`18.08` ms mean, `100.0%` success).

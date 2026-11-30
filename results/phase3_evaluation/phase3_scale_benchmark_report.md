# ADG Phase 3: Active Deception Scaling & Stress Benchmark Report

## 1. Executive Summary
This report documents measured micro-benchmark and loopback scaling characteristics across four Phase 3 benchmarks (`services/tarpit.py`, `controller/mtd.py`, `MockSwitch`, and `services/honeypot.py`) on 2026-11-30 08:49:14.

## 2. Empirical Scaling Summary

- **TCP Tarpit (`selectors` single-thread event loop):** Enforced strict concurrency (`peak_active <= max_connections` and `accepted <= max_connections`) across all tested caps up to `1000` concurrent connections (peak active `1000`, accepted `1000/1000`).
- **MTD Session Rotation (`MockSwitch`):** Rotated `10` sessions (40 rules: 20 Priority-160 + 20 Priority-150) in `2.922` ms, `100` sessions in `42.638` ms, `500` sessions in `167.719` ms, up to `5000` sessions (20000 rules) in `4172.469` ms (rollback `5986.113` ms).
- **MockSwitch Table Depth:** Mean lookup `5532.14` us (p95 `5755.71` us) at `25001` rules (controller dict simulation, not hardware ASIC TCAM).
- **Honeypot (`ThreadingHTTPServer`, loopback):** `1924.0` req/s at `200` workers (`24.56` ms mean, `100.0%` success).

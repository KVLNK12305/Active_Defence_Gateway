# CPU Benchmark Summary

This rigorous CPU benchmark replaces the historically unsupported 82.4% -> 6.2% claim.

## Methodology
- **Topology:** 3 Controllers, 8 Switches, 16 Hosts.
- **Hardware CPU Allocation:** As per underlying VM/metal running the test.
- **Workload:** 1,000 UDP pkts/s destined to an unknown MAC to guarantee 100% `PacketIn` translation without `FlowMod` caching.
- **Measurement:** `psutil` sampling of `osken-manager` at 100ms intervals over a 30s steady-state window.

## Results

| Config | Trial | PacketIns (30s) | Rate (pkt/s) | Per-Ctl Mean CPU (%) | Agg Mean CPU (%) |
|---|---|---|---|---|---|
| DEDUP_DISABLED | 0 | 242376 | 8079.2 | 99.31 | 297.92 |
| DEDUP_ENABLED | 0 | 1733 | 57.77 | 19.18 | 57.54 |
| DEDUP_DISABLED | 1 | 188618 | 6287.27 | 99.26 | 297.77 |
| DEDUP_DISABLED | 2 | 237146 | 7904.87 | 99.31 | 297.94 |
| DEDUP_DISABLED | 3 | 232964 | 7765.47 | 99.23 | 297.69 |
| DEDUP_DISABLED | 4 | 222905 | 7430.17 | 99.29 | 297.88 |
| DEDUP_DISABLED | 5 | 215631 | 7187.7 | 99.25 | 297.75 |
| DEDUP_ENABLED | 1 | 1760 | 58.67 | 24.44 | 73.32 |
| DEDUP_ENABLED | 2 | 1740 | 58.0 | 25.25 | 75.75 |
| DEDUP_ENABLED | 3 | 1702 | 56.73 | 28.01 | 84.02 |
| DEDUP_ENABLED | 4 | 1706 | 56.87 | 25.47 | 76.41 |
| DEDUP_ENABLED | 5 | 1734 | 57.8 | 26.67 | 80.02 |

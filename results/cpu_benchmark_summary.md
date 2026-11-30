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
| DEDUP_DISABLED | 0 | 243494 | 8116.47 | 99.18 | 297.55 |
| DEDUP_ENABLED | 0 | 1721 | 57.37 | 22.03 | 66.08 |
| DEDUP_DISABLED | 1 | 229808 | 7660.27 | 99.34 | 298.02 |
| DEDUP_DISABLED | 2 | 210721 | 7024.03 | 99.24 | 297.71 |
| DEDUP_DISABLED | 3 | 219966 | 7332.2 | 99.28 | 297.85 |
| DEDUP_DISABLED | 4 | 206826 | 6894.2 | 99.27 | 297.8 |
| DEDUP_DISABLED | 5 | 199331 | 6644.37 | 99.3 | 297.91 |
| DEDUP_ENABLED | 1 | 1672 | 55.73 | 22.67 | 68.02 |
| DEDUP_ENABLED | 2 | 1740 | 58.0 | 22.91 | 68.73 |
| DEDUP_ENABLED | 3 | 1714 | 57.13 | 25.16 | 75.48 |
| DEDUP_ENABLED | 4 | 1705 | 56.83 | 19.96 | 59.87 |
| DEDUP_ENABLED | 5 | 1721 | 57.37 | 19.15 | 57.46 |

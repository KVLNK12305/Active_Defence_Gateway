# veth XDP overhead decomposition

10 interleaved repetitions, 5 s each; mean ± 95% CI.

| Arm | Attach | GRO (rx) | TCP 1 stream [Gbps] | TCP 4 streams [Gbps] | UDP 64 B [kpps rx] | softirq % (TCP1) |
|---|---|---|---|---|---|---|
| No XDP (baseline) | none | off | 76.98 ± 2.18 | 203.37 ± 13.37 | 606.49 ± 4.12 | 20.4 |
| XDP_PASS, native | xdpdrv | off | 12.95 ± 0.29 | 14.00 ± 1.13 | 582.14 ± 12.30 | 81.2 |
| adg-xdp, native | xdpdrv | off | 12.22 ± 0.33 | 12.78 ± 1.61 | 571.50 ± 10.17 | 82.7 |
| adg-xdp, generic | xdpgeneric | off | 47.67 ± 0.74 | 113.73 ± 2.88 | 602.85 ± 2.88 | 68.0 |
| No XDP, GRO flipped | none | on | 78.86 ± 1.16 | 204.31 ± 7.56 | 597.42 ± 22.63 | 20.4 |

Relative to baseline (A):

- XDP_PASS, native: tcp1 -83.2%, tcp4 -93.1%, udp64 -4.0%
- adg-xdp, native: tcp1 -84.1%, tcp4 -93.7%, udp64 -5.8%
- adg-xdp, generic: tcp1 -38.1%, tcp4 -44.1%, udp64 -0.6%
- No XDP, GRO flipped: tcp1 +2.4%, tcp4 +0.5%, udp64 -1.5%

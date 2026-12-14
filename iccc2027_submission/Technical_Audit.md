# Active Defence Gateway (ADG) — Technical Audit & Issue Resolution

This document records the technical verification of Issues **3.A–3.G** against the source tree, test suites, and retained experiment artifacts for finalizing the Master and ICCC 2027 manuscripts.

---

## Issue 3.A: Out-of-Scope `REDIRECT` and `OFPPacketOut` Behavior (Resolved + Residual Exposure Narrowed)

### Root Cause Inspected at `HEAD` (`b2056d5`)
1. **Unprotected-Target Scope Gap:** Previously, [DeceptionScopeConfig.is_in_scope](file:///home/kushal/Projects/Active_Defence_Gateway/controller/policy.py#L69-L83) only excluded OpenFlow ports (`6653/6654`), ARP (`0x0806`), IGMP (`ip_proto=2`), loopback/gateway IPs (`127.0.0.1`, `10.0.0.254`), and `HONEYPOT_IP`. Any `REDIRECT`-tier host sending traffic to arbitrary non-protected hosts/ports (or UDP/ICMP) passed `is_in_scope(...)`, triggered `detector.enforce(..., Action.REDIRECT)`, rewrote `tcp_dst` on `OFPPacketOut`, and bypassed `_allow_bypass_packetout` completely.
2. **Pre-Limiter Logging Overhead:** Inside the out-of-scope `else` branch of `ADGController.packet_in_handler`, `_log_policy()` emitted `PACKET_IN` + 7 `[POLICY]` INFO lines *before* rate-limiting checks, causing log-I/O CPU amplification under varying-port floods.
3. **Deduplication & Map Exhaustion (`pkt_seen` & State Dicts):** Under varying `dst_port` (sequential/randomized port scans) or varying `src_ip`/`eth_src`, `pkt_key = (dpid, in_port, src, dst, eth.ethertype, l3_src, l3_dst, proto, dst_port)` ([adg_controller.py](file:///home/kushal/Projects/Active_Defence_Gateway/controller/adg_controller.py#L457-L468)) intentionally avoids cross-service suppression on legitimate flows, while bounding `pkt_seen` (`_MAX_STATE_ENTRIES = 4,096`), `mac_to_port`, `ip_to_mac`, and `bypass_windows` with expired pruning + `_evict_oldest_half(...)`.
4. **Multi-Source Starvation Order:** `_allow_bypass_packetout(...)` ([adg_controller.py](file:///home/kushal/Projects/Active_Defence_Gateway/controller/adg_controller.py#L54-L82)) checks `host_pps` (`ADG_BYPASS_PACKETOUT_PPS`, default `10/s`) *before* mutating `global_window` (`ADG_BYPASS_GLOBAL_PPS`, default `100/s`), preventing a single spamming `src_ip` from exhausting another source's bypass quota.

### Defensible Code Fixes Implemented & Verified
- Added [DeceptionScopeConfig.is_protected_target](file:///home/kushal/Projects/Active_Defence_Gateway/controller/policy.py#L85-L98), returning `True` iff `ip_proto == 6 and dst_ip == target_ip and dst_port == target_port`.
- Updated [ADGController.packet_in_handler](file:///home/kushal/Projects/Active_Defence_Gateway/controller/adg_controller.py#L517-L576) to require `is_in_scope(...) and is_protected_target(...)` before entering honeypot redirection/MTD pinning; non-protected or out-of-scope `REDIRECT`-tier traffic routes cleanly to the `BYPASS / PACKETOUT` branch where `_allow_bypass_packetout(...)` executes **before** `_log_policy()` INFO emission (incrementing `packet_in_processed` and `bypass_rate_dropped` while skipping `[POLICY]` INFO logs, `OFPMatch`, and `OFPPacketOut`).
- Added regression tests in [test_deception_policy.py](file:///home/kushal/Projects/Active_Defence_Gateway/tests/test_deception_policy.py#L114-L139) and [test_controller_mock.py](file:///home/kushal/Projects/Active_Defence_Gateway/tests/test_controller_mock.py#L660-L705) (`test_redirect_non_protected_target_routes_to_rate_limited_bypass`).

### Honest Residual Constraint Preserved in Both Manuscripts
Because out-of-scope `REDIRECT` packets intentionally install **no** L2 `ALLOW`, Priority-120 `MIRROR`, or Priority-150 `FlowMod` rule in OVS, repeated Priority-0 table-miss floods with varying destination ports still invoke controller `PacketIn` parsing and `bpf()` telemetry lookups prior to bypass capping, and do **not** mirror to `MirrorInspector` (requiring switch-level OVS rules or OpenFlow meters for full datapath shielding). Both manuscripts explicitly document this bound as Limitation (6) alongside the `BYPASS / PACKETOUT` row in `Table II` (Master) / `Table I` (ICCC 2027).

---

## Issue 3.B: Metric Reproducibility & Mathematical Distinctions

- Verified offline held-out evaluation by executing `.venv/bin/python tests/verify_offline_roc_pr.py` over [offline_heldout_360_scores.csv](file:///home/kushal/Projects/Active_Defence_Gateway/results/offline_heldout_360_scores.csv):
  - **Operating point (`n=360`, 18 classes):** `TP=120, FP=17, TN=163, FN=60`, TPR `66.67%`, FPR `9.44%`, `drop_fpr_pct = 0.0%`, `redirect_fpr_pct = 9.44%`, `mirror_fpr_pct = 0.0%`, Precision `87.59%`, F1 `0.7571`.
  - **ROC-AUC (`0.8596`)**, **Trapezoidal PR-AUC (`0.8969`)**, and **Stepwise Average Precision (`0.8858`, tie sensitivity `[0.8826, 0.9115]`)** are kept mathematically distinct (`42` unique scores, `5` mixed-label tie groups for ADG; `123/7/196` thresholds for `ovs_flow`, `ewma_raw`, and `rate_limiter`).
- **Evidence Gap Identified & Corrected:** [results/risk_enforcement_isolation/](file:///home/kushal/Projects/Active_Defence_Gateway/results/risk_enforcement_isolation) is currently empty on disk (prior pre-fix Oct runs were cleaned up and no post-fix JSON was retained). Neither manuscript claims a `"24/24 live trust-vs-risk precedence matrix"` artifact; instead, live Risk=90 Priority-120 `MIRROR` enforcement is cited only from verified `exp4` (`bpftool` Trust=100, Risk=90, `10/10`) and unit tests in `test_deception_policy.py`.

---

## Issue 3.C: Controller Deduplication & `OFPP_FLOOD` Boundary Precision

- Verified counter semantics in [adg_controller.py](file:///home/kushal/Projects/Active_Defence_Gateway/controller/adg_controller.py#L452-L470) and [cpu_benchmark_raw.csv](file:///home/kushal/Projects/Active_Defence_Gateway/results/cpu_benchmark_raw.csv):
  - `packet_in_received` counts all arrivals pre-lookup; `dedup_dropped` counts L3/L4-tuple cache hits; `packet_in_processed` / logged `PACKET_IN` count post-dedup processing.
  - Across all 6 trials (`0..5`), dedup reduced processed/logged `PacketIn` execution by **99.22%** (`7,278.6 -> 57.1/s`) and per-controller CPU by **77.86%** (`99.27% -> 21.98%`); formal Trials `1..5` yield **-99.20%** (`7,111.0 -> 57.0/s`) and **77.87%** CPU reduction (`99.29% -> 21.97%`).
  - Manuscripts explicitly avoid claiming a measured wire-packet or `OFPP_FLOOD` amplification drop because per-switch `PacketIn` breakdowns and `OFPP_FLOOD` `PacketOut` counters were not instrumented.

---

## Issue 3.D: Latency & Failover Interval Distinctions

- Maintained strict separation in both prose and tables across:
  - **`T1->T2` (`PACKET_IN`-to-`FLOW_MOD_SEND`):** `0.624 ms` mean (`0.557 ms` median, `0.380–1.055 ms`) on surviving controller `C2` (`sprint8_newflow_takeover.csv`, `n=5`).
  - **`T2->T3`:** `3.210 ms` mean (`2.875 ms` median).
  - **`T0->T3` (`1,028.513 ms` mean):** Includes `~1.0 s` post-kill settle and wait intervals (`T0->T1 = 1,024.680 ms`).
  - **Evicted Re-Assertion (`exp4`, `n=10`):** `22.221 ms` mean (SD `2.882 ms`).
  - **`Scale-A/B` (`15.374 s` / `14.985 s`):** Explicitly qualified as full script teardown-to-ping wall times, **not** pure controller failover latency.

---

## Issue 3.E: XDP Mode (`xdpdrv` on `veth`) and Throughput Attribution

- Both manuscripts distinguish driver-level virtual Ethernet XDP (`prog/xdp jited` on `veth`, verified `id 91` via `ip -d link`) from `xdpgeneric` and physical NIC DMA/SmartNIC hardware.
- `exp1` single-stream `64 KiB` TCP throughput drop (`52.48 ± 3.93 -> 9.69 ± 0.23 Gbps` on 1,500 B MTU `veth`, 16 unpinned cores, `0.925%` **userspace daemon CPU**) explicitly notes that kernel GSO/GRO/TSO offload fallback vs. per-packet XDP cost was not experimentally isolated.

---

## Issue 3.F: Graduated Integer Trust Score & Noisy-OR Distinction

- Replaced all `"continuous trust score"` wording with **`graduated, piecewise-ramped integer trust score`** (`T_k = round(s_k) in {0..100}`).
- Distinguished noisy-OR weights `omega = (0.85, 0.88, 0.82, 0.40)` from unused legacy linear constants `(0.25, 0.35, 0.25, 0.15)` and from the `R_100 >= 80` detector threshold.

---

## Issue 3.G: Post-Fix Unprivileged Test Suite Reproduction

Executed after final controller and test edits:
- **Python test suite (`tests/run_all_tests.py`):** **208/208 passed** (`0` failed, `0` skipped, `40.617s`).
- **Rust library tests (`cargo test --lib` in `adg-xdp` with `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=env`):** **108/108 passed** (`0` failed; `0` doc-tests).
- **Rust binary tests (`cargo test --bin adg-xdp`):** **134/134 passed** (`0` failed).
*(Both manuscripts update the previous `200/200` claim to `208/208` reflecting the 8 regression tests added across pre-fix/post-fix hardening.)*

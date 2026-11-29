# ADG Phase 3: Active Deception Evaluation Report

**Evaluation Timestamp:** 2026-11-29T10:26:35Z  
**Total Duration:** 1.76 seconds  

---

## 1. Executive Summary

Phase 3 introduces an active deception layer to the Active Defence Gateway (ADG), incorporating transparent OpenFlow honeypot redirection, a lightweight TCP tarpit, and a Moving Target Defense (MTD) mechanism. All evaluations confirm that deception operations execute transparently without disrupting legitimate production traffic or poisoning OpenFlow/OVS MAC learning tables.

| Metric | Target | Measured Result | Status |
| :--- | :--- | :--- | :--- |
| **Redirection Success Rate** | $\ge 99.0\%$ | **100.0%** (1000/1000) | **PASS** |
| **Packet Match Latency (p95)** | $\le 100\,\mu	ext{s}$ | **0.87\,\mu	ext{s}** | **PASS** |
| **Flow Installation Time** | $\le 10\,	ext{ms}$ | **0.273\,	ext{ms}** | **PASS** |
| **Tarpit Concurrency Cap** | Strict Limit | **Enforced** (25 max conn) | **PASS** |
| **Honeypot Response Rate** | $100\%$ | **100.0%** (100/100) | **PASS** |
| **MTD Rotation Transition** | $\le 10\,	ext{ms}$ | **0.363\,	ext{ms}** | **PASS** |
| **MTD Session Preservation** | $100\%$ | **100.0%** | **PASS** |
| **Production Traffic Isolation** | Zero Leakage | **Verified** (-0.009\,\mu	ext{s} delta) | **PASS** |

---

## 2. Component Performance Analysis

### 2.1 Two-Way OpenFlow NAT Redirection
- **Forward Redirection:** Matches `eth_type=0x0800, ip_proto=6, ipv4_src=10.0.0.2, ipv4_dst=10.0.0.1, tcp_dst=80`, rewrites to `hp_mac`, `10.0.0.3`, `hp_port`.
- **Reverse Redirection:** Matches `eth_type=0x0800, ip_proto=6, ipv4_src=10.0.0.3, ipv4_dst=10.0.0.2, tcp_src=hp_port`, rewrites `eth_src=h1_mac`, `ipv4_src=10.0.0.1`, `tcp_src=80`, and outputs explicitly to client port.
- **Latency Distribution:**
  - Min: 0.62 $\mu$s
  - Mean: 0.78 $\mu$s
  - Median: 0.77 $\mu$s
  - p95: 0.87 $\mu$s
  - p99: 0.92 $\mu$s
  - Max: 2.38 $\mu$s

### 2.2 TCP Tarpit Service
- **Concurrency Enforced:** True
- **Connections Accepted:** 25
- **Connections Rejected at Limit:** 10
- **Connections Timed Out:** 25
- **Total Trickle Egress:** 50 bytes

### 2.3 Honeypot HTTP Service
- **Response Success Rate:** 100.0%
- **Mean Response Latency:** 0.4 ms
- **Captured Requests:** 100

### 2.4 Moving Target Defense (MTD)
- **Target Endpoints:** Port 8888 $	o$ Port 8889 $	o$ Port 8890
- **Mean Transition Time:** 0.363 ms (p95: 1.169 ms)
- **Active Sessions Preserved:** 5 (100.0%)

---

## 3. Resource Overhead

- **User CPU Time:** 0.036 s
- **System CPU Time:** 0.023 s
- **Max Resident Set Size (RSS):** 41.74 MB

# **Active Defense Gateway (ADG): Proactive Network Camouflage and Deception in Software-Defined Infrastructures**

[![Tests](https://github.com/KVLNK12305/Active_Defence_Gateway/actions/workflows/tests.yml/badge.svg)](https://github.com/KVLNK12305/Active_Defence_Gateway/actions/workflows/tests.yml)

## **Project Status: Phase 3 Completed (Active Deception & Moving Target Defense)**

The Active Defense Gateway has successfully completed **Phase 3: Active Deception** on top of Phase 1 (Intelligent Trust-Based SDN), Phase 1.5 (Live Network Intelligence), and Phase 2 (Multi-controller High Availability). ADG dynamically misdirects suspicious traffic to honeypots and tarpits, altering what attackers learn during reconnaissance.

### **Phase 3 Accomplishments**
- **Transparent Two-Way OpenFlow Redirection:** 
  - Dynamic forward NAT translating suspicious client connections (`h2 -> h1:80`) to honeypot endpoints (`hp:8888`) at priority 150.
  - Transparent reverse NAT rewriting honeypot responses (`hp:8888 -> h2`) to appear as legitimate production server responses (`h1:80`).
  - **OVS MAC Learning Table Poisoning Defense:** Reverse OpenFlow flows explicitly output to the client's learned physical switch port (`output: client_out_port`), bypassing `OFPP_NORMAL` and guaranteeing production MAC (`h1`) cannot be learned on the honeypot port (`port 3`).
  - **Scoped Deception Policy:** Strict protocol exclusions protecting ARP (`0x0806`), IGMP (`ip_proto=2`), OpenFlow control channels (`6653, 6654`), loop prevention (`hp -> hp`), and non-target traffic.
- **Lightweight TCP Tarpit Service (`services/tarpit.py`):**
  - High-efficiency connection holding daemon designed to stall automated scanners and reconnaissance scripts.
  - Resource safety: Strict concurrency limits (`max_connections=50`), idle timeouts (`5.0s`), maximum duration (`15.0s`), and slow-trickle banner responses.
  - Full metrics instrumentation tracking connections accepted, active, held, timed out, duration expired, and bytes trickled.
- **HTTP / TCP Honeypot Service (`services/honeypot.py`):**
  - Low-interaction web honeypot capturing adversary payloads, HTTP verbs, and headers.
  - Deceptive Apache 2.4 / PHP 7.4 response generation with sub-millisecond response latency.
- **Moving Target Defense (MTD) Mechanism (`controller/mtd.py`):**
  - Periodic and event-driven deception endpoint rotation cycling active honeypot/tarpit ports (e.g., 8888 → 8889 → 8890).
  - **Active Connection Preservation:** Existing established TCP sessions remain registered and mapped to their original targets, keeping reverse flows alive in draining status while shifting new incoming SYNs to the new target.
  - Verified ordered datapath transitions: installs new reverse flows, updates forward flow in-place, and reaps drained targets after expiry.
- **Phase 3 Test & Evaluation Suite:**
  - 179 Python unit & integration tests and 126 Rust core tests with 100% pass rate.
  - Simulated 7×7 exhaustive OpenFlow flow table state transition suite (`tests/test_phase3_transitions.py`).
  - Packet-level validation suite (`tests/test_phase3_integration.py`).
  - Automated benchmark suite (`tests/run_phase3_eval.py`) recording latency, throughput impact, MTD transitions, and resource overhead.

### **Phase 1 & 2 Accomplishments (Foundational)**
- **Observation Plane (eBPF/XDP):** High-performance, in-kernel telemetry tracking packets, bytes, TCP/UDP/ICMP ratios, SYN floods, and **Fragmented Packet (Evasion)** anomalies.
- **Trust Engine (Rust):** A mathematically rigorous, stateless behavioral profiler that translates network telemetry into a dynamic 0-100 `HOST_TRUST` score.
- **Enforcement Plane (Python OS-Ken):** An SDN controller that polls the Trust Engine without executing heavy logic, triggering dynamic OpenFlow `FlowMod` rules.
- **Adaptive Policy States:** Hosts transition dynamically: trust < 40 → `DROP`; 40–69 → `REDIRECT` (deception active) or `MIRROR`; ≥ 70 → `ALLOW`, escalated to `MIRROR` when network risk ≥ 80. Failures fail closed to `DROP`.
- **Background Reconciliation:** Every 2 s the controller re-evaluates trust and risk for all known hosts and updates OpenFlow rules idempotently.
- **Multi-Controller Fault Tolerance (Phase 2):** EQUAL-role controller coordination, failover, and PacketIn deduplication without split-brain anomalies.

---

## **1. Problem Statement**

The evolution of network security has reached a critical inflection point where traditional reactive measures are no longer sufficient to combat the sophistication of modern adversarial tactics. The fundamental architecture of current enterprise networks suffers from a condition known as Static Topology Persistence. In these environments, once an adversary breaches the initial perimeter defense, they encounter an internal landscape that is predictable, unchanging, and largely transparent. Servers maintain fixed IP addresses, critical services listen on standard ports, and the network graph remains consistent over long durations. This structural stability provides a significant asymmetric advantage to the attacker, who can conduct extensive reconnaissance and lateral movement with minimal risk of detection.

Internal reconnaissance is the foundational phase of the cyber kill chain. Attackers utilize automated scanning tools to map the network, identifying live hosts, open ports, and operating system versions. In a static network, the information gathered during this phase remains valid indefinitely. 

Current security solutions fail to address the simultaneous requirements for high-speed packet processing and deep architectural intelligence. Legacy firewalls operate with high performance but lack contextual awareness. Standard responses like "dropping" traffic are binary and provide zero intelligence to the defender.

There is a critical need for a system that can actively deceive attackers, invalidating their reconnaissance data and disrupting the lateral movement process. This project proposes an Active Defense Gateway (ADG) that utilizes Software-Defined Networking (SDN) and kernel-resident eBPF programs to implement "Cognitive Network Camouflage."

## **2. Architecture Overview**

![ADG implemented components](results/Images/adg_architecture.png)

### **2.1 The Three-Plane Security Model**

* **Observation Plane (eBPF/XDP):** Attached to the network interface through XDP, this Rust-based eBPF program parses packet headers (including IPv4 fragmentation flags) and passes every packet on unchanged. It maintains a `HOST_STATS` map tracking granular behaviors like SYN ratios and fragment counts.
* **Control Plane (Rust Userspace):** The "Trust Engine" reads the telemetry, builds a `HostProfile`, and calculates a `TrustScore` (0-100). This score is pinned to a global eBPF map (`/sys/fs/bpf/HOST_TRUST`).
* **Enforcement Plane (SDN Controller):** The Python-based `OS-Ken` controller reads the pinned trust and risk maps via `ctypes`. A stateless `PolicyEngine` determines the action (`ALLOW`, `MIRROR`, `DROP`), and a `FlowInstaller` pushes OpenFlow rules to the switches. The XDP program only observes (`XDP_PASS`); all enforcement happens in Open vSwitch.

## **3. Advanced Threat Mitigation**

The ADG evaluates traffic continuously, allowing it to adapt to complex, multi-stage attacks:

* **SYN-Heavy Traffic:** Detected via the TCP SYN ratio in each 2 s window. A moderate ratio costs 20 points (still `ALLOW`); an aggressive ratio costs 50 points (trust 50 → `MIRROR`). SYN behaviour alone does not lead to `DROP`.
* **Fragmented Packet Evasion (Teardrop / Ping of Death):** Tools like `hping3 -f` use fragmentation to bypass IDSs. ADG's eBPF parser natively detects IPv4 `More Fragments (MF)` flags and non-zero offsets; more than 5% fragmented packets in a window costs 85 points (trust 15 → OpenFlow `DROP`).
* **`MIRROR`:** Traffic keeps flowing and a 128-byte copy is sent to the controller, which currently discards it. No IDS is integrated, so `MIRROR` marks a host but does not inspect or contain its traffic.
* **Known limitation — pulsing attackers:** Trust is computed from the last 2 s window, so it recovers as soon as an attack pauses. Persistent reputation (decay) is not implemented and remains future work.

## **4. Quick Start / Installation**

### **1. Prerequisites**
- **Operating System:** Arch Linux (Kernel with eBPF/XDP support)
- **Rust Toolchain:** `cargo`, `rustc` (nightly toolchain with `rust-src` for Aya)
- **Python Environment:** Python 3.10+ in `.venv` with `os-ken` installed
- **Network Tools:** Open vSwitch (`openvswitch`), Mininet

### **2. Host Setup**
Run the host setup script to install dependencies, configure Open vSwitch, create the dedicated `adg` security group, and enforce persistent traversal permissions (`0750 root:adg`) on `/sys/fs/bpf`:
```bash
sudo ./scripts/setup_host.sh
```
If your user was newly added to the `adg` group, activate group membership in your active shell:
```bash
newgrp adg
```

### **3. Build**
Compile the eBPF observation plane daemon:
```bash
cd adg-xdp
cargo build --release
cd ..
```
*The compiled binary is placed at `adg-xdp/target/release/adg-xdp`.*

### **4. Runtime Startup**
ADG components must be started in the following 3-step order:

1. **Step 1: Start Mininet (Creates Switch and Interface `s1-eth1`)**
   ```bash
   sudo mn --topo single,2 --mac --switch ovs,protocols=OpenFlow13 --controller remote,ip=127.0.0.1,port=6653
   ```
2. **Step 2: Start the Observation Plane Daemon (`adg-xdp`)**
   ```bash
   sudo adg-xdp/target/release/adg-xdp --iface s1-eth1
   ```
   *The Rust daemon runs as root to attach XDP to `s1-eth1` and pin `/sys/fs/bpf/HOST_TRUST` & `/sys/fs/bpf/HOST_RISK` with `0640 root:adg` permissions.*
3. **Step 3: Start the Enforcement Plane Controller (`osken-manager`)**
   ```bash
   osken-manager controller/adg_controller.py
   ```
   *The controller runs as a normal user (in group `adg`), opening the pinned maps read-only (`BPF_F_RDONLY`) and connecting to Open vSwitch.*

### **5. Brief Troubleshooting**
- **Open vSwitch not running:**
  ```bash
  sudo systemctl status ovs-vswitchd.service
  sudo ovs-vsctl show
  ```
- **BPF filesystem permissions:**
  Verify that `/sys/fs/bpf` has mode `0750` and is owned by `root:adg`:
  ```bash
  ls -ld /sys/fs/bpf
  ```
- **Controller permission denied on maps:**
  Verify that your user is in the `adg` group and pinned maps are group-readable:
  ```bash
  id
  ls -la /sys/fs/bpf/HOST_*
  ```
- **Telemetry freshness errors / degraded mode:**
  Check daemon heartbeat freshness in `/run/adg/heartbeat.json`:
  ```bash
  cat /run/adg/heartbeat.json
  ```

### **Phase 3 Active Deception Evaluation**
Run the automated Phase 3 benchmark suite to measure redirection success rate, match latency, tarpit concurrency bounds, MTD rotation time, and production host isolation:
```bash
.venv/bin/python tests/run_phase3_eval.py
```
*Outputs are saved to `results/phase3_evaluation/phase3_metrics.json` and `results/phase3_evaluation/phase3_evaluation_report.md`.*

To run the full unit and integration test suite across Python and Rust:
```bash
.venv/bin/python tests/run_all_tests.py
```

### **Phase 3 Architectural Limitations**
1. **Scoped Single-Destination NAPT Model:** Redirection is intentionally restricted to targeted destination services (e.g. `10.0.0.1:80` -> `10.0.0.3:8888`) rather than arbitrary IP-level full-network proxying. This avoids complexity in reverse translation state while providing strong, verifiable isolation for critical production endpoints.
2. **In-Memory Session State:** Active sessions preserved across MTD target rotations are tracked in the controller process (`MTDManager.active_sessions`). If an individual controller instance crashes or restarts, active sessions on draining targets must either complete before flow expiration or re-establish against the active target.
3. **Switch-Local Port Forwarding:** Reverse-flow MAC protection relies on explicit output to the client's learned physical port (`client_out_port`), which requires the controller to have learned the client's ingress port prior to reverse packet forwarding.
4. **Unencrypted Tarpit Transport:** The current tarpit service issues an unencrypted text banner (e.g. SSH/HTTP simulation) and relies on slow trickle egress; TLS handshake stalling is planned for Phase 4.

## **5. Roadmap**

- [x] **Phase 1:** Intelligent Trust-Based SDN (eBPF Telemetry, Trust Engine, Dynamic OpenFlow)
- [x] **Phase 1.5:** Live Network Intelligence (PerfEventArray Streaming, Network Risk Scoring, Dynamic Security Graph)
- [x] **Phase 2:** Multi-controller SDN (EQUAL-role controllers, failover, PacketIn deduplication; no state synchronization)
- [x] **Phase 3:** Active Deception (Transparent OpenFlow NAT, Tarpits, Honeypots, Moving Target Defense)
- [ ] **Phase 4:** AI-assisted Trust (ML models, anomaly detection enhancements)
- [ ] **Phase 5:** Production Hardening (Scalability tests, Kubernetes deployment)

## **6. License**
Dual MIT/GPL - See individual source files for details.

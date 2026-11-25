# Active Defence Gateway (ADG) - Interactive Technical Manual & Simulator

An interactive, zero-backend React single-page application built with **React**, **Tailwind CSS**, **GSAP** (`@gsap/react`), and **Vite** (managed with **pnpm**) explaining the architecture, closed-loop telemetry pipeline, Moving Target Defense (MTD) dynamics, Two-Way Stateless NAT, TCP Tarpit, benchmarks, and foundational concepts of the Active Defence Gateway (ADG) framework.

## Core Interactive Features

- **GSAP Animated SVG Data Path Visualizer:**
  - Real-time animated packet travel across Client, Kernel XDP Hook, OVS Switch `s1`, and Destinations.
  - Dynamically routes packets based on policy tier:
    - `ALLOW`: Low-latency green flow directly to Production Server (`10.0.0.1:80`).
    - `MIRROR`: Packet splits into two streams (one to Production Server, one to Zeek/Suricata IDS `tap0`).
    - `REDIRECT`: Two-Way NAT packet mutation and diversion to TCP Tarpit (`10.0.0.3:8888`) or HTTP Honeypot (`8080`).
    - `DROP`: Line-rate particle burst vaporization at the Linux driver XDP filter (24 ns rejection).
- **Calibrated Multi-Segment Gauges:**
  - Segmented visual gauges for **Host Trust Score** ($T \in [0, 100]$) and **Threat Risk Score** ($R \in [0, 100]$) with needle tracking.
  - 5 rich scenario presets (*Benign User*, *Stealth Reconnaissance*, *SYN Flood / Tarpit Trigger*, *MTD Target Swap*, *Confirmed Threat*).
  - Live generated OpenFlow 1.3 FlowMod rules with syntax styling.
- **5-Stage Closed-Loop Pipeline Explorer:**
  - Interactive walkthrough across eBPF/XDP Ingress, Shared BPF Maps, Rust EWMA Behavioral Engine, OS-Ken SDN Controller, and OVS Data Plane.
- **MTD & Two-Way NAT 5-Phase Walkthrough:**
  - Demonstrates connection-preserving Priority 160 flow pinning across honeypot rotations (`8888` $\to$ `8889`) and MAC learning table poisoning prevention via `OFPP_IN_PORT`.
- **Bounded Tarpit & Honeypot Dynamics:**
  - Interactive concurrency slider ($C_{\text{max}} = 50$) with surplus probe fast-rejection counter ($<0.1\ \text{ms}$) to guarantee DoS immunity.
  - Live terminal streaming slow byte-trickle banner pacing (`SSH-2.0-OpenSSH_8.9p1...`).
- **Empirical Scalability Matrix:**
  - Real Phase 3 benchmark data (316/316 verified unit tests, 0.84 µs lookup latency, 0.306 ms flow installation, 0.312 ms MTD rotation).
- **Searchable Technical Glossary:**
  - Filterable knowledge base with categories and deep-dive technical definitions (eBPF, XDP, SDN, OpenFlow 1.3, MTD, Two-Way NAT, EWMA, Zero Trust).

## Running Locally

### Development Mode (with Hot Reloading)
```bash
cd web
pnpm install
pnpm run dev
```
Open `http://localhost:5173` in your browser.

### Production Static Build
```bash
cd web
pnpm run build
```
The static site is generated in `web/dist/` and can be served with any static web server:
```bash
python3 -m http.server -d web/dist 8080
```
Or open `web/dist/index.html` directly in your web browser.

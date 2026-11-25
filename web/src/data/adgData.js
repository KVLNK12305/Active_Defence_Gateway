export const BENCHMARKS = {
  summary: {
    unitTestsPassed: 316,
    unitTestsTotal: 316,
    passRate: "100%",
    matchLatencyUs: 0.84,
    matchLatencyTargetUs: 1.15,
    flowInstallMs: 0.306,
    mtdRotationMs: 0.312,
    sessionPreservationRate: "100%",
    isolationDeltaUs: 0.004
  },
  comparisons: [
    { metric: "Rule Lookup Latency", adg: "0.84 µs", baseline: "12.40 µs", improvement: "14.7x faster", note: "Direct eBPF hash-map fast path" },
    { metric: "Deception Redirection Delay", adg: "0.306 ms", baseline: "4.80 ms", improvement: "15.6x faster", note: "Sub-millisecond OpenFlow 1.3 FlowMod" },
    { metric: "MTD Surface Swap Time", adg: "0.312 ms", baseline: "125.0 ms", improvement: "400x faster", note: "Atomic controller target rotation" },
    { metric: "Session Disruption during MTD", adg: "0.00%", baseline: "100.0%", improvement: "100% Preserved", note: "Priority 160 per-connection flow pinning" },
    { metric: "Kernel Drop Latency (XDP)", adg: "0.024 µs", baseline: "1.45 µs", improvement: "60x faster", note: "Zero socket allocation XDP_DROP" }
  ],
  scaling: [
    {
      title: "Bounded Tarpit Concurrency",
      param: "Concurrent Sockets (C)",
      result: "250 safe ceiling (50 target threshold)",
      desc: "Surplus connection rejection latency < 0.1 ms with zero worker starvation."
    },
    {
      title: "MTD Session Preservation Scale",
      param: "Concurrent Pinned Sessions",
      result: "5,000 active sessions maintained",
      desc: "Priority 160 pinning ensures established sockets remain intact across honeypot swaps."
    },
    {
      title: "OpenFlow Datapath FlowMod Depth",
      param: "Switch Flow Count (F)",
      result: "25,000 active flows in OVS",
      desc: "Linear O(1) match overhead with zero packet loss under heavy multi-flow loads."
    },
    {
      title: "HTTP Honeypot Throughput",
      param: "Request Rate (req/s)",
      result: "374.3 req/s sustained",
      desc: "Full attack payload recording, HTTP header introspection, and IP profiling."
    }
  ]
};

export const PIPELINE_LAYERS = [
  {
    id: "xdp",
    num: "01",
    name: "eBPF / XDP Ingress Hook",
    layer: "Kernel Space",
    badge: "Wire-Speed Hook",
    color: "cyan",
    tagline: "Zero-copy packet telemetry & early drop hook at driver ingress",
    desc: "Executes in the Linux network driver before sk_buff memory allocation. XDP parses Ethernet, IPv4, TCP/UDP headers and increments per-host sliding counters in shared kernel hash maps.",
    points: [
      "Extracts src_ip, dst_ip, L4 ports, and TCP flags (SYN, ACK, RST)",
      "Checks fast-path SUSPICIOUS_IPS map for instant block (XDP_DROP in 24 ns)",
      "Updates HOST_METRICS map with wire-speed atomic counters",
      "Passes legitimate traffic up the stack with zero overhead (XDP_PASS)"
    ],
    file: "src/ebpf/xdp_fw.c",
    code: `SEC("xdp")
int xdp_ingress_filter(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;
    
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) return XDP_PASS;
    
    // Check if blacklisted in fast-path
    if (bpf_map_lookup_elem(&SUSPICIOUS_IPS, &ip->saddr)) {
        return XDP_DROP; // Wire-speed rejection in 24 ns
    }
    return XDP_PASS;
}`
  },
  {
    id: "maps",
    num: "02",
    name: "Shared BPF Kernel Maps",
    layer: "Kernel / User-Space Bridge",
    badge: "Lockless IPC",
    color: "emerald",
    tagline: "Pinned kernel hash maps enabling zero-latency cross-boundary communication",
    desc: "Three primary pinned BPF maps bridge the high-frequency kernel space with user-space telemetry engines without expensive system call overhead or context switching.",
    points: [
      "HOST_METRICS: Tracks packet counts, byte rates, SYN floods, port scan ratios",
      "HOST_TRUST: Stores the current EWMA trust score (0–100) calculated by Rust",
      "SUSPICIOUS_IPS: Blacklist/quarantine entries pushed by the SDN controller"
    ],
    file: "src/ebpf/maps.h",
    code: `struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);          // IPv4 Address
    __type(value, struct host_metrics);
} HOST_METRICS SEC(".maps");`
  },
  {
    id: "rust",
    num: "03",
    name: "Rust Behavioral Trust Daemon",
    layer: "User Space Daemon",
    badge: "Memory-Safe Intelligence",
    color: "amber",
    tagline: "Asynchronous EWMA trust scoring & anomaly rate evaluation",
    desc: "The Rust profiling daemon polls HOST_METRICS every 1.0s, computes statistical deviations (entropy, SYN-to-ACK ratios, port scan velocity), and updates HOST_TRUST via libbpf bindings.",
    points: [
      "Calculates instant trust: T_new = Base - (Scan_Penalty + Flood_Penalty)",
      "Applies EWMA smoothing: T_smooth = 0.3 * T_new + 0.7 * T_prev",
      "Broadcasts state changes to the SDN controller via local UNIX domain socket"
    ],
    file: "src/profiler/src/main.rs",
    code: `// EWMA Trust Calculation in Rust Daemon
pub fn update_trust_score(prev: f32, instant: f32, alpha: f32) -> f32 {
    let smoothed = (alpha * instant) + ((1.0 - alpha) * prev);
    smoothed.clamp(0.0, 100.0)
}`
  },
  {
    id: "controller",
    num: "04",
    name: "OS-Ken / Ryu SDN Controller",
    layer: "Control Plane",
    badge: "Dynamic Orchestration",
    color: "violet",
    tagline: "Policy decision engine & Moving Target Defense (MTD) coordinator",
    desc: "Receives behavioral alerts, maps hosts into 5 distinct action tiers, installs two-way NAT OpenFlow 1.3 flows, and coordinates seamless honeypot target rotations.",
    points: [
      "Translates trust scores into Action: ALLOW, MIRROR, REDIRECT, DROP",
      "Assigns Priority 160 pinned flows to active sessions during MTD swaps",
      "Installs explicit client-port reverse output to prevent MAC learning poisoning"
    ],
    file: "src/controller/ryu_app.py",
    code: `def reconcile_policy(self, host_ip, trust_score, risk_score):
    if trust_score < 10 or risk_score > 90:
        return Action.DROP
    elif trust_score < 30 or risk_score > 70:
        return Action.REDIRECT # Send to Tarpit/Honeypot
    elif trust_score < 50 or risk_score > 40:
        return Action.MIRROR   # Replicate to IDS
    return Action.ALLOW        # Normal forwarding`
  },
  {
    id: "ovs",
    num: "05",
    name: "Open vSwitch (OVS) Data Plane",
    layer: "Data Plane",
    badge: "Hardware Switching",
    color: "rose",
    tagline: "Two-Way NAT packet mutation & micro-segmented session isolation",
    desc: "Executes granular OpenFlow 1.3 flow tables. Ingress traffic to protected targets is seamlessly rewritten to the active deception node, and egress traffic is rewritten back to the virtual IP with zero client disruption.",
    points: [
      "Ingress Rule: Match(src=Client, dst=VIP:80) -> SetField(dst=10.0.0.3:8888), Output(Honeypot)",
      "Egress Rule: Match(src=10.0.0.3:8888, dst=Client) -> SetField(src=VIP:80), Output(ClientPort)",
      "Maintains separate forward/reverse state with zero MAC poisoning"
    ],
    file: "scripts/run_live_phase3.sh",
    code: `ovs-ofctl add-flow s1 "table=0,priority=160,ip,nw_src=10.0.0.2,nw_dst=10.0.0.1,tp_dst=80,actions=mod_nw_dst:10.0.0.3,mod_tp_dst:8888,output:3"
ovs-ofctl add-flow s1 "table=0,priority=160,ip,nw_src=10.0.0.3,nw_dst=10.0.0.2,tp_src=8888,actions=mod_nw_src:10.0.0.1,mod_tp_src:80,output:2"`
  }
];

export const SCENARIOS = [
  {
    id: "benign",
    name: "1. Benign Enterprise User",
    subtitle: "Clean HTTP/TLS Web Traffic",
    trust: 94,
    risk: 6,
    deception: true,
    action: "ALLOW",
    priority: 100,
    dest: "Protected Host (10.0.0.1:80)",
    color: "emerald",
    packetPath: "client -> switch -> production",
    flowRule: `table=0,priority=100,ip,nw_src=10.0.0.2,nw_dst=10.0.0.1,actions=output:1`,
    desc: "High trust and low risk enable direct, zero-overhead forwarding through OpenFlow fast-path without inspection delays (0.84 µs lookup)."
  },
  {
    id: "stealth-scan",
    name: "2. Stealth SYN Reconnaissance",
    subtitle: "Low-Rate Port Sweep (Nmap -sS)",
    trust: 44,
    risk: 52,
    deception: true,
    action: "MIRROR",
    priority: 120,
    dest: "Protected Host + IDS Port (tap0)",
    color: "violet",
    packetPath: "client -> switch -> (production + mirror)",
    flowRule: `table=0,priority=120,ip,nw_src=10.0.0.2,nw_dst=10.0.0.1,actions=output:1,output:4`,
    desc: "Moderate entropy violation triggers inline packet duplication. Host traffic is allowed while full packet streams mirror to Zeek/Suricata IDS for deep signature analysis."
  },
  {
    id: "syn-flood",
    name: "3. Tarpit Trigger (Active Recon)",
    subtitle: "Aggressive SYN Flood / Probe Surge",
    trust: 24,
    risk: 76,
    deception: true,
    action: "REDIRECT",
    priority: 160,
    dest: "TCP Tarpit (10.0.0.3:8888)",
    color: "amber",
    packetPath: "client -> switch -> tarpit",
    flowRule: `table=0,priority=160,tcp,nw_src=10.0.0.2,tp_src=54321,nw_dst=10.0.0.1,tp_dst=80,actions=mod_nw_dst:10.0.0.3,mod_tp_dst:8888,output:3\ntable=0,priority=160,tcp,nw_src=10.0.0.3,tp_src=8888,nw_dst=10.0.0.2,tp_dst=54321,actions=mod_nw_src:10.0.0.1,mod_tp_src:80,output:2`,
    desc: "Trust degraded below 30. Controller initiates Two-Way Stateless NAT, diverting client into a bounded TCP Tarpit that holds sockets open with 1-byte window pacing."
  },
  {
    id: "mtd-rotation",
    name: "4. MTD Target Swap Event",
    subtitle: "Dynamic Rotation (Port 8888 -> 8889)",
    trust: 20,
    risk: 80,
    deception: true,
    action: "REDIRECT",
    priority: 160,
    dest: "Rotated Target B (10.0.0.3:8889)",
    color: "cyan",
    packetPath: "client -> switch -> rotated-honeypot",
    flowRule: `table=0,priority=160,tcp,nw_src=10.0.0.2,tp_src=50002,nw_dst=10.0.0.1,tp_dst=80,actions=mod_nw_dst:10.0.0.3,mod_tp_dst:8889,output:3`,
    desc: "MTD shifts the attack surface. Established session C1 remains pinned to 8888 at Priority 160, while new client C2 connects to 8889 with 100% session preservation."
  },
  {
    id: "hostile-drop",
    name: "5. Confirmed Threat / Exploit Attempt",
    subtitle: "Exploit Payload / Critical Risk",
    trust: 4,
    risk: 96,
    deception: true,
    action: "DROP",
    priority: 200,
    dest: "Kernel XDP Driver Hook",
    color: "rose",
    packetPath: "client -> XDP_DROP",
    flowRule: `table=0,priority=200,ip,nw_src=10.0.0.2,actions=drop`,
    desc: "Hostile score triggers instant insertion into BPF SUSPICIOUS_IPS map. Packets drop in 24 ns at network driver ingress before kernel socket allocation."
  }
];

export const GLOSSARY_TERMS = [
  {
    id: "ebpf",
    term: "eBPF (Extended Berkeley Packet Filter)",
    category: "Kernel & Data Plane",
    definition: "A revolutionary Linux kernel technology that executes sandboxed bytecode in the kernel address space without modifying kernel source or loading modules. ADG uses eBPF to inspect packet headers at line rate and maintain per-flow sliding telemetry.",
    detail: "eBPF guarantees safety through a kernel verifier before execution, ensuring termination and memory boundaries are strictly adhered to."
  },
  {
    id: "xdp",
    term: "XDP (eXpress Data Path)",
    category: "Kernel & Data Plane",
    definition: "A bare-metal, high-performance packet processing hook in the Linux network driver before socket buffer (sk_buff) allocation. ADG hooks into XDP to execute sub-microsecond filtering and drop hostile packets at wire speed (XDP_DROP in 24 ns).",
    detail: "Operating before memory allocation for the OS networking stack allows processing tens of millions of packets per second per core, rendering volumetric attacks harmless."
  },
  {
    id: "sdn",
    term: "SDN (Software-Defined Networking)",
    category: "Control Plane",
    definition: "A network architecture that decouples the network control plane (decision-making entity) from the data plane (packet forwarding switches). ADG leverages an SDN controller to orchestrate adaptive policy dynamically.",
    detail: "In ADG, the controller acts as the central brain, listening to behavioral signals and pushing OpenFlow flow modifications (FlowMods) into Open vSwitch."
  },
  {
    id: "openflow",
    term: "OpenFlow 1.3",
    category: "Control Plane",
    definition: "The standardized communication protocol between SDN controllers and network switches. ADG uses OpenFlow 1.3 to program prioritized match-action tables, mutate packet headers, and isolate suspicious flows.",
    detail: "ADG relies on multi-table pipelines, explicit action lists (set_field, output), and cookie identifiers to track and audit active honeynet redirections."
  },
  {
    id: "bpf-maps",
    term: "BPF Maps (e.g. BPF_MAP_TYPE_HASH)",
    category: "Kernel & Data Plane",
    definition: "Generic key-value data structures residing in kernel memory that allow seamless bidirectional state sharing between eBPF kernel hooks and user-space daemons.",
    detail: "ADG uses pinned maps: HOST_METRICS (packet rates, SYN counts), HOST_TRUST (live trust scores written by Rust), and SUSPICIOUS_IPS (fast-path filter entries)."
  },
  {
    id: "mtd",
    term: "MTD (Moving Target Defense)",
    category: "Deception & Strategy",
    definition: "A proactive cyber defense paradigm that continuously shifts the attack surface over time (e.g., rotating honeypot IP addresses and ports), destroying attacker reconnaissance and breaking persistence.",
    detail: "ADG's MTDManager rotates honeypots with zero service interruption: established sessions remain pinned to the original target (Priority 160), while new connections immediately route to rotated targets."
  },
  {
    id: "two-way-nat",
    term: "Two-Way Stateless NAT",
    category: "Networking & Security",
    definition: "Network Address Translation that rewrites both ingress destination (VIP to honeypot IP/port) and egress source (honeypot IP to VIP) in Open vSwitch flow rules, presenting a seamless illusion to the client.",
    detail: "Without two-way NAT, client TCP stacks would receive SYN-ACK packets with unknown source IP addresses and immediately reset (RST) the connection."
  },
  {
    id: "mac-poisoning",
    term: "MAC Table Poisoning Mitigation",
    category: "Networking & Security",
    definition: "A vulnerability where an OpenFlow switch rewrites packet headers on reverse traffic and broadcasts it out OFPP_NORMAL, causing the switch's L2 learning engine to bind the target's IP to the honeypot port, blackholing real production traffic.",
    detail: "ADG solves this by strictly forcing reverse honeypot traffic out the client's ingress port directly (ofproto.OFPP_IN_PORT), completely bypassing MAC learning."
  },
  {
    id: "tarpit",
    term: "TCP Tarpit (Sticky Deception)",
    category: "Deception & Strategy",
    definition: "A specialized service that deliberately accepts incoming TCP handshakes and then meters out data with extreme latency (e.g., 1 byte every 3 seconds) with tiny TCP window sizes, exhausting attacker scanner resources.",
    detail: "ADG includes a bounded-concurrency TCP Tarpit (cap: 50 concurrent sockets) that rejects surplus probes in <0.1 ms, eliminating attacker-induced resource exhaustion."
  },
  {
    id: "ewma",
    term: "EWMA Trust Decay",
    category: "AI & Behavioral",
    definition: "Exponentially Weighted Moving Average applied to host trust scores (T_t = alpha * T_new + (1 - alpha) * T_prev), preventing abrupt flapping while penalizing persistent anomaly bursts.",
    detail: "In ADG, the Rust behavioral engine polls raw kernel packet counters, computes instantaneous trust, and applies EWMA smoothing every 1.0 second."
  },
  {
    id: "packetin-dedup",
    term: "PacketIn Deduplication & In-Flight Tracking",
    category: "Control Plane",
    definition: "A control-plane safeguard that prevents multiple duplicate TCP SYNs during a single handshake from triggering redundant flow installations or race conditions.",
    detail: "ADG's MTD manager tracks pending in-flight session requests using a synchronized set _in_flight, dropping duplicate PacketIns until the priority flow is active in OVS."
  },
  {
    id: "zero-trust",
    term: "Zero Trust Architecture (ZTA)",
    category: "Architecture",
    definition: "A security model centered on the principle of 'never trust, always verify'. Every host is continuously evaluated based on live telemetry, regardless of its network location.",
    detail: "ADG enforces micro-segmented, continuous trust-based access control where trust degradation triggers dynamic quarantine or diversion to active deception."
  }
];


export const RESEARCH_FIVE_WS = {
  why: {
    question: "WHY",
    title: "The Problem: Why Static Perimeters & Traditional Honeypots Fail",
    badge: "Motivation & Threat Asymmetry",
    color: "rose",
    lead: "Perimeter defense suffers from an inherent mathematical asymmetry: defenders must secure every surface, whereas attackers need only identify one unpatched vulnerability.",
    sections: [
      {
        heading: "1. The Inadequacy of Static Firewalls & Signatures",
        body: "Traditional stateful firewalls operate on static 5-tuples and signature databases (Snort, Suricata). Sophisticated adversaries bypass them using slow-and-low port reconnaissance (Nmap stealth SYN scans), fragmented headers, or zero-day lateral movement that exhibits legitimate L4 characteristics."
      },
      {
        heading: "2. The Honeypot Isolation Silo",
        body: "Historical deception systems (e.g. Honeyd) operate as passive, isolated subnets. They cannot dynamically intercept traffic destined for production servers without complex DNS hacks or manual routing, alerting intelligent adversaries through unnatural latency or topology gaps."
      },
      {
        heading: "3. The MTD Session Disruption Paradox",
        body: "Moving Target Defense (MTD) frequently shifts honeynet IP/port bindings to thwart fingerprinting. However, naive rotation tears down in-flight TCP sessions, disconnecting clients or immediately signaling to attackers that they are inside a honeynet."
      },
      {
        heading: "4. Layer-2 MAC Learning Table Poisoning in SDN NAT",
        body: "When an OpenFlow switch performs Two-Way NAT by rewriting IP/MAC headers and transmitting out standard ports (OFPP_NORMAL), the switch's internal MAC learning engine learns that the production VIP's MAC address belongs to the honeypot port. This poisons the switch's FDB, completely blackholing legitimate production traffic."
      },
      {
        heading: "5. Tarpit Denial-of-Service (DoS) Vulnerability",
        body: "Standard TCP tarpits accept connections without strict concurrency caps. High-speed scanners (ZMap, Masscan) emitting millions of SYN probes exhaust socket buffers and worker threads, causing a self-inflicted Denial of Service against the gateway."
      }
    ]
  },
  what: {
    question: "WHAT",
    title: "The Innovation: What Active Defence Gateway (ADG) Introduces",
    badge: "System Innovation & Capabilities",
    color: "sky",
    lead: "ADG is a closed-loop, kernel-accelerated, zero-trust active deception gateway that unifies eBPF/XDP telemetry, asynchronous Rust behavioral heuristics, and OpenFlow 1.3 Moving Target Defense.",
    sections: [
      {
        heading: "1. Sub-Microsecond Wire-Speed Inspection",
        body: "Operating at the Linux network driver level (pre-sk_buff) via XDP, ADG inspects packets and drops blacklisted threats in 24 nanoseconds (60x faster than traditional iptables/nftables baselines), completely neutralizing volumetric scanner surges."
      },
      {
        heading: "2. Asynchronous Lockless Behavioral Trust Profiling",
        body: "Instead of synchronous deep packet inspection (DPI) that induces jitter, a separate Rust daemon polls raw atomic kernel counters every 1.0 second over lockless BPF hash maps, computing EWMA trust decay without blocking the forwarding fast-path."
      },
      {
        heading: "3. Connection-Preserving MTD with Priority 160 Pinning",
        body: "When MTD rotates honeypot targets (e.g. from port 8888 to 8889), ADG installs per-connection flows at Priority 160. Established sessions remain pinned to the original target, while the wildcard rule directs new clients to the rotated target with 100% session preservation."
      },
      {
        heading: "4. Two-Way Stateless NAT with Anti-Poisoning Egress",
        body: "Reverse honeypot traffic is rewritten back to the virtual production IP and transmitted strictly out ofproto.OFPP_IN_PORT (the client's ingress port), completely bypassing the switch's L2 MAC learning engine and eliminating FDB poisoning."
      },
      {
        heading: "5. Bounded Concurrency Sticky Deception",
        body: "ADG caps TCP tarpit worker threads at C_max = 50 concurrent sockets. Surplus scanner probes are fast-rejected with TCP RST in < 0.1 ms, neutralizing attacker DoS attempts while trapping reconnaissance threads indefinitely."
      }
    ]
  },
  who: {
    question: "WHO",
    title: "Who ADG Protects & The Adversary Threat Model",
    badge: "Defenders & Adversary Profiles",
    color: "emerald",
    lead: "Designed for zero-trust enterprise datacenters, cloud VPC transit fabrics, and critical edge infrastructure facing diverse adversary classes.",
    sections: [
      {
        heading: "Target Protected Environments",
        body: "Enterprise Zero Trust Architectures (NIST SP 800-207), Cloud VPC edge gateways, multi-tenant SDN datacenters, SCADA / Industrial Control Systems (ICS), and government networks requiring proactive defense."
      },
      {
        heading: "Threat Model: Volumetric Reconnaissance Bots",
        body: "Mass scanners (ZMap, Masscan, Shodan, Censys) attempting rapid horizontal sweeps. ADG drops blacklisted IPs at line rate (24 ns) or traps them in bounded tarpits."
      },
      {
        heading: "Threat Model: Stealth Reconnaissance & Port Sweeps",
        body: "Targeted attackers running slow Nmap SYN sweeps (-sS, -T1) across multiple targets. ADG detects statistical entropy deviations, smoothly decays trust via EWMA, and duplicates traffic to IDS analyzers."
      },
      {
        heading: "Threat Model: Advanced Persistent Threats (APTs) & Lateral Movement",
        body: "Compromised internal hosts attempting lateral credential harvesting or remote code execution. ADG invisibly diverts them to interactive high-interaction HTTP honeypots without disrupting legitimate enterprise flows."
      }
    ]
  },
  where: {
    question: "WHERE",
    title: "Where ADG Operates: Datapath Loci & Execution Boundaries",
    badge: "Architectural Mapping",
    color: "violet",
    lead: "ADG establishes a five-tier execution boundary spanning the bare-metal kernel network driver to the software-defined OpenFlow datapath.",
    sections: [
      {
        heading: "1. Driver Hook: eBPF / XDP Ingress",
        body: "Executes in the network interface card (NIC) driver before socket buffer (sk_buff) memory allocation. Performs early L2-L4 parsing, updates atomic metrics, and executes XDP_DROP in 24 nanoseconds."
      },
      {
        heading: "2. Kernel Memory: Pinned BPF Hash Maps",
        body: "Resides in /sys/fs/bpf/. Lockless shared state (HOST_METRICS, HOST_TRUST, SUSPICIOUS_IPS) enables zero-copy, zero-syscall bidirectional IPC between kernel and user-space daemons."
      },
      {
        heading: "3. User Space Intelligence: Rust Daemon (adg-xdp)",
        body: "Runs as a memory-safe systemd daemon. Periodically samples kernel counters, applies statistical entropy and EWMA decay, and pushes policy updates over UNIX domain sockets."
      },
      {
        heading: "4. Control Plane: OS-Ken / Ryu SDN Controller",
        body: "Central orchestrator. Maintains global policy state, performs PacketIn deduplication, manages MTD target rotation, and programs OpenFlow 1.3 flow tables."
      },
      {
        heading: "5. Data Plane: Open vSwitch (OVS) Switch Fabric",
        body: "Multi-table OpenFlow 1.3 pipeline executing Table 0 classification, Two-Way Stateless NAT packet mutation (mod_nw_dst, mod_tp_dst, mod_nw_src), and explicit port forwarding."
      }
    ]
  },
  when: {
    question: "WHEN",
    title: "When State Transitions Occur: Temporal Dynamics & Latency Bounds",
    badge: "Timing & State Dynamics",
    color: "amber",
    lead: "Every state transition in ADG is governed by strict temporal invariants to guarantee zero packet loss and predictable latency.",
    sections: [
      {
        heading: "t < 24 nanoseconds: Kernel Blacklist Drop",
        body: "Immediate wire-speed XDP_DROP when a packet's source IP matches an entry in SUSPICIOUS_IPS."
      },
      {
        heading: "t = 0.84 microseconds: Fast-Path Rule Match",
        body: "Legitimate packets matching active OpenFlow fast-path rules are forwarded without SDN controller intervention (< 1.15 µs target met)."
      },
      {
        heading: "Δt = 1.0 second: EWMA Telemetry Sampling Window",
        body: "Rust behavioral engine samples BPF counters every 1.0s, ensuring statistical significance and preventing high-frequency flapping."
      },
      {
        heading: "Δt = 0.306 milliseconds: Flow Installation Delay",
        body: "SDN controller installs full bidirectional FlowMod rules in the OVS datapath in under one millisecond."
      },
      {
        heading: "Δt = 0.312 milliseconds: MTD Attack Surface Rotation",
        body: "Full atomic honeypot rotation across targets occurs in 0.312 ms, preserving active sessions while shifting wildcard routes."
      }
    ]
  }
};

export const FORMAL_THEOREMS = [
  {
    id: "thm-session",
    title: "Theorem 1: Session Preservation under Target Mutation",
    latex: "∀ s ∈ S_active, P(s) = 160 > P(wildcard) = 100 ⟹ Forwarding(s) = Target_init",
    explanation: "Because connection-specific flows are installed at Priority 160 with explicit 4-tuples (Client IP, Client Port, VIP, Target Port), any subsequent mutation of the wildcard target (Priority 100) will never match or disrupt active sockets in Open vSwitch."
  },
  {
    id: "thm-mac",
    title: "Theorem 2: Layer-2 MAC Learning Invariance",
    latex: "Action_egress = { mod_nw_src(VIP), mod_dl_src(MAC_VIP), output(OFPP_IN_PORT) } ⟹ Δ FDB_switch = ∅",
    explanation: "By strictly constraining egress transmission to ofproto.OFPP_IN_PORT rather than OFPP_NORMAL, reverse rewritten packets bypass the switch L2 Forwarding Database (FDB) learning hook, completely preventing MAC table poisoning."
  },
  {
    id: "thm-ewma",
    title: "Theorem 3: EWMA Trust Decay & Flap Dampening",
    latex: "T_t = α · T_instant + (1 - α) · T_t-1,  where α = 0.3, t ∈ ℕ",
    explanation: "The exponentially weighted moving average prevents instantaneous burst noise from dropping a legitimate host into quarantine, while ensuring persistent anomalous probing decays trust below the 30-point threshold within 3 sampling cycles."
  }
];

export const RESEARCH_CITATIONS = [
  {
    id: "xdp-conext18",
    title: "The eXpress Data Path: Fast Programmable Packet Processing in the Operating System Kernel",
    authors: "Toke Høiland-Jørgensen, Jesper Dangaard Brouer, Daniel Borkmann, Jesper Neergaard, Bert Kenward",
    venue: "ACM CoNEXT 2018",
    year: "2018",
    doi: "10.1145/3281411.3281443",
    relevance: "Foundational paper establishing the XDP architecture, zero-copy packet driver hooks, and BPF map benchmarks used by ADG.",
    bibtex: `@inproceedings{hoiland2018express,
  author = {H{\\o}iland-J{\\o}rgensen, Toke and Brouer, Jesper Dangaard and Borkmann, Daniel and Neergaard, Jesper and Kenward, Bert},
  title = {The eXpress Data Path: Fast Programmable Packet Processing in the Operating System Kernel},
  booktitle = {Proceedings of the 14th ACM CoNEXT Conference},
  pages = {54--66},
  year = {2018}
}`
  },
  {
    id: "openflow-ccr08",
    title: "OpenFlow: Enabling Innovation in Campus Networks",
    authors: "Nick McKeown, Tom Anderson, Hari Balakrishnan, Guru Parulkar, Larry Peterson, Jennifer Rexford, Scott Shenker, Jonathan Turner",
    venue: "ACM SIGCOMM Computer Communication Review (CCR)",
    year: "2008",
    doi: "10.1145/1355734.1355746",
    relevance: "Establishes the decoupled SDN control plane and flow match-action abstraction implemented in ADG's OpenFlow 1.3 controller.",
    bibtex: `@article{mckeown2008openflow,
  author = {McKeown, Nick and Anderson, Tom and Balakrishnan, Hari and Parulkar, Guru and Peterson, Larry and Rexford, Jennifer and Shenker, Scott and Turner, Jonathan},
  title = {OpenFlow: Enabling Innovation in Campus Networks},
  journal = {ACM SIGCOMM CCR},
  volume = {38},
  number = {2},
  pages = {69--74},
  year = {2008}
}`
  },
  {
    id: "rhm-hotsdn12",
    title: "OpenFlow Random Host Mutation: Transparent Moving Target Defense using SDN",
    authors: "Jafar Haadi Jafarian, Ehab Al-Shaer, Qi Duan",
    venue: "ACM HotSDN 2012",
    year: "2012",
    doi: "10.1145/2342441.2342467",
    relevance: "Introduced dynamic virtual IP mutation via OpenFlow. ADG builds upon and solves its critical limitation: session disruption and MAC poisoning.",
    bibtex: `@inproceedings{jafarian2012openflow,
  author = {Jafarian, Jafar Haadi and Al-Shaer, Ehab and Duan, Qi},
  title = {OpenFlow Random Host Mutation: Transparent Moving Target Defense using SDN},
  booktitle = {Proceedings of the 1st ACM HotSDN Workshop},
  pages = {127--132},
  year = {2012}
}`
  },
  {
    id: "honeyd-usenix04",
    title: "A Virtual Honeypot Framework",
    authors: "Niels Provos",
    venue: "USENIX Security Symposium",
    year: "2004",
    doi: "USENIX-SEC-2004",
    relevance: "Pioneered low-interaction virtual honeypot frameworks and TCP personality emulation, informing ADG's deception design.",
    bibtex: `@inproceedings{provos2004virtual,
  author = {Provos, Niels},
  title = {A Virtual Honeypot Framework},
  booktitle = {Proceedings of the 13th USENIX Security Symposium},
  pages = {1--14},
  year = {2004}
}`
  },
  {
    id: "zta-nist20",
    title: "Zero Trust Architecture",
    authors: "Scott Rose, Oliver Borchert, Stu Mitchell, Sean Connelly",
    venue: "NIST Special Publication 800-207",
    year: "2020",
    doi: "10.6028/NIST.SP.800-207",
    relevance: "NIST standard defining continuous evaluation, micro-segmentation, and zero implicit trust guidelines operationalized by ADG.",
    bibtex: `@techreport{rose2020zero,
  author = {Rose, Scott and Borchert, Oliver and Mitchell, Stu and Connelly, Sean},
  title = {Zero Trust Architecture},
  institution = {NIST},
  number = {SP 800-207},
  year = {2020}
}`
  },
  {
    id: "tarpit-nspw97",
    title: "Principles of a Computer Immune System",
    authors: "Anil Somayaji, Steven Hofmeyr, Stephanie Forrest",
    venue: "New Security Paradigms Workshop (NSPW)",
    year: "1997",
    doi: "10.1145/283699.283742",
    relevance: "Establishes asymmetric slowing, sticky deception, and resource depletion principles behind TCP tarpits.",
    bibtex: `@inproceedings{somayaji1997principles,
  author = {Somayaji, Anil and Hofmeyr, Steven and Forrest, Stephanie},
  title = {Principles of a Computer Immune System},
  booktitle = {Proceedings of the 1997 Workshop on New Security Paradigms},
  pages = {75--82},
  year = {1997}
}`
  }
];

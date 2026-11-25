import React, { useState, useRef } from 'react';
import gsap from 'gsap';
import { useGSAP } from '@gsap/react';
import { RefreshCw, ShieldCheck, ArrowRight, Laptop, Network, ShieldAlert } from 'lucide-react';

export default function MtdVisualizer() {
  const [activeStep, setActiveStep] = useState(1);
  const containerRef = useRef(null);
  const cardAnimRef = useRef(null);

  const steps = [
    {
      step: 1,
      title: "Client C1 Initiates Handshake to Target VIP",
      badge: "Ingress TCP SYN",
      badgeColor: "bg-sky-500/15 text-sky-300 border-sky-500/30",
      clientAction: "C1 (10.0.0.2:50001) transmits TCP SYN destined for Production VIP (10.0.0.1:80).",
      switchAction: "Packet arrives at Switch s1 Port 2. Misses high-priority flows and triggers Controller PacketIn.",
      routeDiagram: "C1 (Port 2) &rarr; Switch s1 &rarr; Controller",
      detail: "Controller intercepts the handshake. Because C1's trust score indicates an active diversion is required, the controller maps C1 to Honeypot Target A (10.0.0.3:8888)."
    },
    {
      step: 2,
      title: "Connection Pinning (Priority 160) Installed",
      badge: "Connection Pinning Invariant",
      badgeColor: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
      clientAction: "C1 completes 3-way handshake with Honeypot Target A (8888).",
      switchAction: "Controller installs bidirectional Priority 160 flows specific to (Client IP 10.0.0.2, Client Port 50001).",
      routeDiagram: "C1 (50001) &harr; [Pri 160 Flow] &harr; Target A (8888)",
      detail: "Crucial Phase 3 Invariant: By pinning the specific 4-tuple at Priority 160, subsequent rotation of the wildcard honeypot target will NOT disconnect C1. C1's active connection remains intact."
    },
    {
      step: 3,
      title: "MTD Target Rotation Event (8888 &rarr; 8889)",
      badge: "Attack Surface Shift",
      badgeColor: "bg-amber-500/15 text-amber-300 border-amber-500/30",
      clientAction: "C1 continues sending data packets (ACK_8888) over its established socket without interruption.",
      switchAction: "MTDManager updates the wildcard rule (Priority 100) to point to Target B (10.0.0.3:8889) in 0.312 ms.",
      routeDiagram: "Wildcard shifted &rarr; Target B (8889), C1 preserved on Target A (8888)",
      detail: "The MTD rotation occurs in 0.312 ms. Established sessions continue smoothly because their Priority 160 rule takes precedence over the wildcard Priority 100 rule in Open vSwitch."
    },
    {
      step: 4,
      title: "New Client C2 Receives Rotated Target",
      badge: "Surface Separation",
      badgeColor: "bg-violet-500/15 text-violet-300 border-violet-500/30",
      clientAction: "New client C2 (10.0.0.2:50002) initiates connection to 10.0.0.1:80.",
      switchAction: "C2's SYN hits the new wildcard rule and is mapped to Target B (10.0.0.3:8889) at Priority 160.",
      routeDiagram: "C1 on Target A (8888) | C2 on Target B (8889)",
      detail: "Full multi-session verification: Both sessions execute concurrently. C1 receives responses from 8888, while C2 receives responses from 8889. 100% session preservation with 0 packet drops."
    },
    {
      step: 5,
      title: "Reverse NAT & MAC Poisoning Neutralization",
      badge: "L2 Integrity Safeguard",
      badgeColor: "bg-rose-500/15 text-rose-300 border-rose-500/30",
      clientAction: "Clients receive replies where Source IP is seamlessly rewritten back to 10.0.0.1:80.",
      switchAction: "Egress flow rewrites headers AND outputs strictly to ofproto.OFPP_IN_PORT (Port 2).",
      routeDiagram: "Reverse NAT: Honeypot &rarr; [mod_nw_src:10.0.0.1, output:OFPP_IN_PORT] &rarr; Client",
      detail: "If reverse traffic used OFPP_NORMAL, OVS's MAC learning table would associate the VIP's MAC with the honeypot port, poisoning the switch and blackholing legitimate traffic. ADG strictly forces output directly out the client's port."
    }
  ];

  const currentStep = steps[activeStep - 1];

  const { contextSafe } = useGSAP({ scope: containerRef });

  const changeStep = contextSafe((s) => {
    setActiveStep(s);
    if (cardAnimRef.current) {
      gsap.fromTo(
        cardAnimRef.current,
        { opacity: 0.4, x: 15 },
        { opacity: 1, x: 0, duration: 0.35, ease: 'power2.out' }
      );
    }
  });

  return (
    <section id="mtd" className="py-20 relative" ref={containerRef}>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        {/* Header */}
        <div className="text-center max-w-3xl mx-auto mb-10">
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold code-font bg-sky-500/10 border border-sky-500/30 text-sky-400 uppercase tracking-widest mb-3">
            <RefreshCw className="w-3.5 h-3.5" /> Core Security Invariant
          </span>
          <h2 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight mb-4">
            Moving Target Defense (MTD) &amp; Two-Way NAT
          </h2>
          <p className="text-slate-400 text-base leading-relaxed">
            Shifting honeypot targets in flight typically destroys established client sessions and poisons switch MAC learning tables. Here is how ADG solves both vulnerabilities with mathematical precision.
          </p>
        </div>

        {/* Stepper Bar */}
        <div className="flex justify-between items-center max-w-3xl mx-auto mb-8 relative px-4">
          <div className="absolute top-1/2 left-8 right-8 h-0.5 bg-slate-800 -translate-y-1/2 -z-0"></div>
          {steps.map((s) => {
            const isActive = activeStep === s.step;
            return (
              <button
                key={s.step}
                onClick={() => changeStep(s.step)}
                className="relative z-10 flex flex-col items-center group cursor-pointer focus:outline-none"
              >
                <div
                  className={`w-10 h-10 rounded-full flex items-center justify-center font-extrabold code-font text-sm transition-all duration-200 border-2 ${
                    isActive
                      ? 'bg-sky-400 text-slate-950 border-sky-400 shadow-lg shadow-sky-400/40 scale-110'
                      : 'bg-slate-900 text-slate-400 border-slate-700 group-hover:border-sky-500'
                  }`}
                >
                  {s.step}
                </div>
                <span className={`text-[11px] code-font font-medium mt-1.5 ${isActive ? 'text-sky-400 font-bold' : 'text-slate-400'}`}>
                  Step {s.step}
                </span>
              </button>
            );
          })}
        </div>

        {/* Step Visualizer Card */}
        <div className="glass-panel p-6 sm:p-8 border border-sky-500/25 bg-slate-900/90" ref={cardAnimRef}>
          <div className="flex flex-wrap justify-between items-start pb-5 mb-5 border-b border-white/5 gap-3">
            <div>
              <span className={`inline-block px-2.5 py-0.5 rounded-full text-[11px] code-font font-bold border mb-2 ${currentStep.badgeColor}`}>
                {currentStep.badge}
              </span>
              <h3 className="text-xl sm:text-2xl font-black text-white tracking-tight">
                {currentStep.title}
              </h3>
            </div>
            <div className="text-4xl font-black code-font text-white/10 select-none">
              0{activeStep} / 05
            </div>
          </div>

          {/* Dedicated Dynamic SVG Diagram for MTD Session State */}
          <div className="rounded-xl bg-slate-950 border border-white/10 p-3 mb-6 shadow-inner">
            <svg className="w-full h-auto block" viewBox="0 0 600 160">
              {/* Connecting Tracks */}
              {/* C1 to Switch */}
              <line x1="60" y1="50" x2="220" y2="80" stroke={activeStep >= 2 ? "#10b981" : "rgba(255,255,255,0.15)"} strokeWidth={activeStep >= 2 ? "3" : "1.5"} />
              {/* C2 to Switch */}
              <line x1="60" y1="120" x2="220" y2="80" stroke={activeStep >= 4 ? "#8b5cf6" : "rgba(255,255,255,0.08)"} strokeWidth={activeStep >= 4 ? "3" : "1"} strokeDasharray={activeStep < 4 ? "4 4" : "none"} />

              {/* Switch to Target A (8888) */}
              <line x1="280" y1="80" x2="480" y2="45" stroke={activeStep >= 2 ? "#10b981" : "rgba(255,255,255,0.15)"} strokeWidth={activeStep >= 2 ? "3" : "1.5"} />
              {/* Switch to Target B (8889) */}
              <line x1="280" y1="80" x2="480" y2="115" stroke={activeStep >= 3 ? (activeStep >= 4 ? "#8b5cf6" : "#f59e0b") : "rgba(255,255,255,0.08)"} strokeWidth={activeStep >= 3 ? "3" : "1"} strokeDasharray={activeStep === 3 ? "6 4" : "none"} />

              {/* Client C1 Node */}
              <g transform="translate(60, 50)">
                <circle r="18" fill="#0b1120" stroke="#10b981" strokeWidth="2" />
                <text textAnchor="middle" dy="-2" fill="#fff" fontSize="8" fontWeight="700">Client C1</text>
                <text textAnchor="middle" dy="8" fill="#10b981" fontSize="7" fontFamily="Fira Code">:50001</text>
              </g>

              {/* Client C2 Node */}
              <g transform="translate(60, 120)">
                <circle r="18" fill="#0b1120" stroke={activeStep >= 4 ? "#8b5cf6" : "#334155"} strokeWidth="2" />
                <text textAnchor="middle" dy="-2" fill="#fff" fontSize="8" fontWeight="700">Client C2</text>
                <text textAnchor="middle" dy="8" fill={activeStep >= 4 ? "#8b5cf6" : "#64748b"} fontSize="7" fontFamily="Fira Code">:50002</text>
              </g>

              {/* Switch s1 Node */}
              <g transform="translate(250, 80)">
                <rect x="-30" y="-24" width="60" height="48" rx="8" fill="#0b1120" stroke="#38bdf8" strokeWidth="2" />
                <text textAnchor="middle" dy="-4" fill="#fff" fontSize="9" fontWeight="700">Switch s1</text>
                <text textAnchor="middle" dy="8" fill="#38bdf8" fontSize="7" fontFamily="Fira Code">
                  {activeStep === 1 ? 'PacketIn' : activeStep >= 2 && activeStep <= 4 ? 'Pri 160 Pin' : 'Anti-Poison'}
                </text>
              </g>

              {/* Target A (8888) Node */}
              <g transform="translate(510, 45)">
                <circle r="20" fill="#0b1120" stroke={activeStep >= 2 ? "#10b981" : "#334155"} strokeWidth="2" />
                <text textAnchor="middle" dy="-3" fill="#fff" fontSize="8" fontWeight="700">Target A</text>
                <text textAnchor="middle" dy="8" fill={activeStep >= 2 ? "#10b981" : "#64748b"} fontSize="7" fontFamily="Fira Code">:8888</text>
                {activeStep >= 2 && (
                  <text textAnchor="middle" dy="24" fill="#10b981" fontSize="6.5" fontFamily="Fira Code" fontWeight="700">
                    PINNED (Pri 160)
                  </text>
                )}
              </g>

              {/* Target B (8889) Node */}
              <g transform="translate(510, 115)">
                <circle r="20" fill="#0b1120" stroke={activeStep >= 3 ? (activeStep >= 4 ? "#8b5cf6" : "#f59e0b") : "#334155"} strokeWidth="2" />
                <text textAnchor="middle" dy="-3" fill="#fff" fontSize="8" fontWeight="700">Target B</text>
                <text textAnchor="middle" dy="8" fill={activeStep >= 3 ? "#f59e0b" : "#64748b"} fontSize="7" fontFamily="Fira Code">:8889</text>
                {activeStep === 3 && (
                  <text textAnchor="middle" dy="24" fill="#f59e0b" fontSize="6.5" fontFamily="Fira Code" fontWeight="700">
                    WILDCARD (Pri 100)
                  </text>
                )}
                {activeStep >= 4 && (
                  <text textAnchor="middle" dy="24" fill="#8b5cf6" fontSize="6.5" fontFamily="Fira Code" fontWeight="700">
                    C2 PINNED
                  </text>
                )}
              </g>
            </svg>
          </div>

          {/* Sequence Columns */}
          <div className="grid grid-cols-1 md:grid-cols-11 gap-4 p-5 rounded-xl bg-slate-950/80 border border-white/10 items-center mb-6">
            {/* Client Perspective */}
            <div className="md:col-span-5 p-4 rounded-lg bg-slate-900/70 border border-white/5">
              <div className="flex items-center gap-2 pb-2 mb-2 border-b border-white/5 text-xs font-bold text-white">
                <Laptop className="w-4 h-4 text-sky-400" />
                <span>Client Perspective</span>
                <span className="ml-auto code-font text-[10px] text-sky-400">Port 2 (h2)</span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                {currentStep.clientAction}
              </p>
            </div>

            {/* Divider Indicator */}
            <div className="md:col-span-1 text-center py-2 flex md:flex-col items-center justify-center gap-1">
              <div className="text-sky-400 font-extrabold text-lg">&harr;</div>
            </div>

            {/* Datapath Mutation */}
            <div className="md:col-span-5 p-4 rounded-lg bg-sky-950/20 border border-sky-500/30">
              <div className="flex items-center gap-2 pb-2 mb-2 border-b border-white/5 text-xs font-bold text-white">
                <Network className="w-4 h-4 text-sky-400" />
                <span>OpenFlow Datapath Mutation</span>
                <span className="ml-auto code-font text-[10px] text-sky-400">Pri 160 Flow</span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                {currentStep.switchAction}
              </p>
            </div>
          </div>

          {/* Detailed Invariant Explanation */}
          <div className="p-4 rounded-lg bg-slate-950/90 border-l-4 border-l-sky-400 text-xs text-slate-300 leading-relaxed mb-6">
            <span className="text-[10px] code-font uppercase tracking-wider font-bold text-sky-400 flex items-center gap-1.5 mb-1">
              <ShieldCheck className="w-3.5 h-3.5" /> Architectural Invariant &amp; Safeguard
            </span>
            <p>{currentStep.detail}</p>
          </div>

          {/* Stepper Buttons */}
          <div className="flex justify-between items-center">
            <button
              onClick={() => changeStep(activeStep - 1)}
              disabled={activeStep === 1}
              className="px-4 py-2 rounded-lg text-xs font-semibold code-font bg-slate-900 border border-white/10 text-slate-300 hover:text-white hover:border-sky-500 disabled:opacity-30 disabled:cursor-not-allowed transition-all"
            >
              &larr; Previous Phase
            </button>
            <span className="text-xs code-font text-slate-400">
              Phase {activeStep} of 5
            </span>
            <button
              onClick={() => changeStep(activeStep + 1)}
              disabled={activeStep === 5}
              className="px-4 py-2 rounded-lg text-xs font-semibold code-font bg-gradient-to-r from-sky-600 to-blue-600 hover:from-sky-500 hover:to-blue-500 text-white disabled:opacity-30 disabled:cursor-not-allowed transition-all shadow-md shadow-sky-500/20"
            >
              Next Phase &rarr;
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}

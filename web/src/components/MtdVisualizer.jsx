import React, { useState, useRef } from 'react';
import gsap from 'gsap';
import { useGSAP } from '@gsap/react';

export default function MtdVisualizer() {
  const [activeStep, setActiveStep] = useState(1);
  const containerRef = useRef(null);
  const cardAnimRef = useRef(null);

  const steps = [
    {
      step: 1,
      title: "Client C1 initiates handshake to VIP",
      badge: "Ingress SYN",
      clientAction: "C1 (10.0.0.2:50001) sends TCP SYN to Production VIP (10.0.0.1:80).",
      switchAction: "Packet arrives at Switch s1 Port 2. Misses high-priority flows, triggers Controller PacketIn.",
      detail: "Controller intercepts the handshake. Because C1's trust score requires diversion, the controller maps C1 to Honeypot Target A (10.0.0.3:8888)."
    },
    {
      step: 2,
      title: "Connection pinning (Priority 160) installed",
      badge: "Session Pin",
      clientAction: "C1 completes 3-way handshake with Honeypot Target A (8888).",
      switchAction: "Controller installs bidirectional Priority 160 flows for (IP 10.0.0.2, Port 50001).",
      detail: "Crucial invariant: By pinning the specific 4-tuple at Priority 160, subsequent rotation of the wildcard target will NOT disconnect C1."
    },
    {
      step: 3,
      title: "MTD target rotation (8888 → 8889)",
      badge: "Surface Shift",
      clientAction: "C1 continues sending data over its established socket without interruption.",
      switchAction: "MTDManager updates wildcard rule (Priority 100) to Target B (10.0.0.3:8889) in 0.312 ms.",
      detail: "The MTD rotation occurs in 0.312 ms. Established sessions continue because Priority 160 takes precedence over wildcard Priority 100."
    },
    {
      step: 4,
      title: "New client C2 receives rotated target",
      badge: "Surface Separation",
      clientAction: "C2 (10.0.0.2:50002) initiates connection to 10.0.0.1:80.",
      switchAction: "C2's SYN hits the new wildcard rule → mapped to Target B (8889) at Priority 160.",
      detail: "Both sessions execute concurrently. C1 on 8888, C2 on 8889. 100% session preservation."
    },
    {
      step: 5,
      title: "Reverse NAT & MAC poisoning neutralization",
      badge: "L2 Integrity",
      clientAction: "Clients receive replies with Source IP rewritten back to 10.0.0.1:80.",
      switchAction: "Egress flow rewrites headers AND outputs strictly to OFPP_IN_PORT (Port 2).",
      detail: "If reverse traffic used OFPP_NORMAL, OVS MAC learning would associate VIP's MAC with the honeypot port, blackholing legitimate traffic. ADG forces output directly out the client port."
    }
  ];

  const currentStep = steps[activeStep - 1];

  const { contextSafe } = useGSAP({ scope: containerRef });

  const changeStep = contextSafe((s) => {
    setActiveStep(s);
    if (cardAnimRef.current) {
      gsap.fromTo(
        cardAnimRef.current,
        { opacity: 0, x: 10 },
        { opacity: 1, x: 0, duration: 0.3, ease: 'power2.out' }
      );
    }
  });

  return (
    <section id="mtd" className="py-20" ref={containerRef}>
      <div className="max-w-6xl mx-auto px-6">
        {/* Header */}
        <div className="mb-12">
          <span className="chip mono text-[10px] uppercase tracking-widest mb-3 inline-flex">
            Core Security Invariant
          </span>
          <h2 className="text-2xl sm:text-3xl font-bold text-white tracking-tight mb-3">
            Moving target defense &amp; two-way NAT
          </h2>
          <p className="text-sm text-muted max-w-2xl leading-relaxed">
            Shifting honeypot targets typically destroys sessions and poisons MAC tables. ADG solves both.
          </p>
        </div>

        {/* Stepper */}
        <div className="flex gap-2 mb-6 overflow-x-auto pb-2">
          {steps.map((s) => (
            <button
              key={s.step}
              onClick={() => changeStep(s.step)}
              className={`flex items-center gap-2 px-4 py-2 rounded-md text-xs font-medium transition-all duration-150 border flex-shrink-0 ${
                activeStep === s.step
                  ? 'bg-surface-2/50 border-surface-3 text-white'
                  : 'bg-surface-1 border-border text-dim hover:text-muted hover:border-surface-3'
              }`}
            >
              <span className="mono font-bold">{s.step}</span>
              <span className="hidden sm:inline">{s.badge}</span>
            </button>
          ))}
        </div>

        {/* Detail Card */}
        <div className="card p-6" ref={cardAnimRef}>
          <div className="flex justify-between items-start pb-4 mb-4 border-b border-border gap-3">
            <div>
              <span className="chip mono text-[10px] mb-2 inline-flex">{currentStep.badge}</span>
              <h3 className="text-lg font-bold text-white tracking-tight">{currentStep.title}</h3>
            </div>
            <span className="text-3xl font-black mono text-surface-2 select-none">
              {activeStep}/5
            </span>
          </div>

          {/* SVG Diagram */}
          <div className="rounded-lg bg-surface-0 border border-border p-2 mb-5">
            <svg className="w-full h-auto block" viewBox="0 0 600 160">
              {/* Connections */}
              <line x1="60" y1="50" x2="220" y2="80" stroke={activeStep >= 2 ? "#22c55e" : "#27272a"} strokeWidth={activeStep >= 2 ? "2" : "1"} />
              <line x1="60" y1="120" x2="220" y2="80" stroke={activeStep >= 4 ? "#8b5cf6" : "#27272a"} strokeWidth={activeStep >= 4 ? "2" : "1"} strokeDasharray={activeStep < 4 ? "4 4" : "none"} />
              <line x1="280" y1="80" x2="480" y2="45" stroke={activeStep >= 2 ? "#22c55e" : "#27272a"} strokeWidth={activeStep >= 2 ? "2" : "1"} />
              <line x1="280" y1="80" x2="480" y2="115" stroke={activeStep >= 3 ? (activeStep >= 4 ? "#8b5cf6" : "#f59e0b") : "#27272a"} strokeWidth={activeStep >= 3 ? "2" : "1"} strokeDasharray={activeStep === 3 ? "6 4" : "none"} />

              {/* C1 */}
              <g transform="translate(60, 50)">
                <circle r="16" fill="#18181b" stroke="#22c55e" strokeWidth="1.5" />
                <text textAnchor="middle" dy="-2" fill="#e4e4e7" fontSize="7" fontWeight="600">C1</text>
                <text textAnchor="middle" dy="8" fill="#71717a" fontSize="6" fontFamily="JetBrains Mono">:50001</text>
              </g>

              {/* C2 */}
              <g transform="translate(60, 120)">
                <circle r="16" fill="#18181b" stroke={activeStep >= 4 ? "#8b5cf6" : "#27272a"} strokeWidth="1.5" />
                <text textAnchor="middle" dy="-2" fill="#e4e4e7" fontSize="7" fontWeight="600">C2</text>
                <text textAnchor="middle" dy="8" fill={activeStep >= 4 ? "#8b5cf6" : "#71717a"} fontSize="6" fontFamily="JetBrains Mono">:50002</text>
              </g>

              {/* Switch */}
              <g transform="translate(250, 80)">
                <rect x="-28" y="-22" width="56" height="44" rx="6" fill="#18181b" stroke="#3f3f46" strokeWidth="1.5" />
                <text textAnchor="middle" dy="-3" fill="#e4e4e7" fontSize="8" fontWeight="600">OVS s1</text>
                <text textAnchor="middle" dy="8" fill="#71717a" fontSize="6" fontFamily="JetBrains Mono">
                  {activeStep === 1 ? 'PacketIn' : activeStep <= 4 ? 'Pri 160' : 'Anti-Poison'}
                </text>
              </g>

              {/* Target A */}
              <g transform="translate(510, 45)">
                <circle r="18" fill="#18181b" stroke={activeStep >= 2 ? "#22c55e" : "#27272a"} strokeWidth="1.5" />
                <text textAnchor="middle" dy="-2" fill="#e4e4e7" fontSize="7" fontWeight="600">Target A</text>
                <text textAnchor="middle" dy="8" fill={activeStep >= 2 ? "#22c55e" : "#71717a"} fontSize="6" fontFamily="JetBrains Mono">:8888</text>
                {activeStep >= 2 && (
                  <text textAnchor="middle" dy="22" fill="#22c55e" fontSize="6" fontFamily="JetBrains Mono" fontWeight="600">PINNED</text>
                )}
              </g>

              {/* Target B */}
              <g transform="translate(510, 115)">
                <circle r="18" fill="#18181b" stroke={activeStep >= 3 ? (activeStep >= 4 ? "#8b5cf6" : "#f59e0b") : "#27272a"} strokeWidth="1.5" />
                <text textAnchor="middle" dy="-2" fill="#e4e4e7" fontSize="7" fontWeight="600">Target B</text>
                <text textAnchor="middle" dy="8" fill={activeStep >= 3 ? "#f59e0b" : "#71717a"} fontSize="6" fontFamily="JetBrains Mono">:8889</text>
                {activeStep === 3 && (
                  <text textAnchor="middle" dy="22" fill="#f59e0b" fontSize="6" fontFamily="JetBrains Mono" fontWeight="600">WILDCARD</text>
                )}
                {activeStep >= 4 && (
                  <text textAnchor="middle" dy="22" fill="#8b5cf6" fontSize="6" fontFamily="JetBrains Mono" fontWeight="600">C2 PIN</text>
                )}
              </g>
            </svg>
          </div>

          {/* Dual perspective */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mb-5">
            <div className="p-4 rounded-lg bg-surface-0 border border-border">
              <span className="text-[10px] mono text-dim uppercase tracking-wider block mb-1.5">Client Perspective</span>
              <p className="text-xs text-muted leading-relaxed">{currentStep.clientAction}</p>
            </div>
            <div className="p-4 rounded-lg bg-surface-0 border border-border">
              <span className="text-[10px] mono text-dim uppercase tracking-wider block mb-1.5">Datapath Mutation</span>
              <p className="text-xs text-muted leading-relaxed">{currentStep.switchAction}</p>
            </div>
          </div>

          {/* Invariant */}
          <div className="p-4 rounded-lg bg-surface-0 border-l-2 border-l-surface-3 text-xs text-muted leading-relaxed mb-5">
            <span className="text-[10px] mono text-dim uppercase tracking-wider block mb-1">
              Architectural Invariant
            </span>
            <p>{currentStep.detail}</p>
          </div>

          {/* Nav */}
          <div className="flex justify-between items-center">
            <button
              onClick={() => changeStep(activeStep - 1)}
              disabled={activeStep === 1}
              className="px-4 py-2 rounded-md text-xs font-medium mono border border-border text-muted hover:text-white hover:border-surface-3 disabled:opacity-20 disabled:cursor-not-allowed transition-colors"
            >
              ← Previous
            </button>
            <span className="text-[11px] mono text-dim">{activeStep} of 5</span>
            <button
              onClick={() => changeStep(activeStep + 1)}
              disabled={activeStep === 5}
              className="px-4 py-2 rounded-md text-xs font-medium mono text-surface-0 bg-accent hover:bg-white disabled:opacity-20 disabled:cursor-not-allowed transition-colors"
            >
              Next →
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}

import React, { useRef } from 'react';
import gsap from 'gsap';
import { useGSAP } from '@gsap/react';
import { BENCHMARKS } from '../data/adgData';
import { Zap, CheckCircle2, ArrowRight, Layers } from 'lucide-react';

export default function Hero() {
  const containerRef = useRef(null);

  useGSAP(
    () => {
      // Intro timeline using fromTo with clearProps to avoid React 18 StrictMode opacity traps
      const tl = gsap.timeline({ defaults: { ease: 'power2.out' } });

      tl.fromTo(
        '.hero-badge',
        { y: -15, opacity: 0 },
        { y: 0, opacity: 1, duration: 0.5, clearProps: 'all' }
      )
        .fromTo(
          '.hero-title-line',
          { y: 20, opacity: 0 },
          { y: 0, opacity: 1, stagger: 0.12, duration: 0.6, clearProps: 'all' },
          '-=0.2'
        )
        .fromTo(
          '.hero-desc',
          { y: 15, opacity: 0 },
          { y: 0, opacity: 1, duration: 0.5, clearProps: 'all' },
          '-=0.3'
        )
        .fromTo(
          '.hero-metric-card',
          { y: 20, opacity: 0 },
          { y: 0, opacity: 1, stagger: 0.08, duration: 0.5, clearProps: 'all' },
          '-=0.2'
        )
        .fromTo(
          '.hero-action-btn',
          { y: 15, opacity: 0 },
          { y: 0, opacity: 1, stagger: 0.08, duration: 0.4, clearProps: 'all' },
          '-=0.2'
        )
        .fromTo(
          '.arch-ribbon',
          { y: 15, opacity: 0 },
          { y: 0, opacity: 1, duration: 0.5, clearProps: 'all' },
          '-=0.2'
        );
    },
    { scope: containerRef }
  );

  return (
    <section id="overview" className="relative pt-10 pb-12 overflow-hidden" ref={containerRef}>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 text-center">
        {/* Badges */}
        <div className="flex flex-wrap justify-center items-center gap-3 mb-5">
          <span className="hero-badge inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold code-font bg-sky-500/10 border border-sky-500/30 text-sky-400">
            <Zap className="w-3.5 h-3.5" /> Next-Gen Active Deception Architecture
          </span>
          <span className="hero-badge inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold code-font bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">
            <CheckCircle2 className="w-3.5 h-3.5" /> {BENCHMARKS.summary.unitTestsPassed}/{BENCHMARKS.summary.unitTestsTotal} Core &amp; Unit Tests Verified
          </span>
        </div>

        {/* Title */}
        <h1 className="text-4xl sm:text-5xl lg:text-6xl font-black text-white tracking-tight leading-tight mb-4">
          <span className="hero-title-line block">Turn Network Reconnaissance</span>
          <span className="hero-title-line cyber-gradient-text block">Into an Attacker Trap</span>
        </h1>

        {/* Subtitle */}
        <p className="hero-desc max-w-3xl mx-auto text-base sm:text-lg text-slate-300 leading-relaxed mb-8">
          <strong>Active Defence Gateway (ADG)</strong> replaces vulnerable static perimeter defenses with a closed-loop adaptive system that unifies <strong>sub-microsecond eBPF/XDP</strong> kernel telemetry, an asynchronous <strong>Rust EWMA</strong> trust engine, and dynamic <strong>OpenFlow 1.3</strong> Moving Target Defense.
        </p>

        {/* Scaled Metrics Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-8 text-left">
          {/* Card 1 */}
          <div className="hero-metric-card glass-panel p-5 relative overflow-hidden border-l-4 border-l-sky-400 bg-slate-900/80">
            <div className="text-3xl font-extrabold text-white code-font mb-1 flex items-baseline gap-1">
              <span>{BENCHMARKS.summary.matchLatencyUs}</span>
              <span className="text-base text-sky-400 font-semibold">µs</span>
            </div>
            <div className="text-xs font-bold text-slate-200 uppercase tracking-wider mb-1">
              Rule Lookup Latency
            </div>
            <div className="text-xs text-slate-400 code-font">
              &lt; 1.15 µs target met (14.7x faster)
            </div>
          </div>

          {/* Card 2 */}
          <div className="hero-metric-card glass-panel p-5 relative overflow-hidden border-l-4 border-l-emerald-400 bg-slate-900/80">
            <div className="text-3xl font-extrabold text-white code-font mb-1 flex items-baseline gap-1">
              <span>{BENCHMARKS.summary.flowInstallMs}</span>
              <span className="text-base text-emerald-400 font-semibold">ms</span>
            </div>
            <div className="text-xs font-bold text-slate-200 uppercase tracking-wider mb-1">
              Flow Installation Time
            </div>
            <div className="text-xs text-slate-400 code-font">
              Sub-millisecond datapath update
            </div>
          </div>

          {/* Card 3 */}
          <div className="hero-metric-card glass-panel p-5 relative overflow-hidden border-l-4 border-l-amber-400 bg-slate-900/80">
            <div className="text-3xl font-extrabold text-white code-font mb-1 flex items-baseline gap-1">
              <span>{BENCHMARKS.summary.mtdRotationMs}</span>
              <span className="text-base text-amber-400 font-semibold">ms</span>
            </div>
            <div className="text-xs font-bold text-slate-200 uppercase tracking-wider mb-1">
              MTD Target Swap Time
            </div>
            <div className="text-xs text-slate-400 code-font">
              100% Session Preservation Rate
            </div>
          </div>

          {/* Card 4 */}
          <div className="hero-metric-card glass-panel p-5 relative overflow-hidden border-l-4 border-l-violet-400 bg-slate-900/80">
            <div className="text-3xl font-extrabold text-white code-font mb-1 flex items-baseline gap-1">
              <span>25,000</span>
              <span className="text-base text-violet-400 font-semibold">Flows</span>
            </div>
            <div className="text-xs font-bold text-slate-200 uppercase tracking-wider mb-1">
              Datapath Scalability
            </div>
            <div className="text-xs text-slate-400 code-font">
              0.004 µs isolation boundary
            </div>
          </div>
        </div>

        {/* CTA Buttons */}
        <div className="flex flex-wrap justify-center items-center gap-3.5 mb-10">
          <a
            href="#simulator"
            className="hero-action-btn inline-flex items-center gap-2 px-6 py-3 rounded-xl text-sm font-semibold text-white bg-gradient-to-r from-sky-600 via-blue-600 to-indigo-600 hover:from-sky-500 hover:to-indigo-500 shadow-lg shadow-sky-500/25 transition-all duration-200 transform hover:-translate-y-0.5"
          >
            <span>Launch Live Simulator</span>
            <ArrowRight className="w-4 h-4" />
          </a>
          <a
            href="#pipeline"
            className="hero-action-btn inline-flex items-center gap-2 px-5 py-3 rounded-xl text-sm font-semibold text-slate-200 bg-slate-900/90 hover:bg-slate-800 border border-slate-700/60 hover:border-sky-500/40 transition-all duration-200"
          >
            <Layers className="w-4 h-4 text-sky-400" />
            <span>5-Stage Pipeline</span>
          </a>
          <a
            href="#glossary"
            className="hero-action-btn inline-flex items-center gap-2 px-5 py-3 rounded-xl text-sm font-semibold text-slate-300 bg-slate-900/60 hover:bg-slate-800 border border-white/10 hover:border-sky-500/30 transition-all duration-200"
          >
            <span>Read Glossary &amp; Definitions</span>
          </a>
        </div>

        {/* Closed-Loop Abstract Ribbon */}
        <div className="arch-ribbon glass-panel p-5 text-left border border-sky-500/20 bg-slate-900/80">
          <div className="flex flex-wrap justify-between items-center pb-3 mb-3 border-b border-white/5">
            <span className="text-xs font-bold code-font text-white flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-sky-400 animate-ping"></span>
              Autonomous Closed-Loop Feedback Loop
            </span>
            <span className="text-xs code-font text-sky-400 font-medium">
              Kernel Hook &harr; Control Plane Invariant
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-5 gap-2.5">
            <div className="p-3 rounded-lg bg-slate-950/60 border border-white/5 hover:border-sky-500/40 transition-colors">
              <div className="text-lg mb-1">⚡</div>
              <div className="text-[10px] code-font text-slate-400 font-bold uppercase">01. INGRESS</div>
              <div className="text-xs font-bold text-white">XDP Wire Hook</div>
            </div>

            <div className="p-3 rounded-lg bg-slate-950/60 border border-white/5 hover:border-emerald-500/40 transition-colors">
              <div className="text-lg mb-1">📊</div>
              <div className="text-[10px] code-font text-slate-400 font-bold uppercase">02. MEMORY</div>
              <div className="text-xs font-bold text-white">Shared BPF Maps</div>
            </div>

            <div className="p-3 rounded-lg bg-slate-950/60 border border-white/5 hover:border-amber-500/40 transition-colors">
              <div className="text-lg mb-1">🦀</div>
              <div className="text-[10px] code-font text-slate-400 font-bold uppercase">03. HEURISTICS</div>
              <div className="text-xs font-bold text-white">Rust EWMA Profiler</div>
            </div>

            <div className="p-3 rounded-lg bg-slate-950/60 border border-white/5 hover:border-violet-500/40 transition-colors">
              <div className="text-lg mb-1">🎛️</div>
              <div className="text-[10px] code-font text-slate-400 font-bold uppercase">04. CONTROL</div>
              <div className="text-xs font-bold text-white">SDN Orchestrator</div>
            </div>

            <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 hover:border-amber-400 transition-colors">
              <div className="text-lg mb-1">🍯</div>
              <div className="text-[10px] code-font text-amber-300 font-bold uppercase">05. DECEPTION</div>
              <div className="text-xs font-bold text-white">Two-Way NAT / Tarpit</div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

import React, { useRef } from 'react';
import gsap from 'gsap';
import { useGSAP } from '@gsap/react';
import { BENCHMARKS } from '../data/adgData';

export default function Hero() {
  const containerRef = useRef(null);

  useGSAP(
    () => {
      const tl = gsap.timeline({ defaults: { ease: 'power3.out' } });

      tl.fromTo(
        '.hero-overline',
        { y: -10, opacity: 0 },
        { y: 0, opacity: 1, duration: 0.4, clearProps: 'all' }
      )
        .fromTo(
          '.hero-title',
          { y: 20, opacity: 0 },
          { y: 0, opacity: 1, duration: 0.6, clearProps: 'all' },
          '-=0.15'
        )
        .fromTo(
          '.hero-subtitle',
          { y: 15, opacity: 0 },
          { y: 0, opacity: 1, duration: 0.5, clearProps: 'all' },
          '-=0.25'
        )
        .fromTo(
          '.hero-stat',
          { y: 15, opacity: 0 },
          { y: 0, opacity: 1, stagger: 0.06, duration: 0.4, clearProps: 'all' },
          '-=0.2'
        )
        .fromTo(
          '.hero-cta',
          { y: 10, opacity: 0 },
          { y: 0, opacity: 1, stagger: 0.06, duration: 0.35, clearProps: 'all' },
          '-=0.15'
        )
        .fromTo(
          '.hero-arch',
          { y: 15, opacity: 0 },
          { y: 0, opacity: 1, duration: 0.5, clearProps: 'all' },
          '-=0.15'
        );
    },
    { scope: containerRef }
  );

  const stats = [
    { value: `${BENCHMARKS.summary.matchLatencyUs}`, unit: 'µs', label: 'Rule Lookup' },
    { value: `${BENCHMARKS.summary.flowInstallMs}`, unit: 'ms', label: 'Flow Install' },
    { value: `${BENCHMARKS.summary.mtdRotationMs}`, unit: 'ms', label: 'MTD Swap' },
    { value: '25k', unit: 'flows', label: 'Datapath Scale' },
  ];

  const archSteps = [
    { num: '01', label: 'XDP Hook', sub: 'Kernel ingress' },
    { num: '02', label: 'BPF Maps', sub: 'Shared state' },
    { num: '03', label: 'Rust EWMA', sub: 'Trust scoring' },
    { num: '04', label: 'SDN Control', sub: 'Policy engine' },
    { num: '05', label: 'Deception', sub: 'NAT / Tarpit' },
  ];

  return (
    <section id="overview" className="pt-24 pb-20" ref={containerRef}>
      <div className="max-w-6xl mx-auto px-6">
        {/* Overline */}
        <div className="hero-overline flex items-center gap-3 mb-8">
          <span className="chip chip-active mono text-[10px] uppercase tracking-widest">
            <span className="w-1.5 h-1.5 rounded-full bg-green" />
            Phase 3 Verified
          </span>
          <span className="chip mono text-[10px] uppercase tracking-widest">
            {BENCHMARKS.summary.unitTestsPassed}/{BENCHMARKS.summary.unitTestsTotal} Tests Pass
          </span>
        </div>

        {/* Title */}
        <h1 className="hero-title text-4xl sm:text-5xl lg:text-[3.5rem] font-extrabold text-white tracking-tight leading-[1.1] mb-6 max-w-3xl">
          Turn network reconnaissance into an attacker trap.
        </h1>

        {/* Subtitle */}
        <p className="hero-subtitle text-base sm:text-lg text-muted leading-relaxed mb-12 max-w-2xl">
          Active Defence Gateway replaces static perimeter firewalls with a closed-loop system
          unifying <span className="text-accent font-medium">eBPF/XDP</span> kernel telemetry,
          a <span className="text-accent font-medium">Rust EWMA</span> trust engine,
          and dynamic <span className="text-accent font-medium">OpenFlow 1.3</span> moving target defense.
        </p>

        {/* Stats row */}
        <div className="flex flex-wrap gap-8 mb-12">
          {stats.map((s, i) => (
            <div key={i} className="hero-stat">
              <div className="flex items-baseline gap-1">
                <span className="text-2xl font-bold text-white mono">{s.value}</span>
                <span className="text-xs text-dim mono">{s.unit}</span>
              </div>
              <div className="text-[11px] text-dim mt-0.5">{s.label}</div>
            </div>
          ))}
        </div>

        {/* CTAs */}
        <div className="flex flex-wrap gap-3 mb-16">
          <a
            href="#simulator"
            className="hero-cta px-5 py-2.5 rounded-lg text-sm font-medium text-surface-0 bg-white hover:bg-accent transition-colors duration-150"
          >
            Launch Simulator →
          </a>
          <a
            href="#pipeline"
            className="hero-cta px-5 py-2.5 rounded-lg text-sm font-medium text-muted border border-border hover:border-surface-3 hover:text-accent transition-colors duration-150"
          >
            Architecture
          </a>
          <a
            href="#glossary"
            className="hero-cta px-5 py-2.5 rounded-lg text-sm font-medium text-dim hover:text-muted transition-colors duration-150"
          >
            Glossary
          </a>
        </div>

        {/* Architecture ribbon */}
        <div className="hero-arch card p-5">
          <div className="flex items-center justify-between mb-4">
            <span className="text-[11px] mono text-dim uppercase tracking-wider">
              Closed-loop feedback architecture
            </span>
            <span className="text-[11px] mono text-dim">
              Kernel ↔ Control Plane
            </span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
            {archSteps.map((step) => (
              <div
                key={step.num}
                className="p-3 rounded-lg bg-surface-0 border border-border hover:border-surface-3 transition-colors group"
              >
                <span className="text-[10px] mono text-dim block mb-1 group-hover:text-muted transition-colors">
                  {step.num}
                </span>
                <span className="text-xs font-semibold text-white block">{step.label}</span>
                <span className="text-[10px] text-dim">{step.sub}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}

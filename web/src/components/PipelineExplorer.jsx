import React, { useState, useRef } from 'react';
import gsap from 'gsap';
import { useGSAP } from '@gsap/react';
import { PIPELINE_LAYERS } from '../data/adgData';
import { Layers, CheckCircle2, Code2, ArrowRight } from 'lucide-react';

export default function PipelineExplorer() {
  const [selectedId, setSelectedId] = useState('xdp');
  const activeLayer = PIPELINE_LAYERS.find((l) => l.id === selectedId) || PIPELINE_LAYERS[0];
  const cardRef = useRef(null);
  const containerRef = useRef(null);

  const { contextSafe } = useGSAP({ scope: containerRef });

  const handleSelect = contextSafe((id) => {
    setSelectedId(id);
    if (cardRef.current) {
      gsap.fromTo(
        cardRef.current,
        { opacity: 0.4, y: 12 },
        { opacity: 1, y: 0, duration: 0.35, ease: 'power2.out' }
      );
    }
  });

  return (
    <section id="pipeline" className="py-20 relative" ref={containerRef}>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        {/* Section Header */}
        <div className="text-center max-w-3xl mx-auto mb-12">
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold code-font bg-sky-500/10 border border-sky-500/30 text-sky-400 uppercase tracking-widest mb-3">
            <Layers className="w-3.5 h-3.5" /> 5-Stage Closed-Loop Architecture
          </span>
          <h2 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight mb-4">
            From Kernel Wire-Hook to SDN Data Plane
          </h2>
          <p className="text-slate-400 text-base leading-relaxed">
            ADG replaces brittle perimeter firewalls with a tight feedback loop that operates directly across the Linux kernel, user-space behavioral heuristics, and the software-defined data plane.
          </p>
        </div>

        {/* Stage Tabs Navigation */}
        <div className="flex gap-3 mb-8 overflow-x-auto pb-2 scrollbar-thin">
          {PIPELINE_LAYERS.map((layer) => {
            const isSelected = selectedId === layer.id;
            return (
              <button
                key={layer.id}
                onClick={() => handleSelect(layer.id)}
                className={`flex-1 min-w-[200px] p-4 rounded-xl text-left border transition-all duration-200 relative ${
                  isSelected
                    ? 'bg-slate-900/90 border-sky-400 shadow-lg shadow-sky-500/20'
                    : 'bg-slate-900/40 border-white/5 hover:border-slate-700 hover:bg-slate-900/70'
                }`}
              >
                <div className="flex items-center gap-3">
                  <span className="text-xl font-extrabold code-font text-sky-400">
                    {layer.num}
                  </span>
                  <div className="flex flex-col">
                    <span className="text-[10px] code-font text-slate-400 uppercase tracking-wider font-semibold">
                      {layer.layer}
                    </span>
                    <span className="text-xs font-bold text-white tracking-tight">
                      {layer.name}
                    </span>
                  </div>
                </div>
                {isSelected && (
                  <div className="absolute -bottom-[1px] left-1/4 right-1/4 h-[2px] bg-sky-400 shadow-[0_0_8px_#38bdf8]"></div>
                )}
              </button>
            );
          })}
        </div>

        {/* Selected Stage Detail Card */}
        <div className="glass-panel p-6 sm:p-8 border border-sky-500/20" ref={cardRef}>
          {/* Top Row */}
          <div className="flex flex-wrap justify-between items-start pb-6 mb-6 border-b border-white/5 gap-4">
            <div>
              <div className="flex items-center gap-2 mb-2">
                <span className="px-2.5 py-0.5 rounded-full text-[11px] code-font font-bold bg-sky-500/15 border border-sky-500/30 text-sky-300">
                  {activeLayer.badge}
                </span>
                <span className="text-xs code-font text-slate-400">
                  {activeLayer.layer}
                </span>
              </div>
              <h3 className="text-2xl font-black text-white tracking-tight mb-1">
                {activeLayer.name}
              </h3>
              <p className="text-sm font-medium text-sky-400">
                {activeLayer.tagline}
              </p>
            </div>
            <div className="text-6xl font-black code-font text-white/5 select-none hidden sm:block">
              {activeLayer.num}
            </div>
          </div>

          {/* Grid: Mechanics & Source File */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
            {/* Mechanics & Invariants */}
            <div>
              <h4 className="text-xs font-bold uppercase tracking-wider code-font text-slate-300 mb-3">
                Operational Mechanics
              </h4>
              <p className="text-sm text-slate-400 leading-relaxed mb-6">
                {activeLayer.desc}
              </p>

              <h4 className="text-xs font-bold uppercase tracking-wider code-font text-slate-300 mb-3">
                Key Invariants &amp; Tasks
              </h4>
              <ul className="space-y-2.5">
                {activeLayer.points.map((pt, i) => (
                  <li key={i} className="flex items-start gap-2.5 text-xs text-slate-200 leading-relaxed">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                    <span>{pt}</span>
                  </li>
                ))}
              </ul>
            </div>

            {/* Code Terminal */}
            <div>
              <div className="rounded-xl overflow-hidden bg-slate-950 border border-white/10 shadow-xl">
                <div className="flex items-center justify-between px-4 py-2.5 bg-white/[0.03] border-b border-white/5 text-xs code-font">
                  <span className="text-sky-400 font-semibold flex items-center gap-1.5">
                    <Code2 className="w-3.5 h-3.5" /> Verified Implementation
                  </span>
                  <span className="text-slate-400">{activeLayer.file}</span>
                </div>
                <pre className="p-4 text-xs code-font text-slate-300 leading-relaxed overflow-x-auto">
                  <code>{activeLayer.code}</code>
                </pre>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

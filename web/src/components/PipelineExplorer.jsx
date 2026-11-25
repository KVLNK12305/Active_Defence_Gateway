import React, { useState, useRef } from 'react';
import gsap from 'gsap';
import { useGSAP } from '@gsap/react';
import { PIPELINE_LAYERS } from '../data/adgData';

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
        { opacity: 0, y: 8 },
        { opacity: 1, y: 0, duration: 0.3, ease: 'power2.out' }
      );
    }
  });

  return (
    <section id="pipeline" className="py-20" ref={containerRef}>
      <div className="max-w-6xl mx-auto px-6">
        {/* Header */}
        <div className="mb-12">
          <span className="chip mono text-[10px] uppercase tracking-widest mb-3 inline-flex">
            5-Stage Architecture
          </span>
          <h2 className="text-2xl sm:text-3xl font-bold text-white tracking-tight mb-3">
            From kernel wire-hook to SDN data plane
          </h2>
          <p className="text-sm text-muted max-w-2xl leading-relaxed">
            A tight feedback loop across the Linux kernel, user-space behavioral heuristics, and the software-defined data plane.
          </p>
        </div>

        {/* Stage selector */}
        <div className="flex gap-2 mb-6 overflow-x-auto pb-2">
          {PIPELINE_LAYERS.map((layer) => {
            const isSelected = selectedId === layer.id;
            return (
              <button
                key={layer.id}
                onClick={() => handleSelect(layer.id)}
                className={`flex-shrink-0 p-3 rounded-lg text-left transition-all duration-150 border min-w-[160px] ${
                  isSelected
                    ? 'bg-surface-2/50 border-surface-3 text-white'
                    : 'bg-surface-1 border-border text-dim hover:text-muted hover:border-surface-3'
                }`}
              >
                <span className="text-lg font-bold mono block mb-0.5">
                  {layer.num}
                </span>
                <span className="text-[10px] mono uppercase tracking-wider text-dim block">
                  {layer.layer}
                </span>
                <span className="text-xs font-medium">
                  {layer.name}
                </span>
              </button>
            );
          })}
        </div>

        {/* Detail card */}
        <div className="card p-6" ref={cardRef}>
          <div className="flex justify-between items-start pb-5 mb-5 border-b border-border gap-4">
            <div>
              <span className="chip mono text-[10px] mb-2 inline-flex">{activeLayer.badge}</span>
              <h3 className="text-xl font-bold text-white tracking-tight mb-1">
                {activeLayer.name}
              </h3>
              <p className="text-sm text-muted">{activeLayer.tagline}</p>
            </div>
            <span className="text-5xl font-black mono text-surface-2 select-none hidden sm:block">
              {activeLayer.num}
            </span>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Mechanics */}
            <div>
              <h4 className="text-[11px] mono text-dim uppercase tracking-wider mb-3">
                Operational Mechanics
              </h4>
              <p className="text-sm text-muted leading-relaxed mb-5">
                {activeLayer.desc}
              </p>

              <h4 className="text-[11px] mono text-dim uppercase tracking-wider mb-3">
                Key Invariants
              </h4>
              <ul className="space-y-2">
                {activeLayer.points.map((pt, i) => (
                  <li key={i} className="flex items-start gap-2 text-xs text-muted leading-relaxed">
                    <span className="text-green mt-0.5 text-[10px]">✓</span>
                    <span>{pt}</span>
                  </li>
                ))}
              </ul>
            </div>

            {/* Code */}
            <div className="code-block">
              <div className="flex items-center justify-between px-4 py-2.5 border-b border-border text-[11px] mono">
                <span className="text-muted font-medium">Verified Implementation</span>
                <span className="text-dim">{activeLayer.file}</span>
              </div>
              <pre className="p-4 text-xs mono text-muted leading-relaxed overflow-x-auto">
                <code>{activeLayer.code}</code>
              </pre>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

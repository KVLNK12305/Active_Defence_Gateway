import React, { useState, useRef } from 'react';
import gsap from 'gsap';
import { useGSAP } from '@gsap/react';
import { RESEARCH_FIVE_WS, FORMAL_THEOREMS, RESEARCH_CITATIONS } from '../data/adgData';
import { GraduationCap, Copy, Check, BookOpen, Calculator, ShieldAlert, Award, FileCode } from 'lucide-react';

export default function ResearchGradeRationale() {
  const [activeTab, setActiveTab] = useState('why');
  const [copiedId, setCopiedId] = useState(null);
  const containerRef = useRef(null);
  const tabContentRef = useRef(null);

  const wKeys = [
    { key: 'why', label: '1. WHY (The Problem)', color: 'border-rose-500 text-rose-400' },
    { key: 'what', label: '2. WHAT (The Innovation)', color: 'border-sky-500 text-sky-400' },
    { key: 'who', label: '3. WHO (Threat & Defense)', color: 'border-emerald-500 text-emerald-400' },
    { key: 'where', label: '4. WHERE (Datapath Loci)', color: 'border-violet-500 text-violet-400' },
    { key: 'when', label: '5. WHEN (Temporal Dynamics)', color: 'border-amber-500 text-amber-400' },
  ];

  const currentW = RESEARCH_FIVE_WS[activeTab];

  const { contextSafe } = useGSAP({ scope: containerRef });

  const selectTab = contextSafe((key) => {
    setActiveTab(key);
    if (tabContentRef.current) {
      gsap.fromTo(
        tabContentRef.current,
        { opacity: 0.3, y: 15 },
        { opacity: 1, y: 0, duration: 0.35, ease: 'power2.out' }
      );
    }
  });

  const copyBibtex = (item) => {
    navigator.clipboard.writeText(item.bibtex);
    setCopiedId(item.id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  return (
    <section id="research" className="py-20 relative bg-slate-950/60" ref={containerRef}>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        {/* Section Header */}
        <div className="text-center max-w-3xl mx-auto mb-14">
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold code-font bg-sky-500/10 border border-sky-500/30 text-sky-400 uppercase tracking-widest mb-3">
            <GraduationCap className="w-4 h-4" /> Research-Grade Foundations
          </span>
          <h2 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight mb-4">
            The 5 W's of ADG: Rationale, Invariants &amp; Citations
          </h2>
          <p className="text-slate-400 text-base leading-relaxed">
            A comprehensive academic breakdown explaining the design motivation, architectural invariants, mathematical models, and foundational literature grounding the Active Defence Gateway.
          </p>
        </div>

        {/* 5 W's Interactive Tabs */}
        <div className="mb-12">
          <div className="flex gap-2 overflow-x-auto pb-3 mb-6 scrollbar-thin">
            {wKeys.map((item) => (
              <button
                key={item.key}
                onClick={() => selectTab(item.key)}
                className={`px-4 py-2.5 rounded-xl text-xs font-bold code-font tracking-wide whitespace-nowrap transition-all duration-200 border ${
                  activeTab === item.key
                    ? 'bg-slate-900 border-sky-400 text-white shadow-lg shadow-sky-500/20 scale-[1.02]'
                    : 'bg-slate-900/50 border-white/5 text-slate-400 hover:text-white hover:border-slate-700'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          {/* Active 5 W's Content Card */}
          <div className="glass-panel p-6 sm:p-8 border border-sky-500/25" ref={tabContentRef}>
            <div className="flex flex-wrap items-center justify-between gap-3 pb-5 mb-6 border-b border-white/5">
              <div>
                <span className="px-2.5 py-0.5 rounded-full text-[11px] code-font font-bold uppercase tracking-wider bg-sky-500/15 border border-sky-500/30 text-sky-300 mr-2">
                  {currentW.question}: {currentW.badge}
                </span>
                <h3 className="text-xl sm:text-2xl font-black text-white tracking-tight mt-2">
                  {currentW.title}
                </h3>
              </div>
              <div className="text-5xl font-black code-font text-white/5 uppercase select-none">
                {currentW.question}
              </div>
            </div>

            <p className="text-sm font-medium text-slate-300 leading-relaxed italic bg-slate-950/60 p-4 rounded-xl border border-white/5 mb-6">
              &ldquo;{currentW.lead}&rdquo;
            </p>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              {currentW.sections.map((sec, idx) => (
                <div key={idx} className="p-4 rounded-xl bg-slate-950/80 border border-white/5">
                  <h4 className="text-xs font-bold text-sky-400 code-font uppercase tracking-wide mb-1.5">
                    {sec.heading}
                  </h4>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {sec.body}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Formal Mathematical Models & Theorems */}
        <div className="mb-14">
          <div className="flex items-center gap-2 mb-6">
            <Calculator className="w-5 h-5 text-sky-400" />
            <h3 className="text-xl font-bold text-white tracking-tight">
              Formal System Theorems &amp; Invariants
            </h3>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {FORMAL_THEOREMS.map((thm) => (
              <div key={thm.id} className="glass-panel p-6 border border-white/10 flex flex-col justify-between">
                <div>
                  <div className="text-xs font-bold uppercase tracking-wider code-font text-sky-400 mb-2">
                    {thm.title}
                  </div>
                  <div className="p-3.5 rounded-xl bg-slate-950 border border-white/5 code-font text-xs text-emerald-400 font-bold mb-3 overflow-x-auto whitespace-pre">
                    {thm.latex}
                  </div>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {thm.explanation}
                </p>
              </div>
            ))}
          </div>
        </div>

        {/* Academic Bibliography & Research Citations */}
        <div>
          <div className="flex items-center justify-between mb-6">
            <div className="flex items-center gap-2">
              <BookOpen className="w-5 h-5 text-sky-400" />
              <h3 className="text-xl font-bold text-white tracking-tight">
                Academic Literature &amp; Foundational References
              </h3>
            </div>
            <span className="text-xs code-font text-slate-400">
              6 Peer-Reviewed Works
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {RESEARCH_CITATIONS.map((cite) => (
              <div key={cite.id} className="glass-panel p-6 border border-white/10 flex flex-col justify-between">
                <div>
                  <div className="flex justify-between items-start gap-2 mb-2">
                    <span className="text-[11px] code-font font-bold text-sky-400 bg-sky-500/10 px-2 py-0.5 rounded border border-sky-500/20">
                      {cite.venue} ({cite.year})
                    </span>
                    <button
                      onClick={() => copyBibtex(cite)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] code-font bg-slate-900 border border-white/10 text-slate-300 hover:text-white hover:border-sky-500 transition-colors"
                      title="Copy BibTeX Citation"
                    >
                      {copiedId === cite.id ? (
                        <>
                          <Check className="w-3 h-3 text-emerald-400" />
                          <span className="text-emerald-400 font-semibold">Copied!</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3 h-3 text-slate-400" />
                          <span>BibTeX</span>
                        </>
                      )}
                    </button>
                  </div>

                  <h4 className="text-sm font-bold text-white leading-snug mb-1">
                    {cite.title}
                  </h4>
                  <div className="text-xs text-slate-400 mb-2">
                    {cite.authors}
                  </div>
                  <div className="text-[11px] code-font text-slate-400 mb-3">
                    DOI / Reference: <span className="text-slate-300">{cite.doi}</span>
                  </div>
                </div>

                <div className="p-3 rounded-lg bg-slate-950/80 border-l-2 border-l-sky-400 text-xs text-slate-300 leading-relaxed">
                  <span className="text-[10px] uppercase tracking-wider font-bold code-font text-sky-400 block mb-0.5">
                    Architectural Grounding:
                  </span>
                  <p>{cite.relevance}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}

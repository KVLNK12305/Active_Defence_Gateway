import React, { useState, useRef } from 'react';
import gsap from 'gsap';
import { useGSAP } from '@gsap/react';
import { RESEARCH_FIVE_WS, FORMAL_THEOREMS, RESEARCH_CITATIONS } from '../data/adgData';

export default function ResearchGradeRationale() {
  const [activeTab, setActiveTab] = useState('why');
  const [copiedId, setCopiedId] = useState(null);
  const containerRef = useRef(null);
  const tabContentRef = useRef(null);

  const wKeys = [
    { key: 'why', label: 'Why' },
    { key: 'what', label: 'What' },
    { key: 'who', label: 'Who' },
    { key: 'where', label: 'Where' },
    { key: 'when', label: 'When' },
  ];

  const currentW = RESEARCH_FIVE_WS[activeTab];

  const { contextSafe } = useGSAP({ scope: containerRef });

  const selectTab = contextSafe((key) => {
    setActiveTab(key);
    if (tabContentRef.current) {
      gsap.fromTo(
        tabContentRef.current,
        { opacity: 0, y: 8 },
        { opacity: 1, y: 0, duration: 0.3, ease: 'power2.out' }
      );
    }
  });

  const copyBibtex = (item) => {
    navigator.clipboard.writeText(item.bibtex);
    setCopiedId(item.id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  return (
    <section id="research" className="py-20" ref={containerRef}>
      <div className="max-w-6xl mx-auto px-6">
        {/* Header */}
        <div className="mb-12">
          <span className="chip mono text-[10px] uppercase tracking-widest mb-3 inline-flex">
            Research Foundations
          </span>
          <h2 className="text-2xl sm:text-3xl font-bold text-white tracking-tight mb-3">
            The 5 W's: Rationale, Invariants &amp; Citations
          </h2>
          <p className="text-sm text-muted max-w-2xl leading-relaxed">
            Academic breakdown of the design motivation, architectural invariants, and foundational literature.
          </p>
        </div>

        {/* Tabs */}
        <div className="mb-8">
          <div className="flex gap-1 mb-6">
            {wKeys.map((item) => (
              <button
                key={item.key}
                onClick={() => selectTab(item.key)}
                className={`px-4 py-2 rounded-md text-xs font-medium transition-all duration-150 ${
                  activeTab === item.key
                    ? 'bg-surface-2 text-white'
                    : 'text-dim hover:text-muted hover:bg-surface-1'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          {/* Content Card */}
          <div className="card p-6" ref={tabContentRef}>
            <div className="flex items-start justify-between gap-4 pb-4 mb-4 border-b border-border">
              <div>
                <span className="chip mono text-[10px] mb-2 inline-flex">
                  {currentW.question} — {currentW.badge}
                </span>
                <h3 className="text-lg font-bold text-white tracking-tight">
                  {currentW.title}
                </h3>
              </div>
              <span className="text-4xl font-black text-surface-2 mono select-none hidden sm:block">
                {currentW.question}
              </span>
            </div>

            <p className="text-sm text-muted leading-relaxed p-4 rounded-lg bg-surface-0 border border-border mb-5 italic">
              &ldquo;{currentW.lead}&rdquo;
            </p>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {currentW.sections.map((sec, idx) => (
                <div key={idx} className="p-4 rounded-lg bg-surface-0 border border-border">
                  <h4 className="text-[11px] font-semibold text-muted mono uppercase tracking-wide mb-1.5">
                    {sec.heading}
                  </h4>
                  <p className="text-xs text-muted leading-relaxed">
                    {sec.body}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Theorems */}
        <div className="mb-12">
          <h3 className="text-lg font-bold text-white tracking-tight mb-5">
            Formal Theorems &amp; Invariants
          </h3>
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {FORMAL_THEOREMS.map((thm) => (
              <div key={thm.id} className="card p-5 flex flex-col justify-between">
                <div>
                  <span className="text-[10px] mono text-dim uppercase tracking-wider block mb-2">
                    {thm.title}
                  </span>
                  <div className="p-3 rounded-md bg-surface-0 border border-border mono text-xs text-green font-medium mb-3 overflow-x-auto whitespace-pre">
                    {thm.latex}
                  </div>
                </div>
                <p className="text-xs text-muted leading-relaxed">
                  {thm.explanation}
                </p>
              </div>
            ))}
          </div>
        </div>

        {/* Citations */}
        <div>
          <div className="flex items-center justify-between mb-5">
            <h3 className="text-lg font-bold text-white tracking-tight">
              Academic References
            </h3>
            <span className="text-[11px] mono text-dim">
              6 Peer-Reviewed Works
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {RESEARCH_CITATIONS.map((cite) => (
              <div key={cite.id} className="card p-5 flex flex-col justify-between">
                <div>
                  <div className="flex justify-between items-start gap-2 mb-2">
                    <span className="chip mono text-[10px]">
                      {cite.venue} ({cite.year})
                    </span>
                    <button
                      onClick={() => copyBibtex(cite)}
                      className="text-[11px] mono text-dim hover:text-accent px-2 py-0.5 rounded border border-border hover:border-surface-3 transition-colors"
                    >
                      {copiedId === cite.id ? '✓ Copied' : 'BibTeX'}
                    </button>
                  </div>
                  <h4 className="text-sm font-semibold text-white leading-snug mb-1">
                    {cite.title}
                  </h4>
                  <p className="text-xs text-dim mb-1">{cite.authors}</p>
                  <p className="text-[11px] mono text-dim mb-3">
                    DOI: <span className="text-muted">{cite.doi}</span>
                  </p>
                </div>
                <div className="p-3 rounded-md bg-surface-0 border-l-2 border-l-surface-3 text-xs text-muted leading-relaxed">
                  <span className="text-[10px] uppercase tracking-wider mono text-dim block mb-0.5">
                    Architectural Grounding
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

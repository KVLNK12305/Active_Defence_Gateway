import React, { useState } from 'react';
import { GLOSSARY_TERMS } from '../data/adgData';
import { BookOpen, Search, X } from 'lucide-react';

export default function GlossarySection() {
  const [search, setSearch] = useState('');
  const [activeCategory, setActiveCategory] = useState('All');

  const categories = [
    'All',
    'Kernel & Data Plane',
    'Control Plane',
    'Deception & Strategy',
    'Networking & Security',
    'AI & Behavioral',
    'Architecture',
  ];

  const filtered = GLOSSARY_TERMS.filter((t) => {
    const matchesCat = activeCategory === 'All' || t.category === activeCategory;
    const q = search.toLowerCase().trim();
    const matchesSearch =
      !q ||
      t.term.toLowerCase().includes(q) ||
      t.definition.toLowerCase().includes(q) ||
      t.detail.toLowerCase().includes(q);
    return matchesCat && matchesSearch;
  });

  return (
    <section id="glossary" className="py-20 relative">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        {/* Header */}
        <div className="text-center max-w-3xl mx-auto mb-12">
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold code-font bg-sky-500/10 border border-sky-500/30 text-sky-400 uppercase tracking-widest mb-3">
            <BookOpen className="w-3.5 h-3.5" /> Knowledge Base &amp; Primer
          </span>
          <h2 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight mb-4">
            Technical Glossary &amp; Fundamental Definitions
          </h2>
          <p className="text-slate-400 text-base leading-relaxed">
            A comprehensive manual of the low-level kernel, SDN orchestration, and deceptive defense primitives powering the Active Defence Gateway.
          </p>
        </div>

        {/* Search & Category Filter Controls */}
        <div className="max-w-3xl mx-auto mb-10">
          <div className="relative flex items-center mb-4">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5" />
            <input
              type="text"
              placeholder="Search concepts (e.g. eBPF, XDP, MTD, NAT, EWMA, MAC poisoning)..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full pl-10 pr-10 py-3 rounded-xl bg-slate-900/80 border border-white/10 text-white placeholder-slate-400 text-sm focus:outline-none focus:border-sky-400 focus:ring-1 focus:ring-sky-400 transition-all"
            />
            {search && (
              <button
                onClick={() => setSearch('')}
                className="absolute right-3.5 text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            )}
          </div>

          <div className="flex flex-wrap justify-center gap-1.5">
            {categories.map((cat) => (
              <button
                key={cat}
                onClick={() => setActiveCategory(cat)}
                className={`px-3 py-1 rounded-full text-xs font-medium transition-all ${
                  activeCategory === cat
                    ? 'bg-sky-500/20 text-sky-300 border border-sky-500/40'
                    : 'bg-slate-900/60 text-slate-400 border border-white/5 hover:text-white hover:border-slate-700'
                }`}
              >
                {cat}
              </button>
            ))}
          </div>
        </div>

        {/* Glossary Cards Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
          {filtered.map((item) => (
            <div key={item.id} className="glass-panel p-5 flex flex-col justify-between border border-white/10 hover:border-sky-500/30">
              <div>
                <div className="flex justify-between items-start gap-2 mb-2.5">
                  <h3 className="text-sm font-bold text-white leading-snug">
                    {item.term}
                  </h3>
                  <span className="px-2 py-0.5 rounded text-[10px] code-font font-bold bg-sky-500/10 border border-sky-500/20 text-sky-400 whitespace-nowrap">
                    {item.category}
                  </span>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed mb-4">
                  {item.definition}
                </p>
              </div>

              <div className="p-3 rounded-lg bg-slate-950/70 border-l-2 border-l-sky-400 text-[11px] text-slate-300">
                <span className="text-[10px] uppercase tracking-wider code-font font-bold text-sky-400 block mb-1">
                  Relevance to ADG Architecture:
                </span>
                <p>{item.detail}</p>
              </div>
            </div>
          ))}

          {filtered.length === 0 && (
            <div className="col-span-full text-center py-12 text-slate-400 text-sm">
              <p>No glossary entries found matching "{search}" in category "{activeCategory}".</p>
              <button
                onClick={() => {
                  setSearch('');
                  setActiveCategory('All');
                }}
                className="mt-3 px-4 py-1.5 rounded-lg text-xs font-semibold code-font bg-slate-900 border border-white/10 text-sky-400"
              >
                Reset All Filters
              </button>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

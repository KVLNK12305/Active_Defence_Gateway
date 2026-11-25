import React, { useState } from 'react';
import { GLOSSARY_TERMS } from '../data/adgData';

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
    <section id="glossary" className="py-20">
      <div className="max-w-6xl mx-auto px-6">
        {/* Header */}
        <div className="mb-12">
          <span className="chip mono text-[10px] uppercase tracking-widest mb-3 inline-flex">
            Knowledge Base
          </span>
          <h2 className="text-2xl sm:text-3xl font-bold text-white tracking-tight mb-3">
            Technical glossary &amp; definitions
          </h2>
          <p className="text-sm text-muted max-w-2xl leading-relaxed">
            Kernel, SDN, and deceptive defense primitives powering the Active Defence Gateway.
          </p>
        </div>

        {/* Search & Filter */}
        <div className="max-w-2xl mb-8">
          <input
            type="text"
            placeholder="Search concepts..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full px-4 py-2.5 rounded-lg bg-surface-1 border border-border text-sm text-white placeholder-dim focus:outline-none focus:border-surface-3 transition-colors mb-3"
          />
          <div className="flex flex-wrap gap-1.5">
            {categories.map((cat) => (
              <button
                key={cat}
                onClick={() => setActiveCategory(cat)}
                className={`px-3 py-1 rounded-md text-xs font-medium transition-all duration-150 ${
                  activeCategory === cat
                    ? 'bg-surface-2 text-white'
                    : 'text-dim hover:text-muted'
                }`}
              >
                {cat}
              </button>
            ))}
          </div>
        </div>

        {/* Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {filtered.map((item) => (
            <div key={item.id} className="card p-4 flex flex-col justify-between">
              <div>
                <div className="flex justify-between items-start gap-2 mb-2">
                  <h3 className="text-sm font-semibold text-white leading-snug">
                    {item.term}
                  </h3>
                  <span className="chip mono text-[9px] flex-shrink-0">{item.category}</span>
                </div>
                <p className="text-xs text-muted leading-relaxed mb-3">
                  {item.definition}
                </p>
              </div>
              <div className="p-3 rounded-md bg-surface-0 border-l-2 border-l-surface-3 text-[11px] text-dim leading-relaxed">
                <span className="text-[9px] uppercase tracking-wider mono block mb-0.5">ADG Relevance</span>
                <p>{item.detail}</p>
              </div>
            </div>
          ))}

          {filtered.length === 0 && (
            <div className="col-span-full text-center py-12 text-dim text-sm">
              <p>No entries match "{search}" in "{activeCategory}".</p>
              <button
                onClick={() => { setSearch(''); setActiveCategory('All'); }}
                className="mt-3 px-4 py-1.5 rounded-md text-xs font-medium mono border border-border text-muted hover:text-white transition-colors"
              >
                Reset Filters
              </button>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

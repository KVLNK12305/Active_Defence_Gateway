import React, { useState, useEffect } from 'react';
import { Shield, Zap, ExternalLink } from 'lucide-react';

export default function Navbar({ activeSection }) {
  const [scrolled, setScrolled] = useState(false);

  useEffect(() => {
    const handleScroll = () => {
      setScrolled(window.scrollY > 20);
    };
    window.addEventListener('scroll', handleScroll);
    return () => window.removeEventListener('scroll', handleScroll);
  }, []);

  const navItems = [
    { id: 'overview', label: 'Overview' },
    { id: 'research', label: "5 W's & Rationale" },
    { id: 'pipeline', label: 'Architecture' },
    { id: 'simulator', label: 'Simulator' },
    { id: 'mtd', label: 'MTD & NAT' },
    { id: 'tarpit', label: 'Tarpit Deception' },
    { id: 'benchmarks', label: 'Benchmarks' },
    { id: 'glossary', label: 'Glossary' },
  ];

  return (
    <header
      className={`sticky top-0 z-50 py-3 transition-all duration-300 border-b ${
        scrolled
          ? 'bg-slate-950/90 backdrop-blur-md border-sky-500/20 shadow-lg shadow-black/40'
          : 'bg-slate-950/60 backdrop-blur-sm border-white/5'
      }`}
    >
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex items-center justify-between">
        {/* Brand */}
        <div className="flex items-center gap-3">
          <div className="relative w-9 h-9 rounded-xl bg-gradient-to-br from-sky-500/20 to-teal-500/40 border border-sky-400/40 flex items-center justify-center shadow-md shadow-sky-500/20">
            <Shield className="text-sky-400 w-5 h-5" />
            <span className="absolute -top-1 -right-1 w-2.5 h-2.5 rounded-full bg-emerald-400 animate-ping"></span>
            <span className="absolute -top-1 -right-1 w-2.5 h-2.5 rounded-full bg-emerald-400"></span>
          </div>
          <div className="flex flex-col">
            <span className="font-extrabold text-base tracking-tight text-white">
              Active Defence Gateway
            </span>
            <span className="text-[11px] code-font text-sky-400 font-semibold tracking-wide">
              ADG v0.3.1 (Phase 3 Verified)
            </span>
          </div>
        </div>

        {/* Navigation Menu */}
        <nav className="hidden lg:flex items-center gap-1">
          {navItems.map((item) => (
            <a
              key={item.id}
              href={`#${item.id}`}
              className={`px-2.5 py-1.5 rounded-lg text-xs font-semibold transition-all duration-200 ${
                activeSection === item.id
                  ? 'text-sky-400 bg-sky-500/10 border border-sky-500/20'
                  : 'text-slate-400 hover:text-white hover:bg-white/5'
              }`}
            >
              {item.label}
            </a>
          ))}
        </nav>

        {/* CTA Button */}
        <div className="flex items-center gap-3">
          <div className="hidden sm:flex items-center gap-2 px-3 py-1 rounded-full text-xs code-font bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
            316/316 Tests Pass
          </div>
          <a
            href="#simulator"
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold text-white bg-gradient-to-r from-sky-600 to-blue-600 hover:from-sky-500 hover:to-blue-500 shadow-md shadow-sky-500/30 transition-all duration-200 transform hover:-translate-y-0.5"
          >
            <Zap className="w-3.5 h-3.5" />
            Launch Simulator
          </a>
        </div>
      </div>
    </header>
  );
}

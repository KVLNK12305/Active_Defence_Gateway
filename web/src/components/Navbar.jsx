import React, { useState, useEffect } from 'react';

export default function Navbar({ activeSection }) {
  const [scrolled, setScrolled] = useState(false);

  useEffect(() => {
    const handleScroll = () => setScrolled(window.scrollY > 20);
    window.addEventListener('scroll', handleScroll);
    return () => window.removeEventListener('scroll', handleScroll);
  }, []);

  const navItems = [
    { id: 'overview', label: 'Overview' },
    { id: 'research', label: 'Research' },
    { id: 'pipeline', label: 'Architecture' },
    { id: 'simulator', label: 'Simulator' },
    { id: 'mtd', label: 'MTD' },
    { id: 'tarpit', label: 'Tarpit' },
    { id: 'benchmarks', label: 'Benchmarks' },
    { id: 'glossary', label: 'Glossary' },
  ];

  return (
    <header
      className={`sticky top-0 z-50 transition-all duration-200 ${
        scrolled
          ? 'bg-surface-0/80 backdrop-blur-md border-b border-border'
          : 'bg-transparent border-b border-transparent'
      }`}
    >
      <div className="max-w-6xl mx-auto px-6 h-14 flex items-center justify-between">
        {/* Brand */}
        <div className="flex items-center gap-2.5">
          <div className="w-7 h-7 rounded-md bg-surface-1 border border-border flex items-center justify-center text-xs font-bold text-accent">
            ⛨
          </div>
          <div className="flex items-baseline gap-2">
            <span className="font-semibold text-sm text-white tracking-tight">
              ADG
            </span>
            <span className="text-[11px] mono text-dim font-medium">
              v0.3.2
            </span>
          </div>
        </div>

        {/* Navigation */}
        <nav className="hidden lg:flex items-center gap-0.5">
          {navItems.map((item) => (
            <a
              key={item.id}
              href={`#${item.id}`}
              className={`px-2.5 py-1.5 rounded-md text-xs font-medium transition-colors duration-150 ${
                activeSection === item.id
                  ? 'text-white bg-surface-2/60'
                  : 'text-dim hover:text-muted'
              }`}
            >
              {item.label}
            </a>
          ))}
        </nav>

        {/* Status */}
        <div className="flex items-center gap-3">
          <div className="hidden sm:flex items-center gap-1.5 text-[11px] mono text-dim">
            <span className="w-1.5 h-1.5 rounded-full bg-green animate-pulse-dot" />
            316/316
          </div>
          <a
            href="#simulator"
            className="px-3 py-1.5 rounded-md text-xs font-medium text-surface-0 bg-accent hover:bg-white transition-colors duration-150"
          >
            Simulator →
          </a>
        </div>
      </div>
    </header>
  );
}

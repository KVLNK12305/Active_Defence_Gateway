import React from 'react';

export default function Footer() {
  return (
    <footer className="border-t border-border pt-12 pb-8 mt-16">
      <div className="max-w-6xl mx-auto px-6">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-8 pb-8 border-b border-border mb-6">
          {/* Brand */}
          <div className="md:col-span-2">
            <div className="flex items-center gap-2 mb-3">
              <span className="text-sm font-semibold text-white">Active Defence Gateway</span>
            </div>
            <p className="text-xs text-dim leading-relaxed max-w-md mb-3">
              Closed-loop SDN honeypot framework coupling kernel-level eBPF/XDP telemetry with asynchronous Rust behavioral scoring and dynamic OpenFlow 1.3 Moving Target Defense.
            </p>
            <div className="text-[11px] mono text-dim">
              Branch: <code className="text-muted">expr/phase3</code> · Tag: <code className="text-muted">v0.3.2</code> · 316/316 Pass
            </div>
          </div>

          {/* Nav */}
          <div>
            <h4 className="text-[11px] mono text-dim uppercase tracking-wider mb-3">Navigation</h4>
            <ul className="space-y-1.5 text-xs">
              {[
                ['#overview', 'Overview'],
                ['#research', 'Research'],
                ['#pipeline', 'Architecture'],
                ['#simulator', 'Simulator'],
                ['#mtd', 'MTD & NAT'],
                ['#glossary', 'Glossary'],
              ].map(([href, label]) => (
                <li key={href}>
                  <a href={href} className="text-dim hover:text-muted transition-colors">{label}</a>
                </li>
              ))}
            </ul>
          </div>

          {/* Research */}
          <div>
            <h4 className="text-[11px] mono text-dim uppercase tracking-wider mb-3">Research Artifacts</h4>
            <ul className="space-y-1.5 text-xs">
              <li><span className="text-dim">IEEE Paper (paper.tex)</span></li>
              <li><span className="text-dim">LaTeX Publication Module</span></li>
              <li><span className="text-dim">Empirical Scaling Report</span></li>
            </ul>
          </div>
        </div>

        <div className="flex flex-wrap justify-between items-center text-[11px] text-dim gap-4">
          <span>© 2026 Active Defence Gateway. Research artifact.</span>
          <a href="#overview" className="mono text-dim hover:text-muted transition-colors">
            Back to top ↑
          </a>
        </div>
      </div>
    </footer>
  );
}

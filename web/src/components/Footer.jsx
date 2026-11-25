import React from 'react';
import { Shield, ArrowUp } from 'lucide-react';

export default function Footer() {
  return (
    <footer className="bg-slate-950 border-t border-white/5 pt-14 pb-8 mt-20">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-8 pb-10 border-b border-white/5 mb-8">
          {/* Brand */}
          <div className="md:col-span-2">
            <div className="flex items-center gap-2 mb-3">
              <Shield className="w-5 h-5 text-sky-400" />
              <span className="text-base font-extrabold text-white">Active Defence Gateway</span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed max-w-md mb-4">
              A closed-loop SDN honeypot framework coupling kernel-level eBPF/XDP telemetry with asynchronous Rust behavioral scoring and dynamic OpenFlow 1.3 Moving Target Defense.
            </p>
            <div className="text-xs code-font text-sky-400">
              Branch: <code>expr/phase3</code> &bull; Tag: <code>v0.3.1</code> &bull; 316/316 Tests Pass
            </div>
          </div>

          {/* Navigation */}
          <div>
            <h4 className="text-xs font-bold uppercase tracking-wider code-font text-white mb-3">
              Framework Navigation
            </h4>
            <ul className="space-y-2 text-xs">
              <li><a href="#overview" className="text-slate-400 hover:text-sky-400 transition-colors">System Overview</a></li>
              <li><a href="#research" className="text-slate-400 hover:text-sky-400 transition-colors">The 5 W's &amp; Rationale</a></li>
              <li><a href="#pipeline" className="text-slate-400 hover:text-sky-400 transition-colors">5-Stage Pipeline</a></li>
              <li><a href="#simulator" className="text-slate-400 hover:text-sky-400 transition-colors">Policy Simulator</a></li>
              <li><a href="#mtd" className="text-slate-400 hover:text-sky-400 transition-colors">MTD &amp; Two-Way NAT</a></li>
              <li><a href="#glossary" className="text-slate-400 hover:text-sky-400 transition-colors">Technical Glossary</a></li>
            </ul>
          </div>

          {/* Publications */}
          <div>
            <h4 className="text-xs font-bold uppercase tracking-wider code-font text-white mb-3">
              Research Artifacts
            </h4>
            <ul className="space-y-2 text-xs">
              <li>
                <a href="file:///home/kushal/Projects/Active_Defence_Gateway/results/paper.tex" target="_blank" rel="noreferrer" className="text-slate-400 hover:text-sky-400 transition-colors">
                  IEEE Paper (paper.tex)
                </a>
              </li>
              <li>
                <a href="file:///home/kushal/Projects/Active_Defence_Gateway/results/phase3_publication_section.tex" target="_blank" rel="noreferrer" className="text-slate-400 hover:text-sky-400 transition-colors">
                  LaTeX Publication Module
                </a>
              </li>
              <li>
                <a href="file:///home/kushal/Projects/Active_Defence_Gateway/results/phase3_evaluation/phase3_scale_benchmark_report.md" target="_blank" rel="noreferrer" className="text-slate-400 hover:text-sky-400 transition-colors">
                  Empirical Scaling Report
                </a>
              </li>
            </ul>
          </div>
        </div>

        <div className="flex flex-wrap justify-between items-center text-xs text-slate-400 gap-4">
          <div>&copy; 2026 Active Defence Gateway Project. Research artifact ready for IEEE publication.</div>
          <a href="#overview" className="inline-flex items-center gap-1 code-font text-slate-400 hover:text-sky-400 transition-colors">
            <span>Back to top</span>
            <ArrowUp className="w-3.5 h-3.5" />
          </a>
        </div>
      </div>
    </footer>
  );
}

import React from 'react';
import { BENCHMARKS } from '../data/adgData';
import { BarChart3, Terminal, CheckCircle2 } from 'lucide-react';

export default function BenchmarkMatrix() {
  return (
    <section id="benchmarks" className="py-20 relative">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        {/* Header */}
        <div className="text-center max-w-3xl mx-auto mb-12">
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold code-font bg-sky-500/10 border border-sky-500/30 text-sky-400 uppercase tracking-widest mb-3">
            <BarChart3 className="w-3.5 h-3.5" /> Empirical Evaluation
          </span>
          <h2 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight mb-4">
            Scalability Benchmarks &amp; Publication Metrics
          </h2>
          <p className="text-slate-400 text-base leading-relaxed">
            Rigorous validation executed across {BENCHMARKS.summary.unitTestsPassed} automated test suites, benchmarking ADG against traditional static SDN and kernel-bypass alternatives.
          </p>
        </div>

        {/* Head-to-Head Table */}
        <div className="glass-panel p-6 sm:p-8 mb-10 border border-sky-500/20 overflow-hidden">
          <h3 className="text-lg font-bold text-white mb-5">
            Performance Head-to-Head Comparison
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-white/10 text-slate-400 code-font uppercase tracking-wider">
                  <th className="py-3 px-4 font-bold">Evaluation Metric</th>
                  <th className="py-3 px-4 font-bold text-sky-400">ADG (Ours)</th>
                  <th className="py-3 px-4 font-bold">Traditional SDN Baseline</th>
                  <th className="py-3 px-4 font-bold">Net Improvement</th>
                  <th className="py-3 px-4 font-bold">Engineering Mechanism</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {BENCHMARKS.comparisons.map((row, i) => (
                  <tr key={i} className="hover:bg-white/[0.02] transition-colors">
                    <td className="py-3.5 px-4 font-bold text-white">{row.metric}</td>
                    <td className="py-3.5 px-4 font-extrabold code-font text-sky-400">{row.adg}</td>
                    <td className="py-3.5 px-4 code-font text-slate-400">{row.baseline}</td>
                    <td className="py-3.5 px-4">
                      <span className="inline-block px-2.5 py-0.5 rounded-full text-[11px] code-font font-bold bg-emerald-500/15 border border-emerald-500/30 text-emerald-300">
                        {row.improvement}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 text-slate-400">{row.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* 4 Scaled Dimension Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5 mb-10">
          {BENCHMARKS.scaling.map((item, i) => (
            <div key={i} className="glass-panel p-5 flex flex-col justify-between border border-white/10 hover:border-sky-500/30">
              <div>
                <div className="flex justify-between items-center mb-2">
                  <span className="text-[10px] code-font uppercase tracking-wider text-slate-400">
                    {item.param}
                  </span>
                  <span className="px-2 py-0.5 rounded text-[10px] code-font font-bold bg-sky-500/10 border border-sky-500/30 text-sky-400">
                    VERIFIED
                  </span>
                </div>
                <h4 className="text-sm font-bold text-white mb-3">{item.title}</h4>
                <div className="p-3 rounded-lg bg-slate-950/70 border border-white/5 mb-3">
                  <span className="text-[10px] code-font text-slate-400 block mb-0.5">Observed Limit:</span>
                  <span className="text-xs font-bold code-font text-emerald-400">{item.result}</span>
                </div>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">{item.desc}</p>
            </div>
          ))}
        </div>

        {/* Reproduction Terminal Box */}
        <div className="rounded-xl bg-slate-950 border border-sky-500/30 overflow-hidden shadow-2xl">
          <div className="flex justify-between items-center px-4 py-2.5 bg-white/[0.03] border-b border-white/10 text-xs code-font">
            <span className="text-white font-semibold flex items-center gap-2">
              <Terminal className="w-3.5 h-3.5 text-sky-400" />
              Independent Reproduction Harness
            </span>
            <span className="text-sky-400">Linux 6.8+ &bull; Open vSwitch &bull; eBPF</span>
          </div>
          <div className="p-4 sm:p-5">
            <p className="text-xs text-slate-400 mb-3">
              Run the full suite of unit, integration, MTD session preservation, and empirical scale benchmarks with a single command:
            </p>
            <pre className="p-3.5 rounded-lg bg-black/60 border border-white/10 text-xs code-font text-sky-400 overflow-x-auto">
              <code>python3 tests/run_all_tests.py &amp;&amp; python3 tests/run_phase3_eval.py</code>
            </pre>
          </div>
        </div>
      </div>
    </section>
  );
}

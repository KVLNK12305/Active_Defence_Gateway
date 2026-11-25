import React from 'react';
import { BENCHMARKS } from '../data/adgData';

export default function BenchmarkMatrix() {
  return (
    <section id="benchmarks" className="py-20">
      <div className="max-w-6xl mx-auto px-6">
        {/* Header */}
        <div className="mb-12">
          <span className="chip mono text-[10px] uppercase tracking-widest mb-3 inline-flex">
            Empirical Evaluation
          </span>
          <h2 className="text-2xl sm:text-3xl font-bold text-white tracking-tight mb-3">
            Scalability benchmarks &amp; publication metrics
          </h2>
          <p className="text-sm text-muted max-w-2xl leading-relaxed">
            Validated across {BENCHMARKS.summary.unitTestsPassed} automated test suites against traditional SDN and kernel-bypass baselines.
          </p>
        </div>

        {/* Table */}
        <div className="card p-5 mb-8 overflow-hidden">
          <h3 className="text-sm font-semibold text-white mb-4">
            Head-to-Head Comparison
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border text-dim mono uppercase tracking-wider text-[10px]">
                  <th className="py-2.5 px-3 font-medium">Metric</th>
                  <th className="py-2.5 px-3 font-medium text-white">ADG</th>
                  <th className="py-2.5 px-3 font-medium">Baseline</th>
                  <th className="py-2.5 px-3 font-medium">Improvement</th>
                  <th className="py-2.5 px-3 font-medium">Mechanism</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {BENCHMARKS.comparisons.map((row, i) => (
                  <tr key={i} className="hover:bg-surface-1/50 transition-colors">
                    <td className="py-3 px-3 font-medium text-accent">{row.metric}</td>
                    <td className="py-3 px-3 mono font-semibold text-white">{row.adg}</td>
                    <td className="py-3 px-3 mono text-dim">{row.baseline}</td>
                    <td className="py-3 px-3">
                      <span className="chip chip-active mono text-[10px] text-green border-green/30">{row.improvement}</span>
                    </td>
                    <td className="py-3 px-3 text-dim">{row.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Scaling cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-8">
          {BENCHMARKS.scaling.map((item, i) => (
            <div key={i} className="card p-4 flex flex-col justify-between">
              <div>
                <div className="flex justify-between items-center mb-2">
                  <span className="text-[10px] mono text-dim uppercase tracking-wider">{item.param}</span>
                  <span className="text-[9px] mono text-green uppercase">Verified</span>
                </div>
                <h4 className="text-sm font-semibold text-white mb-3">{item.title}</h4>
                <div className="p-2.5 rounded-md bg-surface-0 border border-border mb-3">
                  <span className="text-[10px] mono text-dim block mb-0.5">Observed Limit</span>
                  <span className="text-xs mono font-semibold text-green">{item.result}</span>
                </div>
              </div>
              <p className="text-[11px] text-dim leading-relaxed">{item.desc}</p>
            </div>
          ))}
        </div>

        {/* Reproduction */}
        <div className="code-block">
          <div className="flex justify-between px-4 py-2.5 border-b border-border text-[11px] mono">
            <span className="text-muted font-medium">Reproduction Harness</span>
            <span className="text-dim">Linux 6.8+ · OVS · eBPF</span>
          </div>
          <div className="p-4">
            <p className="text-xs text-dim mb-2">Run the full test and benchmark suite:</p>
            <pre className="p-3 rounded-md bg-surface-1 border border-border text-xs mono text-muted overflow-x-auto">
              <code>python3 tests/run_all_tests.py && python3 tests/run_phase3_eval.py</code>
            </pre>
          </div>
        </div>
      </div>
    </section>
  );
}

import React, { useState, useRef, useEffect } from 'react';
import gsap from 'gsap';
import { SCENARIOS } from '../data/adgData';

export default function LiveSimulator() {
  const [selectedScenario, setSelectedScenario] = useState(SCENARIOS[2]);
  const [trust, setTrust] = useState(SCENARIOS[2].trust);
  const [risk, setRisk] = useState(SCENARIOS[2].risk);
  const [deceptionActive, setDeceptionActive] = useState(true);
  const trustPointerRef = useRef(null);
  const riskPointerRef = useRef(null);

  const evaluateState = (t, r, d) => {
    if (t < 10 || r > 90) {
      return {
        action: 'DROP', level: 'Hostile',
        priority: 200, target: 'Kernel XDP Hook',
        desc: 'Wire-speed kernel XDP_DROP (24 ns). Zero socket allocation.',
        flowRule: `table=0,priority=200,ip,nw_src=10.0.0.2,actions=drop`,
        bpfAction: 'bpf_map_update_elem(&SUSPICIOUS_IPS, &src_ip, &drop_flag, BPF_ANY);',
      };
    } else if (t < 30 || r > 70) {
      if (d) {
        return {
          action: 'REDIRECT', level: 'Untrusted',
          priority: 160, target: 'TCP Tarpit (10.0.0.3:8888)',
          desc: 'Two-Way NAT diversion to bounded TCP Tarpit with Priority 160 session pinning.',
          flowRule: `table=0,priority=160,tcp,nw_src=10.0.0.2,tp_src=54321,nw_dst=10.0.0.1,tp_dst=80,actions=mod_nw_dst:10.0.0.3,mod_tp_dst:8888,output:3\ntable=0,priority=160,tcp,nw_src=10.0.0.3,tp_src=8888,nw_dst=10.0.0.2,tp_dst=54321,actions=mod_nw_src:10.0.0.1,mod_tp_src:80,output:2`,
          bpfAction: 'Increment SYN/ACK counters; poll EWMA trust decay.',
        };
      } else {
        return {
          action: 'DROP', level: 'Untrusted (no deception)',
          priority: 150, target: 'Direct Drop',
          desc: 'Direct drop — honeynet deception is disabled.',
          flowRule: `table=0,priority=150,ip,nw_src=10.0.0.2,actions=drop`,
          bpfAction: 'Normal telemetry counters.',
        };
      }
    } else if (t < 50 || r > 40) {
      return {
        action: 'MIRROR', level: 'Suspicious',
        priority: 120, target: 'Production + IDS Tap',
        desc: 'Forwarded to production while duplicating full packet stream to IDS analyzer.',
        flowRule: `table=0,priority=120,ip,nw_src=10.0.0.2,nw_dst=10.0.0.1,actions=output:1,output:4`,
        bpfAction: 'High-resolution sliding telemetry.',
      };
    } else {
      return {
        action: 'ALLOW', level: t >= 80 ? 'Trusted' : 'Normal',
        priority: 100, target: 'Production (10.0.0.1:80)',
        desc: 'Unrestricted forwarding via OpenFlow fast-path (0.84 µs).',
        flowRule: `table=0,priority=100,ip,nw_src=10.0.0.2,nw_dst=10.0.0.1,actions=output:1`,
        bpfAction: 'Sliding window EWMA baseline.',
      };
    }
  };

  const currentDecision = evaluateState(trust, risk, deceptionActive);

  const actionColor = {
    DROP: '#ef4444', REDIRECT: '#f59e0b', MIRROR: '#8b5cf6', ALLOW: '#22c55e',
  }[currentDecision.action] || '#a1a1aa';

  useEffect(() => {
    if (trustPointerRef.current) {
      gsap.to(trustPointerRef.current, { left: `${trust}%`, duration: 0.3, ease: 'power2.out' });
    }
  }, [trust]);

  useEffect(() => {
    if (riskPointerRef.current) {
      gsap.to(riskPointerRef.current, { left: `${risk}%`, duration: 0.3, ease: 'power2.out' });
    }
  }, [risk]);

  const applyScenario = (sc) => {
    setSelectedScenario(sc);
    setTrust(sc.trust);
    setRisk(sc.risk);
    setDeceptionActive(sc.deception);
  };

  // SVG paths
  const pathDrop = "M 50 110 L 135 110";
  const pathAllow = "M 50 110 L 220 110 C 310 110, 360 60, 460 60";
  const pathMirror = "M 50 110 L 220 110 C 310 110, 360 145, 460 145";
  const pathRedirect = "M 50 110 L 220 110 C 310 110, 360 200, 460 200";

  const activePath = {
    DROP: pathDrop, ALLOW: pathAllow, MIRROR: pathAllow, REDIRECT: pathRedirect,
  }[currentDecision.action];

  return (
    <section id="simulator" className="py-20">
      <div className="max-w-6xl mx-auto px-6">
        {/* Header */}
        <div className="mb-12">
          <span className="chip mono text-[10px] uppercase tracking-widest mb-3 inline-flex">
            Interactive Simulator
          </span>
          <h2 className="text-2xl sm:text-3xl font-bold text-white tracking-tight mb-3">
            Live policy &amp; behavioral trust simulator
          </h2>
          <p className="text-sm text-muted max-w-2xl leading-relaxed">
            Adjust trust and risk in real-time. Watch the policy engine transition between forwarding, mirroring, deception, and dropping.
          </p>
        </div>

        {/* Scenario Presets */}
        <div className="flex flex-wrap gap-2 mb-8">
          {SCENARIOS.map((sc) => (
            <button
              key={sc.id}
              onClick={() => applyScenario(sc)}
              className={`px-3 py-1.5 rounded-md text-xs mono font-medium transition-all duration-150 border ${
                selectedScenario.id === sc.id
                  ? 'bg-surface-2/50 border-surface-3 text-white'
                  : 'bg-surface-1 border-border text-dim hover:text-muted hover:border-surface-3'
              }`}
            >
              {sc.name}
            </button>
          ))}
        </div>

        {/* Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Controls */}
          <div className="lg:col-span-5 card p-5">
            <div className="flex justify-between items-center pb-3 mb-4 border-b border-border">
              <h3 className="text-sm font-semibold text-white">Host Parameters</h3>
              <span className="text-[10px] mono text-dim">10.0.0.2</span>
            </div>

            {/* Trust */}
            <div className="mb-5">
              <div className="flex justify-between items-center mb-2">
                <span className="text-[11px] text-dim uppercase tracking-wider font-medium">Trust</span>
                <span className="mono text-sm font-bold text-white">{trust}</span>
              </div>
              <div className="relative h-1.5 rounded-full bg-surface-2 overflow-hidden flex mb-1">
                <div className="w-[10%] bg-red" />
                <div className="w-[20%] bg-amber" />
                <div className="w-[20%] bg-violet" />
                <div className="w-[30%] bg-blue" />
                <div className="w-[20%] bg-green" />
                <div
                  ref={trustPointerRef}
                  className="absolute -top-[3px] w-2 h-3 bg-white rounded-sm shadow-sm transform -translate-x-1/2 pointer-events-none"
                  style={{ left: `${trust}%` }}
                />
              </div>
              <input type="range" min="0" max="100" value={trust}
                onChange={(e) => { setTrust(Number(e.target.value)); setSelectedScenario({ id: 'custom', name: 'Custom' }); }}
                className="w-full"
              />
              <div className="flex justify-between text-[9px] mono text-dim mt-0.5">
                <span>Hostile</span><span>Suspicious</span><span>Trusted</span>
              </div>
            </div>

            {/* Risk */}
            <div className="mb-5">
              <div className="flex justify-between items-center mb-2">
                <span className="text-[11px] text-dim uppercase tracking-wider font-medium">Risk</span>
                <span className="mono text-sm font-bold text-white">{risk}</span>
              </div>
              <div className="relative h-1.5 rounded-full bg-surface-2 overflow-hidden flex mb-1">
                <div className="w-[40%] bg-green" />
                <div className="w-[30%] bg-violet" />
                <div className="w-[20%] bg-amber" />
                <div className="w-[10%] bg-red" />
                <div
                  ref={riskPointerRef}
                  className="absolute -top-[3px] w-2 h-3 bg-white rounded-sm shadow-sm transform -translate-x-1/2 pointer-events-none"
                  style={{ left: `${risk}%` }}
                />
              </div>
              <input type="range" min="0" max="100" value={risk}
                onChange={(e) => { setRisk(Number(e.target.value)); setSelectedScenario({ id: 'custom', name: 'Custom' }); }}
                className="w-full"
              />
              <div className="flex justify-between text-[9px] mono text-dim mt-0.5">
                <span>Clean</span><span>Anomalous</span><span>Critical</span>
              </div>
            </div>

            {/* Deception toggle */}
            <label className="flex items-center justify-between p-3 rounded-lg bg-surface-0 border border-border cursor-pointer mb-4">
              <div className="flex items-center gap-2">
                <input type="checkbox" checked={deceptionActive}
                  onChange={(e) => setDeceptionActive(e.target.checked)}
                  className="w-3.5 h-3.5 rounded accent-accent cursor-pointer"
                />
                <span className="text-xs text-muted">Active Deception</span>
              </div>
              <span className="text-[10px] mono text-dim">
                {deceptionActive ? 'NAT Active' : 'Fallback Drop'}
              </span>
            </label>

            {/* Policy Rule */}
            <div className="p-3 rounded-lg bg-surface-0 border-l-2 text-xs mono text-muted" style={{ borderLeftColor: actionColor }}>
              <span className="text-[9px] uppercase tracking-wider text-dim block mb-0.5">
                Active Rule
              </span>
              {trust < 10 || risk > 90 ? (
                <span>T &lt; 10 ∨ R &gt; 90 → <strong style={{ color: actionColor }}>DROP (200)</strong></span>
              ) : trust < 30 || risk > 70 ? (
                <span>T &lt; 30 ∨ R &gt; 70 → <strong style={{ color: actionColor }}>REDIRECT (160)</strong></span>
              ) : trust < 50 || risk > 40 ? (
                <span>T &lt; 50 ∨ R &gt; 40 → <strong style={{ color: actionColor }}>MIRROR (120)</strong></span>
              ) : (
                <span>T ≥ 50 ∧ R ≤ 40 → <strong style={{ color: actionColor }}>ALLOW (100)</strong></span>
              )}
            </div>
          </div>

          {/* Visualization */}
          <div className="lg:col-span-7 card p-5 flex flex-col">
            {/* Action header */}
            <div className="flex justify-between items-center pb-3 mb-4 border-b border-border">
              <div>
                <span className="text-[10px] mono text-dim uppercase tracking-wider block">Decision</span>
                <span className="text-2xl font-bold mono text-white">{currentDecision.action}</span>
              </div>
              <span className="chip mono text-[10px]" style={{ borderColor: actionColor, color: actionColor }}>
                {currentDecision.level}
              </span>
            </div>

            {/* SVG Datapath */}
            <div className="rounded-lg bg-surface-0 border border-border p-2 mb-4">
              <svg className="w-full h-auto block" viewBox="0 0 500 220">
                {/* Base tracks */}
                <path d="M 50 110 L 135 110" stroke="#27272a" strokeWidth="1.5" strokeDasharray="4 4" />
                <path d="M 135 110 L 220 110" stroke="#27272a" strokeWidth="1.5" strokeDasharray="4 4" />
                <path d="M 220 110 C 310 110, 360 60, 460 60" stroke="#27272a" strokeWidth="1" fill="none" />
                <path d="M 220 110 C 310 110, 360 145, 460 145" stroke="#27272a" strokeWidth="1" fill="none" />
                <path d="M 220 110 C 310 110, 360 200, 460 200" stroke="#27272a" strokeWidth="1" fill="none" />

                {/* Active path */}
                {currentDecision.action === 'DROP' && (
                  <path d={pathDrop} stroke={actionColor} strokeWidth="2" strokeDasharray="6 4" fill="none" opacity="0.8">
                    <animate attributeName="stroke-dashoffset" from="40" to="0" dur="0.6s" repeatCount="indefinite" />
                  </path>
                )}
                {currentDecision.action === 'ALLOW' && (
                  <path d={pathAllow} stroke={actionColor} strokeWidth="2" strokeDasharray="8 6" fill="none" opacity="0.7">
                    <animate attributeName="stroke-dashoffset" from="56" to="0" dur="1s" repeatCount="indefinite" />
                  </path>
                )}
                {currentDecision.action === 'MIRROR' && (
                  <>
                    <path d={pathAllow} stroke="#22c55e" strokeWidth="1.5" strokeDasharray="8 6" fill="none" opacity="0.5">
                      <animate attributeName="stroke-dashoffset" from="56" to="0" dur="1s" repeatCount="indefinite" />
                    </path>
                    <path d={pathMirror} stroke={actionColor} strokeWidth="2" strokeDasharray="8 6" fill="none" opacity="0.7">
                      <animate attributeName="stroke-dashoffset" from="56" to="0" dur="1s" repeatCount="indefinite" />
                    </path>
                  </>
                )}
                {currentDecision.action === 'REDIRECT' && (
                  <path d={pathRedirect} stroke={actionColor} strokeWidth="2" strokeDasharray="8 6" fill="none" opacity="0.7">
                    <animate attributeName="stroke-dashoffset" from="56" to="0" dur="1s" repeatCount="indefinite" />
                  </path>
                )}

                {/* Nodes */}
                <g transform="translate(50, 110)">
                  <circle r="18" fill="#18181b" stroke="#3f3f46" strokeWidth="1.5" />
                  <text textAnchor="middle" dy="-2" fill="#e4e4e7" fontSize="8" fontWeight="600">Client</text>
                  <text textAnchor="middle" dy="9" fill="#71717a" fontSize="7" fontFamily="JetBrains Mono">10.0.0.2</text>
                </g>

                <g transform="translate(135, 110)">
                  <rect x="-6" y="-26" width="12" height="52" rx="3" fill="#18181b"
                    stroke={currentDecision.action === 'DROP' ? '#ef4444' : '#3f3f46'} strokeWidth="1.5" />
                  <text textAnchor="middle" dy="-32" fill="#71717a" fontSize="7" fontFamily="JetBrains Mono" fontWeight="600">XDP</text>
                  {currentDecision.action === 'DROP' && (
                    <circle cx="0" cy="0" r="14" fill="none" stroke="#ef4444" strokeWidth="1.5">
                      <animate attributeName="r" from="6" to="22" dur="0.8s" repeatCount="indefinite" />
                      <animate attributeName="opacity" from="0.6" to="0" dur="0.8s" repeatCount="indefinite" />
                    </circle>
                  )}
                </g>

                <g transform="translate(220, 110)">
                  <rect x="-22" y="-22" width="44" height="44" rx="6" fill="#18181b" stroke="#3f3f46" strokeWidth="1.5" />
                  <text textAnchor="middle" dy="-3" fill="#e4e4e7" fontSize="8" fontWeight="600">OVS</text>
                  <text textAnchor="middle" dy="9" fill="#71717a" fontSize="7" fontFamily="JetBrains Mono">
                    Pri {currentDecision.priority}
                  </text>
                </g>

                <g transform="translate(460, 60)">
                  <circle r="16" fill="#18181b" stroke={currentDecision.action === 'ALLOW' || currentDecision.action === 'MIRROR' ? '#22c55e' : '#27272a'} strokeWidth="1.5" />
                  <text textAnchor="middle" dy="-1" fill="#e4e4e7" fontSize="7" fontWeight="600">VIP</text>
                  <text textAnchor="middle" dy="8" fill="#71717a" fontSize="6" fontFamily="JetBrains Mono">:80</text>
                </g>

                <g transform="translate(460, 145)">
                  <circle r="16" fill="#18181b" stroke={currentDecision.action === 'MIRROR' ? '#8b5cf6' : '#27272a'} strokeWidth="1.5" />
                  <text textAnchor="middle" dy="-1" fill="#e4e4e7" fontSize="7" fontWeight="600">IDS</text>
                  <text textAnchor="middle" dy="8" fill="#71717a" fontSize="6" fontFamily="JetBrains Mono">Tap</text>
                </g>

                <g transform="translate(460, 200)">
                  <circle r="16" fill="#18181b" stroke={currentDecision.action === 'REDIRECT' ? '#f59e0b' : '#27272a'} strokeWidth="1.5" />
                  <text textAnchor="middle" dy="-1" fill="#e4e4e7" fontSize="7" fontWeight="600">Tarpit</text>
                  <text textAnchor="middle" dy="8" fill="#71717a" fontSize="6" fontFamily="JetBrains Mono">:8888</text>
                </g>

                {/* Travelling packet */}
                {currentDecision.action !== 'MIRROR' && (
                  <circle r="4" fill={actionColor} opacity="0.9">
                    <animateMotion path={activePath} dur={currentDecision.action === 'DROP' ? '0.6s' : '1.2s'} repeatCount="indefinite" />
                  </circle>
                )}
                {currentDecision.action === 'MIRROR' && (
                  <>
                    <circle r="4" fill="#22c55e" opacity="0.7">
                      <animateMotion path={pathAllow} dur="1.2s" repeatCount="indefinite" />
                    </circle>
                    <circle r="4" fill="#8b5cf6" opacity="0.9">
                      <animateMotion path={pathMirror} dur="1.2s" repeatCount="indefinite" />
                    </circle>
                  </>
                )}
              </svg>
            </div>

            <p className="text-xs text-muted leading-relaxed mb-4">{currentDecision.desc}</p>

            {/* FlowMod */}
            <div className="code-block mb-3">
              <div className="flex justify-between px-3 py-2 border-b border-border text-[11px] mono">
                <span className="text-muted">OpenFlow 1.3 FlowMod</span>
                <span style={{ color: actionColor }}>Priority {currentDecision.priority}</span>
              </div>
              <pre className="p-3 text-xs mono text-muted overflow-x-auto">
                <code>{currentDecision.flowRule}</code>
              </pre>
            </div>

            <div className="flex items-center gap-2 p-2.5 rounded-md bg-surface-0 border border-border text-[11px] mono text-dim">
              <span className="text-green">eBPF</span>
              <span className="text-muted truncate">{currentDecision.bpfAction}</span>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

import React, { useState, useRef, useEffect } from 'react';
import gsap from 'gsap';
import { SCENARIOS } from '../data/adgData';
import { Sliders, Shield, Zap, Terminal, CheckCircle2, AlertOctagon, Flame } from 'lucide-react';

export default function LiveSimulator() {
  const [selectedScenario, setSelectedScenario] = useState(SCENARIOS[2]); // SYN Flood / Tarpit Trigger
  const [trust, setTrust] = useState(SCENARIOS[2].trust);
  const [risk, setRisk] = useState(SCENARIOS[2].risk);
  const [deceptionActive, setDeceptionActive] = useState(true);

  const containerRef = useRef(null);
  const trustPointerRef = useRef(null);
  const riskPointerRef = useRef(null);

  // Policy decision engine
  const evaluateState = (t, r, d) => {
    if (t < 10 || r > 90) {
      return {
        action: 'DROP',
        level: 'Hostile',
        colorBadge: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
        textColor: 'text-rose-400',
        priority: 200,
        target: 'Kernel XDP Hook',
        desc: 'Wire-speed kernel XDP_DROP (24 ns rejection). Zero socket allocation, immune to volumetric exhaustion.',
        flowRule: `table=0,priority=200,ip,nw_src=10.0.0.2,actions=drop`,
        bpfAction: 'bpf_map_update_elem(&SUSPICIOUS_IPS, &src_ip, &drop_flag, BPF_ANY); // Instant XDP_DROP in 24 ns',
      };
    } else if (t < 30 || r > 70) {
      if (d) {
        return {
          action: 'REDIRECT',
          level: 'Untrusted (Deception Active)',
          colorBadge: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
          textColor: 'text-amber-400',
          priority: 160,
          target: 'TCP Tarpit (10.0.0.3:8888)',
          desc: 'Two-Way Stateless NAT diversion to bounded TCP Tarpit with Priority 160 session pinning.',
          flowRule: `table=0,priority=160,tcp,nw_src=10.0.0.2,tp_src=54321,nw_dst=10.0.0.1,tp_dst=80,actions=mod_nw_dst:10.0.0.3,mod_tp_dst:8888,output:3\ntable=0,priority=160,tcp,nw_src=10.0.0.3,tp_src=8888,nw_dst=10.0.0.2,tp_dst=54321,actions=mod_nw_src:10.0.0.1,mod_tp_src:80,output:2`,
          bpfAction: 'Increment SYN/ACK counters in HOST_METRICS; poll EWMA trust decay.',
        };
      } else {
        return {
          action: 'DROP',
          level: 'Untrusted (Deception Disabled)',
          colorBadge: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
          textColor: 'text-rose-400',
          priority: 150,
          target: 'Direct Drop',
          desc: 'Direct drop at switch ingress because honeynet deception redirection is disabled.',
          flowRule: `table=0,priority=150,ip,nw_src=10.0.0.2,actions=drop`,
          bpfAction: 'Normal telemetry counters in HOST_METRICS.',
        };
      }
    } else if (t < 50 || r > 40) {
      return {
        action: 'MIRROR',
        level: 'Suspicious',
        colorBadge: 'bg-violet-500/15 text-violet-300 border-violet-500/30',
        textColor: 'text-violet-400',
        priority: 120,
        target: 'Production (10.0.0.1:80) + IDS Tap',
        desc: 'Forwarded to production server while duplicating full packet stream to Zeek / Suricata analyzer.',
        flowRule: `table=0,priority=120,ip,nw_src=10.0.0.2,nw_dst=10.0.0.1,actions=output:1,output:4`,
        bpfAction: 'Mark host in watch state; high-resolution sliding telemetry.',
      };
    } else {
      return {
        action: 'ALLOW',
        level: t >= 80 ? 'Trusted' : 'Normal',
        colorBadge: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
        textColor: 'text-emerald-400',
        priority: 100,
        target: 'Production Server (10.0.0.1:80)',
        desc: 'Unrestricted low-latency forwarding via OpenFlow fast-path table lookup (0.84 µs).',
        flowRule: `table=0,priority=100,ip,nw_src=10.0.0.2,nw_dst=10.0.0.1,actions=output:1`,
        bpfAction: 'Sliding window EWMA baseline telemetry.',
      };
    }
  };

  const currentDecision = evaluateState(trust, risk, deceptionActive);

  // GSAP Gauge Needle Physics
  useEffect(() => {
    if (trustPointerRef.current) {
      gsap.to(trustPointerRef.current, {
        left: `${Math.min(100, Math.max(0, trust))}%`,
        duration: 0.35,
        ease: 'power2.out',
      });
    }
  }, [trust]);

  useEffect(() => {
    if (riskPointerRef.current) {
      gsap.to(riskPointerRef.current, {
        left: `${Math.min(100, Math.max(0, risk))}%`,
        duration: 0.35,
        ease: 'power2.out',
      });
    }
  }, [risk]);

  const applyScenario = (sc) => {
    setSelectedScenario(sc);
    setTrust(sc.trust);
    setRisk(sc.risk);
    setDeceptionActive(sc.deception);
  };

  // Trajectory Path Strings
  const pathDrop = "M 50 110 L 135 110";
  const pathAllow = "M 50 110 L 220 110 C 310 110, 360 60, 460 60";
  const pathMirror = "M 50 110 L 220 110 C 310 110, 360 145, 460 145";
  const pathRedirect = "M 50 110 L 220 110 C 310 110, 360 200, 460 200";

  return (
    <section id="simulator" className="py-20 relative" ref={containerRef}>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        {/* Section Header */}
        <div className="text-center max-w-3xl mx-auto mb-10">
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold code-font bg-sky-500/10 border border-sky-500/30 text-sky-400 uppercase tracking-widest mb-3">
            <Sliders className="w-3.5 h-3.5" /> Interactive Simulation Engine
          </span>
          <h2 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight mb-4">
            Live Policy &amp; Behavioral Trust Simulator
          </h2>
          <p className="text-slate-400 text-base leading-relaxed">
            Adjust trust and threat risk scores in real-time. Watch the ADG policy engine autonomously transition between high-performance forwarding, IDS mirroring, active deception redirection, and kernel-speed dropping.
          </p>
        </div>

        {/* 5 Scenario Presets */}
        <div className="flex flex-wrap justify-center items-center gap-2 mb-10">
          <span className="text-xs font-bold code-font text-slate-400 mr-2 uppercase tracking-wider">
            Verified Scenarios:
          </span>
          {SCENARIOS.map((sc) => {
            const isActive = selectedScenario.id === sc.id;
            return (
              <button
                key={sc.id}
                onClick={() => applyScenario(sc)}
                className={`px-3.5 py-1.5 rounded-full text-xs font-semibold code-font transition-all duration-200 border flex items-center gap-2 ${
                  isActive
                    ? 'bg-sky-500/20 text-sky-300 border-sky-400 shadow-md shadow-sky-500/20 scale-105'
                    : 'bg-slate-900/60 text-slate-400 border-white/5 hover:border-slate-700 hover:text-white'
                }`}
              >
                <span className={`w-2 h-2 rounded-full ${
                  sc.color === 'emerald' ? 'bg-emerald-400' :
                  sc.color === 'violet' ? 'bg-violet-400' :
                  sc.color === 'amber' ? 'bg-amber-400' :
                  sc.color === 'cyan' ? 'bg-sky-400' : 'bg-rose-400'
                }`}></span>
                <span>{sc.name}</span>
              </button>
            );
          })}
        </div>

        {/* Main Grid: Controls & Animated Datapath */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
          {/* Left Column: Gauges and Controls (5 Cols) */}
          <div className="lg:col-span-5 glass-panel p-6 sm:p-7 border border-sky-500/20 bg-slate-900/90">
            <div className="flex justify-between items-center pb-4 mb-6 border-b border-white/5">
              <h3 className="text-base font-bold text-white flex items-center gap-2">
                <Sliders className="w-4 h-4 text-sky-400" /> Host Profiling Parameters
              </h3>
              <span className="text-xs code-font text-sky-400 bg-sky-500/10 px-2 py-0.5 rounded border border-sky-500/30">
                Host: 10.0.0.2
              </span>
            </div>

            {/* Trust Score Gauge */}
            <div className="mb-6">
              <div className="flex justify-between items-center mb-2">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-300">
                  Host Trust Score (T)
                </span>
                <span className="code-font text-sm font-extrabold text-white">
                  {trust} / 100
                </span>
              </div>

              {/* Multi-Segment Calibrated Gauge */}
              <div className="relative h-2.5 rounded-full bg-slate-900 overflow-hidden flex mb-2 border border-white/5">
                <div className="w-[10%] bg-rose-500" title="0-10: Hostile"></div>
                <div className="w-[20%] bg-amber-500" title="10-30: Untrusted"></div>
                <div className="w-[20%] bg-violet-500" title="30-50: Suspicious"></div>
                <div className="w-[30%] bg-sky-500" title="50-80: Normal"></div>
                <div className="w-[20%] bg-emerald-500" title="80-100: Trusted"></div>
                {/* Pointer */}
                <div
                  ref={trustPointerRef}
                  className="absolute -top-1 w-2 h-4.5 bg-white rounded-full shadow-[0_0_8px_#ffffff] transform -translate-x-1/2 pointer-events-none"
                  style={{ left: `${trust}%` }}
                ></div>
              </div>

              <input
                type="range"
                min="0"
                max="100"
                value={trust}
                onChange={(e) => {
                  setTrust(Number(e.target.value));
                  setSelectedScenario({ id: 'custom', name: 'Custom Tuning' });
                }}
                className="w-full"
              />

              <div className="flex justify-between text-[10px] code-font text-slate-400 mt-1">
                <span>0 Hostile</span>
                <span>30 Untrusted</span>
                <span>50 Suspicious</span>
                <span>100 Trusted</span>
              </div>
            </div>

            {/* Threat Risk Score Gauge */}
            <div className="mb-6">
              <div className="flex justify-between items-center mb-2">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-300">
                  Threat Risk Score (R)
                </span>
                <span className="code-font text-sm font-extrabold text-white">
                  {risk} / 100
                </span>
              </div>

              {/* Multi-Segment Calibrated Gauge */}
              <div className="relative h-2.5 rounded-full bg-slate-900 overflow-hidden flex mb-2 border border-white/5">
                <div className="w-[40%] bg-emerald-500" title="0-40: Normal"></div>
                <div className="w-[30%] bg-violet-500" title="40-70: Anomalous"></div>
                <div className="w-[20%] bg-amber-500" title="70-90: High Risk"></div>
                <div className="w-[10%] bg-rose-500" title="90-100: Critical"></div>
                {/* Pointer */}
                <div
                  ref={riskPointerRef}
                  className="absolute -top-1 w-2 h-4.5 bg-white rounded-full shadow-[0_0_8px_#ffffff] transform -translate-x-1/2 pointer-events-none"
                  style={{ left: `${risk}%` }}
                ></div>
              </div>

              <input
                type="range"
                min="0"
                max="100"
                value={risk}
                onChange={(e) => {
                  setRisk(Number(e.target.value));
                  setSelectedScenario({ id: 'custom', name: 'Custom Tuning' });
                }}
                className="w-full"
              />

              <div className="flex justify-between text-[10px] code-font text-slate-400 mt-1">
                <span>0 Clean</span>
                <span>40 Anomaly</span>
                <span>70 High Risk</span>
                <span>100 Critical</span>
              </div>
            </div>

            {/* Honeynet Redirection Toggle */}
            <div className="p-3.5 rounded-xl bg-slate-950/60 border border-white/5 flex items-center justify-between mb-5">
              <label className="flex items-center gap-3 cursor-pointer">
                <input
                  type="checkbox"
                  checked={deceptionActive}
                  onChange={(e) => setDeceptionActive(e.target.checked)}
                  className="w-4 h-4 rounded text-sky-500 focus:ring-0 cursor-pointer"
                />
                <span className="text-xs font-semibold text-slate-200">
                  Active Honeynet Redirection
                </span>
              </label>
              <span className="text-[11px] code-font text-sky-400">
                {deceptionActive ? 'Tarpit / NAT Active' : 'Fallback Drop'}
              </span>
            </div>

            {/* Reconciliation Logic */}
            <div className="p-3.5 rounded-xl bg-slate-950/80 border-l-4 border-l-sky-400 text-xs code-font text-slate-300">
              <span className="text-[10px] uppercase tracking-wider text-slate-400 block mb-1">
                Policy Reconciliation Rule
              </span>
              <div>
                {trust < 10 || risk > 90 ? (
                  <span>T &lt; 10 || R &gt; 90 &rarr; <strong className="text-rose-400">Action.DROP (Priority 200)</strong></span>
                ) : trust < 30 || risk > 70 ? (
                  <span>T &lt; 30 || R &gt; 70 &rarr; <strong className="text-amber-400">Action.REDIRECT (Priority 160)</strong></span>
                ) : trust < 50 || risk > 40 ? (
                  <span>T &lt; 50 || R &gt; 40 &rarr; <strong className="text-violet-400">Action.MIRROR (Priority 120)</strong></span>
                ) : (
                  <span>T &ge; 50 &amp;&amp; R &le; 40 &rarr; <strong className="text-emerald-400">Action.ALLOW (Priority 100)</strong></span>
                )}
              </div>
            </div>
          </div>

          {/* Right Column: Animated Data Path & OpenFlow Rules (7 Cols) */}
          <div className="lg:col-span-7 glass-panel p-6 sm:p-7 flex flex-col justify-between border border-sky-500/20 bg-slate-900/90">
            {/* Header Action Row */}
            <div className="flex justify-between items-center pb-4 mb-4 border-b border-white/5">
              <div>
                <span className="text-[10px] uppercase tracking-wider code-font text-slate-400 block">
                  Autonomous Decision
                </span>
                <span className="text-3xl font-black code-font text-white tracking-tight">
                  {currentDecision.action}
                </span>
              </div>
              <span className={`px-3 py-1 rounded-full text-xs font-bold code-font border ${currentDecision.colorBadge}`}>
                {currentDecision.level}
              </span>
            </div>

            {/* Reliable SVG Datapath with Animated Laser Beams & Travelling Packets */}
            <div className="rounded-xl bg-slate-950 border border-white/10 p-3 mb-4 relative overflow-hidden shadow-2xl">
              <svg className="w-full h-auto block" viewBox="0 0 500 220">
                <defs>
                  {/* Glowing Laser Filter */}
                  <filter id="glow-laser" x="-20%" y="-20%" width="140%" height="140%">
                    <feGaussianBlur stdDeviation="3" result="blur" />
                    <feComposite in="SourceGraphic" in2="blur" operator="over" />
                  </filter>
                </defs>

                {/* Inactive Base Tracks (Dim) */}
                <path d="M 50 110 L 135 110" stroke="rgba(255,255,255,0.1)" strokeWidth="2" strokeDasharray="4 4" />
                <path d="M 135 110 L 220 110" stroke={currentDecision.action === 'DROP' ? 'rgba(244,63,94,0.15)' : 'rgba(255,255,255,0.1)'} strokeWidth="2" strokeDasharray="4 4" />
                <path d="M 220 110 C 310 110, 360 60, 460 60" stroke="rgba(255,255,255,0.08)" strokeWidth="2" fill="none" />
                <path d="M 220 110 C 310 110, 360 145, 460 145" stroke="rgba(255,255,255,0.08)" strokeWidth="2" fill="none" />
                <path d="M 220 110 C 310 110, 360 200, 460 200" stroke="rgba(255,255,255,0.08)" strokeWidth="2" fill="none" />

                {/* Active Flowing Laser Overlays */}
                {currentDecision.action === 'DROP' && (
                  <path
                    d={pathDrop}
                    stroke="#f43f5e"
                    strokeWidth="3"
                    strokeDasharray="6 4"
                    fill="none"
                    filter="url(#glow-laser)"
                  >
                    <animate attributeName="stroke-dashoffset" from="40" to="0" dur="0.6s" repeatCount="indefinite" />
                  </path>
                )}

                {currentDecision.action === 'ALLOW' && (
                  <path
                    d={pathAllow}
                    stroke="#10b981"
                    strokeWidth="3"
                    strokeDasharray="8 6"
                    fill="none"
                    filter="url(#glow-laser)"
                  >
                    <animate attributeName="stroke-dashoffset" from="56" to="0" dur="1s" repeatCount="indefinite" />
                  </path>
                )}

                {currentDecision.action === 'MIRROR' && (
                  <>
                    <path
                      d={pathAllow}
                      stroke="#10b981"
                      strokeWidth="2.5"
                      strokeDasharray="8 6"
                      fill="none"
                    >
                      <animate attributeName="stroke-dashoffset" from="56" to="0" dur="1s" repeatCount="indefinite" />
                    </path>
                    <path
                      d={pathMirror}
                      stroke="#8b5cf6"
                      strokeWidth="3"
                      strokeDasharray="8 6"
                      fill="none"
                      filter="url(#glow-laser)"
                    >
                      <animate attributeName="stroke-dashoffset" from="56" to="0" dur="1s" repeatCount="indefinite" />
                    </path>
                  </>
                )}

                {currentDecision.action === 'REDIRECT' && (
                  <path
                    d={pathRedirect}
                    stroke="#f59e0b"
                    strokeWidth="3"
                    strokeDasharray="8 6"
                    fill="none"
                    filter="url(#glow-laser)"
                  >
                    <animate attributeName="stroke-dashoffset" from="56" to="0" dur="1s" repeatCount="indefinite" />
                  </path>
                )}

                {/* 1. Client Node */}
                <g transform="translate(50, 110)">
                  <circle r="20" fill="#0b1120" stroke="#38bdf8" strokeWidth="2" />
                  <text textAnchor="middle" dy="-3" fill="#fff" fontSize="9" fontWeight="700">Client</text>
                  <text textAnchor="middle" dy="10" fill="#94a3b8" fontSize="7" fontFamily="Fira Code">10.0.0.2</text>
                </g>

                {/* XDP Filter Hook Barrier */}
                <g transform="translate(135, 110)">
                  <rect
                    x="-7"
                    y="-30"
                    width="14"
                    height="60"
                    rx="3"
                    fill="#1e293b"
                    stroke={currentDecision.action === 'DROP' ? '#f43f5e' : '#38bdf8'}
                    strokeWidth="2"
                  />
                  <text textAnchor="middle" dy="-35" fill={currentDecision.action === 'DROP' ? '#f43f5e' : '#64748b'} fontSize="7" fontFamily="Fira Code" fontWeight="700">
                    XDP HOOK
                  </text>
                  {currentDecision.action === 'DROP' && (
                    <circle cx="0" cy="0" r="16" fill="none" stroke="#f43f5e" strokeWidth="2">
                      <animate attributeName="r" from="6" to="26" dur="0.8s" repeatCount="indefinite" />
                      <animate attributeName="opacity" from="1" to="0" dur="0.8s" repeatCount="indefinite" />
                    </circle>
                  )}
                </g>

                {/* 2. OVS Switch s1 */}
                <g transform="translate(220, 110)">
                  <rect
                    x="-24"
                    y="-24"
                    width="48"
                    height="48"
                    rx="8"
                    fill="#0b1120"
                    stroke={currentDecision.action === 'DROP' ? '#334155' : currentDecision.action === 'REDIRECT' ? '#f59e0b' : '#38bdf8'}
                    strokeWidth="2"
                  />
                  <text textAnchor="middle" dy="-4" fill="#fff" fontSize="9" fontWeight="700">Switch s1</text>
                  <text textAnchor="middle" dy="9" fill={currentDecision.action === 'REDIRECT' ? '#f59e0b' : '#38bdf8'} fontSize="7" fontFamily="Fira Code">
                    {currentDecision.action === 'REDIRECT' ? '2-WAY NAT' : `Pri ${currentDecision.priority}`}
                  </text>
                </g>

                {/* 3. Production VIP */}
                <g transform="translate(460, 60)">
                  <circle r="18" fill="#0b1120" stroke={currentDecision.action === 'ALLOW' || currentDecision.action === 'MIRROR' ? '#10b981' : '#334155'} strokeWidth="2" />
                  <text textAnchor="middle" dy="-2" fill="#fff" fontSize="8" fontWeight="700">VIP :80</text>
                  <text textAnchor="middle" dy="9" fill="#94a3b8" fontSize="7" fontFamily="Fira Code">10.0.0.1</text>
                  {(currentDecision.action === 'ALLOW' || currentDecision.action === 'MIRROR') && (
                    <circle cx="0" cy="0" r="18" fill="none" stroke="#10b981" strokeWidth="1.5">
                      <animate attributeName="r" from="18" to="28" dur="1.2s" repeatCount="indefinite" />
                      <animate attributeName="opacity" from="0.8" to="0" dur="1.2s" repeatCount="indefinite" />
                    </circle>
                  )}
                </g>

                {/* 4. Mirror IDS */}
                <g transform="translate(460, 145)">
                  <circle r="18" fill="#0b1120" stroke={currentDecision.action === 'MIRROR' ? '#8b5cf6' : '#334155'} strokeWidth="2" />
                  <text textAnchor="middle" dy="-2" fill="#fff" fontSize="8" fontWeight="700">IDS Tap</text>
                  <text textAnchor="middle" dy="9" fill="#94a3b8" fontSize="7" fontFamily="Fira Code">Port 4</text>
                  {currentDecision.action === 'MIRROR' && (
                    <circle cx="0" cy="0" r="18" fill="none" stroke="#8b5cf6" strokeWidth="1.5">
                      <animate attributeName="r" from="18" to="28" dur="1.2s" repeatCount="indefinite" />
                      <animate attributeName="opacity" from="0.8" to="0" dur="1.2s" repeatCount="indefinite" />
                    </circle>
                  )}
                </g>

                {/* 5. Tarpit Target */}
                <g transform="translate(460, 200)">
                  <circle r="18" fill="#0b1120" stroke={currentDecision.action === 'REDIRECT' ? '#f59e0b' : '#334155'} strokeWidth="2" />
                  <text textAnchor="middle" dy="-2" fill="#fff" fontSize="8" fontWeight="700">Tarpit</text>
                  <text textAnchor="middle" dy="9" fill="#f59e0b" fontSize="7" fontFamily="Fira Code">:8888</text>
                  {currentDecision.action === 'REDIRECT' && (
                    <circle cx="0" cy="0" r="18" fill="none" stroke="#f59e0b" strokeWidth="1.5">
                      <animate attributeName="r" from="18" to="28" dur="1.2s" repeatCount="indefinite" />
                      <animate attributeName="opacity" from="0.8" to="0" dur="1.2s" repeatCount="indefinite" />
                    </circle>
                  )}
                </g>

                {/* Travelling Packet Tokens following exact trajectories */}
                {currentDecision.action === 'DROP' && (
                  <circle r="5" fill="#f43f5e" filter="url(#glow-laser)">
                    <animateMotion path={pathDrop} dur="0.6s" repeatCount="indefinite" />
                  </circle>
                )}

                {currentDecision.action === 'ALLOW' && (
                  <circle r="5" fill="#10b981" filter="url(#glow-laser)">
                    <animateMotion path={pathAllow} dur="1.2s" repeatCount="indefinite" />
                  </circle>
                )}

                {currentDecision.action === 'MIRROR' && (
                  <>
                    <circle r="5" fill="#10b981" filter="url(#glow-laser)">
                      <animateMotion path={pathAllow} dur="1.2s" repeatCount="indefinite" />
                    </circle>
                    <circle r="5" fill="#8b5cf6" filter="url(#glow-laser)">
                      <animateMotion path={pathMirror} dur="1.2s" repeatCount="indefinite" />
                    </circle>
                  </>
                )}

                {currentDecision.action === 'REDIRECT' && (
                  <circle r="5" fill="#f59e0b" filter="url(#glow-laser)">
                    <animateMotion path={pathRedirect} dur="1.2s" repeatCount="indefinite" />
                  </circle>
                )}
              </svg>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed mb-4">
              {currentDecision.desc}
            </p>

            {/* Generated OpenFlow FlowMod Rule */}
            <div className="rounded-xl bg-slate-950 border border-white/10 overflow-hidden mb-3">
              <div className="flex items-center justify-between px-3.5 py-2 bg-white/[0.03] border-b border-white/5 text-[11px] code-font">
                <span className="text-slate-300 font-semibold flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-sky-400" />
                  OpenFlow 1.3 FlowMod Rule
                </span>
                <span className="text-sky-400 font-bold">Priority {currentDecision.priority}</span>
              </div>
              <pre className="p-3.5 text-xs code-font text-slate-200 overflow-x-auto leading-relaxed">
                <code>{currentDecision.flowRule}</code>
              </pre>
            </div>

            {/* eBPF Map Operation */}
            <div className="flex items-center gap-2 p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-xs code-font text-emerald-300">
              <span className="font-bold shrink-0">eBPF Telemetry:</span>
              <span className="truncate text-slate-300">{currentDecision.bpfAction}</span>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

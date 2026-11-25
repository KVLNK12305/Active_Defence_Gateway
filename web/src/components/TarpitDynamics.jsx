import React, { useState, useEffect, useRef } from 'react';
import gsap from 'gsap';
import { useGSAP } from '@gsap/react';
import { Shield, Play, Pause, AlertOctagon, Terminal } from 'lucide-react';

export default function TarpitDynamics() {
  const [concurrency, setConcurrency] = useState(38);
  const [running, setRunning] = useState(true);
  const [charCount, setCharCount] = useState(12);

  const bannerText = 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6 (ADG-Paced-Deception)';
  const meterFillRef = useRef(null);
  const containerRef = useRef(null);
  const timerRef = useRef(null);

  const activeSlots = Math.min(concurrency, 50);
  const surplusSlots = Math.max(0, concurrency - 50);

  // Animate meter with GSAP
  useEffect(() => {
    if (meterFillRef.current) {
      gsap.to(meterFillRef.current, {
        width: `${(activeSlots / 50) * 100}%`,
        duration: 0.3,
        ease: 'power2.out',
      });
    }
  }, [activeSlots]);

  // Byte trickle pacing loop
  useEffect(() => {
    if (running) {
      timerRef.current = setInterval(() => {
        setCharCount((prev) => (prev >= bannerText.length ? 1 : prev + 1));
      }, 500);
    } else {
      if (timerRef.current) clearInterval(timerRef.current);
    }
    return () => {
      if (timerRef.current) clearInterval(timerRef.current);
    };
  }, [running]);

  return (
    <section id="tarpit" className="py-20 relative" ref={containerRef}>
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        {/* Header */}
        <div className="text-center max-w-3xl mx-auto mb-12">
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold code-font bg-sky-500/10 border border-sky-500/30 text-sky-400 uppercase tracking-widest mb-3">
            <Shield className="w-3.5 h-3.5" /> Sticky Deception Dynamics
          </span>
          <h2 className="text-3xl sm:text-4xl font-extrabold text-white tracking-tight mb-4">
            Bounded TCP Tarpit &amp; Honeypot Dynamics
          </h2>
          <p className="text-slate-400 text-base leading-relaxed">
            Reconnaissance scanners (nmap, zmap, masscan) exhaust bandwidth with volumetric probes. ADG binds scanner threads in a bounded TCP Tarpit (C_max = 50) while shedding surplus probes in &lt;0.1 ms.
          </p>
        </div>

        {/* Grid: Concurrency Bounds vs Live Terminal */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 items-stretch">
          {/* Left Column: Concurrency Bounds */}
          <div className="glass-panel p-6 sm:p-7 flex flex-col justify-between border border-sky-500/20">
            <div>
              <h3 className="text-lg font-bold text-white mb-6">
                Attacker Concurrency Load Simulator
              </h3>

              {/* Slider Control */}
              <div className="mb-6">
                <div className="flex justify-between items-center mb-2">
                  <span className="text-xs font-bold uppercase tracking-wider text-slate-300">
                    Simulated Attacker Sockets:
                  </span>
                  <span className="code-font text-sm font-extrabold text-amber-400">
                    {concurrency} Sockets
                  </span>
                </div>
                <input
                  type="range"
                  min="5"
                  max="85"
                  value={concurrency}
                  onChange={(e) => setConcurrency(Number(e.target.value))}
                  className="w-full"
                />
                <div className="flex justify-between text-[10px] code-font text-slate-400 mt-1">
                  <span>5 (Low Recon)</span>
                  <span>50 (Max Safe Ceiling)</span>
                  <span>85 (Volumetric Spike)</span>
                </div>
              </div>

              {/* Meter Bar */}
              <div className="mb-6">
                <div className="flex justify-between text-xs code-font text-slate-300 mb-1.5">
                  <span>Gateway Tarpit Worker Allocation</span>
                  <span className="font-bold text-white">{activeSlots} / 50 Sockets</span>
                </div>
                <div className="w-full h-3 rounded-full bg-slate-900 border border-white/5 overflow-hidden">
                  <div
                    ref={meterFillRef}
                    className="h-full bg-gradient-to-r from-emerald-500 via-amber-500 to-rose-500"
                    style={{ width: `${(activeSlots / 50) * 100}%` }}
                  ></div>
                </div>
              </div>

              {/* Allocation Breakdown */}
              <div className="grid grid-cols-2 gap-3 mb-6">
                <div className="p-3.5 rounded-xl bg-slate-950/70 border border-amber-500/30">
                  <div className="text-2xl font-black code-font text-white mb-0.5">
                    {activeSlots}
                  </div>
                  <div className="text-xs font-bold text-amber-300 mb-1">
                    Trapped in Tarpit
                  </div>
                  <div className="text-[11px] text-slate-400 leading-tight">
                    Held in 1-byte TCP window trickle. Scanner worker threads blocked.
                  </div>
                </div>

                <div className="p-3.5 rounded-xl bg-slate-950/70 border border-rose-500/30">
                  <div className="text-2xl font-black code-font text-white mb-0.5">
                    {surplusSlots}
                  </div>
                  <div className="text-xs font-bold text-rose-300 mb-1">
                    Surplus Probes Shed
                  </div>
                  <div className="text-[11px] text-slate-400 leading-tight">
                    Fast RST rejected in &lt;0.1 ms to prevent gateway socket exhaustion.
                  </div>
                </div>
              </div>
            </div>

            {/* DoS Guarantee Note */}
            <div className="p-3.5 rounded-xl bg-slate-950/80 border-l-4 border-l-amber-400 flex items-start gap-2.5 text-xs text-slate-300 leading-relaxed">
              <AlertOctagon className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <span>
                <strong>DoS Immunity Invariant:</strong> Unbounded tarpits crash from socket exhaustion. ADG bounds thread memory strictly at C_max = 50, shedding excess load safely.
              </span>
            </div>
          </div>

          {/* Right Column: Live Terminal Stream */}
          <div className="glass-panel p-6 sm:p-7 flex flex-col justify-between border border-sky-500/20">
            <div>
              <div className="flex justify-between items-center pb-4 mb-4 border-b border-white/5">
                <div className="flex items-center gap-2">
                  <span className="text-base font-bold text-white">Live Tarpit Pacing Stream</span>
                  <span className="px-2 py-0.5 rounded text-[10px] code-font font-bold bg-amber-500/15 border border-amber-500/30 text-amber-300">
                    Port 8888 Active
                  </span>
                </div>
                <button
                  onClick={() => setRunning(!running)}
                  className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs code-font bg-slate-900 border border-white/10 text-slate-300 hover:text-white transition-colors"
                >
                  {running ? <Pause className="w-3 h-3" /> : <Play className="w-3 h-3" />}
                  <span>{running ? 'Pause' : 'Resume'}</span>
                </button>
              </div>

              {/* Terminal Box */}
              <div className="rounded-xl bg-slate-950 border border-white/10 p-4 code-font text-xs mb-6">
                <div className="text-sky-400 flex items-center gap-1.5 mb-2">
                  <Terminal className="w-3.5 h-3.5" />
                  attacker@recon-box:~$ nc -nv 10.0.0.1 80
                </div>
                <div className="text-emerald-400 text-[11px] mb-3">
                  (tcp/80) open: handshake completed (SYN-ACK from VIP)
                </div>
                <div className="text-amber-400 text-sm mb-3 min-h-[24px]">
                  <span>{bannerText.slice(0, charCount)}</span>
                  <span className={`inline-block w-2 h-4 bg-amber-400 ml-0.5 ${running ? 'animate-pulse' : ''}`}></span>
                </div>
                <div className="text-slate-400 text-[11px] pt-3 border-t border-white/5">
                  [Paced at 1 byte / 500 ms &bull; Zero Server Thread Starvation &bull; Attacker Scanner Blocked]
                </div>
              </div>
            </div>

            {/* Dual Target Comparison */}
            <div>
              <h4 className="text-xs font-bold uppercase tracking-wider code-font text-slate-400 mb-2">
                Dual Deception Target Architectures
              </h4>
              <div className="space-y-2 text-xs">
                <div className="p-2.5 rounded-lg bg-slate-950/60 border border-white/5 flex items-center gap-2.5 text-slate-300">
                  <span className="w-2 h-2 rounded-full bg-amber-400 shrink-0"></span>
                  <span><strong>Port 8888 (TCP Tarpit):</strong> Minimal CPU footprint, ties up scanning threads indefinitely.</span>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950/60 border border-white/5 flex items-center gap-2.5 text-slate-300">
                  <span className="w-2 h-2 rounded-full bg-sky-400 shrink-0"></span>
                  <span><strong>Port 8080 (HTTP Honeypot):</strong> Full interaction, captures POST payloads, headers, and exploit artifacts.</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

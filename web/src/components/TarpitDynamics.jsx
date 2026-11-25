import React, { useState, useEffect, useRef } from 'react';
import gsap from 'gsap';

export default function TarpitDynamics() {
  const [concurrency, setConcurrency] = useState(38);
  const [running, setRunning] = useState(true);
  const [charCount, setCharCount] = useState(12);

  const bannerText = 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6 (ADG-Paced-Deception)';
  const meterFillRef = useRef(null);
  const timerRef = useRef(null);

  const activeSlots = Math.min(concurrency, 50);
  const surplusSlots = Math.max(0, concurrency - 50);

  useEffect(() => {
    if (meterFillRef.current) {
      gsap.to(meterFillRef.current, {
        width: `${(activeSlots / 50) * 100}%`,
        duration: 0.3,
        ease: 'power2.out',
      });
    }
  }, [activeSlots]);

  useEffect(() => {
    if (running) {
      timerRef.current = setInterval(() => {
        setCharCount((prev) => (prev >= bannerText.length ? 1 : prev + 1));
      }, 500);
    } else {
      if (timerRef.current) clearInterval(timerRef.current);
    }
    return () => { if (timerRef.current) clearInterval(timerRef.current); };
  }, [running]);

  return (
    <section id="tarpit" className="py-20">
      <div className="max-w-6xl mx-auto px-6">
        {/* Header */}
        <div className="mb-12">
          <span className="chip mono text-[10px] uppercase tracking-widest mb-3 inline-flex">
            Deception Dynamics
          </span>
          <h2 className="text-2xl sm:text-3xl font-bold text-white tracking-tight mb-3">
            Bounded TCP tarpit &amp; honeypot dynamics
          </h2>
          <p className="text-sm text-muted max-w-2xl leading-relaxed">
            Scanners exhaust bandwidth with volumetric probes. ADG binds scanner threads in a bounded tarpit (C_max = 50) while shedding surplus in &lt;0.1 ms.
          </p>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
          {/* Concurrency */}
          <div className="card p-5 flex flex-col justify-between">
            <div>
              <h3 className="text-sm font-semibold text-white mb-5">
                Concurrency Load Simulator
              </h3>

              <div className="mb-5">
                <div className="flex justify-between items-center mb-2">
                  <span className="text-[11px] text-dim uppercase tracking-wider font-medium">Attacker Sockets</span>
                  <span className="mono text-sm font-bold text-white">{concurrency}</span>
                </div>
                <input type="range" min="5" max="85" value={concurrency}
                  onChange={(e) => setConcurrency(Number(e.target.value))}
                  className="w-full"
                />
                <div className="flex justify-between text-[9px] mono text-dim mt-0.5">
                  <span>5 Low</span><span>50 Ceiling</span><span>85 Spike</span>
                </div>
              </div>

              {/* Meter */}
              <div className="mb-5">
                <div className="flex justify-between text-[11px] text-dim mb-1.5">
                  <span>Worker Allocation</span>
                  <span className="mono text-muted">{activeSlots}/50</span>
                </div>
                <div className="w-full h-1.5 rounded-full bg-surface-2 overflow-hidden">
                  <div
                    ref={meterFillRef}
                    className="h-full rounded-full transition-colors duration-300"
                    style={{
                      width: `${(activeSlots / 50) * 100}%`,
                      background: activeSlots >= 50 ? '#ef4444' : activeSlots >= 40 ? '#f59e0b' : '#22c55e',
                    }}
                  />
                </div>
              </div>

              {/* Breakdown */}
              <div className="grid grid-cols-2 gap-3 mb-5">
                <div className="p-3 rounded-lg bg-surface-0 border border-border">
                  <span className="text-xl font-bold mono text-white block">{activeSlots}</span>
                  <span className="text-[11px] text-amber font-medium block mb-0.5">Trapped</span>
                  <span className="text-[10px] text-dim">1-byte TCP window trickle</span>
                </div>
                <div className="p-3 rounded-lg bg-surface-0 border border-border">
                  <span className="text-xl font-bold mono text-white block">{surplusSlots}</span>
                  <span className="text-[11px] text-red font-medium block mb-0.5">Shed</span>
                  <span className="text-[10px] text-dim">RST in &lt;0.1 ms</span>
                </div>
              </div>
            </div>

            <div className="p-3 rounded-lg bg-surface-0 border-l-2 border-l-amber text-xs text-muted leading-relaxed">
              <strong>DoS Immunity:</strong> Bounded at C_max = 50. Surplus load safely rejected.
            </div>
          </div>

          {/* Terminal */}
          <div className="card p-5 flex flex-col justify-between">
            <div>
              <div className="flex justify-between items-center pb-3 mb-4 border-b border-border">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-semibold text-white">Live Tarpit Stream</span>
                  <span className="chip mono text-[10px]">Port 8888</span>
                </div>
                <button
                  onClick={() => setRunning(!running)}
                  className="text-[11px] mono text-dim hover:text-muted px-2 py-0.5 rounded border border-border hover:border-surface-3 transition-colors"
                >
                  {running ? '⏸ Pause' : '▶ Resume'}
                </button>
              </div>

              <div className="code-block p-4 mono text-xs mb-5">
                <div className="text-muted mb-1">
                  <span className="text-dim">$</span> nc -nv 10.0.0.1 80
                </div>
                <div className="text-green text-[11px] mb-2">
                  (tcp/80) open: handshake completed
                </div>
                <div className="text-amber text-sm mb-2 min-h-[24px]">
                  <span>{bannerText.slice(0, charCount)}</span>
                  <span className={`inline-block w-1.5 h-4 bg-amber ml-0.5 ${running ? 'animate-pulse' : ''}`} />
                </div>
                <div className="text-dim text-[10px] pt-2 border-t border-border">
                  Paced at 1 byte / 500 ms · Scanner thread blocked
                </div>
              </div>
            </div>

            <div>
              <span className="text-[10px] mono text-dim uppercase tracking-wider block mb-2">Deception Targets</span>
              <div className="space-y-1.5 text-xs">
                <div className="p-2.5 rounded-md bg-surface-0 border border-border flex items-center gap-2 text-muted">
                  <span className="w-1.5 h-1.5 rounded-full bg-amber flex-shrink-0" />
                  <span><strong className="text-accent">Port 8888</strong> — TCP Tarpit: ties scanning threads indefinitely</span>
                </div>
                <div className="p-2.5 rounded-md bg-surface-0 border border-border flex items-center gap-2 text-muted">
                  <span className="w-1.5 h-1.5 rounded-full bg-blue flex-shrink-0" />
                  <span><strong className="text-accent">Port 8080</strong> — HTTP Honeypot: captures payloads and headers</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

import React, { useMemo, useRef, useState } from "react";
import { Check, Download, ShieldPlus } from "lucide-react";

function downloadTextFile(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export default function AnalyticsTab({
  displayedEvents,
  subtab,
  setSubtab,
  sessionsList,
  diffData,
  onRunQuickDiff,
  onRunCustomDiff,
  activeBaseline,
  generatedProfile,
  onGenerateBaseline,
  onApplyBaseline,
  theme,
}) {
  const [baselineSel, setBaselineSel] = useState("clean-baseline");
  const [targetSel, setTargetSel] = useState("infected-preset");
  const [genSessionSel, setGenSessionSel] = useState("clean-baseline");
  const [genBusy, setGenBusy] = useState(false);
  const scrollContainerRef = useRef(null);

  const preserveScroll = async (fn) => {
    const el = scrollContainerRef.current;
    const saved = el ? el.scrollTop : 0;
    await fn();
    requestAnimationFrame(() => {
      if (scrollContainerRef.current) scrollContainerRef.current.scrollTop = saved;
    });
  };

  const isDark = theme === "dark";
  const accent = isDark ? "#F59E0B" : "#2563EB";
  const grid = isDark ? "rgba(255,255,255,0.07)" : "rgba(148,163,184,0.28)";
  const muted = isDark ? "#8A8A95" : "#475569";
  const textPrimary = isDark ? "#F4F4F5" : "#0F172A";

  const throughput = useMemo(() => {
    if (!displayedEvents.length) return null;
    const minTs = Math.min(...displayedEvents.map((e) => Number(e.timestamp_ms) || 0));
    const bucketMap = new Map();
    for (const e of displayedEvents) {
      const sec = Math.max(0, Math.floor(((Number(e.timestamp_ms) || minTs) - minTs) / 1000));
      bucketMap.set(sec, (bucketMap.get(sec) || 0) + 1);
    }
    const maxSec = Math.max(4, ...bucketMap.keys());
    const points = Array.from({ length: maxSec + 1 }, (_, s) => ({ sec: s, val: bucketMap.get(s) || 0 }));
    const maxVal = Math.max(2, ...points.map((p) => p.val));
    return { points, maxSec, maxVal };
  }, [displayedEvents]);

  const donut = useMemo(() => {
    const buckets = [
      { key: "openat", color: "#38BDF8", count: 0 },
      { key: "execve", color: "#A78BFA", count: 0 },
      { key: "tcp_v4_connect", color: "#F59E0B", count: 0 },
      { key: "unlinkat", color: "#EF4444", count: 0 },
      { key: "evasion", color: "#EC4899", count: 0 },
    ];
    const map = new Map(buckets.map((b) => [b.key, b]));
    for (const e of displayedEvents) {
      const sc = String(e.syscall || "").toLowerCase();
      const k = ["memfd_create", "execveat", "io_uring_submit_req"].includes(sc) ? "evasion" : sc;
      const b = map.get(k);
      if (b) b.count += 1;
    }
    const total = buckets.reduce((s, b) => s + b.count, 0);
    return { buckets, total };
  }, [displayedEvents]);

  const severityBins = useMemo(() => {
    if (!displayedEvents.length) return null;
    const binSize = Math.max(
      1,
      Math.ceil(displayedEvents.length / Math.min(12, Math.max(4, Math.ceil(displayedEvents.length / 2))))
    );
    const bins = [];
    for (let i = 0; i < displayedEvents.length; i += binSize) {
      const slice = displayedEvents.slice(i, i + binSize);
      bins.push({
        label: `#${i + 1}-${i + slice.length}`,
        info: slice.filter((e) => e.severity === "INFO").length,
        warn: slice.filter((e) => e.severity === "WARNING").length,
        crit: slice.filter((e) => e.severity === "CRITICAL").length,
      });
    }
    const maxStack = Math.max(1, ...bins.map((b) => b.info + b.warn + b.crit));
    return { bins, maxStack };
  }, [displayedEvents]);

  const r = 74;
  const circ = 2 * Math.PI * r;
  let donutOffset = 0;

  return (
    <div ref={scrollContainerRef} className="flex-1 min-h-0 overflow-y-auto p-5 flex flex-col gap-4">
      <div className="flex items-end justify-between gap-3 flex-wrap">
        <div>
          <div className="text-[10px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
            Telemetry Breakdown
          </div>
          <h2 className="display-font m-0 mt-0.5 text-[19px] font-bold tracking-[-0.02em]" style={{ color: "var(--text-primary)" }}>
            Analytics &amp; Session Diff
          </h2>
        </div>

        <div
          className="inline-flex items-center p-0.5 rounded h-[30px]"
          style={{ background: "var(--bg-input)", border: "1px solid var(--hairline-strong)" }}
        >
          {[
            { id: "charts", label: "Live Charts" },
            { id: "diff", label: "Session Diff: Clean vs. Infected" },
          ].map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => {
                setSubtab(t.id);
                if (t.id === "diff") onRunQuickDiff();
              }}
              className="mono h-[24px] px-2.5 rounded text-[10.5px] font-semibold cursor-pointer whitespace-nowrap"
              style={{
                background: subtab === t.id ? "var(--accent-soft)" : "transparent",
                color: subtab === t.id ? "var(--accent)" : "var(--text-muted)",
                boxShadow: subtab === t.id ? "inset 0 0 0 1px var(--accent-border)" : "none",
              }}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {subtab === "charts" ? (
        <div className="grid grid-cols-1 lg:grid-cols-[1.55fr_1fr] gap-3.5">
          {/* Syscalls / Second */}
          <section className="surface-panel p-4 flex flex-col gap-3">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-[10px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
                  Throughput
                </div>
                <h3 className="display-font m-0 mt-0.5 text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
                  Syscalls / Second
                </h3>
              </div>
              <span
                className="mono px-2 py-0.5 rounded-full text-[10px]"
                style={{ background: "var(--bg-well)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
              >
                Peak: {throughput?.maxVal ?? 0} evt/s
              </span>
            </div>
            <div
              className="h-[240px] rounded-md p-2.5"
              style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
            >
              {!throughput ? (
                <div className="h-full grid place-items-center text-[12.5px]" style={{ color: "var(--text-muted)" }}>
                  Run any scenario to plot live syscalls/second throughput.
                </div>
              ) : (
                <svg viewBox="0 0 640 220" className="w-full h-full block" role="img" aria-label="Syscalls per second line chart">
                  <defs>
                    <linearGradient id="thrGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor={accent} stopOpacity="0.34" />
                      <stop offset="100%" stopColor={accent} stopOpacity="0.02" />
                    </linearGradient>
                  </defs>
                  {[0, 1, 2, 3, 4].map((i) => {
                    const y = 18 + (i / 4) * 172;
                    return (
                      <g key={i}>
                        <line x1="42" y1={y} x2="622" y2={y} stroke={grid} />
                        <text x="34" y={y + 4} textAnchor="end" fill={muted} fontFamily="JetBrains Mono, monospace" fontSize="10">
                          {Math.round(throughput.maxVal * (1 - i / 4))}
                        </text>
                      </g>
                    );
                  })}
                  {(() => {
                    const xOf = (s) => 42 + (s / throughput.maxSec) * 580;
                    const yOf = (v) => 18 + 172 - (v / throughput.maxVal) * 172;
                    const pts = throughput.points.map((p) => `${xOf(p.sec).toFixed(1)},${yOf(p.val).toFixed(1)}`).join(" ");
                    return (
                      <>
                        <polygon points={`${xOf(0)},190 ${pts} ${xOf(throughput.maxSec)},190`} fill="url(#thrGrad)" />
                        <polyline points={pts} fill="none" stroke={accent} strokeWidth="2.5" strokeLinejoin="round" />
                        {throughput.points.map((p) => (
                          <g key={p.sec}>
                            <circle cx={xOf(p.sec)} cy={yOf(p.val)} r="3.5" fill={accent} />
                            <text x={xOf(p.sec)} y="210" textAnchor="middle" fill={muted} fontFamily="JetBrains Mono, monospace" fontSize="10">
                              {p.sec}s
                            </text>
                          </g>
                        ))}
                      </>
                    );
                  })()}
                </svg>
              )}
            </div>
          </section>

          {/* Donut Distribution */}
          <section className="surface-panel p-4 flex flex-col gap-3">
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-[10px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
                  Hook Breakdown
                </div>
                <h3 className="display-font m-0 mt-0.5 text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
                  Syscall Distribution
                </h3>
              </div>
              <span
                className="mono px-2 py-0.5 rounded-full text-[10px]"
                style={{ background: "var(--bg-well)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
              >
                {donut.total} total
              </span>
            </div>
            <div className="flex items-center justify-around gap-3 min-h-[240px] flex-wrap">
              <svg viewBox="0 0 220 220" className="w-[190px] h-[190px] shrink-0" role="img" aria-label="Syscall distribution donut chart">
                <circle cx="110" cy="110" r={r} fill="none" stroke={grid} strokeWidth="24" />
                {donut.total > 0 &&
                  donut.buckets.map((b) => {
                    if (!b.count) return null;
                    const dash = (b.count / donut.total) * circ;
                    const off = -donutOffset;
                    donutOffset += dash;
                    return (
                      <circle
                        key={b.key}
                        cx="110"
                        cy="110"
                        r={r}
                        fill="none"
                        stroke={b.color}
                        strokeWidth="24"
                        strokeDasharray={`${dash.toFixed(2)} ${(circ - dash).toFixed(2)}`}
                        strokeDashoffset={off.toFixed(2)}
                        transform="rotate(-90 110 110)"
                      />
                    );
                  })}
                <text x="110" y="106" textAnchor="middle" fill={textPrimary} fontFamily="Plus Jakarta Sans, Inter, sans-serif" fontSize="28" fontWeight="700">
                  {donut.total}
                </text>
                <text x="110" y="126" textAnchor="middle" fill={muted} fontFamily="Inter, sans-serif" fontSize="10" letterSpacing="0.1em">
                  SYSCALLS
                </text>
              </svg>
              <div className="flex flex-col gap-2 min-w-[148px]">
                {donut.buckets.map((b) => (
                  <div key={b.key} className="flex items-center justify-between gap-3 text-[12px]">
                    <span className="inline-flex items-center gap-2" style={{ color: "var(--text-secondary)" }}>
                      <i className="w-2 h-2 rounded-full" style={{ background: b.color }} />
                      <span className="mono">{b.key}</span>
                    </span>
                    <span className="mono" style={{ color: "var(--text-primary)" }}>
                      {b.count}{" "}
                      <span style={{ color: "var(--text-muted)" }}>
                        ({donut.total ? Math.round((b.count / donut.total) * 100) : 0}%)
                      </span>
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* Severity Timeline */}
          <section className="surface-panel p-4 flex flex-col gap-3 lg:col-span-2">
            <div className="flex items-start justify-between gap-2 flex-wrap">
              <div>
                <div className="text-[10px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
                  Threat Progression
                </div>
                <h3 className="display-font m-0 mt-0.5 text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
                  Severity &amp; Risk Timeline
                </h3>
              </div>
              <div className="inline-flex items-center gap-3 text-[10.5px]" style={{ color: "var(--text-muted)" }}>
                <span className="inline-flex items-center gap-1.5"><i className="w-2 h-2 rounded-full bg-[#10B981]" />INFO</span>
                <span className="inline-flex items-center gap-1.5"><i className="w-2 h-2 rounded-full bg-[#F59E0B]" />WARNING</span>
                <span className="inline-flex items-center gap-1.5"><i className="w-2 h-2 rounded-full bg-[#EF4444]" />CRITICAL</span>
              </div>
            </div>
            <div
              className="h-[240px] rounded-md p-2.5"
              style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
            >
              {!severityBins ? (
                <div className="h-full grid place-items-center text-[12.5px]" style={{ color: "var(--text-muted)" }}>
                  Severity spikes appear here as telemetry events are evaluated.
                </div>
              ) : (
                <svg viewBox="0 0 920 220" className="w-full h-full block" role="img" aria-label="Severity and risk timeline chart">
                  {[0, 1, 2, 3, 4].map((i) => {
                    const y = 18 + (i / 4) * 172;
                    return (
                      <g key={i}>
                        <line x1="42" y1={y} x2="904" y2={y} stroke={grid} />
                        <text x="34" y={y + 4} textAnchor="end" fill={muted} fontFamily="JetBrains Mono, monospace" fontSize="10">
                          {Math.round(severityBins.maxStack * (1 - i / 4))}
                        </text>
                      </g>
                    );
                  })}
                  {severityBins.bins.map((b, idx) => {
                    const stepW = 862 / severityBins.bins.length;
                    const barW = Math.min(44, stepW * 0.58);
                    const x = 42 + idx * stepW + (stepW - barW) / 2;
                    let yB = 190;
                    const segs = [
                      { k: "info", v: b.info, c: "#10B981" },
                      { k: "warn", v: b.warn, c: "#F59E0B" },
                      { k: "crit", v: b.crit, c: "#EF4444" },
                    ];
                    return (
                      <g key={b.label}>
                        {segs.map((seg) => {
                          if (!seg.v) return null;
                          const h = (seg.v / severityBins.maxStack) * 172;
                          yB -= h;
                          return <rect key={seg.k} x={x} y={yB} width={barW} height={h} rx="3" fill={seg.c} opacity="0.92" />;
                        })}
                        <text x={x + barW / 2} y="210" textAnchor="middle" fill={muted} fontFamily="JetBrains Mono, monospace" fontSize="9.5">
                          {b.label}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              )}
            </div>
          </section>
        </div>
      ) : (
        <div className="flex flex-col gap-3.5">
          <section className="surface-panel p-4 flex flex-wrap items-end justify-between gap-3">
            <div className="flex items-end gap-2.5 flex-wrap">
              <div className="flex flex-col gap-1">
                <label htmlFor="aegis-diff-baseline" className="text-[9.5px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
                  Baseline Session
                </label>
                <select
                  id="aegis-diff-baseline"
                  name="diff_baseline"
                  value={baselineSel}
                  onChange={(e) => setBaselineSel(e.target.value)}
                  className="cmd-input cmd-select mono min-w-[200px]"
                >
                  <option value="clean-baseline">Clean Calculator (Baseline)</option>
                  {sessionsList.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.id} · {s.risk_level} ({s.event_count})
                    </option>
                  ))}
                </select>
              </div>
              <span className="mono pb-1.5 text-[10.5px] font-bold" style={{ color: "var(--accent)" }}>
                VS
              </span>
              <div className="flex flex-col gap-1">
                <label htmlFor="aegis-diff-target" className="text-[9.5px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
                  Target Session
                </label>
                <select
                  id="aegis-diff-target"
                  name="diff_target"
                  value={targetSel}
                  onChange={(e) => setTargetSel(e.target.value)}
                  className="cmd-input cmd-select mono min-w-[200px]"
                >
                  <option value="infected-preset">Infected Calculator (Preset)</option>
                  {sessionsList.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.id} · {s.risk_level} ({s.event_count})
                    </option>
                  ))}
                </select>
              </div>
              <button
                type="button"
                onClick={() => onRunCustomDiff(baselineSel, targetSel)}
                className="h-[29px] px-3 rounded text-[11.5px] font-semibold cursor-pointer"
                style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-primary)" }}
              >
                Compare
              </button>
            </div>
            <button
              type="button"
              onClick={onRunQuickDiff}
              className="btn-amber h-[29px] px-3 rounded text-[11.5px] cursor-pointer"
            >
              Quick Compare: Clean vs. Infected
            </button>
          </section>

          {diffData && (
            <>
              <div className="flex gap-2 flex-wrap">
                {[
                  { k: "hidden_child_processes", l: "Hidden Child Processes" },
                  { k: "sensitive_file_reads", l: "Sensitive File Reads" },
                  { k: "outbound_sockets", l: "Outbound Sockets" },
                  { k: "file_deletions", l: "File Deletions" },
                  { k: "critical_alerts", l: "Critical Alerts" },
                ].map(({ k, l }) => {
                  const v = diffData.deltas?.[k] ?? 0;
                  const pos = v > 0;
                  return (
                    <span
                      key={k}
                      className="mono px-3 py-1 rounded-full text-[11px] font-semibold"
                      style={{
                        background: pos ? "var(--sem-crimson-soft)" : "var(--bg-panel)",
                        border: `1px solid ${pos ? "rgba(239,68,68,0.45)" : "var(--hairline-strong)"}`,
                        color: pos ? "var(--crit-text)" : "var(--text-secondary)",
                      }}
                    >
                      {v > 0 ? `+${v}` : v} {l}
                    </span>
                  );
                })}
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
                <section className="surface-panel p-4 h-[420px] flex flex-col gap-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-[10px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
                        Baseline Reference
                      </div>
                      <h3 className="display-font m-0 mt-0.5 text-[14px] font-semibold truncate" title={diffData.baseline.session.command} style={{ color: "var(--text-primary)" }}>
                        {diffData.baseline.session.command}
                      </h3>
                    </div>
                    <span className="mono px-2 py-0.5 rounded-full text-[9.5px] font-bold bg-[#10B981] text-[#052E16]">
                      {diffData.baseline.summary.risk_level}
                    </span>
                  </div>
                  <div className="flex-1 min-h-0 overflow-y-auto flex flex-col gap-1.5">
                    {[...(diffData.comparison.shared || []), ...(diffData.comparison.only_in_baseline || [])].map((e, i) => (
                      <div
                        key={i}
                        className="px-2.5 py-2 rounded text-[11.5px]"
                        style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)", borderLeft: "2.5px solid #10B981" }}
                      >
                        <div className="mono"><strong>{e.syscall}</strong> {e.target}</div>
                        <div className="text-[10.5px]" style={{ color: "var(--text-muted)" }}>{e.reason || "Baseline behavior"}</div>
                      </div>
                    ))}
                  </div>
                </section>

                <section className="surface-panel p-4 h-[420px] flex flex-col gap-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-[10px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
                        Anomalous Delta (Target Only)
                      </div>
                      <h3 className="display-font m-0 mt-0.5 text-[14px] font-semibold truncate" title={diffData.target.session.command} style={{ color: "var(--text-primary)" }}>
                        {diffData.target.session.command}
                      </h3>
                    </div>
                    <span className="mono px-2 py-0.5 rounded-full text-[9.5px] font-bold bg-[#EF4444] text-white">
                      {diffData.target.summary.risk_level}
                    </span>
                  </div>
                  <div className="flex-1 min-h-0 overflow-y-auto flex flex-col gap-1.5">
                    {(diffData.comparison.only_in_target || []).map((e, i) => (
                      <div
                        key={i}
                        className="px-2.5 py-2 rounded text-[11.5px]"
                        style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)", borderLeft: "2.5px solid #EF4444" }}
                      >
                        <div className="flex items-center justify-between gap-2 flex-wrap">
                          <span className="mono"><strong>{e.syscall}</strong> {e.target}</span>
                          <span
                            className="mono px-1.5 py-0.5 rounded text-[9px] font-bold uppercase"
                            style={{
                              background: e.severity === "CRITICAL" ? "var(--sem-crimson-soft)" : "var(--sem-amber-soft)",
                              color: e.severity === "CRITICAL" ? "var(--crit-text)" : "var(--sem-amber)",
                            }}
                          >
                            {e.severity}
                          </span>
                        </div>
                        <div className="text-[10.5px]" style={{ color: "var(--text-muted)" }}>
                          {e.reason}
                          {e.mitre_tag && <span className="mono"> · {e.mitre_tag}</span>}
                        </div>
                      </div>
                    ))}
                  </div>
                </section>
              </div>
            </>
          )}
        </div>
      )}

      {/* Auto-Generated Least-Privilege Baseline Profile Card */}
      <section className="surface-panel p-4 flex flex-col gap-3">
        <div className="flex items-start justify-between gap-3 flex-wrap">
          <div>
            <div className="text-[10px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
              Least-Privilege Hardening
            </div>
            <h3 className="display-font m-0 mt-0.5 text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
              Baseline Profile Generator (YAML &amp; Linux Seccomp)
            </h3>
          </div>
          {activeBaseline && (
            <span
              className="mono inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-semibold"
              style={{ background: "var(--sem-emerald-soft)", border: "1px solid rgba(16,185,129,0.4)", color: "var(--sem-emerald)" }}
            >
              <Check className="w-3 h-3" />
              Active: {activeBaseline.profile_name}
            </span>
          )}
        </div>

        <div className="flex items-end gap-2.5 flex-wrap">
          <div className="flex flex-col gap-1">
            <label htmlFor="aegis-analytics-baseline-session" className="text-[9.5px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
              Source Clean Session
            </label>
            <select
              id="aegis-analytics-baseline-session"
              name="analytics_baseline_session"
              value={genSessionSel}
              onChange={(e) => setGenSessionSel(e.target.value)}
              className="cmd-input cmd-select mono min-w-[240px]"
            >
              <option value="clean-baseline">Clean Calculator (Baseline)</option>
              {sessionsList.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id} · {s.risk_level} ({s.event_count} evts)
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            disabled={genBusy}
            onClick={() =>
              preserveScroll(async () => {
                setGenBusy(true);
                try {
                  await onGenerateBaseline(genSessionSel);
                } finally {
                  setGenBusy(false);
                }
              })
            }
            className="btn-amber inline-flex items-center gap-1.5 h-[29px] px-3 rounded text-[11.5px] cursor-pointer disabled:opacity-50"
          >
            <ShieldPlus className="w-3.5 h-3.5" />
            {genBusy ? "Generating…" : "Generate Baseline Profile"}
          </button>
        </div>

        <div className="min-h-[42px] flex flex-col justify-center">
          {generatedProfile ? (
            <div className="flex items-center justify-between gap-2 flex-wrap pt-2 border-t" style={{ borderColor: "var(--hairline)" }}>
              <div className="flex items-center gap-2 flex-wrap">
                <span className="mono px-2 py-0.5 rounded text-[10px]" style={{ background: "var(--bg-well)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}>
                  {generatedProfile.stats?.paths_count ?? 0} paths
                </span>
                <span className="mono px-2 py-0.5 rounded text-[10px]" style={{ background: "var(--bg-well)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}>
                  {generatedProfile.stats?.binaries_count ?? 0} binaries
                </span>
                <span className="mono px-2 py-0.5 rounded text-[10px]" style={{ background: "var(--bg-well)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}>
                  {generatedProfile.stats?.endpoints_count ?? 0} endpoints
                </span>
                <span className="mono px-2 py-0.5 rounded text-[10px]" style={{ background: "var(--bg-well)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}>
                  {generatedProfile.stats?.syscalls_count ?? 0} seccomp syscalls
                </span>
              </div>

              <div className="flex items-center gap-2 flex-wrap">
                <button
                  type="button"
                  onClick={() => downloadTextFile(`${generatedProfile.profile_name}.yaml`, generatedProfile.baseline_yaml, "text/yaml")}
                  className="inline-flex items-center gap-1 h-[28px] px-2.5 rounded text-[10.5px] font-semibold cursor-pointer"
                  style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-primary)" }}
                >
                  <Download className="w-3 h-3" />
                  Download YAML
                </button>
                <button
                  type="button"
                  onClick={() => downloadTextFile(`${generatedProfile.profile_name}-seccomp.json`, JSON.stringify(generatedProfile.seccomp_json, null, 2), "application/json")}
                  className="inline-flex items-center gap-1 h-[28px] px-2.5 rounded text-[10.5px] font-semibold cursor-pointer"
                  style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-primary)" }}
                >
                  <Download className="w-3 h-3" />
                  Download Seccomp JSON
                </button>
                <button
                  type="button"
                  onClick={() => preserveScroll(() => onApplyBaseline(generatedProfile.baseline_yaml))}
                  className="btn-amber inline-flex items-center gap-1 h-[28px] px-2.5 rounded text-[10.5px] cursor-pointer"
                >
                  <Check className="w-3 h-3" />
                  Apply as Active Policy
                </button>
              </div>
            </div>
          ) : (
            <div className="mono text-[10.5px]" style={{ color: "var(--text-muted)" }}>
              Select a benign reference session and generate an allowlist YAML + Linux Seccomp JSON profile.
            </div>
          )}
        </div>
      </section>
    </div>
  );
}

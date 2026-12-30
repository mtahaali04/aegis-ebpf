import React from "react";
import { KILL_CHAIN_STAGES } from "../lib/telemetry";

export default function TelemetryRibbon({
  killChain,
  summary,
  eventCount,
  activeFilter,
  onToggleKpiFilter,
  activeStageFilter,
  onToggleStage,
}) {
  const kpis = [
    { key: "alerts", label: "Critical", val: summary.critical, isCrit: true },
    { key: "files", label: "Files", val: summary.files },
    { key: "processes", label: "Processes", val: summary.procs },
    { key: "network", label: "Network", val: summary.net },
  ];

  const riskBg =
    summary.risk === "MALICIOUS"
      ? "#EF4444"
      : summary.risk === "SUSPICIOUS"
        ? "#F59E0B"
        : "#10B981";
  const riskFg = summary.risk === "MALICIOUS" ? "#FFFFFF" : "#052E16";

  const riskSubtext =
    eventCount === 0
      ? "Awaiting telemetry"
      : summary.risk === "MALICIOUS"
        ? `${summary.critical} critical, ${summary.warnings} warning`
        : summary.risk === "SUSPICIOUS"
          ? `${summary.warnings} warning event${summary.warnings === 1 ? "" : "s"}`
          : `${eventCount} benign event${eventCount === 1 ? "" : "s"}`;

  return (
    <section
      className="flex-none min-h-[44px] px-3.5 flex items-center justify-between gap-4 overflow-x-auto border-b"
      style={{
        background: "var(--bg-panel)",
        borderColor: "var(--hairline)",
        boxShadow: "var(--specular)",
        scrollbarWidth: "none",
      }}
      aria-label="Kill-chain progression and live telemetry metrics"
    >
      {/* Interactive 4-Stage Kill-Chain Stepper */}
      <div className="flex items-center gap-1.5 shrink-0" id="killChainStepper">
        {KILL_CHAIN_STAGES.map((st, idx) => {
          const isLit = Boolean(killChain[st.id]);
          const isSelected = activeStageFilter === st.id;
          const isImpact = st.id === 4 && isLit;
          return (
            <React.Fragment key={st.id}>
              {idx > 0 && (
                <span className="text-[11px] opacity-40" style={{ color: "var(--text-dim)" }} aria-hidden="true">
                  /
                </span>
              )}
              <button
                type="button"
                onClick={() => onToggleStage(st.id)}
                title={`${st.hint} · Click to filter`}
                className="inline-flex items-center gap-1.5 h-[26px] px-2.5 rounded text-[11px] font-medium cursor-pointer whitespace-nowrap transition-[transform,background-color,border-color,color] duration-150 active:scale-[0.97]"
                style={{
                  background: isImpact
                    ? "var(--sem-crimson-soft)"
                    : isLit
                      ? "var(--accent-soft)"
                      : "transparent",
                  color: isImpact ? "var(--crit-text)" : isLit ? "var(--text-primary)" : "var(--text-dim)",
                  border: isSelected
                    ? "1px solid var(--accent)"
                    : isImpact
                      ? "1px solid rgba(239,68,68,0.45)"
                      : isLit
                        ? "1px solid var(--accent-border)"
                        : "1px solid transparent",
                  boxShadow: isSelected ? "0 0 0 2px var(--accent-ring)" : "none",
                }}
              >
                <span
                  className="mono text-[9.5px] font-bold"
                  style={{ color: isImpact ? "var(--sem-crimson)" : isLit ? "var(--accent)" : "var(--text-dim)" }}
                >
                  {st.num}
                </span>
                <span>{st.title}</span>
              </button>
            </React.Fragment>
          );
        })}
      </div>

      <div className="w-px h-6 shrink-0" style={{ background: "var(--hairline-strong)" }} aria-hidden="true" />

      {/* Interactive KPI Counters + Verdict */}
      <div className="flex items-center gap-2 shrink-0">
        {kpis.map((k) => {
          const isActive = activeFilter === k.key;
          const beamActive = k.isCrit && k.val > 0;
          return (
            <button
              key={k.key}
              type="button"
              onClick={() => onToggleKpiFilter(k.key)}
              title={`Click to filter Event Stream to ${k.label}`}
              className={`inline-flex items-baseline gap-2 px-2.5 py-1 rounded whitespace-nowrap cursor-pointer transition-[transform,background-color,border-color,color] duration-150 active:scale-[0.97] ${
                beamActive ? "border-beam-pill" : ""
              }`}
              style={{
                background: isActive
                  ? k.isCrit
                    ? "var(--sem-crimson-soft)"
                    : "var(--accent-soft)"
                  : beamActive
                    ? "rgba(239,68,68,0.08)"
                    : "transparent",
                border: isActive
                  ? `1px solid ${k.isCrit ? "var(--sem-crimson)" : "var(--accent)"}`
                  : "1px solid transparent",
                boxShadow: isActive
                  ? `0 0 0 2px ${k.isCrit ? "rgba(239,68,68,0.24)" : "var(--accent-ring)"}`
                  : "none",
              }}
            >
              <span className="text-[10px] font-semibold uppercase tracking-[0.08em]" style={{ color: "var(--text-muted)" }}>
                {k.label}
              </span>
              <span
                className="display-font tabular-nums text-[17px] font-bold leading-none"
                style={{ color: k.isCrit ? "var(--sem-crimson)" : "var(--text-primary)" }}
              >
                {k.val}
              </span>
            </button>
          );
        })}

        <div
          className="inline-flex items-center gap-2 pl-3 ml-1 border-l"
          style={{ borderColor: "var(--hairline-strong)" }}
        >
          <span
            className="mono inline-flex items-center h-[22px] px-2.5 rounded-full text-[10px] font-bold tracking-[0.1em]"
            style={{
              background: riskBg,
              color: riskFg,
              boxShadow: `0 0 12px ${riskBg}55`,
            }}
          >
            {summary.risk}
          </span>
          <span className="mono hidden xl:inline text-[10.5px] whitespace-nowrap" style={{ color: "var(--text-muted)" }}>
            {riskSubtext}
          </span>
        </div>
      </div>
    </section>
  );
}

import React, { useEffect, useMemo, useRef } from "react";
import { Activity, Search, Sparkles, X } from "lucide-react";
import { BLAST_ZONES, STAGE_NAMES, buildExecutionChain, formatTime } from "../lib/telemetry";

const FILTER_PILLS = [
  { id: "all", label: "All" },
  { id: "files", label: "Files" },
  { id: "processes", label: "Processes" },
  { id: "network", label: "Network" },
  { id: "alerts", label: "Alerts" },
];

const MAX_RENDERED_ROWS = 250;

function sevBadgeStyle(sev) {
  const s = String(sev || "INFO").toUpperCase();
  if (s === "CRITICAL") return { bg: "var(--sem-crimson-soft)", color: "var(--crit-text)", bar: "var(--sem-crimson)" };
  if (s === "WARNING") return { bg: "var(--sem-amber-soft)", color: "var(--sem-amber)", bar: "var(--sem-amber)" };
  return { bg: "var(--sem-emerald-soft)", color: "var(--sem-emerald)", bar: "rgba(16,185,129,0.38)" };
}

function catBadgeStyle(cat) {
  const c = String(cat || "file").toLowerCase();
  if (c === "delete") return { bg: "var(--sem-crimson-soft)", color: "var(--crit-text)" };
  if (c === "evasion") return { bg: "rgba(245,158,11,0.18)", color: "var(--accent)" };
  if (c === "process") return { bg: "var(--sem-violet-soft)", color: "var(--sem-violet)" };
  if (c === "network") return { bg: "var(--sem-amber-soft)", color: "var(--sem-amber)" };
  return { bg: "var(--sem-sky-soft)", color: "var(--sem-sky)" };
}

function EventStream({
  displayedEvents,
  filteredEvents,
  activeFilter,
  setActiveFilter,
  activeZoneFilter,
  onToggleZone,
  activeStageFilter,
  activeNodeFilter,
  onClearExtraFilters,
  searchQuery,
  setSearchQuery,
  selectedEventId,
  selectedEvent,
  onSelectEventRow,
  sessionRunning,
  replayIndex,
  userPinnedEvent,
  profile,
  onAnalyzeThreat,
}) {
  const scrollRef = useRef(null);

  const visibleRows = useMemo(() => {
    if (filteredEvents.length <= MAX_RENDERED_ROWS) return filteredEvents;
    return filteredEvents.slice(-MAX_RENDERED_ROWS);
  }, [filteredEvents]);

  const hiddenCount = Math.max(0, filteredEvents.length - visibleRows.length);

  const zoneStats = useMemo(() => {
    return BLAST_ZONES.map((zone) => {
      const hits = displayedEvents.filter((e) => String(e.target || "").toLowerCase().includes(zone.toLowerCase()));
      return {
        zone,
        label: zone === ".ssh" ? "~/.ssh" : zone,
        count: hits.length,
        hasCrit: hits.some((e) => e.severity === "CRITICAL"),
        hasWarn: hits.some((e) => e.severity === "WARNING"),
      };
    });
  }, [displayedEvents]);

  const chipText = useMemo(() => {
    const parts = [];
    if (activeStageFilter !== null) parts.push(`Stage ${STAGE_NAMES[activeStageFilter] || activeStageFilter}`);
    if (activeZoneFilter) parts.push(`Zone ${activeZoneFilter}`);
    if (activeNodeFilter) {
      if (activeNodeFilter.type === "pid") parts.push(`PID ${activeNodeFilter.pid}`);
      else {
        const lbl = activeNodeFilter.label || "";
        parts.push(lbl.length > 20 ? `Node …${lbl.slice(-18)}` : `Node ${lbl}`);
      }
    }
    return parts.join(" · ");
  }, [activeNodeFilter, activeStageFilter, activeZoneFilter]);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el || replayIndex !== null || !sessionRunning || userPinnedEvent) return;
    if (el.scrollHeight - el.scrollTop - el.clientHeight < 90) {
      el.scrollTop = el.scrollHeight;
    }
  }, [visibleRows.length, replayIndex, sessionRunning, userPinnedEvent]);

  useEffect(() => {
    if (selectedEventId == null || !scrollRef.current) return;
    const row = scrollRef.current.querySelector(`[data-event-id="${selectedEventId}"]`);
    if (row) row.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }, [selectedEventId, activeStageFilter, activeZoneFilter, activeNodeFilter]);

  const execChain = useMemo(() => {
    if (!selectedEvent) return "";
    return buildExecutionChain(selectedEvent.pid, displayedEvents);
  }, [displayedEvents, selectedEvent]);

  return (
    <section
      className="flex flex-col min-w-0 min-h-0 overflow-hidden border-b lg:border-b-0 lg:border-r h-[520px] lg:h-auto"
      style={{ background: "var(--bg-panel)", borderColor: "var(--hairline)" }}
    >
      {/* Header + Blast Radius Zone Pills */}
      <div
        className="flex-none min-h-[40px] px-3 py-1.5 flex items-center justify-between gap-2 flex-wrap border-b"
        style={{ background: "var(--bg-header)", borderColor: "var(--hairline)" }}
      >
        <div className="inline-flex items-center gap-2">
          <h2 className="m-0 text-[12px] font-semibold uppercase tracking-[0.05em]" style={{ color: "var(--text-primary)" }}>
            Event Stream
          </h2>
          <span
            className="mono px-2 py-0.5 rounded-full text-[10px]"
            style={{ background: "var(--bg-panel)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
          >
            {filteredEvents.length} / {displayedEvents.length}
          </span>
          {chipText && (
            <button
              type="button"
              onClick={onClearExtraFilters}
              title="Click to clear active filter"
              className="mono inline-flex items-center gap-1 h-[20px] px-2 rounded-full text-[9.5px] font-semibold cursor-pointer max-w-[210px] truncate"
              style={{
                background: "var(--sem-amber-soft)",
                border: "1px solid var(--accent)",
                color: "var(--accent)",
              }}
            >
              <span className="truncate">{chipText}</span>
              <X className="w-2.5 h-2.5 shrink-0" />
            </button>
          )}
        </div>

        <div className="inline-flex items-center gap-1 overflow-x-auto" id="blastRadiusMap" style={{ scrollbarWidth: "none" }}>
          <span className="text-[9px] font-semibold uppercase tracking-[0.08em] mr-0.5" style={{ color: "var(--text-dim)" }}>
            Zones
          </span>
          {zoneStats.map((z) => {
            const isSel = activeZoneFilter === z.zone;
            return (
              <button
                key={z.zone}
                type="button"
                onClick={() => onToggleZone(z.zone)}
                className="inline-flex items-center gap-1 h-[21px] px-2 rounded-full text-[10px] cursor-pointer whitespace-nowrap transition-all"
                style={{
                  background: z.hasCrit
                    ? "var(--sem-crimson-soft)"
                    : z.hasWarn || isSel
                      ? "var(--sem-amber-soft)"
                      : "var(--bg-panel)",
                  border: isSel
                    ? "1px solid var(--accent)"
                    : z.hasCrit
                      ? "1px solid rgba(239,68,68,0.5)"
                      : z.hasWarn
                        ? "1px solid rgba(245,158,11,0.45)"
                        : "1px solid var(--hairline)",
                  color: isSel
                    ? "var(--accent)"
                    : z.hasCrit
                      ? "var(--crit-text)"
                      : z.hasWarn
                        ? "var(--sem-amber)"
                        : "var(--text-muted)",
                  boxShadow: isSel ? "0 0 0 2px var(--accent-ring)" : "none",
                }}
              >
                <span className="mono">{z.label}</span>
                <span className="mono font-bold opacity-85">{z.count}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Category Filter Pills + Search */}
      <div
        className="flex-none px-3 py-1.5 flex items-center justify-between gap-2 border-b"
        style={{ borderColor: "var(--hairline)" }}
      >
        <div className="flex items-center gap-1 overflow-x-auto" style={{ scrollbarWidth: "none" }}>
          {FILTER_PILLS.map((p) => {
            const active = activeFilter === p.id;
            return (
              <button
                key={p.id}
                type="button"
                onClick={() => setActiveFilter(p.id)}
                className="h-[23px] px-2.5 rounded text-[11px] font-medium cursor-pointer whitespace-nowrap transition-colors"
                style={{
                  background: active ? "var(--sem-amber-soft)" : "transparent",
                  border: active ? "1px solid rgba(245,158,11,0.38)" : "1px solid transparent",
                  color: active ? "var(--accent)" : "var(--text-muted)",
                  fontWeight: active ? 600 : 500,
                }}
              >
                {p.label}
              </button>
            );
          })}
        </div>

        <div className="relative flex items-center flex-[1_1_150px] max-w-[240px]">
          <Search className="w-3 h-3 absolute left-2 pointer-events-none" style={{ color: "var(--text-dim)" }} />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter path, PID, MITRE…"
            aria-label="Search events"
            className="cmd-input mono w-full !h-[25px] !pl-6 !pr-2 !text-[11px]"
          />
        </div>
      </div>

      {/* Sticky Column Headers */}
      <div
        className="mono flex-none grid grid-cols-[78px_68px_60px_106px_106px_minmax(0,1fr)] gap-2 px-3 py-1.5 text-[9.5px] font-semibold uppercase tracking-[0.08em] border-b"
        style={{ background: "var(--bg-well)", borderColor: "var(--hairline)", color: "var(--text-dim)" }}
      >
        <span>Time</span>
        <span>Sev</span>
        <span>Type</span>
        <span>PID / Comm</span>
        <span>Syscall</span>
        <span>Target</span>
      </div>

      {/* Scrollable High-Density Event Feed (capped at latest 250 rendered rows) */}
      <div ref={scrollRef} className="flex-1 min-h-0 overflow-y-auto overflow-x-hidden">
        {!displayedEvents.length ? (
          <div className="h-full min-h-[180px] flex flex-col items-center justify-center text-center p-6 gap-2">
            <div
              className="w-11 h-11 rounded-full grid place-items-center"
              style={{ background: "var(--bg-well)", border: "1px solid var(--hairline-strong)", color: "var(--accent)" }}
            >
              <Activity className="w-5 h-5" />
            </div>
            <h3 className="m-0 text-[13.5px] font-semibold" style={{ color: "var(--text-primary)" }}>
              Stream idle
            </h3>
            <p className="m-0 text-[11.5px] max-w-[300px]" style={{ color: "var(--text-muted)" }}>
              Select a scenario in the command bar and press <strong>Run</strong>, or enter a target command / PID to trace live syscalls.
            </p>
          </div>
        ) : !visibleRows.length ? (
          <div className="h-full min-h-[180px] flex flex-col items-center justify-center text-center p-6 gap-2">
            <h3 className="m-0 text-[13.5px] font-semibold" style={{ color: "var(--text-primary)" }}>
              No matching events
            </h3>
            <p className="m-0 text-[11.5px]" style={{ color: "var(--text-muted)" }}>
              Clear your search, category pill, stage, zone, or topology node filter.
            </p>
          </div>
        ) : (
          <>
            {hiddenCount > 0 && (
              <div
                className="mono px-3 py-1 text-[10px] text-center border-b"
                style={{ background: "var(--bg-well)", borderColor: "var(--hairline)", color: "var(--text-muted)" }}
              >
                Showing latest {MAX_RENDERED_ROWS} of {filteredEvents.length} matching events ({hiddenCount} older buffered)
              </div>
            )}
            {visibleRows.map((evt) => {
              const sev = sevBadgeStyle(evt.severity);
              const cat = catBadgeStyle(evt.category);
              const isSelected = evt.id === selectedEventId;
              const isCrit = evt.severity === "CRITICAL";
              return (
                <div
                  key={evt.id}
                  data-event-id={evt.id}
                  role="button"
                  tabIndex={0}
                  onClick={() => onSelectEventRow(evt)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      onSelectEventRow(evt);
                    }
                  }}
                  className="grid grid-cols-[78px_68px_60px_106px_106px_minmax(0,1fr)] gap-2 items-center px-3 py-1.5 text-[11.5px] cursor-pointer border-b transition-colors"
                  style={{
                    borderBottomColor: "var(--hairline)",
                    borderLeft: `2.5px solid ${isSelected ? "var(--accent)" : sev.bar}`,
                    background: isSelected
                      ? isCrit
                        ? "rgba(239,68,68,0.16)"
                        : "var(--bg-row-selected)"
                      : isCrit
                        ? "rgba(239,68,68,0.045)"
                        : "transparent",
                  }}
                >
                  <span className="mono text-[10.5px]" style={{ color: "var(--text-muted)" }}>
                    {formatTime(evt.timestamp)}
                  </span>
                  <span>
                    <span
                      className="mono inline-flex items-center px-1.5 py-0.5 rounded text-[9px] font-bold uppercase tracking-[0.05em]"
                      style={{ background: sev.bg, color: sev.color }}
                    >
                      {evt.severity}
                    </span>
                  </span>
                  <span>
                    <span
                      className="mono inline-flex items-center px-1.5 py-0.5 rounded text-[9px] font-bold uppercase tracking-[0.05em]"
                      style={{ background: cat.bg, color: cat.color }}
                    >
                      {evt.category}
                    </span>
                  </span>
                  <span className="mono truncate" title={`PID ${evt.pid} (${evt.comm})`} style={{ color: "var(--text-primary)" }}>
                    {evt.pid} {evt.comm}
                  </span>
                  <span className="mono truncate font-medium text-[11px]" style={{ color: "var(--text-primary)" }}>
                    {evt.syscall}
                  </span>
                  <span className="mono truncate text-[11px]" title={evt.target || ""} style={{ color: "var(--text-secondary)" }}>
                    {evt.blocked_in_kernel && (
                      <span
                        className="mono inline-flex items-center px-1.5 py-0.5 mr-1.5 rounded text-[8.5px] font-bold uppercase tracking-[0.06em]"
                        style={{
                          background: "var(--sem-crimson-soft)",
                          border: "1px solid rgba(239,68,68,0.6)",
                          color: "var(--crit-text)",
                        }}
                      >
                        IN-KERNEL BLOCKED
                      </span>
                    )}
                    {(evt.evasion || evt.category === "evasion" || ["memfd_create", "execveat", "io_uring_submit_req"].includes(evt.syscall)) && (
                      <span
                        className="mono inline-flex items-center px-1.5 py-0.5 mr-1.5 rounded text-[8.5px] font-bold uppercase tracking-[0.06em]"
                        style={{
                          background: "var(--sem-amber-soft)",
                          border: "1px solid rgba(245,158,11,0.55)",
                          color: "var(--accent)",
                        }}
                      >
                        EVASION
                      </span>
                    )}
                    {evt.rule_type === "stateful" && (
                      <span
                        className="mono inline-flex items-center px-1.5 py-0.5 mr-1.5 rounded text-[8.5px] font-bold uppercase tracking-[0.06em]"
                        style={{
                          background: "var(--sem-crimson-soft)",
                          border: "1px solid rgba(239,68,68,0.45)",
                          color: "var(--crit-text)",
                        }}
                      >
                        STATEFUL CHAIN
                      </span>
                    )}
                    {evt.target || ""}
                  </span>
                </div>
              );
            })}
          </>
        )}
      </div>

      {/* Balanced Flush Bottom Event Forensics Inspector */}
      <div
        className="flex-none min-h-[120px] px-3.5 py-3 flex flex-col justify-center gap-2 border-t"
        style={{
          background: "var(--bg-inspector)",
          borderColor: "var(--hairline-strong)",
          boxShadow: "var(--specular)",
        }}
      >
        {!selectedEvent ? (
          <div className="flex flex-col justify-center gap-1 min-h-[82px] text-[12px]" style={{ color: "var(--text-muted)" }}>
            <span className="text-[10px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
              Event Forensics
            </span>
            <span>Select any syscall row to inspect raw C-style arguments, MITRE ATT&amp;CK tag, rule profile, and execution chain.</span>
          </div>
        ) : (
          <>
            <div className="flex items-center gap-2">
              <div
                className="mono flex-1 min-w-0 px-2.5 py-1.5 rounded text-[12px] font-medium overflow-x-auto whitespace-nowrap"
                style={{
                  background: "var(--bg-well)",
                  border: "1px solid var(--hairline-strong)",
                  color: "var(--text-primary)",
                }}
              >
                {selectedEvent.raw_call || `${selectedEvent.syscall}("${selectedEvent.target || ""}")`}
              </div>
              <button
                type="button"
                onClick={() => onAnalyzeThreat?.({ eventId: selectedEvent.id, pid: selectedEvent.pid, event: selectedEvent })}
                className="btn-amber inline-flex items-center gap-1.5 h-[30px] px-2.5 rounded text-[11px] shrink-0 cursor-pointer whitespace-nowrap"
                title="Run AI / Heuristic Threat Triage and author a blocking rule"
              >
                <Sparkles className="w-3 h-3" />
                Analyze Threat
              </button>
            </div>
            <div className="grid grid-cols-2 gap-1.5 text-[11.5px]">
              <div
                className="flex items-center gap-2 min-w-0 flex-wrap px-2.5 py-1 rounded"
                style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
              >
                <span className="text-[9.5px] font-bold uppercase tracking-[0.09em] shrink-0" style={{ color: "var(--text-muted)" }}>
                  Rule
                </span>
                <span className="mono truncate" style={{ color: "var(--text-primary)" }}>
                  {selectedEvent.rule_matched || "baseline"}
                </span>
                <span
                  className="px-1.5 py-0.5 rounded text-[9px] font-semibold uppercase"
                  style={{ background: "var(--bg-panel)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
                >
                  {selectedEvent.policy_profile || profile}
                </span>
              </div>
              <div
                className="flex items-center gap-2 min-w-0 flex-wrap px-2.5 py-1 rounded"
                style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
              >
                <span className="text-[9.5px] font-bold uppercase tracking-[0.09em] shrink-0" style={{ color: "var(--text-muted)" }}>
                  MITRE
                </span>
                {selectedEvent.mitre_tag ? (
                  <span
                    className="mono px-1.5 py-0.5 rounded text-[10px] font-semibold truncate"
                    style={{
                      background: "var(--sem-amber-soft)",
                      border: "1px solid rgba(245,158,11,0.35)",
                      color: "var(--accent)",
                    }}
                  >
                    {selectedEvent.mitre_tag}
                  </span>
                ) : (
                  <span className="mono text-[10px]" style={{ color: "var(--text-muted)" }}>
                    Baseline Telemetry
                  </span>
                )}
              </div>
              <div
                className="col-span-2 flex items-center gap-2 min-w-0 px-2.5 py-1 rounded"
                style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
              >
                <span className="text-[9.5px] font-bold uppercase tracking-[0.09em] shrink-0" style={{ color: "var(--text-muted)" }}>
                  Exec Chain
                </span>
                <span className="mono truncate text-[11px]" style={{ color: "var(--text-secondary)" }}>
                  {execChain}
                </span>
              </div>
              <div
                className="col-span-2 flex items-center gap-2 min-w-0 px-2.5 py-1 rounded"
                style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
              >
                <span className="text-[9.5px] font-bold uppercase tracking-[0.09em] shrink-0" style={{ color: "var(--text-muted)" }}>
                  Assessment
                </span>
                <span className="mono truncate text-[11.5px]" style={{ color: "var(--text-primary)" }}>
                  {selectedEvent.blocked_in_kernel && (
                    <span
                      className="mono inline-flex items-center px-1.5 py-0.5 mr-1.5 rounded text-[8.5px] font-bold uppercase"
                      style={{ background: "var(--sem-crimson-soft)", border: "1px solid rgba(239,68,68,0.6)", color: "var(--crit-text)" }}
                    >
                      IN-KERNEL BLOCKED ({selectedEvent.block_method || "SIGSTOP"})
                    </span>
                  )}
                  {(selectedEvent.evasion || selectedEvent.category === "evasion") && (
                    <span
                      className="mono inline-flex items-center px-1.5 py-0.5 mr-1.5 rounded text-[8.5px] font-bold uppercase"
                      style={{ background: "var(--sem-amber-soft)", border: "1px solid rgba(245,158,11,0.5)", color: "var(--accent)" }}
                    >
                      EVASION
                    </span>
                  )}
                  {selectedEvent.reason || "—"} · {selectedEvent.risk_score ?? 0}/100
                </span>
              </div>
              {selectedEvent.rule_type === "stateful" && selectedEvent.matched_steps?.length > 0 && (
                <div
                  className="col-span-2 flex flex-col gap-1 px-2.5 py-1.5 rounded"
                  style={{ background: "rgba(239,68,68,0.06)", border: "1px solid rgba(239,68,68,0.32)" }}
                >
                  <span className="mono text-[9.5px] font-bold uppercase tracking-[0.09em]" style={{ color: "var(--crit-text)" }}>
                    Stateful Chain Sequence ({selectedEvent.matched_steps.length} steps)
                  </span>
                  <div className="flex flex-col gap-0.5 max-h-[64px] overflow-y-auto">
                    {selectedEvent.matched_steps.map((st, idx) => (
                      <div key={idx} className="mono text-[10px] truncate" style={{ color: "var(--text-secondary)" }}>
                        <span style={{ color: "var(--accent)", fontWeight: 700 }}>#{st.step || idx + 1}</span>{" "}
                        [{formatTime(st.timestamp)}] PID {st.pid} ({st.comm}) {st.syscall} → {st.target}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </section>
  );
}

export default React.memo(EventStream);

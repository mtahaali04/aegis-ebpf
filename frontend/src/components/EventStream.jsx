import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Activity, ArrowDown, Pause, Play, ScanSearch, Search, X } from "lucide-react";
import HoldToKillButton from "./HoldToKillButton";
import { BLAST_ZONES, STAGE_NAMES, buildExecutionChain, formatTime } from "../lib/telemetry";

const FILTER_PILLS = [
  { id: "all", label: "All" },
  { id: "files", label: "Files" },
  { id: "processes", label: "Processes" },
  { id: "network", label: "Network" },
  { id: "alerts", label: "Alerts" },
];

const MAX_RENDERED_ROWS = 250;
const EVASION_CALLS = new Set(["memfd_create", "execveat", "io_uring_submit_req"]);

function sevBadgeStyle(sev) {
  const s = String(sev || "INFO").toUpperCase();
  if (s === "CRITICAL") return { bg: "var(--sem-crimson-soft)", color: "var(--crit-text)", bar: "var(--sem-crimson)" };
  if (s === "WARNING") return { bg: "var(--sem-amber-soft)", color: "var(--warn-text)", bar: "var(--sem-amber)" };
  return { bg: "var(--sem-emerald-soft)", color: "var(--emerald-text)", bar: "rgba(16,185,129,0.45)" };
}

function catBadgeStyle(cat) {
  const c = String(cat || "file").toLowerCase();
  if (c === "delete") return { bg: "var(--sem-crimson-soft)", color: "var(--crit-text)" };
  if (c === "evasion") return { bg: "var(--sem-amber-soft)", color: "var(--evasion-text)" };
  if (c === "process") return { bg: "var(--sem-violet-soft)", color: "var(--violet-text)" };
  if (c === "network") return { bg: "var(--accent-soft)", color: "var(--accent)" };
  return { bg: "var(--sem-sky-soft)", color: "var(--sky-text)" };
}

function getRowBadges(evt) {
  const badges = [];
  if (evt.sensor_tamper) {
    badges.push({
      id: "sensor-tamper",
      label: "SENSOR TAMPERING",
      fullLabel: "CRITICAL: SENSOR TAMPERING (T1562.001)",
      bg: "var(--sem-crimson-soft)",
      border: "rgba(239,68,68,0.85)",
      color: "var(--crit-text)",
    });
  }
  if (evt.canary_tripped) {
    badges.push({
      id: "canary-tripped",
      label: "CANARY TRIPPED",
      fullLabel: "CANARY TRIPPED (HONEYPOT DECOY)",
      bg: "var(--sem-crimson-soft)",
      border: "rgba(239,68,68,0.8)",
      color: "var(--crit-text)",
    });
  }
  if (evt.in_kernel_killed) {
    badges.push({
      id: "in-kernel-killed",
      label: "IN-KERNEL KILLED",
      fullLabel: "IN-KERNEL KILLED (SIGKILL)",
      bg: "var(--sem-crimson-soft)",
      border: "rgba(239,68,68,0.75)",
      color: "var(--crit-text)",
    });
  } else if (evt.blocked_in_kernel) {
    badges.push({
      id: "blocked",
      label: "IN-KERNEL BLOCKED",
      fullLabel: `IN-KERNEL BLOCKED (${evt.block_method || "SIGSTOP"})`,
      bg: "var(--sem-crimson-soft)",
      border: "rgba(239,68,68,0.58)",
      color: "var(--crit-text)",
    });
  }
  if (evt.evasion || evt.category === "evasion" || EVASION_CALLS.has(String(evt.syscall || "").toLowerCase())) {
    badges.push({
      id: "evasion",
      label: "EVASION",
      fullLabel: "EVASION",
      bg: "var(--sem-amber-soft)",
      border: "rgba(245,158,11,0.55)",
      color: "var(--evasion-text)",
    });
  }
  if (evt.rule_type === "stateful") {
    badges.push({
      id: "stateful",
      label: "STATEFUL CHAIN",
      fullLabel: "STATEFUL CHAIN",
      bg: "var(--sem-crimson-soft)",
      border: "rgba(239,68,68,0.45)",
      color: "var(--crit-text)",
    });
  }
  return badges;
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
  processStates,
  onAnalyzeThreat,
  onControlProcess,
}) {
  const scrollRef = useRef(null);
  const prevRowCountRef = useRef(0);
  const [isUserScrolledUp, setIsUserScrolledUp] = useState(false);
  const [pendingNewCount, setPendingNewCount] = useState(0);

  const visibleRows = useMemo(() => {
    if (filteredEvents.length <= MAX_RENDERED_ROWS) return filteredEvents;
    return filteredEvents.slice(-MAX_RENDERED_ROWS);
  }, [filteredEvents]);

  const hiddenCount = Math.max(0, filteredEvents.length - visibleRows.length);

  const handleStreamScroll = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    const distanceFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
    const scrolledUp = distanceFromBottom > 48;
    setIsUserScrolledUp(scrolledUp);
    if (!scrolledUp) setPendingNewCount(0);
  }, []);

  const jumpToLatest = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    el.scrollTo({ top: el.scrollHeight, behavior: "smooth" });
    setIsUserScrolledUp(false);
    setPendingNewCount(0);
  }, []);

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
    const prevCount = prevRowCountRef.current;
    prevRowCountRef.current = filteredEvents.length;
    const delta = filteredEvents.length - prevCount;

    if (filteredEvents.length === 0) {
      setPendingNewCount(0);
      setIsUserScrolledUp(false);
      return;
    }

    if (!el || replayIndex !== null) return;
    if (isUserScrolledUp) {
      if (delta > 0) setPendingNewCount((c) => c + delta);
      return;
    }
    if (!sessionRunning || userPinnedEvent) return;
    el.scrollTop = el.scrollHeight;
  }, [filteredEvents.length, isUserScrolledUp, replayIndex, sessionRunning, userPinnedEvent]);

  useEffect(() => {
    if (selectedEventId == null || !scrollRef.current) return;
    const row = scrollRef.current.querySelector(`[data-event-id="${selectedEventId}"]`);
    if (row) row.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }, [selectedEventId, activeStageFilter, activeZoneFilter, activeNodeFilter]);

  const execChain = useMemo(() => {
    if (!selectedEvent) return "";
    return buildExecutionChain(selectedEvent.pid, displayedEvents);
  }, [displayedEvents, selectedEvent]);

  const selectedBadges = useMemo(() => (selectedEvent ? getRowBadges(selectedEvent) : []), [selectedEvent]);
  const selectedProcState = selectedEvent
    ? String(processStates?.[selectedEvent.pid] || "running").toLowerCase()
    : "running";
  const isSelPaused = selectedProcState === "paused";
  const isSelKilled = selectedProcState === "killed";

  return (
    <section
      className="flex flex-col min-w-0 min-h-0 overflow-hidden border-b lg:border-b-0 lg:border-r h-[540px] lg:h-auto backdrop-blur-md"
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
            style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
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
                background: "var(--accent-soft)",
                border: "1px solid var(--accent-border)",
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
                className="inline-flex items-center gap-1 h-[21px] px-2 rounded-full text-[10px] cursor-pointer whitespace-nowrap transition-[transform,opacity,background-color,border-color,color] duration-150 active:scale-[0.97]"
                style={{
                  background: isSel
                    ? "var(--accent-soft)"
                    : z.hasCrit
                      ? "var(--sem-crimson-soft)"
                      : z.hasWarn
                        ? "var(--sem-amber-soft)"
                        : "var(--bg-control)",
                  border: isSel
                    ? "1px solid var(--accent)"
                    : z.hasCrit
                      ? "1px solid rgba(239,68,68,0.48)"
                      : z.hasWarn
                        ? "1px solid rgba(245,158,11,0.42)"
                        : "1px solid var(--hairline)",
                  color: isSel
                    ? "var(--accent)"
                    : z.hasCrit
                      ? "var(--crit-text)"
                      : z.hasWarn
                        ? "var(--warn-text)"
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
                className="relative h-[24px] px-2.5 rounded text-[11px] cursor-pointer whitespace-nowrap transition-colors duration-150 active:scale-[0.97]"
                style={{
                  color: active ? "var(--accent)" : "var(--text-muted)",
                  fontWeight: active ? 600 : 500,
                }}
              >
                {active && (
                  <motion.span
                    layoutId="eventFilterPill"
                    transition={{ type: "spring", stiffness: 520, damping: 38 }}
                    className="absolute inset-0 rounded -z-10"
                    style={{
                      background: "var(--accent-soft)",
                      border: "1px solid var(--accent-border)",
                    }}
                  />
                )}
                {p.label}
              </button>
            );
          })}
        </div>

        <div className="relative flex items-center flex-[1_1_150px] max-w-[230px]">
          <Search className="w-3 h-3 absolute left-2 pointer-events-none" style={{ color: "var(--text-dim)" }} />
          <label htmlFor="aegis-event-search" className="sr-only">
            Search events
          </label>
          <input
            id="aegis-event-search"
            name="event_search"
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter path, PID, MITRE…"
            className="cmd-input mono w-full !h-[25px] !pl-6 !pr-2 !text-[11px]"
          />
        </div>
      </div>

      {/* Sticky Column Headers */}
      <div
        className="mono flex-none grid grid-cols-[74px_66px_58px_108px_112px_minmax(0,1fr)] gap-2 px-3 py-1.5 text-[9.5px] font-semibold uppercase tracking-[0.08em] border-b"
        style={{ background: "var(--bg-well)", borderColor: "var(--hairline)", color: "var(--text-dim)" }}
      >
        <span>Time</span>
        <span>Sev</span>
        <span>Type</span>
        <span>PID / Comm</span>
        <span>Syscall</span>
        <span>Target &amp; Status</span>
      </div>

      {/* Scrollable High-Density Event Feed (Hick's Law: 1 primary badge + "+N" pill) */}
      <div className="relative flex-1 min-h-0 flex flex-col">
        <div ref={scrollRef} onScroll={handleStreamScroll} className="flex-1 min-h-0 overflow-y-auto overflow-x-hidden">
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
              const badges = getRowBadges(evt);
              const primaryBadge = badges[0] || null;
              const extraBadges = badges.slice(1);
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
                  className="grid grid-cols-[74px_66px_58px_108px_112px_minmax(0,1fr)] gap-2 items-center px-3 py-1.5 text-[11.5px] cursor-pointer border-b transition-colors"
                  style={{
                    borderBottomColor: "var(--hairline)",
                    borderLeft: `2.5px solid ${isSelected ? "var(--accent)" : sev.bar}`,
                    background: isSelected
                      ? isCrit
                        ? "rgba(239,68,68,0.14)"
                        : "var(--bg-row-selected)"
                      : isCrit
                        ? "rgba(239,68,68,0.045)"
                        : "transparent",
                  }}
                >
                  <span className="mono text-[10px]" style={{ color: "var(--text-muted)" }}>
                    {formatTime(evt.timestamp)}
                  </span>
                  <span>
                    <span
                      className="mono inline-flex items-center px-1.5 py-0.5 rounded text-[9px] font-bold uppercase tracking-[0.04em]"
                      style={{ background: sev.bg, color: sev.color }}
                    >
                      {evt.severity}
                    </span>
                  </span>
                  <span>
                    <span
                      className="mono inline-flex items-center px-1.5 py-0.5 rounded text-[9px] font-bold uppercase tracking-[0.04em]"
                      style={{ background: cat.bg, color: cat.color }}
                    >
                      {evt.category}
                    </span>
                  </span>
                  <span className="mono truncate text-[10.5px]" title={`PID ${evt.pid} (${evt.comm})`} style={{ color: "var(--text-primary)" }}>
                    {evt.pid} {evt.comm}
                  </span>
                  <span className="mono truncate font-medium text-[10.5px]" title={evt.syscall} style={{ color: "var(--text-primary)" }}>
                    {evt.syscall}
                  </span>
                  <span className="flex items-center gap-1.5 min-w-0">
                    <span
                      className="mono truncate text-[11px] flex-1 min-w-0"
                      title={evt.target || ""}
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {evt.target || ""}
                    </span>
                    {primaryBadge && (
                      <span
                        title={badges.map((b) => b.fullLabel).join(" · ")}
                        className="mono inline-flex items-center px-1.5 py-0.5 rounded text-[8.5px] font-bold uppercase tracking-[0.04em] shrink-0 whitespace-nowrap"
                        style={{
                          background: primaryBadge.bg,
                          border: `1px solid ${primaryBadge.border}`,
                          color: primaryBadge.color,
                        }}
                      >
                        {primaryBadge.id === "in-kernel-killed"
                          ? "IN-KERNEL KILLED"
                          : primaryBadge.id === "blocked"
                            ? "BLOCKED"
                            : primaryBadge.label}
                      </span>
                    )}
                    {extraBadges.length > 0 && (
                      <span
                        title={`Additional tags: ${extraBadges.map((b) => b.fullLabel).join(", ")}`}
                        className="mono inline-flex items-center px-1.5 py-0.5 rounded text-[8.5px] font-bold shrink-0 cursor-help"
                        style={{
                          background: "var(--accent-soft)",
                          border: "1px solid var(--accent-border)",
                          color: "var(--accent)",
                        }}
                      >
                        +{extraBadges.length}
                      </span>
                    )}
                  </span>
                </div>
              );
            })}
          </>
        )}
        </div>

        <AnimatePresence>
          {isUserScrolledUp && visibleRows.length > 0 && (
            <motion.button
              type="button"
              onClick={jumpToLatest}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: 8 }}
              transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
              className="mono absolute bottom-3 left-1/2 -translate-x-1/2 z-20 inline-flex items-center gap-1.5 h-[28px] px-3 rounded-full text-[10.5px] font-semibold cursor-pointer active:scale-[0.97]"
              style={{
                background: "var(--bg-header)",
                border: "1px solid var(--accent-border)",
                color: "var(--accent)",
                boxShadow: "0 6px 18px rgba(0,0,0,0.32)",
              }}
            >
              <span>{pendingNewCount > 0 ? `${pendingNewCount} new events` : "Auto-scroll paused"}</span>
              <ArrowDown className="w-3 h-3" />
            </motion.button>
          )}
        </AnimatePresence>
      </div>

      {/* Fitts's Law: Sticky Incident Action Bar + Progressive Disclosure Forensics */}
      <div
        className="flex-none min-h-[168px] max-h-[216px] flex flex-col border-t overflow-hidden"
        style={{
          background: "var(--bg-inspector)",
          borderColor: "var(--hairline-strong)",
          boxShadow: "var(--specular)",
        }}
      >
        {!selectedEvent ? (
          <div className="flex flex-col justify-center gap-1 px-3.5 py-4 min-h-[120px] text-[12px]" style={{ color: "var(--text-muted)" }}>
            <span className="text-[10px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
              Event Forensics
            </span>
            <span>Select any syscall row to inspect raw C-style arguments, MITRE ATT&amp;CK tag, rule profile, and execution chain.</span>
          </div>
        ) : (
          <>
            {/* Sticky Incident Action Bar */}
            <div
              className="flex-none sticky top-0 z-10 px-3.5 py-2 flex items-center justify-between gap-2 flex-wrap border-b"
              style={{ background: "var(--bg-header)", borderColor: "var(--hairline)" }}
            >
              <div className="flex items-center gap-1.5 min-w-0 flex-wrap">
                <span className="text-[9.5px] font-bold uppercase tracking-[0.1em] mr-1" style={{ color: "var(--accent)" }}>
                  Event Forensics
                </span>
                {selectedBadges.map((b) => (
                  <span
                    key={b.id}
                    className="mono inline-flex items-center px-1.5 py-0.5 rounded text-[8.5px] font-bold uppercase tracking-[0.04em]"
                    style={{ background: b.bg, border: `1px solid ${b.border}`, color: b.color }}
                  >
                    {b.fullLabel}
                  </span>
                ))}
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                {isSelPaused ? (
                  <button
                    type="button"
                    disabled={isSelKilled}
                    onClick={() => onControlProcess?.("resume", selectedEvent.pid, true)}
                    title={`Resume PID ${selectedEvent.pid} (SIGCONT)`}
                    className="inline-flex items-center gap-1 h-[28px] px-2.5 rounded text-[11px] font-semibold cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed transition-[transform,background-color,border-color,color] duration-150 active:scale-[0.97]"
                    style={{
                      background: "var(--sem-emerald-soft)",
                      border: "1px solid rgba(16,185,129,0.5)",
                      color: "var(--emerald-text)",
                    }}
                  >
                    <Play className="w-3 h-3 fill-current" />
                    Resume
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={isSelKilled}
                    onClick={() => onControlProcess?.("pause", selectedEvent.pid)}
                    title={`Freeze PID ${selectedEvent.pid} (SIGSTOP)`}
                    className="inline-flex items-center gap-1 h-[28px] px-2.5 rounded text-[11px] font-semibold cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed transition-[transform,background-color,border-color,color] duration-150 active:scale-[0.97]"
                    style={{
                      background: "var(--bg-control)",
                      border: "1px solid var(--hairline-strong)",
                      color: "var(--text-primary)",
                    }}
                  >
                    <Pause className="w-3 h-3 fill-current" />
                    Freeze
                  </button>
                )}
                <HoldToKillButton
                  disabled={isSelKilled}
                  onConfirm={() => onControlProcess?.("kill", selectedEvent.pid)}
                  title={`Press and hold 600ms to terminate PID ${selectedEvent.pid} (SIGKILL)`}
                  label="Hold to Kill"
                />
                <button
                  type="button"
                  onClick={() => onAnalyzeThreat?.({ eventId: selectedEvent.id, pid: selectedEvent.pid, event: selectedEvent })}
                  className="btn-amber inline-flex items-center gap-1.5 h-[28px] px-3 rounded text-[11px] shrink-0 cursor-pointer whitespace-nowrap"
                  title="Run AI / Heuristic Threat Triage and author a blocking rule"
                >
                  <ScanSearch className="w-3 h-3" />
                  Analyze Threat
                </button>
              </div>
            </div>

            {/* Scrollable Forensic Details */}
            <div className="flex-1 min-h-0 overflow-y-auto px-3.5 py-2 flex flex-col gap-1.5">
              <div
                className="mono flex-none shrink-0 px-2.5 py-1.5 rounded text-[11px] font-medium overflow-x-auto whitespace-nowrap"
                style={{
                  background: "var(--bg-well)",
                  border: "1px solid var(--hairline-strong)",
                  color: "var(--text-primary)",
                }}
              >
                {selectedEvent.raw_call || `${selectedEvent.syscall}("${selectedEvent.target || ""}")`}
              </div>

              <div className="flex-none shrink-0 grid grid-cols-2 gap-1.5 text-[11px]">
                <div
                  className="flex items-center gap-2 min-w-0 flex-wrap px-2.5 py-1 rounded"
                  style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
                >
                  <span className="text-[9.5px] font-bold uppercase tracking-[0.09em] shrink-0" style={{ color: "var(--text-muted)" }}>
                    Rule
                  </span>
                  <span className="mono truncate" title={selectedEvent.rule_matched || "baseline"} style={{ color: "var(--text-primary)" }}>
                    {selectedEvent.rule_matched || "baseline"}
                  </span>
                  <span
                    className="px-1.5 py-0.5 rounded text-[9px] font-semibold uppercase"
                    style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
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
                      className="mono px-1.5 py-0.5 rounded text-[9.5px] font-semibold truncate"
                      title={selectedEvent.mitre_tag}
                      style={{
                        background: "var(--accent-soft)",
                        border: "1px solid var(--accent-border)",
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
                  <span className="mono truncate text-[10.5px]" title={execChain} style={{ color: "var(--text-secondary)" }}>
                    {execChain}
                  </span>
                </div>
                <div
                  className="col-span-2 flex items-start gap-2 min-w-0 px-2.5 py-1 rounded"
                  style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
                >
                  <span className="text-[9.5px] font-bold uppercase tracking-[0.09em] shrink-0 mt-0.5" style={{ color: "var(--text-muted)" }}>
                    Assessment
                  </span>
                  <span className="mono text-[10.5px] leading-snug" style={{ color: "var(--text-primary)" }}>
                    {selectedEvent.reason || "—"} · <strong>{selectedEvent.risk_score ?? 0}/100</strong>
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
                    <div className="flex flex-col gap-0.5">
                      {selectedEvent.matched_steps.map((st, idx) => (
                        <div key={idx} className="mono text-[10px] truncate" title={`${st.syscall} -> ${st.target}`} style={{ color: "var(--text-secondary)" }}>
                          <span style={{ color: "var(--accent)", fontWeight: 700 }}>#{st.step || idx + 1}</span>{" "}
                          [{formatTime(st.timestamp)}] PID {st.pid} ({st.comm}) {st.syscall} → {st.target}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </>
        )}
      </div>
    </section>
  );
}

export default React.memo(EventStream);

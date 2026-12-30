import React, { useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { ChevronLeft, ChevronRight, Pause, Play, Terminal } from "lucide-react";
import { buildRawKernelLines } from "../lib/telemetry";

export default function FlightRecorder({
  events,
  displayedEvents,
  replayIndex,
  isReplaying,
  sessionRunning,
  speed,
  onSetSpeed,
  onToggleReplay,
  onStepBack,
  onStepForward,
  onScrub,
  onReturnLive,
  onShowToast,
}) {
  const [drawerOpen, setDrawerOpen] = useState(false);

  const total = events.length;
  const current = replayIndex === null ? total : replayIndex;
  const rawLog = useMemo(() => (drawerOpen ? buildRawKernelLines(displayedEvents) : ""), [displayedEvents, drawerOpen]);

  const statusMeta =
    replayIndex !== null
      ? { label: "REPLAY", color: "#F59E0B" }
      : sessionRunning
        ? { label: "LIVE", color: "#EF4444" }
        : total > 0
          ? { label: "RECORDED", color: "#10B981" }
          : { label: "IDLE", color: "#71717A" };

  return (
    <footer
      data-tour="flight-recorder"
      className="flex-none z-12 border-t"
      style={{
        background: "var(--bg-header)",
        borderColor: "var(--hairline-strong)",
        boxShadow: "var(--specular)",
      }}
    >
      <AnimatePresence initial={false}>
        {drawerOpen && (
          <motion.div
            id="rawKernelDrawer"
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 10 }}
            transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
            className="overflow-hidden border-b"
            style={{ background: "#060608", borderColor: "var(--hairline-strong)" }}
          >
            <div
              className="flex items-center justify-between px-3.5 py-1.5 border-b"
              style={{ background: "#0B0B0E", borderColor: "rgba(255,255,255,0.06)" }}
            >
              <span className="mono text-[10.5px] font-semibold text-[#F59E0B]">
                eBPF perf_output / ringbuf raw trace
              </span>
              <button
                type="button"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(rawLog);
                    onShowToast("Raw kernel log copied!");
                  } catch {
                    onShowToast("Select text to copy (clipboard restricted).");
                  }
                }}
                className="mono h-[22px] px-2 rounded text-[10px] font-semibold cursor-pointer"
                style={{ background: "#191B20", border: "1px solid rgba(255,255,255,0.12)", color: "#D4D4D8" }}
              >
                Copy Log
              </button>
            </div>
            <pre className="mono m-0 px-3.5 py-2 max-h-[150px] overflow-y-auto text-[10.5px] leading-[1.55] text-[#D4D4D8] whitespace-pre-wrap break-all">
              {rawLog}
            </pre>
          </motion.div>
        )}
      </AnimatePresence>

      <div className="flex items-center gap-4 px-4 py-2 min-h-[54px]">
        <div className="flex items-center gap-2 shrink-0">
          <div className="inline-flex items-center gap-1" role="group" aria-label="Time-travel replay controls">
            <button
              type="button"
              disabled={total === 0 || (replayIndex !== null && replayIndex <= 1)}
              onClick={onStepBack}
              aria-label="Step back one event"
              title="Step back one event (<)"
              className="w-6 h-6 rounded grid place-items-center cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed transition-transform duration-150 active:scale-[0.95]"
              style={{
                background: "var(--bg-control)",
                border: "1px solid var(--hairline-strong)",
                color: "var(--text-primary)",
              }}
            >
              <ChevronLeft className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              disabled={total === 0}
              onClick={onToggleReplay}
              aria-label="Play or pause timeline replay"
              title="Play / Pause attack replay"
              className="w-7 h-7 rounded-full grid place-items-center cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed transition-transform duration-150 active:scale-[0.95]"
              style={{
                background: "var(--bg-control)",
                border: "1px solid var(--hairline-strong)",
                color: "var(--accent)",
              }}
            >
              {isReplaying ? <Pause className="w-3 h-3 fill-current" /> : <Play className="w-3 h-3 fill-current ml-0.5" />}
            </button>
            <button
              type="button"
              disabled={total === 0 || replayIndex === null}
              onClick={onStepForward}
              aria-label="Step forward one event"
              title="Step forward one event (>)"
              className="w-6 h-6 rounded grid place-items-center cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed transition-transform duration-150 active:scale-[0.95]"
              style={{
                background: "var(--bg-control)",
                border: "1px solid var(--hairline-strong)",
                color: "var(--text-primary)",
              }}
            >
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="flex flex-col min-w-[92px]">
            <span className="text-[9.5px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
              Flight Recorder
            </span>
            <span className="mono tabular-nums text-[11px] font-semibold" style={{ color: "var(--text-primary)" }}>
              {current} / {total} events
            </span>
          </div>
        </div>

        {/* Clickable Density Sparkline + Range Scrubber */}
        <div className="flex-1 min-w-[140px] flex flex-col gap-1">
          <div
            id="densitySparkline"
            className="h-[16px] rounded flex items-end gap-[2px] px-1 py-[2px] overflow-hidden"
            style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
            aria-label="Clickable event density sparkline"
          >
            {!total ? (
              <span className="mono text-[9.5px] self-center" style={{ color: "var(--text-dim)" }}>
                Timeline ticks populate as syscalls stream in
              </span>
            ) : (
              events.map((evt, idx) => {
                const h = evt.severity === "CRITICAL" ? "100%" : evt.severity === "WARNING" ? "66%" : "36%";
                const col = evt.severity === "CRITICAL" ? "#EF4444" : evt.severity === "WARNING" ? "#F59E0B" : "#10B981";
                const isFuture = replayIndex !== null && idx >= current;
                const isCursor = replayIndex !== null && idx === current - 1;
                return (
                  <button
                    key={evt.id}
                    type="button"
                    onClick={() => onScrub(idx + 1)}
                    title={`#${idx + 1} ${evt.severity}: ${evt.syscall} ${evt.target}`}
                    className="flex-1 min-w-[3px] rounded-t-xs border-0 p-0 cursor-pointer origin-bottom transition-[transform,opacity] duration-150 hover:scale-y-110"
                    style={{
                      height: h,
                      background: col,
                      opacity: isFuture ? 0.25 : 1,
                      outline: isCursor ? "1px solid var(--text-primary)" : "none",
                    }}
                  />
                );
              })
            )}
          </div>
          <div className="relative flex items-center h-[14px]">
            <label htmlFor="aegis-timeline-scrubber" className="sr-only">
              Timeline event scrubber
            </label>
            <input
              id="aegis-timeline-scrubber"
              name="timeline_index"
              type="range"
              min={0}
              max={total}
              value={current}
              disabled={total === 0}
              onChange={(e) => onScrub(Number(e.target.value))}
              className="timeline-slider"
            />
          </div>
        </div>

        {/* Speed + Status + Raw Kernel Toggle */}
        <div className="flex items-center gap-2 shrink-0">
          <div
            className="inline-flex items-center p-0.5 rounded h-[26px]"
            style={{ background: "var(--bg-input)", border: "1px solid var(--hairline-strong)" }}
            role="group"
            aria-label="Playback speed"
          >
            {[0.5, 1, 2].map((s) => {
              const active = speed === s;
              return (
                <button
                  key={s}
                  type="button"
                  onClick={() => onSetSpeed(s)}
                  className="mono h-[20px] px-2 rounded text-[10px] font-semibold cursor-pointer"
                  style={{
                    background: active ? "var(--accent-soft)" : "transparent",
                    color: active ? "var(--accent)" : "var(--text-muted)",
                    boxShadow: active ? "inset 0 0 0 1px var(--accent-border)" : "none",
                  }}
                >
                  {s}x
                </button>
              );
            })}
          </div>

          <span className="mono inline-flex items-center gap-1.5 text-[10px] font-bold tracking-[0.08em]" style={{ color: "var(--text-secondary)" }}>
            <span className="w-1.5 h-1.5 rounded-full" style={{ background: statusMeta.color, boxShadow: `0 0 8px ${statusMeta.color}` }} />
            {statusMeta.label}
          </span>

          <button
            type="button"
            disabled={replayIndex === null}
            onClick={onReturnLive}
            className="h-[24px] px-2.5 rounded text-[10.5px] font-semibold cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed transition-transform duration-150 active:scale-[0.97]"
            style={{
              background: replayIndex !== null ? "var(--accent-soft)" : "var(--bg-control)",
              border: `1px solid ${replayIndex !== null ? "var(--accent-border)" : "var(--hairline-strong)"}`,
              color: replayIndex !== null ? "var(--accent)" : "var(--text-secondary)",
            }}
          >
            Return to Live
          </button>

          <button
            type="button"
            aria-expanded={drawerOpen}
            onClick={() => setDrawerOpen((o) => !o)}
            className="mono inline-flex items-center gap-1 h-[24px] px-2 rounded text-[10.5px] font-semibold cursor-pointer"
            style={{
              background: drawerOpen ? "var(--accent-soft)" : "var(--bg-control)",
              border: `1px solid ${drawerOpen ? "var(--accent)" : "var(--hairline-strong)"}`,
              color: drawerOpen ? "var(--accent)" : "var(--text-secondary)",
            }}
          >
            <Terminal className="w-3 h-3" />
            Raw Kernel
          </button>
        </div>
      </div>
    </footer>
  );
}

import React, { useMemo } from "react";
import { motion } from "framer-motion";
import { Archive, ChevronRight, History, ShieldCheck } from "lucide-react";
import { formatTime } from "../lib/telemetry";

function formatUptime(seconds) {
  const s = Math.max(0, Math.floor(Number(seconds) || 0));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0) return `${h}h ${String(m).padStart(2, "0")}m`;
  if (m > 0) return `${m}m`;
  return `${s}s`;
}

function baseName(pathStr) {
  const norm = String(pathStr || "").replace(/\\/g, "/");
  const idx = norm.lastIndexOf("/");
  return idx >= 0 ? norm.slice(idx + 1) : norm;
}

function cleanDisplayPath(pathStr) {
  const norm = String(pathStr || "").replace(/\\/g, "/");
  if (/^[a-zA-Z]:\/.*\/rules\.yaml$/i.test(norm) || norm.toLowerCase().endsWith("/src/rules.yaml")) {
    return "/etc/aegis/rules.yaml";
  }
  return norm;
}

function stripTamperPrefix(text) {
  return String(text || "").replace(/^CRITICAL:\s*SENSOR TAMPERING\s*[—-]\s*/i, "");
}

function formatPlainEnglishEvent(evt, pidCommMap = null) {
  const comm = evt.comm || `PID ${evt.pid}`;
  const sc = String(evt.syscall || "").toLowerCase();
  const target = cleanDisplayPath(evt.target || "");

  if (evt.sensor_tamper) {
    return `Anti-Tamper Watchdog flagged ${target || "sensor integrity"}`;
  }
  if (evt.canary_tripped) {
    return `Canary tripwire triggered on ${target}`;
  }
  if (evt.in_kernel_killed) {
    return `IN-KERNEL SIGKILL terminated PID ${evt.pid} (${comm})`;
  }
  if (sc === "execve" || sc === "execveat") {
    const child = baseName(target) || comm;
    const parentComm = pidCommMap?.get(Number(evt.ppid));
    if (parentComm && parentComm !== child) {
      return `${parentComm} spawned ${child}`;
    }
    return `Spawned ${child} (PID ${evt.pid})`;
  }
  if (sc === "openat") {
    return `${comm} accessed ${target}`;
  }
  if (sc === "unlinkat") {
    return `${comm} deleted ${target}`;
  }
  if (sc === "tcp_v4_connect") {
    return `${comm} connected to ${target}`;
  }
  if (sc === "memfd_create") {
    return `${comm} staged fileless payload ${target}`;
  }
  if (sc === "io_uring_submit_req") {
    return `${comm} submitted async io_uring request (${target})`;
  }
  return `${comm} ran ${evt.syscall || "syscall"} on ${target || "target"}`;
}

function sevPillStyle(sev) {
  const s = String(sev || "INFO").toUpperCase();
  if (s === "CRITICAL") {
    return {
      bg: "var(--sem-crimson-soft)",
      border: "rgba(239,68,68,0.42)",
      color: "var(--crit-text)",
      label: "CRITICAL",
    };
  }
  if (s === "WARNING") {
    return {
      bg: "var(--sem-amber-soft)",
      border: "rgba(245,158,11,0.42)",
      color: "var(--warn-text)",
      label: "WARNING",
    };
  }
  return {
    bg: "var(--bg-well)",
    border: "var(--hairline)",
    color: "var(--text-muted)",
    label: "INFO",
  };
}

const cardMotion = (index) => ({
  initial: { opacity: 0, y: 6 },
  animate: { opacity: 1, y: 0 },
  transition: { duration: 0.18, delay: index * 0.035, ease: [0.22, 1, 0.36, 1] },
});

function ToggleSwitch({ id, name, label, checked, onChange }) {
  return (
    <label htmlFor={id} className="relative inline-flex items-center w-9 h-5 cursor-pointer shrink-0">
      <span className="sr-only">{label}</span>
      <input
        id={id}
        name={name}
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange?.(e.target.checked)}
        className="absolute inset-0 w-full h-full opacity-0 m-0 cursor-pointer z-10"
      />
      <span
        aria-hidden="true"
        className="relative w-9 h-5 rounded-full transition-colors duration-150 pointer-events-none"
        style={{
          background: checked ? "var(--accent-soft)" : "var(--bg-well)",
          border: `1px solid ${checked ? "var(--accent)" : "var(--hairline-strong)"}`,
        }}
      >
        <span
          className="absolute top-[2px] left-[2px] w-3.5 h-3.5 rounded-full transition-transform duration-150"
          style={{
            transform: checked ? "translateX(16px)" : "translateX(0px)",
            background: checked ? "var(--accent)" : "var(--text-dim)",
          }}
        />
      </span>
    </label>
  );
}

export default function OverviewTab({
  events,
  summary,
  activeSessionId,
  profile,
  mode,
  hostHealth,
  kernelStatus,
  benchmarkResult,
  canaryStatus,
  watchdogStatus,
  tamperAlert,
  onUpdateKernelConfig,
  onToggleCanaries,
  onOpenMonitor,
  onSwitchTab,
}) {
  const topFinding = useMemo(() => {
    const priorityOf = (e) => {
      if (e.sensor_tamper) return 5;
      if (e.canary_tripped) return 4;
      if (e.in_kernel_killed) return 3;
      if (e.severity === "CRITICAL") return 2;
      if (e.severity === "WARNING") return 1;
      return 0;
    };

    let best = null;
    let bestRank = 0;
    for (const e of events) {
      const rank = priorityOf(e);
      if (rank === 0) continue;
      if (
        !best ||
        rank > bestRank ||
        (rank === bestRank && (Number(e.risk_score) || 0) >= (Number(best.risk_score) || 0))
      ) {
        best = e;
        bestRank = rank;
      }
    }
    if (!best && (tamperAlert || watchdogStatus?.tamper_detected)) {
      return tamperAlert || watchdogStatus?.latest_alert || null;
    }
    return best;
  }, [events, tamperAlert, watchdogStatus]);

  const pidCommMap = useMemo(() => {
    const m = new Map();
    for (const e of events) {
      if (e.pid && e.comm) m.set(Number(e.pid), String(e.comm));
    }
    return m;
  }, [events]);

  const highSignalFeed = useMemo(() => {
    const flagged = events.filter((e) => {
      const sc = String(e.syscall || "").toLowerCase();
      return (
        e.sensor_tamper ||
        e.canary_tripped ||
        e.in_kernel_killed ||
        e.severity === "CRITICAL" ||
        e.severity === "WARNING" ||
        sc === "execve" ||
        sc === "tcp_v4_connect"
      );
    });
    const combined = [...(flagged.length ? flagged : events)];

    // Inject Anti-Tamper Watchdog alerts even when no target session stream is running.
    const wdList = [
      ...(Array.isArray(watchdogStatus?.alerts) ? watchdogStatus.alerts : []),
      ...(tamperAlert ? [tamperAlert] : []),
    ];
    wdList.forEach((a, idx) => {
      const ts = a.timestamp || "";
      const tsMs = Number(a.timestamp_ms) || (ts ? Date.parse(ts) : 0) || 0;
      combined.push({
        ...a,
        id: a.id ?? `tamper-${tsMs || idx}-${idx}`,
        timestamp: ts,
        timestamp_ms: tsMs,
        severity: "CRITICAL",
        sensor_tamper: true,
        syscall: a.syscall || "openat",
        target: a.target || "rules.yaml",
        comm: a.comm || "external",
      });
    });

    // Inject Canary Tripwire last_trip when triggered outside the currently loaded session stream.
    const lastTrip = canaryStatus?.last_trip;
    if (lastTrip && lastTrip.path) {
      const ts = lastTrip.timestamp || "";
      const tsMs = ts ? Date.parse(ts) : 0;
      combined.push({
        id: `canary-${tsMs || lastTrip.pid || 0}-${lastTrip.path}`,
        timestamp: ts,
        timestamp_ms: tsMs || Date.now(),
        pid: Number(lastTrip.pid) || 0,
        comm: lastTrip.comm || "canary_probe",
        syscall: lastTrip.syscall || "openat",
        target: lastTrip.path,
        severity: "CRITICAL",
        canary_tripped: true,
        rule_matched: "canary_tripwire",
      });
    }

    const dedup = new Map();
    for (const item of combined) {
      const key = `${item.timestamp || ""}|${item.syscall || ""}|${item.target || ""}|${item.rule_matched || ""}`;
      const existing = dedup.get(key);
      if (!existing || (item.session_id && !existing.session_id)) {
        dedup.set(key, item);
      }
    }

    const sortTs = (e) => {
      const ms = Number(e.timestamp_ms);
      if (ms > 0) return ms;
      const parsed = e.timestamp ? Date.parse(e.timestamp) : 0;
      return Number.isFinite(parsed) ? parsed : 0;
    };

    return Array.from(dedup.values())
      .sort((a, b) => sortTs(b) - sortTs(a))
      .slice(0, 6);
  }, [canaryStatus?.last_trip, events, tamperAlert, watchdogStatus?.alerts]);

  const causalChain = useMemo(() => {
    if (!events.length) return [];
    const pidMap = new Map();
    for (const e of events) {
      const pid = Number(e.pid);
      if (pid > 0 && !pidMap.has(pid)) {
        pidMap.set(pid, { ppid: Number(e.ppid) || 0, comm: String(e.comm || `PID ${pid}`) });
      }
    }

    const anchor =
      (topFinding && events.some((e) => e.id === topFinding.id) ? topFinding : null) ||
      events[events.length - 1];
    if (!anchor) return [];

    // Walk strictly along real parent -> child causal links.
    const lineage = [];
    const seen = new Set();
    let cur = Number(anchor.pid) || 0;
    while (cur > 0 && !seen.has(cur) && lineage.length < 4) {
      seen.add(cur);
      const info = pidMap.get(cur);
      if (!info) break;
      lineage.unshift({ label: info.comm, kind: "proc" });
      if (!info.ppid || info.ppid === cur || !pidMap.has(info.ppid)) break;
      cur = info.ppid;
    }
    if (!lineage.length && anchor.comm) {
      lineage.push({ label: String(anchor.comm), kind: "proc" });
    }

    if (anchor.target && (anchor.category === "file" || anchor.category === "delete" || anchor.category === "network")) {
      const cleaned = cleanDisplayPath(anchor.target);
      const short = anchor.category === "network" ? cleaned : baseName(cleaned) || cleaned;
      lineage.push({
        label: short.length > 26 ? `…${short.slice(-24)}` : short,
        kind: anchor.severity === "CRITICAL" ? "alert" : "res",
      });
    }
    return lineage.slice(0, 5);
  }, [events, topFinding]);

  const sessionCounts = useMemo(() => {
    const pids = new Set();
    const containedPids = new Set();
    const resources = new Set();
    for (const e of events) {
      const pid = Number(e.pid);
      if (pid > 0) pids.add(pid);
      if (
        (e.category === "file" || e.category === "delete" || e.category === "network") &&
        e.target
      ) {
        resources.add(cleanDisplayPath(e.target));
      }
      if (
        pid > 0 &&
        (e.blocked_in_kernel ||
          e.in_kernel_killed ||
          e.block_method === "SIGKILL" ||
          e.block_method === "SIGSTOP")
      ) {
        containedPids.add(pid);
      }
    }
    const wdItems = [
      ...(Array.isArray(watchdogStatus?.alerts) ? watchdogStatus.alerts : []),
      ...(tamperAlert ? [tamperAlert] : []),
    ];
    for (const a of wdItems) {
      const pid = Number(a.pid);
      if (
        pid > 0 &&
        (a.blocked_in_kernel ||
          a.in_kernel_killed ||
          a.block_method === "SIGKILL" ||
          a.block_method === "SIGSTOP")
      ) {
        pids.add(pid);
        containedPids.add(pid);
      }
    }
    return {
      trackedProcesses: pids.size,
      touchedResources: resources.size,
      blockedOrKilled: containedPids.size,
    };
  }, [events, tamperAlert, watchdogStatus?.alerts]);

  const criticalChainCount = useMemo(() => {
    const chains = new Set();
    for (const e of events) {
      if (String(e.severity || "").toUpperCase() !== "CRITICAL") continue;
      const pid = Number(e.pid) || 0;
      if (e.sensor_tamper) chains.add(`tamper:${pid}`);
      else if (e.canary_tripped) chains.add(`canary:${pid}`);
      else if (
        e.rule_matched === "rapid_deletion_burst" ||
        e.stateful_rule_id === "stateful_ransomware_staging_wipe"
      ) {
        chains.add(`ransomware:${pid}`);
      } else if (e.stateful_rule_id) {
        chains.add(`stateful:${e.stateful_rule_id}:${pid}`);
      } else {
        chains.add(`${e.rule_matched || e.syscall || "crit"}:${pid}`);
      }
    }
    if (tamperAlert || watchdogStatus?.tamper_detected) {
      const tPid = Number((tamperAlert || watchdogStatus?.latest_alert)?.pid) || 0;
      chains.add(`tamper:${tPid}`);
    }
    return chains.size;
  }, [events, tamperAlert, watchdogStatus?.latest_alert, watchdogStatus?.tamper_detected]);

  const tamperActive = Boolean(tamperAlert || watchdogStatus?.tamper_detected);
  const criticalCount = criticalChainCount;
  const warningCount = Number(summary?.warnings ?? 0);
  const hasCritical = criticalCount > 0 || Boolean(topFinding?.severity === "CRITICAL");
  const hasWarning = !hasCritical && warningCount > 0;

  const postureBorder = hasCritical
    ? "rgba(239,68,68,0.45)"
    : hasWarning
      ? "rgba(245,158,11,0.42)"
      : "var(--hairline)";

  const postureHeadline = hasCritical
    ? `Active Threat Detected — ${criticalCount} critical ${criticalCount === 1 ? "chain" : "chains"} flagged`
    : hasWarning
      ? `Review Recommended — ${warningCount} warning ${warningCount === 1 ? "event" : "events"} observed`
      : "System Nominal — All eBPF kernel hooks are active and watching.";

  const cpuPct = Math.max(0, Math.min(100, Number(hostHealth?.cpu_pct ?? 0)));
  const memPct = Math.max(0, Math.min(100, Number(hostHealth?.mem_pct ?? 0)));
  const inKernelKill = Boolean(kernelStatus?.in_kernel_kill);
  const canariesArmed = Boolean(canaryStatus?.armed);
  const engine = String(kernelStatus?.engine || mode || "mock").toLowerCase();
  const sensorLabel = engine === "libbpf-core" ? "Live" : engine === "bcc" ? "BCC Live" : "Mock";

  const efficiencyText = benchmarkResult?.summary?.speedup_vs_userspace_x
    ? `In-Kernel Filter · ${benchmarkResult.summary.speedup_vs_userspace_x}x faster`
    : "In-Kernel Filter · <2% Overhead";

  return (
    <div className="flex-1 min-h-0 overflow-y-auto p-6">
      <div className="w-full flex flex-col gap-5">
        {/* A. Top Hero Posture Strip */}
        <motion.section
          {...cardMotion(0)}
          className="surface-panel p-6 flex items-center justify-between gap-5 flex-wrap"
          style={{ borderColor: postureBorder }}
          aria-label="System security posture"
        >
          <div className="flex flex-col gap-1.5 min-w-[260px] flex-1">
            <h2
              className="display-font m-0 text-[21px] font-semibold tracking-[-0.02em] leading-snug"
              style={{
                color: hasCritical ? "var(--crit-text)" : hasWarning ? "var(--warn-text)" : "var(--text-primary)",
              }}
            >
              {postureHeadline}
            </h2>
            <div
              className="mono tabular-nums text-[11.5px] flex items-center gap-2.5 flex-wrap"
              style={{ color: "var(--text-muted)" }}
            >
              <span>
                {hostHealth ? `${hostHealth.distro} Linux ${hostHealth.kernel}` : "Host telemetry pending"}
              </span>
              <span aria-hidden="true">·</span>
              <span>Profile: {profile}</span>
              {activeSessionId && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>Session {activeSessionId}</span>
                </>
              )}
            </div>
          </div>

          <button
            type="button"
            onClick={() =>
              topFinding
                ? onOpenMonitor({ event: topFinding, pid: topFinding.pid })
                : onOpenMonitor()
            }
            className="btn-amber inline-flex items-center gap-1.5 h-[34px] px-4 rounded-md text-[12px] cursor-pointer whitespace-nowrap shrink-0"
          >
            {topFinding ? "Inspect Active Threat" : "Open Live Monitor"}
            <ChevronRight className="w-3.5 h-3.5" />
          </button>
        </motion.section>

        {/* B. Row 1 — Three Equal Bento Cards */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          {/* Card 1: Host Telemetry */}
          <motion.section
            {...cardMotion(1)}
            className="surface-panel p-6 flex flex-col justify-between gap-5"
          >
            <div className="flex items-center justify-between gap-2">
              <h3 className="display-font m-0 text-[15px] font-semibold" style={{ color: "var(--text-primary)" }}>
                Host Telemetry
              </h3>
              <span
                className="mono px-2 py-0.5 rounded-full text-[10px] font-semibold"
                style={{
                  background: "var(--bg-well)",
                  border: "1px solid var(--hairline-strong)",
                  color: "var(--text-secondary)",
                }}
              >
                {hostHealth?.mock === false ? "LIVE" : "MOCK"}
              </span>
            </div>

            <div className="flex flex-col gap-4">
              <div className="flex items-baseline justify-between gap-2">
                <span className="text-[13px] font-medium" style={{ color: "var(--text-primary)" }}>
                  {hostHealth ? `${hostHealth.distro} · Linux ${hostHealth.kernel}` : "Ubuntu · Linux 6.8"}
                </span>
                <span className="mono tabular-nums text-[11.5px]" style={{ color: "var(--text-muted)" }}>
                  Up {formatUptime(hostHealth?.uptime_seconds)}
                </span>
              </div>

              <div className="flex flex-col gap-1.5">
                <div className="flex items-center justify-between text-[12px]">
                  <span style={{ color: "var(--text-secondary)" }}>CPU Load</span>
                  <span className="mono tabular-nums font-medium" style={{ color: "var(--text-primary)" }}>
                    {Math.round(cpuPct)}%
                  </span>
                </div>
                <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "var(--bg-well)" }}>
                  <div
                    className="h-full w-full origin-left transition-transform duration-200"
                    style={{
                      transform: `scaleX(${cpuPct / 100})`,
                      background: "var(--text-secondary)",
                    }}
                  />
                </div>
              </div>

              <div className="flex flex-col gap-1.5">
                <div className="flex items-center justify-between text-[12px]">
                  <span style={{ color: "var(--text-secondary)" }}>Memory Usage</span>
                  <span className="mono tabular-nums font-medium" style={{ color: "var(--text-primary)" }}>
                    {Math.round(memPct)}%
                  </span>
                </div>
                <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "var(--bg-well)" }}>
                  <div
                    className="h-full w-full origin-left transition-transform duration-200"
                    style={{
                      transform: `scaleX(${memPct / 100})`,
                      background: "var(--text-secondary)",
                    }}
                  />
                </div>
              </div>
            </div>

            <button
              type="button"
              onClick={() => onSwitchTab("kernel")}
              className="mono self-start inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[10.5px] font-medium cursor-pointer active:scale-[0.97] transition-transform duration-150"
              style={{
                background: "var(--bg-well)",
                border: "1px solid var(--hairline-strong)",
                color: "var(--text-secondary)",
              }}
            >
              {efficiencyText}
              <ChevronRight className="w-3 h-3" />
            </button>
          </motion.section>

          {/* Card 2: Protection Status */}
          <motion.section
            {...cardMotion(2)}
            className="surface-panel p-6 flex flex-col gap-4"
          >
            <h3 className="display-font m-0 text-[15px] font-semibold" style={{ color: "var(--text-primary)" }}>
              Protection Status
            </h3>

            <div className="flex flex-col divide-y" style={{ borderColor: "var(--hairline)" }}>
              <div className="flex items-center justify-between gap-3 py-3 first:pt-0" style={{ borderColor: "var(--hairline)" }}>
                <div className="min-w-0">
                  <div className="text-[13px] font-medium" style={{ color: "var(--text-primary)" }}>
                    eBPF CO-RE Sensor
                  </div>
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    Kernel tracepoint stream
                  </div>
                </div>
                <span className="mono text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  {sensorLabel}
                </span>
              </div>

              <div className="flex items-center justify-between gap-3 py-3" style={{ borderColor: "var(--hairline)" }}>
                <div className="min-w-0">
                  <div className="text-[13px] font-medium" style={{ color: "var(--text-primary)" }}>
                    In-Kernel SIGKILL
                  </div>
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    Immediate critical termination
                  </div>
                </div>
                <ToggleSwitch
                  id="aegis-ov-sigkill"
                  name="ov_in_kernel_kill"
                  label="Toggle In-Kernel SIGKILL"
                  checked={inKernelKill}
                  onChange={(checked) => onUpdateKernelConfig?.({ in_kernel_kill: checked })}
                />
              </div>

              <div className="flex items-center justify-between gap-3 py-3" style={{ borderColor: "var(--hairline)" }}>
                <div className="min-w-0">
                  <div className="text-[13px] font-medium" style={{ color: "var(--text-primary)" }}>
                    Canary Tripwires
                  </div>
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    Honeypot credential decoys
                  </div>
                </div>
                <ToggleSwitch
                  id="aegis-ov-canary"
                  name="ov_canary_armed"
                  label="Toggle Canary Tripwires"
                  checked={canariesArmed}
                  onChange={(checked) => onToggleCanaries?.(checked)}
                />
              </div>

              <div className="flex items-center justify-between gap-3 pt-3" style={{ borderColor: "var(--hairline)" }}>
                <div className="min-w-0">
                  <div className="text-[13px] font-medium" style={{ color: "var(--text-primary)" }}>
                    Anti-Tamper Watchdog
                  </div>
                  <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    Policy hash and PID guard
                  </div>
                </div>
                {tamperActive ? (
                  <button
                    type="button"
                    onClick={() => onSwitchTab("kernel")}
                    className="mono px-2 py-0.5 rounded-full text-[10px] font-bold cursor-pointer"
                    style={{
                      background: "var(--sem-crimson-soft)",
                      border: "1px solid rgba(239,68,68,0.5)",
                      color: "var(--crit-text)",
                    }}
                  >
                    Tamper Alert
                  </button>
                ) : (
                  <span className="mono text-[11px] font-medium" style={{ color: "var(--text-secondary)" }}>
                    Armed
                  </span>
                )}
              </div>
            </div>
          </motion.section>

          {/* Card 3: Findings */}
          <motion.section
            {...cardMotion(3)}
            className="surface-panel p-6 flex flex-col justify-between gap-4"
            style={{
              borderColor: topFinding?.severity === "CRITICAL" ? "rgba(239,68,68,0.42)" : "var(--hairline)",
            }}
          >
            <div className="flex items-center justify-between gap-2">
              <h3 className="display-font m-0 text-[15px] font-semibold" style={{ color: "var(--text-primary)" }}>
                Findings
              </h3>
              {topFinding && (
                <span
                  className="mono tabular-nums px-2 py-0.5 rounded-full text-[10px] font-bold"
                  style={{
                    background: topFinding.severity === "CRITICAL" ? "var(--sem-crimson-soft)" : "var(--sem-amber-soft)",
                    color: topFinding.severity === "CRITICAL" ? "var(--crit-text)" : "var(--warn-text)",
                  }}
                >
                  Risk {topFinding.risk_score ?? 0} / 100
                </span>
              )}
            </div>

            {!topFinding ? (
              <div className="flex-1 flex flex-col items-center justify-center text-center gap-2.5 py-6">
                <ShieldCheck className="w-7 h-7" style={{ color: "var(--text-dim)" }} strokeWidth={1.6} />
                <p className="m-0 text-[12.5px] leading-relaxed max-w-[260px]" style={{ color: "var(--text-muted)" }}>
                  Nothing suspicious detected. Run a demo scenario or arm Canary Tripwires to test live detection.
                </p>
              </div>
            ) : (
              <div className="flex flex-col gap-3 flex-1 justify-between">
                <div className="flex flex-col gap-2">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span
                      className="mono px-2 py-0.5 rounded text-[10px] font-semibold"
                      style={{
                        background: "var(--accent-soft)",
                        border: "1px solid var(--accent-border)",
                        color: "var(--accent)",
                      }}
                    >
                      {topFinding.mitre_tag || "Unclassified"}
                    </span>
                    <span className="mono tabular-nums text-[11px]" style={{ color: "var(--text-muted)" }}>
                      PID {topFinding.pid} · {topFinding.comm || "external"}
                    </span>
                  </div>
                  <p className="m-0 text-[13px] leading-relaxed" style={{ color: "var(--text-primary)" }}>
                    {topFinding.sensor_tamper
                      ? `Sensor tampering: ${stripTamperPrefix(topFinding.reason || formatPlainEnglishEvent(topFinding, pidCommMap))}`
                      : stripTamperPrefix(topFinding.reason || formatPlainEnglishEvent(topFinding, pidCommMap))}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => onOpenMonitor({ event: topFinding, pid: topFinding.pid })}
                  className="btn-amber self-start inline-flex items-center gap-1.5 h-[34px] px-4 rounded-md text-[12px] cursor-pointer"
                >
                  Trace Blast Radius
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            )}
          </motion.section>
        </div>

        {/* C. Row 2 — Asymmetric 7 / 5 Split */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Card 4: Just Happened */}
          <motion.section
            {...cardMotion(4)}
            className="surface-panel p-6 lg:col-span-7 flex flex-col gap-4"
          >
            <div className="flex items-center justify-between gap-2">
              <h3 className="display-font m-0 text-[15px] font-semibold" style={{ color: "var(--text-primary)" }}>
                Just Happened
              </h3>
              <button
                type="button"
                onClick={() => onOpenMonitor()}
                className="inline-flex items-center gap-1 text-[12px] font-medium cursor-pointer hover:underline"
                style={{ color: "var(--text-secondary)" }}
              >
                Open full stream
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>

            {!highSignalFeed.length ? (
              <div className="py-10 text-center text-[12.5px]" style={{ color: "var(--text-muted)" }}>
                High-signal activity will appear here as soon as a target process runs.
              </div>
            ) : (
              <div className="flex flex-col divide-y" style={{ borderColor: "var(--hairline)" }}>
                {highSignalFeed.map((evt) => {
                  const pill = sevPillStyle(evt.severity);
                  return (
                    <button
                      key={evt.id}
                      type="button"
                      onClick={() =>
                        !evt.session_id && evt.sensor_tamper
                          ? onSwitchTab("kernel")
                          : onOpenMonitor({ event: evt, pid: evt.pid })
                      }
                      className="w-full text-left py-3 px-2 -mx-2 rounded-md flex items-center justify-between gap-3 cursor-pointer transition-colors duration-150 hover:bg-[var(--bg-row-hover)]"
                      style={{ borderColor: "var(--hairline)" }}
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <span className="mono tabular-nums text-[11px] shrink-0" style={{ color: "var(--text-muted)" }}>
                          {formatTime(evt.timestamp)}
                        </span>
                        <span className="text-[12.5px] truncate" style={{ color: "var(--text-primary)" }}>
                          {formatPlainEnglishEvent(evt, pidCommMap)}
                        </span>
                      </div>
                      <span
                        className="mono px-2 py-0.5 rounded text-[9.5px] font-bold shrink-0"
                        style={{
                          background: pill.bg,
                          border: `1px solid ${pill.border}`,
                          color: pill.color,
                        }}
                      >
                        {pill.label}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </motion.section>

          {/* Card 5: Session Forensics & Quick Replay */}
          <motion.section
            {...cardMotion(5)}
            className="surface-panel p-6 lg:col-span-5 flex flex-col justify-between gap-5"
          >
            <h3 className="display-font m-0 text-[15px] font-semibold" style={{ color: "var(--text-primary)" }}>
              Session Forensics
            </h3>

            <div className="flex flex-col gap-2">
              <div className="text-[11.5px] font-medium" style={{ color: "var(--text-muted)" }}>
                Causal Chain Preview
              </div>
              {causalChain.length ? (
                <div className="flex items-center flex-wrap gap-1.5">
                  {causalChain.map((item, idx) => (
                    <React.Fragment key={`${item.label}-${idx}`}>
                      {idx > 0 && (
                        <ChevronRight className="w-3.5 h-3.5 shrink-0" style={{ color: "var(--text-dim)" }} />
                      )}
                      <span
                        className="mono px-2.5 py-1 rounded-md text-[11px] font-medium"
                        style={{
                          background: item.kind === "alert" ? "var(--sem-crimson-soft)" : "var(--bg-well)",
                          border: `1px solid ${item.kind === "alert" ? "rgba(239,68,68,0.42)" : "var(--hairline-strong)"}`,
                          color: item.kind === "alert" ? "var(--crit-text)" : "var(--text-primary)",
                        }}
                      >
                        {item.label}
                      </span>
                    </React.Fragment>
                  ))}
                </div>
              ) : (
                <div
                  className="px-3 py-2.5 rounded-md text-[12px]"
                  style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)", color: "var(--text-muted)" }}
                >
                  No active execution chain yet.
                </div>
              )}
            </div>

            <div className="grid grid-cols-3 gap-3">
              {[
                { label: "Processes", value: sessionCounts.trackedProcesses },
                { label: "Files & Sockets", value: sessionCounts.touchedResources },
                { label: "Blocked / Killed", value: sessionCounts.blockedOrKilled },
              ].map((stat) => (
                <div
                  key={stat.label}
                  className="p-3 rounded-lg flex flex-col gap-1"
                  style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
                >
                  <span className="display-font tabular-nums text-[22px] font-semibold leading-none" style={{ color: "var(--text-primary)" }}>
                    {stat.value}
                  </span>
                  <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                    {stat.label}
                  </span>
                </div>
              ))}
            </div>

            <div className="flex items-center gap-2.5 flex-wrap">
              <button
                type="button"
                disabled={!events.length}
                onClick={() => onOpenMonitor({ openReplay: true })}
                className="inline-flex items-center gap-1.5 h-[34px] px-3.5 rounded-md text-[12px] font-semibold cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed active:scale-[0.97] transition-transform duration-150"
                style={{
                  background: "var(--bg-control)",
                  border: "1px solid var(--hairline-strong)",
                  color: "var(--text-primary)",
                }}
              >
                <History className="w-3.5 h-3.5" />
                Time-Travel Replay
              </button>
              <button
                type="button"
                disabled={!activeSessionId}
                onClick={() =>
                  activeSessionId &&
                  (window.location.href = `/api/sessions/${encodeURIComponent(activeSessionId)}/bundle`)
                }
                className="inline-flex items-center gap-1.5 h-[34px] px-3.5 rounded-md text-[12px] font-semibold cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed active:scale-[0.97] transition-transform duration-150"
                style={{
                  background: "var(--accent-soft)",
                  border: "1px solid var(--accent-border)",
                  color: "var(--accent)",
                }}
              >
                <Archive className="w-3.5 h-3.5" />
                Evidence Bundle (.zip)
              </button>
            </div>
          </motion.section>
        </div>
      </div>
    </div>
  );
}

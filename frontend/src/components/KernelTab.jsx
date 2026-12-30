import React from "react";
import { Gauge, Loader2, ShieldAlert } from "lucide-react";

export default function KernelTab({
  kernelStatus,
  hostHealth,
  onUpdateKernelConfig,
  benchmarkResult,
  benchmarkRunning,
  onRunBenchmark,
  watchdogStatus,
  onSimulateTamper,
  canaryStatus,
}) {
  const rb = kernelStatus?.ring_buffer || {};
  const hooks = kernelStatus?.hooks || [];
  const pids = kernelStatus?.tracked_pids || [];
  const utilPct = Number(rb.utilization_pct ?? 0);
  const engine = String(kernelStatus?.engine || "mock").toLowerCase();
  const engineLabel = engine === "libbpf-core" ? "LIBBPF CO-RE" : engine === "bcc" ? "BCC" : "MOCK";
  const filteringEnabled = kernelStatus?.filtering_enabled !== false;
  const inKernelBlocking = Boolean(kernelStatus?.in_kernel_blocking);
  const inKernelKill = Boolean(kernelStatus?.in_kernel_kill);
  const lsmActive = Boolean(kernelStatus?.lsm_active);
  const eventsFiltered = kernelStatus?.events_filtered ?? rb.events_filtered ?? 0;
  const inKernelBlocks = kernelStatus?.in_kernel_blocks ?? rb.in_kernel_blocks ?? 0;
  const inKernelKills = kernelStatus?.in_kernel_kills ?? rb.in_kernel_kills ?? 0;

  return (
    <div data-tour="kernel-inspector" className="flex-1 min-h-0 overflow-y-auto p-6 flex flex-col gap-5">
      <div className="flex items-end justify-between gap-3 flex-wrap">
        <h2 className="display-font m-0 text-[19px] font-bold tracking-[-0.02em]" style={{ color: "var(--text-primary)" }}>
          eBPF Kernel Inspector
        </h2>
        <div className="flex items-center gap-2 flex-wrap">
          <span
            className="mono px-2.5 py-1 rounded-full text-[10px] font-bold tracking-[0.06em]"
            style={{
              background: engine === "libbpf-core" ? "var(--sem-emerald-soft)" : engine === "bcc" ? "var(--sem-amber-soft)" : "var(--accent-soft)",
              border: "1px solid var(--hairline-strong)",
              color: engine === "libbpf-core" ? "var(--emerald-text)" : engine === "bcc" ? "var(--warn-text)" : "var(--accent)",
            }}
          >
            ENGINE: {engineLabel}
          </span>
          <span
            className="mono px-2.5 py-1 rounded-full text-[10px] font-semibold"
            style={{
              background: lsmActive ? "var(--sem-emerald-soft)" : "var(--bg-panel)",
              border: "1px solid var(--hairline-strong)",
              color: lsmActive ? "var(--sem-emerald)" : "var(--text-muted)",
            }}
          >
            LSM BPF: {lsmActive ? "ACTIVE" : "OFF"}
          </span>
          {canaryStatus?.armed && (
            <span
              className="mono px-2.5 py-1 rounded-full text-[10px] font-bold"
              style={{
                background: "var(--sem-emerald-soft)",
                border: "1px solid rgba(16,185,129,0.45)",
                color: "var(--emerald-text)",
              }}
            >
              CANARIES: ARMED
            </span>
          )}
          <span
            className="mono inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[10.5px]"
            title={
              hostHealth?.mock && kernelStatus?.host_os
                ? `Simulated on ${kernelStatus.host_os}`
                : hostHealth?.label || kernelStatus?.host_os || ""
            }
            style={{ background: "var(--bg-panel)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
          >
            <span>
              {hostHealth ? `${hostHealth.distro} Linux ${hostHealth.kernel}` : kernelStatus?.host_os || "—"}
            </span>
            {hostHealth?.mock && (
              <span
                className="px-1 py-0 rounded text-[8.5px] font-bold"
                style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
              >
                MOCK
              </span>
            )}
          </span>
        </div>
      </div>

      {/* Live Kernel Control Bar */}
      <section className="surface-panel px-4 py-2.5 flex items-center justify-between gap-3 flex-wrap">
        <div className="text-[11.5px]" style={{ color: "var(--text-secondary)" }}>
          <strong style={{ color: "var(--text-primary)" }}>BPF map controls</strong> for{" "}
          <span className="mono">filter_config</span>
        </div>
        <div className="flex items-center gap-2.5 flex-wrap">
          <label
            htmlFor="aegis-kernel-noise-filter"
            className="inline-flex items-center gap-2 h-[30px] px-3 rounded cursor-pointer select-none whitespace-nowrap transition-[background-color,border-color,color] duration-150"
            style={{
              background: filteringEnabled ? "var(--sem-emerald-soft)" : "var(--bg-well)",
              border: filteringEnabled ? "1px solid rgba(16,185,129,0.45)" : "1px solid var(--hairline-strong)",
            }}
          >
            <input
              id="aegis-kernel-noise-filter"
              name="filtering_enabled"
              type="checkbox"
              checked={filteringEnabled}
              onChange={(e) => onUpdateKernelConfig?.({ filtering_enabled: e.target.checked })}
            />
            <span className="mono text-[10px] font-bold uppercase tracking-[0.06em]" style={{ color: filteringEnabled ? "var(--emerald-text)" : "var(--text-muted)" }}>
              In-Kernel Noise Filter
            </span>
          </label>
          <label
            htmlFor="aegis-kernel-blocking"
            className="inline-flex items-center gap-2 h-[30px] px-3 rounded cursor-pointer select-none whitespace-nowrap transition-[background-color,border-color,color] duration-150"
            style={{
              background: inKernelBlocking ? "var(--sem-amber-soft)" : "var(--bg-well)",
              border: inKernelBlocking ? "1px solid rgba(245,158,11,0.5)" : "1px solid var(--hairline-strong)",
            }}
          >
            <input
              id="aegis-kernel-blocking"
              name="in_kernel_blocking"
              type="checkbox"
              checked={inKernelBlocking}
              onChange={(e) => onUpdateKernelConfig?.({ in_kernel_blocking: e.target.checked })}
            />
            <span className="mono text-[10px] font-bold uppercase tracking-[0.06em]" style={{ color: inKernelBlocking ? "var(--warn-text)" : "var(--text-muted)" }}>
              In-Kernel Freeze (SIGSTOP/LSM)
            </span>
          </label>
          <label
            htmlFor="aegis-kernel-kill"
            className="inline-flex items-center gap-2 h-[30px] px-3 rounded cursor-pointer select-none whitespace-nowrap transition-[background-color,border-color,color] duration-150"
            style={{
              background: inKernelKill ? "var(--sem-crimson-soft)" : "var(--bg-well)",
              border: inKernelKill ? "1px solid rgba(239,68,68,0.58)" : "1px solid var(--hairline-strong)",
            }}
          >
            <input
              id="aegis-kernel-kill"
              name="in_kernel_kill"
              type="checkbox"
              checked={inKernelKill}
              onChange={(e) => onUpdateKernelConfig?.({ in_kernel_kill: e.target.checked })}
            />
            <span className="mono text-[10px] font-bold uppercase tracking-[0.06em]" style={{ color: inKernelKill ? "var(--crit-text)" : "var(--text-muted)" }}>
              In-Kernel Kill (SIGKILL)
            </span>
          </label>
        </div>
      </section>

      <section className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-3.5">
        <div className="surface-panel p-4 flex flex-col gap-1">
          <div className="display-font tabular-nums text-[24px] font-bold leading-tight" style={{ color: "var(--text-primary)" }}>
            {rb.events_processed ?? 0}
          </div>
          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Events processed</div>
        </div>

        <div className="surface-panel p-4 flex flex-col gap-1">
          <div className="display-font tabular-nums text-[24px] font-bold leading-tight" style={{ color: "var(--sky-text)" }}>
            {eventsFiltered}
          </div>
          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>In-kernel filtered</div>
        </div>

        <div className="surface-panel p-4 flex flex-col gap-1">
          <div className="display-font tabular-nums text-[24px] font-bold leading-tight" style={{ color: inKernelBlocks > 0 ? "var(--warn-text)" : "var(--text-primary)" }}>
            {inKernelBlocks}
          </div>
          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>In-kernel blocks</div>
        </div>

        <div className="surface-panel p-4 flex flex-col gap-1">
          <div className="display-font tabular-nums text-[24px] font-bold leading-tight" style={{ color: inKernelKills > 0 ? "var(--crit-text)" : "var(--text-primary)" }}>
            {inKernelKills}
          </div>
          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>In-kernel kills</div>
        </div>

        <div className="surface-panel p-4 flex flex-col gap-1">
          <div className="display-font tabular-nums text-[24px] font-bold leading-tight" style={{ color: "var(--text-primary)" }}>
            {utilPct.toFixed(1)}%
          </div>
          <div className="h-1 rounded-full overflow-hidden" style={{ background: "var(--bg-well)" }}>
            <div
              className="h-full w-full origin-left transition-transform duration-200"
              style={{
                transform: `scaleX(${Math.min(1, Math.max(0, utilPct / 100))})`,
                background: "var(--accent-grad)",
              }}
            />
          </div>
          <div className="mono tabular-nums text-[10.5px]" style={{ color: "var(--text-muted)" }}>
            {Number(rb.events_per_sec ?? 0).toFixed(2)} evt/s
          </div>
        </div>

        <div className="surface-panel p-4 flex flex-col gap-1">
          <div className="display-font tabular-nums text-[24px] font-bold leading-tight" style={{ color: "var(--emerald-text)" }}>
            {rb.dropped_events ?? 0}
          </div>
          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Dropped events</div>
        </div>

        <div className="surface-panel p-4 flex flex-col gap-1">
          <div className="display-font tabular-nums text-[24px] font-bold leading-tight" style={{ color: "var(--text-primary)" }}>
            {rb.tracked_count ?? 0}
          </div>
          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Tracked PIDs (max 4096)</div>
        </div>
      </section>

      {/* eBPF Overhead Benchmark */}
      <section className="surface-panel p-4 flex flex-col gap-3">
        <div className="flex items-center justify-between gap-3 flex-wrap">
          <div className="flex items-center gap-2.5 flex-wrap">
            <Gauge className="w-4 h-4 text-[var(--accent)]" />
            <h3 className="display-font m-0 text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
              eBPF Overhead Benchmark
            </h3>
            {benchmarkResult?.simulated && (
              <span
                className="mono px-2 py-0.5 rounded-full text-[9.5px] font-bold uppercase"
                style={{ background: "var(--sem-amber-soft)", border: "1px solid rgba(245,158,11,0.45)", color: "var(--warn-text)" }}
              >
                SIMULATED (MOCK)
              </span>
            )}
          </div>
          <button
            type="button"
            disabled={benchmarkRunning}
            onClick={() => onRunBenchmark?.(50000)}
            className="btn-amber inline-flex items-center gap-1.5 h-[30px] px-3 rounded text-[11.5px] cursor-pointer disabled:opacity-50"
          >
            {benchmarkRunning ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Gauge className="w-3.5 h-3.5" />}
            {benchmarkRunning ? "Running 50k ops…" : "Run Benchmark"}
          </button>
        </div>

        {!benchmarkResult ? (
          <div className="text-[11.5px]" style={{ color: "var(--text-muted)" }}>
            Compares 50,000 syscall iterations across baseline, userspace filtering, and in-kernel BPF map filtering.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5">
            {[
              {
                label: "Baseline (No Agent)",
                data: benchmarkResult.baseline,
                accent: "var(--text-primary)",
              },
              {
                label: "Userspace Filtering",
                data: benchmarkResult.userspace_filtering,
                accent: "var(--warn-text)",
              },
              {
                label: "In-Kernel eBPF Map",
                data: benchmarkResult.in_kernel_filtering,
                accent: "var(--emerald-text)",
              },
            ].map((tier) => (
              <div
                key={tier.label}
                className="p-3 rounded-md flex flex-col gap-1"
                style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
              >
                <span className="text-[11px] font-medium" style={{ color: "var(--text-muted)" }}>{tier.label}</span>
                <span className="mono tabular-nums text-[18px] font-bold leading-tight" style={{ color: tier.accent }}>
                  {Number(tier.data?.elapsed_ms ?? 0).toFixed(2)} ms
                </span>
                <span className="mono tabular-nums text-[10.5px]" style={{ color: "var(--text-secondary)" }}>
                  {Number(tier.data?.ops_per_sec ?? 0).toLocaleString()} ops/s
                  {tier.data?.overhead_pct != null ? ` (+${tier.data.overhead_pct}%)` : ""}
                </span>
              </div>
            ))}
            <div
              className="p-3 rounded-md flex flex-col justify-center gap-1"
              style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}
            >
              <span className="text-[11px] font-medium" style={{ color: "var(--text-muted)" }}>Kernel Speedup</span>
              <span className="mono tabular-nums text-[18px] font-bold leading-tight" style={{ color: "var(--accent)" }}>
                {benchmarkResult.summary?.speedup_vs_userspace_x ?? benchmarkResult.speedup_vs_userspace_x ?? 0}x faster
              </span>
              <span className="mono tabular-nums text-[10.5px]" style={{ color: "var(--text-secondary)" }}>
                {benchmarkResult.noise_suppressed_pct ?? 0}% noise dropped
              </span>
            </div>
          </div>
        )}
      </section>

      {/* Sensor Self-Protection (Anti-Tamper Watchdog) */}
      <section className="surface-panel p-4 flex items-center justify-between gap-3 flex-wrap">
        <div className="flex flex-col gap-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <ShieldAlert
              className="w-4 h-4 shrink-0"
              style={{ color: watchdogStatus?.tamper_detected ? "var(--sem-crimson)" : "var(--sem-emerald)" }}
            />
            <h3 className="display-font m-0 text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
              Anti-Tamper Watchdog
            </h3>
            <span
              className="mono px-2 py-0.5 rounded-full text-[9.5px] font-bold uppercase"
              style={{
                background: watchdogStatus?.tamper_detected ? "var(--sem-crimson-soft)" : "var(--sem-emerald-soft)",
                border: `1px solid ${watchdogStatus?.tamper_detected ? "rgba(239,68,68,0.55)" : "rgba(16,185,129,0.45)"}`,
                color: watchdogStatus?.tamper_detected ? "var(--crit-text)" : "var(--emerald-text)",
              }}
            >
              {watchdogStatus?.tamper_detected ? "TAMPER DETECTED" : "INTACT"}
            </span>
          </div>
          <div className="mono tabular-nums text-[10.5px] flex items-center gap-3 flex-wrap" style={{ color: "var(--text-secondary)" }}>
            <span>AEGIS PID: {watchdogStatus?.aegis_pid ?? "—"}</span>
            <span>rules.yaml SHA-256: {watchdogStatus?.rules_sha256 ? watchdogStatus.rules_sha256.slice(0, 16) : "—"}</span>
            <span>Tamper events: {watchdogStatus?.tamper_count ?? 0}</span>
          </div>
        </div>
        <button
          type="button"
          onClick={() => onSimulateTamper?.("rules_yaml")}
          className="h-[30px] px-3 rounded text-[11px] font-semibold cursor-pointer active:scale-[0.97] transition-transform duration-150"
          style={{
            background: "var(--sem-crimson-soft)",
            border: "1px solid rgba(239,68,68,0.45)",
            color: "var(--crit-text)",
          }}
        >
          Simulate Tamper
        </button>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
        <section className="surface-panel p-4 flex flex-col gap-3 h-[calc(100vh-300px)] min-h-[340px]">
          <h3 className="display-font m-0 text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
            Active Kernel Hooks
          </h3>
          <div className="flex-1 min-h-0 overflow-auto rounded-md" style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}>
            <table className="w-full border-collapse text-[11.5px]">
              <thead>
                <tr style={{ background: "var(--bg-header)", borderBottom: "1px solid var(--hairline-strong)" }}>
                  <th className="sticky top-0 text-left px-2.5 py-2 text-[9.5px] uppercase tracking-[0.08em]" style={{ background: "var(--bg-header)", color: "var(--text-dim)" }}>Kernel Hook</th>
                  <th className="sticky top-0 text-left px-2.5 py-2 text-[9.5px] uppercase tracking-[0.08em]" style={{ background: "var(--bg-header)", color: "var(--text-dim)" }}>Type</th>
                  <th className="sticky top-0 text-left px-2.5 py-2 text-[9.5px] uppercase tracking-[0.08em]" style={{ background: "var(--bg-header)", color: "var(--text-dim)" }}>Status</th>
                  <th className="sticky top-0 text-right px-2.5 py-2 text-[9.5px] uppercase tracking-[0.08em]" style={{ background: "var(--bg-header)", color: "var(--text-dim)" }}>Hits</th>
                </tr>
              </thead>
              <tbody>
                {hooks.map((h) => (
                  <tr key={h.key} style={{ borderBottom: "1px solid var(--hairline)" }}>
                    <td className="px-2.5 py-2">
                      <div className="mono" style={{ color: "var(--text-primary)" }}>{h.hook}</div>
                      <div className="text-[10.5px]" style={{ color: "var(--text-muted)" }}>{h.description}</div>
                    </td>
                    <td className="px-2.5 py-2">
                      <span className="mono px-1.5 py-0.5 rounded text-[9px] uppercase" style={{ background: "var(--bg-panel)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}>
                        {h.type}
                      </span>
                    </td>
                    <td className="px-2.5 py-2">
                      <span
                        className="mono px-1.5 py-0.5 rounded text-[9px] font-bold uppercase"
                        style={{
                          background: h.status === "ATTACHED" ? "var(--sem-emerald-soft)" : "var(--sem-sky-soft)",
                          color: h.status === "ATTACHED" ? "var(--sem-emerald)" : "var(--sem-sky)",
                        }}
                      >
                        {h.status}
                      </span>
                    </td>
                    <td className="mono px-2.5 py-2 text-right font-semibold" style={{ color: "var(--text-primary)" }}>
                      {h.hits}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="mono px-2.5 py-1.5 rounded text-[10.5px]" style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)", color: "var(--text-muted)" }}>
            Scratch Map: {rb.scratch_map || "BPF_PERCPU_ARRAY(event_scratch, struct event_t, 1)"} · Mode: {String(kernelStatus?.mode || "mock").toUpperCase()}
          </div>
        </section>

        <section className="surface-panel p-4 flex flex-col gap-3 h-[calc(100vh-300px)] min-h-[340px]">
          <div className="flex items-center justify-between gap-2">
            <h3 className="display-font m-0 text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
              Tracked PIDs Map Inspector
            </h3>
            <span className="mono px-2 py-0.5 rounded-full text-[10px]" style={{ background: "var(--bg-well)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}>
              {rb.type || "BPF_PERF_OUTPUT"}
            </span>
          </div>
          <div className="flex-1 min-h-0 overflow-auto rounded-md" style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}>
            <table className="w-full border-collapse text-[11.5px]">
              <thead>
                <tr style={{ background: "var(--bg-header)", borderBottom: "1px solid var(--hairline-strong)" }}>
                  <th className="sticky top-0 text-left px-2.5 py-2 text-[9.5px] uppercase tracking-[0.08em]" style={{ background: "var(--bg-header)", color: "var(--text-dim)" }}>PID</th>
                  <th className="sticky top-0 text-left px-2.5 py-2 text-[9.5px] uppercase tracking-[0.08em]" style={{ background: "var(--bg-header)", color: "var(--text-dim)" }}>PPID</th>
                  <th className="sticky top-0 text-left px-2.5 py-2 text-[9.5px] uppercase tracking-[0.08em]" style={{ background: "var(--bg-header)", color: "var(--text-dim)" }}>Comm</th>
                  <th className="sticky top-0 text-left px-2.5 py-2 text-[9.5px] uppercase tracking-[0.08em]" style={{ background: "var(--bg-header)", color: "var(--text-dim)" }}>State</th>
                  <th className="sticky top-0 text-right px-2.5 py-2 text-[9.5px] uppercase tracking-[0.08em]" style={{ background: "var(--bg-header)", color: "var(--text-dim)" }}>Events</th>
                  <th className="sticky top-0 text-left px-2.5 py-2 text-[9.5px] uppercase tracking-[0.08em]" style={{ background: "var(--bg-header)", color: "var(--text-dim)" }}>Peak</th>
                </tr>
              </thead>
              <tbody>
                {!pids.length ? (
                  <tr>
                    <td colSpan={6} className="text-center py-6 text-[12px]" style={{ color: "var(--text-muted)" }}>
                      No PIDs registered yet.
                    </td>
                  </tr>
                ) : (
                  pids.map((p) => {
                    const st = String(p.state || "running").toUpperCase();
                    const stBg = st === "KILLED" ? "var(--sem-crimson-soft)" : st === "PAUSED" ? "var(--sem-amber-soft)" : "var(--sem-emerald-soft)";
                    const stFg = st === "KILLED" ? "var(--crit-text)" : st === "PAUSED" ? "var(--sem-amber)" : "var(--sem-emerald)";
                    const pkBg = p.max_severity === "CRITICAL" ? "var(--sem-crimson-soft)" : p.max_severity === "WARNING" ? "var(--sem-amber-soft)" : "var(--sem-emerald-soft)";
                    const pkFg = p.max_severity === "CRITICAL" ? "var(--crit-text)" : p.max_severity === "WARNING" ? "var(--sem-amber)" : "var(--sem-emerald)";
                    return (
                      <tr key={p.pid} style={{ borderBottom: "1px solid var(--hairline)" }}>
                        <td className="mono px-2.5 py-2">{p.pid}</td>
                        <td className="mono px-2.5 py-2" style={{ color: "var(--text-muted)" }}>{p.ppid}</td>
                        <td className="mono px-2.5 py-2">{p.comm}</td>
                        <td className="px-2.5 py-2">
                          <span className="mono px-1.5 py-0.5 rounded text-[9px] font-bold" style={{ background: stBg, color: stFg }}>
                            {st}
                          </span>
                        </td>
                        <td className="mono px-2.5 py-2 text-right">{p.event_count}</td>
                        <td className="px-2.5 py-2">
                          <span className="mono px-1.5 py-0.5 rounded text-[9px] font-bold" style={{ background: pkBg, color: pkFg }}>
                            {p.max_severity}
                          </span>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}

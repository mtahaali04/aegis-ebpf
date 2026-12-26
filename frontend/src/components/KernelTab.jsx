import React from "react";

export default function KernelTab({ kernelStatus, onUpdateKernelConfig }) {
  const rb = kernelStatus?.ring_buffer || {};
  const hooks = kernelStatus?.hooks || [];
  const pids = kernelStatus?.tracked_pids || [];
  const utilPct = Number(rb.utilization_pct ?? 0);
  const engine = String(kernelStatus?.engine || "mock").toLowerCase();
  const engineLabel = engine === "libbpf-core" ? "LIBBPF CO-RE" : engine === "bcc" ? "BCC" : "MOCK";
  const filteringEnabled = kernelStatus?.filtering_enabled !== false;
  const inKernelBlocking = Boolean(kernelStatus?.in_kernel_blocking);
  const lsmActive = Boolean(kernelStatus?.lsm_active);
  const eventsFiltered = kernelStatus?.events_filtered ?? rb.events_filtered ?? 0;
  const inKernelBlocks = kernelStatus?.in_kernel_blocks ?? rb.in_kernel_blocks ?? 0;

  return (
    <div className="flex-1 min-h-0 overflow-y-auto p-5 flex flex-col gap-4">
      <div className="flex items-end justify-between gap-3 flex-wrap">
        <div>
          <div className="text-[10px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
            Kernel Observability · CO-RE Ring Buffer
          </div>
          <h2 className="display-font m-0 mt-0.5 text-[19px] font-bold tracking-[-0.02em]" style={{ color: "var(--text-primary)" }}>
            eBPF Kernel Inspector
          </h2>
        </div>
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
          <span
            className="mono px-2.5 py-1 rounded-full text-[10.5px]"
            style={{ background: "var(--bg-panel)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
          >
            {kernelStatus?.host_os || "—"}
          </span>
        </div>
      </div>

      {/* Live Kernel Control Bar */}
      <section className="surface-panel px-4 py-2.5 flex items-center justify-between gap-3 flex-wrap">
        <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
          <strong style={{ color: "var(--text-primary)" }}>Live BPF Map Controls</strong> — updates{" "}
          <span className="mono">filter_config</span> without restarting the agent.
        </div>
        <div className="flex items-center gap-3 flex-wrap">
          <label
            htmlFor="aegis-kernel-noise-filter"
            className="inline-flex items-center gap-2 h-[30px] px-3 rounded cursor-pointer select-none whitespace-nowrap transition-all"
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
            className="inline-flex items-center gap-2 h-[30px] px-3 rounded cursor-pointer select-none whitespace-nowrap transition-all"
            style={{
              background: inKernelBlocking ? "var(--sem-crimson-soft)" : "var(--bg-well)",
              border: inKernelBlocking ? "1px solid rgba(239,68,68,0.5)" : "1px solid var(--hairline-strong)",
            }}
          >
            <input
              id="aegis-kernel-blocking"
              name="in_kernel_blocking"
              type="checkbox"
              checked={inKernelBlocking}
              onChange={(e) => onUpdateKernelConfig?.({ in_kernel_blocking: e.target.checked })}
            />
            <span className="mono text-[10px] font-bold uppercase tracking-[0.06em]" style={{ color: inKernelBlocking ? "var(--crit-text)" : "var(--text-muted)" }}>
              In-Kernel Blocking (SIGSTOP/LSM)
            </span>
          </label>
        </div>
      </section>

      <section className="grid grid-cols-2 lg:grid-cols-6 gap-3">
        <div className="surface-panel p-3.5 flex flex-col gap-1">
          <div className="text-[9.5px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>Throughput</div>
          <div className="display-font tabular-nums text-[24px] font-bold leading-tight" style={{ color: "var(--text-primary)" }}>
            {rb.events_processed ?? 0}
          </div>
          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Events Processed</div>
        </div>

        <div className="surface-panel p-3.5 flex flex-col gap-1">
          <div className="text-[9.5px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>Filter Map</div>
          <div className="display-font tabular-nums text-[24px] font-bold leading-tight" style={{ color: "var(--sky-text)" }}>
            {eventsFiltered}
          </div>
          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>In-Kernel Filtered</div>
        </div>

        <div className="surface-panel p-3.5 flex flex-col gap-1">
          <div className="text-[9.5px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>Containment</div>
          <div className="display-font tabular-nums text-[24px] font-bold leading-tight" style={{ color: inKernelBlocks > 0 ? "var(--crit-text)" : "var(--text-primary)" }}>
            {inKernelBlocks}
          </div>
          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>In-Kernel Blocks</div>
        </div>

        <div className="surface-panel p-3.5 flex flex-col gap-1">
          <div className="text-[9.5px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>Ring Buffer</div>
          <div className="display-font tabular-nums text-[24px] font-bold leading-tight" style={{ color: "var(--text-primary)" }}>
            {utilPct.toFixed(1)}%
          </div>
          <div className="h-1 rounded-full overflow-hidden" style={{ background: "var(--bg-well)" }}>
            <div className="h-full transition-all duration-300" style={{ width: `${Math.min(100, utilPct)}%`, background: "var(--accent-grad)" }} />
          </div>
          <div className="mono text-[10.5px]" style={{ color: "var(--text-muted)" }}>
            {Number(rb.events_per_sec ?? 0).toFixed(2)} evt/sec
          </div>
        </div>

        <div className="surface-panel p-3.5 flex flex-col gap-1">
          <div className="text-[9.5px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>Reliability</div>
          <div className="display-font tabular-nums text-[24px] font-bold leading-tight" style={{ color: "var(--emerald-text)" }}>
            {rb.dropped_events ?? 0}
          </div>
          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Dropped Events</div>
        </div>

        <div className="surface-panel p-3.5 flex flex-col gap-1">
          <div className="text-[9.5px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>BPF Hash Map</div>
          <div className="display-font tabular-nums text-[24px] font-bold leading-tight" style={{ color: "var(--text-primary)" }}>
            {rb.tracked_count ?? 0}
          </div>
          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>Tracked PIDs (max 4096)</div>
        </div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
        <section className="surface-panel p-4 flex flex-col gap-3 h-[calc(100vh-300px)] min-h-[340px]">
          <div>
            <div className="text-[10px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
              Tracepoints &amp; Kprobes
            </div>
            <h3 className="display-font m-0 mt-0.5 text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
              Active Kernel Hooks
            </h3>
          </div>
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
          <div className="flex items-start justify-between gap-2">
            <div>
              <div className="text-[10px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
                BPF_HASH(tracked_pids, u32, u8)
              </div>
              <h3 className="display-font m-0 mt-0.5 text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
                Tracked PIDs Map Inspector
              </h3>
            </div>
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

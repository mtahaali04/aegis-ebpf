import React from "react";
import { ArrowRight, Play } from "lucide-react";

export default function TopHeader({
  mode,
  connected,
  riskLevel,
  targetMode,
  setTargetMode,
  targetInput,
  setTargetInput,
  profile,
  setProfile,
  scenario,
  setScenario,
  sessionsList,
  activeSessionId,
  onLoadSession,
  onLaunchTarget,
  onRunScenario,
  autoFreeze,
  onToggleAutoFreeze,
}) {
  const orbClass = !connected
    ? "orb-offline"
    : riskLevel === "MALICIOUS"
      ? "orb-malicious"
      : riskLevel === "SUSPICIOUS"
        ? "orb-suspicious"
        : "orb-safe";

  const modeLabel = !connected ? "OFFLINE" : mode === "ebpf" ? "LIVE EBPF" : "MOCK MODE";

  return (
    <header
      className="flex-none h-[52px] min-h-[52px] px-4 flex items-center gap-3 overflow-x-auto border-b z-15"
      style={{
        background: "var(--bg-header)",
        borderColor: "var(--hairline-strong)",
        boxShadow: "var(--specular)",
        scrollbarWidth: "none",
      }}
    >
      {/* Brand + Living Status Orb */}
      <div className="flex items-center gap-2 shrink-0">
        <h1
          className="display-font m-0 text-[15px] font-bold tracking-[0.12em] leading-none"
          title="Autonomous eBPF Guard & Inspection System"
          style={{ color: "var(--text-primary)" }}
        >
          AEGIS
        </h1>
        <span
          className="mono text-[9.5px] font-semibold uppercase tracking-[0.08em] px-1.5 py-0.5 rounded"
          style={{
            background: "var(--sem-amber-soft)",
            color: "var(--accent)",
            border: "1px solid rgba(245,158,11,0.28)",
          }}
        >
          eBPF
        </span>
        <span
          className="mono inline-flex items-center gap-1.5 h-[22px] px-2 rounded-full text-[9.5px] font-semibold tracking-[0.07em] whitespace-nowrap"
          style={{
            background: "var(--bg-panel)",
            border: "1px solid var(--hairline-strong)",
            color: "var(--text-secondary)",
          }}
          title={`Mode: ${modeLabel} · Risk: ${riskLevel}`}
        >
          <span className={`status-orb ${orbClass}`} aria-hidden="true">
            <span className="status-orb-ring" />
            <span className="status-orb-core" />
          </span>
          <span>{modeLabel}</span>
        </span>
      </div>

      <div className="w-px h-6 shrink-0" style={{ background: "var(--hairline-strong)" }} aria-hidden="true" />

      {/* Expanded CMD / PID Input Bar */}
      <div className="flex items-center gap-1.5 flex-1 min-w-[260px] max-w-[480px]">
        <div
          className="inline-flex items-center p-0.5 rounded h-[29px] shrink-0"
          style={{ background: "var(--bg-input)", border: "1px solid var(--hairline-strong)" }}
          role="group"
          aria-label="Target mode"
        >
          {["cmd", "pid"].map((m) => {
            const active = targetMode === m;
            return (
              <button
                key={m}
                type="button"
                onClick={() => setTargetMode(m)}
                className="mono h-[23px] px-2 rounded text-[10px] font-semibold uppercase cursor-pointer transition-colors"
                style={{
                  background: active ? "var(--bg-row-hover)" : "transparent",
                  color: active ? "var(--accent)" : "var(--text-muted)",
                  boxShadow: active ? "inset 0 0 0 1px rgba(245,158,11,0.35)" : "none",
                }}
              >
                {m}
              </button>
            );
          })}
        </div>
        <input
          type="text"
          value={targetInput}
          onChange={(e) => setTargetInput(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && onLaunchTarget()}
          placeholder={targetMode === "pid" ? "e.g. 41020" : "python3 demo/fake_calculator.py"}
          aria-label="Target command or PID"
          className="cmd-input mono flex-1 min-w-[140px]"
        />
        <button
          type="button"
          onClick={onLaunchTarget}
          className="inline-flex items-center gap-1 h-[29px] px-2.5 rounded text-[11.5px] font-semibold cursor-pointer whitespace-nowrap transition-colors"
          style={{
            background: "var(--bg-control)",
            border: "1px solid var(--hairline-strong)",
            color: "var(--text-secondary)",
          }}
        >
          <ArrowRight className="w-3 h-3" />
          Trace
        </button>
      </div>

      {/* Right Controls */}
      <div className="flex items-center gap-2.5 ml-auto shrink-0">
        <div
          className="inline-flex items-center gap-1.5 h-[29px] pl-2.5 pr-1 rounded shrink-0"
          style={{ background: "var(--bg-input)", border: "1px solid var(--hairline-strong)" }}
        >
          <span className="text-[9.5px] font-semibold uppercase tracking-[0.07em]" style={{ color: "var(--text-muted)" }}>
            Policy
          </span>
          <select
            value={profile}
            onChange={(e) => setProfile(e.target.value)}
            aria-label="Policy profile"
            className="cmd-select h-[25px] px-1.5 text-[11.5px] font-medium bg-transparent border-0 outline-none cursor-pointer"
            style={{ color: "var(--text-primary)" }}
          >
            <option value="strict">Strict</option>
            <option value="dev">Dev</option>
            <option value="ransomware_watch">Ransomware</option>
          </select>
        </div>

        <div
          className="inline-flex items-center gap-1.5 h-[29px] pl-2.5 pr-1 rounded shrink-0"
          style={{ background: "var(--bg-input)", border: "1px solid var(--hairline-strong)" }}
        >
          <span className="text-[9.5px] font-semibold uppercase tracking-[0.07em]" style={{ color: "var(--text-muted)" }}>
            Session
          </span>
          <select
            value={activeSessionId || ""}
            onChange={(e) => e.target.value && onLoadSession(e.target.value)}
            aria-label="Session replay"
            className="cmd-select mono h-[25px] px-1.5 min-w-[116px] max-w-[175px] text-[11px] bg-transparent border-0 outline-none cursor-pointer"
            style={{ color: "var(--text-primary)" }}
          >
            <option value="">{sessionsList.length ? "Select session…" : "None"}</option>
            {sessionsList.map((s) => (
              <option key={s.id} value={s.id}>
                {s.id} · {s.command.slice(0, 22)} ({s.event_count})
              </option>
            ))}
          </select>
        </div>

        <div className="w-px h-6 shrink-0" style={{ background: "var(--hairline-strong)" }} aria-hidden="true" />

        <div className="flex items-center gap-1.5 shrink-0">
          <select
            value={scenario}
            onChange={(e) => {
              const val = e.target.value;
              setScenario(val);
              setProfile(val === "ransomware_burst" ? "ransomware_watch" : "strict");
            }}
            aria-label="Select attack simulation scenario"
            className="cmd-select h-[29px] px-2 rounded text-[11.5px] min-w-[164px] outline-none cursor-pointer"
            style={{
              background: "var(--bg-input)",
              border: "1px solid var(--hairline-strong)",
              color: "var(--text-primary)",
            }}
          >
            <option value="credential_stealer">A · Credential Stealer</option>
            <option value="ransomware_burst">B · Ransomware Burst</option>
            <option value="reverse_shell">C · Reverse Shell</option>
            <option value="fileless_malware">D · Fileless Malware</option>
            <option value="iouring_stealth">E · io_uring Stealth</option>
            <option value="clean_calculator">0 · Clean Baseline</option>
          </select>
          <button
            type="button"
            onClick={() => onRunScenario(scenario)}
            className="btn-amber inline-flex items-center gap-1.5 h-[29px] px-3 rounded text-[11.5px] cursor-pointer whitespace-nowrap"
          >
            <Play className="w-3 h-3 fill-current" />
            Run
          </button>
        </div>

        <div className="w-px h-6 shrink-0" style={{ background: "var(--hairline-strong)" }} aria-hidden="true" />

        <label
          className="inline-flex items-center gap-2 h-[29px] px-2.5 rounded cursor-pointer select-none whitespace-nowrap transition-all"
          style={{
            background: autoFreeze ? "rgba(245,158,11,0.12)" : "var(--bg-input)",
            border: autoFreeze ? "1px solid rgba(245,158,11,0.58)" : "1px solid var(--hairline-strong)",
            boxShadow: autoFreeze ? "0 0 12px rgba(245,158,11,0.18)" : "none",
          }}
          title="Auto-Freeze Defense: immediately SIGSTOP offending PIDs on CRITICAL alerts"
        >
          <input
            type="checkbox"
            checked={autoFreeze}
            onChange={(e) => onToggleAutoFreeze(e.target.checked)}
            className="sr-only"
          />
          <span
            className="relative w-7 h-[15px] rounded-full transition-colors"
            style={{ background: autoFreeze ? "var(--accent)" : "var(--hairline-strong)" }}
          >
            <span
              className="absolute top-[2px] left-[2px] w-[11px] h-[11px] rounded-full transition-transform"
              style={{
                transform: autoFreeze ? "translateX(13px)" : "translateX(0px)",
                background: autoFreeze ? "#09090B" : "var(--text-muted)",
              }}
            />
          </span>
          <span
            className="mono text-[9.5px] font-bold tracking-[0.08em]"
            style={{ color: autoFreeze ? "var(--accent)" : "var(--text-muted)" }}
          >
            AUTO-FREEZE
          </span>
        </label>
      </div>
    </header>
  );
}

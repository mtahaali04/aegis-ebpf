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
  canaryArmed,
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
      className="flex-none h-[54px] min-h-[54px] px-3.5 flex items-center gap-2.5 overflow-x-auto border-b z-15 backdrop-blur-md"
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
            background: "var(--accent-soft)",
            color: "var(--accent)",
            border: "1px solid var(--accent-border)",
          }}
        >
          eBPF
        </span>
        <span
          className="mono inline-flex items-center gap-1.5 h-[22px] px-2 rounded-full text-[9.5px] font-semibold tracking-[0.07em] whitespace-nowrap"
          style={{
            background: "var(--bg-control)",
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
        {canaryArmed && (
          <span
            className="mono inline-flex items-center h-[22px] px-2 rounded-full text-[9.5px] font-bold tracking-[0.06em] whitespace-nowrap"
            style={{
              background: "var(--sem-emerald-soft)",
              border: "1px solid rgba(16,185,129,0.45)",
              color: "var(--emerald-text)",
            }}
            title="Canary tripwire decoy files are armed"
          >
            CANARIES
          </span>
        )}
      </div>

      <div className="w-px h-6 shrink-0" style={{ background: "var(--hairline-strong)" }} aria-hidden="true" />

      {/* Balanced CMD / PID Input Bar */}
      <div className="flex items-center gap-1.5 flex-1 min-w-[270px] max-w-[440px]">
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
                className="mono h-[23px] px-1.5 rounded text-[10px] font-semibold uppercase cursor-pointer transition-colors"
                style={{
                  background: active ? "var(--accent-soft)" : "transparent",
                  color: active ? "var(--accent)" : "var(--text-muted)",
                  boxShadow: active ? "inset 0 0 0 1px var(--accent-border)" : "none",
                }}
              >
                {m}
              </button>
            );
          })}
        </div>
        <label htmlFor="aegis-target-input" className="sr-only">
          Target command or PID
        </label>
        <input
          id="aegis-target-input"
          name="target"
          type="text"
          value={targetInput}
          onChange={(e) => setTargetInput(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && onLaunchTarget()}
          placeholder={targetMode === "pid" ? "e.g. 41020" : "python3 demo/fake_calculator.py"}
          className="cmd-input mono flex-1 min-w-[160px]"
        />
        <button
          type="button"
          onClick={onLaunchTarget}
          className="inline-flex items-center gap-1 h-[29px] px-2.5 rounded text-[11px] font-semibold cursor-pointer whitespace-nowrap transition-colors"
          style={{
            background: "var(--bg-control)",
            border: "1px solid var(--hairline-strong)",
            color: "var(--text-primary)",
          }}
        >
          <ArrowRight className="w-3 h-3" />
          Trace
        </button>
      </div>

      {/* Right Controls */}
      <div className="flex items-center gap-2 ml-auto shrink-0">
        <div
          className="inline-flex items-center gap-1 h-[29px] pl-2 pr-1 rounded shrink-0"
          style={{ background: "var(--bg-input)", border: "1px solid var(--hairline-strong)" }}
        >
          <label
            htmlFor="aegis-policy-select"
            className="text-[9.5px] font-semibold uppercase tracking-[0.07em] cursor-pointer"
            style={{ color: "var(--text-muted)" }}
          >
            Policy
          </label>
          <select
            id="aegis-policy-select"
            name="policy"
            value={profile}
            onChange={(e) => setProfile(e.target.value)}
            className="cmd-select h-[25px] px-1 text-[11px] font-medium bg-transparent border-0 outline-none cursor-pointer"
            style={{ color: "var(--text-primary)" }}
          >
            <option value="strict">Strict</option>
            <option value="dev">Dev</option>
            <option value="ransomware_watch">Ransomware</option>
          </select>
        </div>

        <div
          className="inline-flex items-center gap-1 h-[29px] pl-2 pr-1 rounded shrink-0"
          style={{ background: "var(--bg-input)", border: "1px solid var(--hairline-strong)" }}
        >
          <label
            htmlFor="aegis-session-select"
            className="text-[9.5px] font-semibold uppercase tracking-[0.07em] cursor-pointer"
            style={{ color: "var(--text-muted)" }}
          >
            Session
          </label>
          <select
            id="aegis-session-select"
            name="session"
            value={activeSessionId || ""}
            onChange={(e) => e.target.value && onLoadSession(e.target.value)}
            className="cmd-select mono h-[25px] px-1 w-[132px] text-[10.5px] bg-transparent border-0 outline-none cursor-pointer"
            style={{ color: "var(--text-primary)" }}
          >
            <option value="">{sessionsList.length ? "Select session…" : "None"}</option>
            {sessionsList.map((s) => (
              <option key={s.id} value={s.id}>
                {s.id} · {s.event_count} evts ({s.risk_level})
              </option>
            ))}
          </select>
        </div>

        <div className="w-px h-6 shrink-0" style={{ background: "var(--hairline-strong)" }} aria-hidden="true" />

        <div className="flex items-center gap-1.5 shrink-0">
          <label htmlFor="aegis-scenario-select" className="sr-only">
            Attack simulation scenario
          </label>
          <select
            id="aegis-scenario-select"
            name="scenario"
            value={scenario}
            onChange={(e) => {
              const val = e.target.value;
              setScenario(val);
              setProfile(val === "ransomware_burst" ? "ransomware_watch" : "strict");
            }}
            className="cmd-select h-[29px] px-2 rounded text-[11px] w-[156px] outline-none cursor-pointer"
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
            className="btn-amber inline-flex items-center gap-1.5 h-[29px] px-3 rounded text-[11px] cursor-pointer whitespace-nowrap"
          >
            <Play className="w-3 h-3 fill-current" />
            Run
          </button>
        </div>

        <div className="w-px h-6 shrink-0" style={{ background: "var(--hairline-strong)" }} aria-hidden="true" />

        <label
          htmlFor="aegis-autofreeze-toggle"
          className="inline-flex items-center gap-1.5 h-[29px] px-2.5 rounded cursor-pointer select-none whitespace-nowrap transition-[background-color,border-color,color] duration-150 active:scale-[0.97]"
          style={{
            background: autoFreeze ? "var(--accent-soft)" : "var(--bg-input)",
            border: autoFreeze ? "1px solid var(--accent-border)" : "1px solid var(--hairline-strong)",
            boxShadow: autoFreeze ? "0 0 12px var(--accent-ring)" : "none",
          }}
          title="Auto-Freeze Defense: immediately SIGSTOP offending PIDs on CRITICAL alerts"
        >
          <input
            id="aegis-autofreeze-toggle"
            name="auto_freeze"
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
                background: autoFreeze ? "var(--accent-ink)" : "var(--text-muted)",
              }}
            />
          </span>
          <span
            className="mono text-[9.5px] font-bold tracking-[0.07em]"
            style={{ color: autoFreeze ? "var(--accent)" : "var(--text-muted)" }}
          >
            AUTO-FREEZE
          </span>
        </label>
      </div>
    </header>
  );
}

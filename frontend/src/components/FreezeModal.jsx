import React, { useEffect, useRef } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Sparkles } from "lucide-react";

export default function FreezeModal({ activeFreeze, onDecision, onAnalyzeThreat }) {
  const killBtnRef = useRef(null);
  const resumeBtnRef = useRef(null);
  const prevFocusRef = useRef(null);

  useEffect(() => {
    if (activeFreeze) {
      prevFocusRef.current = document.activeElement;
      requestAnimationFrame(() => killBtnRef.current?.focus());
    } else if (prevFocusRef.current && typeof prevFocusRef.current.focus === "function") {
      try {
        prevFocusRef.current.focus();
      } catch {
        // ignore
      }
      prevFocusRef.current = null;
    }
  }, [activeFreeze]);

  const handleKeyDown = (e) => {
    if (e.key !== "Tab") return;
    const focusables = [killBtnRef.current, resumeBtnRef.current].filter(Boolean);
    if (!focusables.length) return;
    const idx = focusables.indexOf(document.activeElement);
    if (e.shiftKey) {
      if (idx <= 0) {
        e.preventDefault();
        focusables[focusables.length - 1].focus();
      }
    } else if (idx === focusables.length - 1 || idx === -1) {
      e.preventDefault();
      focusables[0].focus();
    }
  };

  return (
    <AnimatePresence>
      {activeFreeze && (
        <motion.div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="freezeModalTitle"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.16 }}
          onKeyDown={handleKeyDown}
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.94, y: 12 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.95, y: 8 }}
            transition={{ type: "spring", stiffness: 420, damping: 32 }}
            className="border-beam w-full max-w-[580px] p-6"
            style={{
              background: "var(--modal-bg)",
              border: "1px solid rgba(239,68,68,0.45)",
              boxShadow:
                "inset 0 1px 0 rgba(255,255,255,0.08), 0 0 64px rgba(239,68,68,0.22), 0 24px 64px rgba(0,0,0,0.68)",
            }}
          >
            <div className="mono flex items-center gap-2.5 text-[11px] font-bold tracking-[0.12em] text-[#EF4444]">
              <span className="status-orb orb-malicious" aria-hidden="true">
                <span className="status-orb-ring" />
                <span className="status-orb-core" />
              </span>
              CONTAINMENT ACTIVE — SIGSTOP
            </div>

            <h2
              id="freezeModalTitle"
              className="display-font m-0 mt-2.5 mb-1.5 text-[20px] font-bold tracking-[-0.02em]"
              style={{ color: "var(--text-primary)" }}
            >
              Critical Activity Intercepted
            </h2>
            <p className="m-0 mb-4 text-[12.5px]" style={{ color: "var(--text-secondary)" }}>
              AEGIS immediately paused the offending process to prevent further execution. Review the forensic telemetry below before issuing a containment decision.
            </p>

            <dl
              className="m-0 mb-5 p-4 rounded-lg grid grid-cols-2 gap-x-4 gap-y-3"
              style={{ background: "var(--bg-well)", border: "1px solid var(--hairline-strong)" }}
            >
              <div>
                <dt className="text-[9px] font-bold uppercase tracking-[0.08em] mb-0.5" style={{ color: "var(--text-dim)" }}>
                  Process
                </dt>
                <dd className="mono m-0 text-[12px]" style={{ color: "var(--text-primary)" }}>
                  PID {activeFreeze.pid} ({activeFreeze.comm || "unknown"})
                </dd>
              </div>
              <div>
                <dt className="text-[9px] font-bold uppercase tracking-[0.08em] mb-0.5" style={{ color: "var(--text-dim)" }}>
                  Syscall
                </dt>
                <dd className="mono m-0 text-[12px]" style={{ color: "var(--text-primary)" }}>
                  {activeFreeze.syscall || "—"}
                </dd>
              </div>
              <div>
                <dt className="text-[9px] font-bold uppercase tracking-[0.08em] mb-0.5" style={{ color: "var(--text-dim)" }}>
                  Rule Matched
                </dt>
                <dd className="mono m-0 text-[12px]" style={{ color: "var(--text-primary)" }}>
                  {activeFreeze.rule_matched || "—"}
                </dd>
              </div>
              <div>
                <dt className="text-[9px] font-bold uppercase tracking-[0.08em] mb-0.5" style={{ color: "var(--text-dim)" }}>
                  MITRE ATT&amp;CK
                </dt>
                <dd className="m-0">
                  <span
                    className="mono inline-flex px-1.5 py-0.5 rounded text-[10px] font-semibold"
                    style={{
                      background: "var(--accent-soft)",
                      border: "1px solid var(--accent-border)",
                      color: "var(--accent)",
                    }}
                  >
                    {activeFreeze.mitre_tag || "T1059 Execution"}
                  </span>
                </dd>
              </div>
              <div className="col-span-2">
                <dt className="text-[9px] font-bold uppercase tracking-[0.08em] mb-0.5" style={{ color: "var(--text-dim)" }}>
                  Target / Raw Call
                </dt>
                <dd className="mono m-0 text-[12px] break-words overflow-x-auto" style={{ color: "var(--text-primary)" }}>
                  {activeFreeze.raw_call || activeFreeze.target || "—"}
                </dd>
              </div>
              <div className="col-span-2">
                <dt className="text-[9px] font-bold uppercase tracking-[0.08em] mb-0.5" style={{ color: "var(--text-dim)" }}>
                  Assessment
                </dt>
                <dd className="m-0 text-[12px]" style={{ color: "var(--text-primary)" }}>
                  {activeFreeze.reason || "Critical rule violation detected."}
                </dd>
              </div>
            </dl>

            <div className="flex items-center justify-between gap-2.5 flex-wrap pt-1 border-t" style={{ borderColor: "var(--hairline)" }}>
              <button
                type="button"
                onClick={() => onAnalyzeThreat?.({ pid: activeFreeze.pid, event: activeFreeze })}
                className="inline-flex items-center gap-1.5 h-[38px] px-3.5 rounded text-[12px] font-semibold cursor-pointer transition-colors"
                style={{
                  background: "var(--bg-control)",
                  border: "1px solid var(--hairline-strong)",
                  color: "var(--accent)",
                }}
              >
                <Sparkles className="w-3.5 h-3.5" />
                Analyze Threat
              </button>
              <div className="flex items-center gap-2.5 flex-wrap">
                <button
                  ref={killBtnRef}
                  type="button"
                  onClick={() => onDecision("kill")}
                  className="h-[38px] px-4 rounded text-[12px] font-bold text-white cursor-pointer transition-all hover:brightness-110"
                  style={{
                    background: "#EF4444",
                    boxShadow: "inset 0 1px 0 rgba(255,255,255,0.22), 0 0 16px rgba(239,68,68,0.35)",
                  }}
                >
                  Kill Process (SIGKILL)
                </button>
                <button
                  ref={resumeBtnRef}
                  type="button"
                  onClick={() => onDecision("resume")}
                  className="btn-amber h-[38px] px-4 rounded text-[12px] cursor-pointer"
                >
                  Resume &amp; Allow (SIGCONT)
                </button>
              </div>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

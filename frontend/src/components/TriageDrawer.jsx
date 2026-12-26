import React, { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Check, Loader2, ShieldAlert, Sparkles, X } from "lucide-react";

export default function TriageDrawer({ triageState, onClose, onApplyRuleYaml }) {
  const { open, loading, data, error } = triageState || {};
  const [applying, setApplying] = useState(false);
  const [appliedMsg, setAppliedMsg] = useState("");

  useEffect(() => {
    setAppliedMsg("");
    setApplying(false);
  }, [data, open]);

  const handleApply = async () => {
    if (!data?.recommended_rule_yaml || applying) return;
    setApplying(true);
    try {
      const res = await onApplyRuleYaml(data.recommended_rule_yaml);
      setAppliedMsg(`Applied ${res.applied_count || 1} rule(s) live!`);
    } catch (err) {
      setAppliedMsg(`Error: ${err.message}`);
    } finally {
      setApplying(false);
    }
  };

  const score = Number(data?.risk_score ?? 0);
  const scoreColor = score >= 80 ? "#EF4444" : score >= 45 ? "#F59E0B" : "#10B981";

  return (
    <AnimatePresence>
      {open && (
        <>
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.16 }}
            onClick={onClose}
            className="fixed inset-0 z-[1090]"
            style={{ background: "rgba(0,0,0,0.45)", backdropFilter: "blur(4px)" }}
          />
          <motion.aside
            role="dialog"
            aria-modal="true"
            aria-label="AEGIS Threat Triage Drawer"
            initial={{ x: "100%" }}
            animate={{ x: 0 }}
            exit={{ x: "100%" }}
            transition={{ type: "spring", stiffness: 420, damping: 36 }}
            className="fixed top-0 right-0 bottom-0 w-full max-w-[490px] z-[1100] flex flex-col border-l"
            style={{
              background: "var(--modal-bg)",
              borderColor: "var(--hairline-strong)",
              boxShadow: "-24px 0 64px rgba(0,0,0,0.55)",
            }}
          >
            {/* Header */}
            <div
              className="flex items-center justify-between gap-3 px-5 py-4 border-b"
              style={{ background: "var(--bg-header)", borderColor: "var(--hairline-strong)" }}
            >
              <div className="flex items-center gap-2.5">
                <span
                  className="w-8 h-8 rounded-md grid place-items-center"
                  style={{ background: "var(--sem-amber-soft)", border: "1px solid rgba(245,158,11,0.35)", color: "var(--accent)" }}
                >
                  <Sparkles className="w-4 h-4" />
                </span>
                <div>
                  <div className="text-[10px] font-bold uppercase tracking-[0.12em]" style={{ color: "var(--accent)" }}>
                    Forensic Triage
                  </div>
                  <h2 className="display-font m-0 text-[15px] font-bold" style={{ color: "var(--text-primary)" }}>
                    Threat Analysis &amp; Rule Authoring
                  </h2>
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close triage drawer"
                className="w-8 h-8 rounded-md grid place-items-center cursor-pointer"
                style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Body */}
            <div className="flex-1 min-h-0 overflow-y-auto p-5 flex flex-col gap-4">
              {loading && (
                <div className="h-[260px] flex flex-col items-center justify-center gap-2.5" style={{ color: "var(--text-muted)" }}>
                  <Loader2 className="w-6 h-6 animate-spin text-[var(--accent)]" />
                  <span className="mono text-[11.5px]">Correlating syscalls, lineage &amp; /proc snapshot…</span>
                </div>
              )}

              {!loading && error && (
                <div
                  className="p-3.5 rounded-lg flex items-start gap-2.5 text-[12px]"
                  style={{ background: "var(--sem-crimson-soft)", border: "1px solid rgba(239,68,68,0.45)", color: "var(--crit-text)" }}
                >
                  <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{error}</span>
                </div>
              )}

              {!loading && !error && data && (
                <>
                  {/* Mode badge + Risk Score */}
                  <div
                    className="p-4 rounded-lg flex flex-col gap-2.5"
                    style={{ background: "var(--bg-well)", border: "1px solid var(--hairline-strong)" }}
                  >
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span
                        className="mono px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-[0.08em]"
                        style={{
                          background: data.mode === "ai" ? "var(--sem-emerald-soft)" : "var(--sem-amber-soft)",
                          border: `1px solid ${data.mode === "ai" ? "rgba(16,185,129,0.4)" : "rgba(245,158,11,0.4)"}`,
                          color: data.mode === "ai" ? "var(--sem-emerald)" : "var(--accent)",
                        }}
                      >
                        {data.mode === "ai" ? `AI TRIAGE (${data.provider})` : "HEURISTIC ANALYZER (OFFLINE)"}
                      </span>
                      <span className="mono text-[13px] font-bold" style={{ color: scoreColor }}>
                        Risk {score}/100
                      </span>
                    </div>
                    <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "var(--bg-panel)" }}>
                      <div className="h-full transition-all duration-300" style={{ width: `${Math.min(100, score)}%`, background: scoreColor }} />
                    </div>
                    <div className="text-[11.5px]" style={{ color: "var(--text-secondary)" }}>
                      {data.risk_justification}
                    </div>
                    {data.mode === "heuristic" && data.fallback_reason && (
                      <div className="mono text-[10px]" style={{ color: "var(--text-dim)" }}>
                        {data.fallback_reason}
                      </div>
                    )}
                  </div>

                  {/* Executive Summary */}
                  <div className="flex flex-col gap-1.5">
                    <h3 className="m-0 text-[10.5px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
                      Executive Summary
                    </h3>
                    <p
                      className="m-0 p-3 rounded-lg text-[12.5px] leading-relaxed"
                      style={{ background: "var(--bg-panel)", border: "1px solid var(--hairline)", color: "var(--text-primary)" }}
                    >
                      {data.summary}
                    </p>
                  </div>

                  {/* Attack Narrative */}
                  <div className="flex flex-col gap-1.5">
                    <h3 className="m-0 text-[10.5px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
                      Attack Narrative
                    </h3>
                    <ol className="m-0 pl-0 list-none flex flex-col gap-1.5">
                      {(data.attack_narrative || []).map((step, i) => (
                        <li
                          key={i}
                          className="flex items-start gap-2.5 p-2.5 rounded-md text-[12px]"
                          style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)", color: "var(--text-secondary)" }}
                        >
                          <span
                            className="mono w-5 h-5 rounded shrink-0 grid place-items-center text-[10px] font-bold"
                            style={{ background: "var(--sem-amber-soft)", color: "var(--accent)" }}
                          >
                            {i + 1}
                          </span>
                          <span>{step}</span>
                        </li>
                      ))}
                    </ol>
                  </div>

                  {/* Recommended Rule YAML */}
                  <div className="flex flex-col gap-1.5">
                    <h3 className="m-0 text-[10.5px] font-bold uppercase tracking-[0.1em]" style={{ color: "var(--accent)" }}>
                      Recommended AEGIS Rule (YAML)
                    </h3>
                    <pre
                      className="mono m-0 p-3 rounded-lg text-[11px] leading-relaxed overflow-x-auto"
                      style={{ background: "#060608", border: "1px solid var(--hairline-strong)", color: "#E4E4E7" }}
                    >
                      {data.recommended_rule_yaml}
                    </pre>
                  </div>

                  {appliedMsg && (
                    <div
                      className="mono px-3 py-2 rounded-md text-[11px] font-semibold flex items-center gap-2"
                      style={{
                        background: appliedMsg.startsWith("Error") ? "var(--sem-crimson-soft)" : "var(--sem-emerald-soft)",
                        border: `1px solid ${appliedMsg.startsWith("Error") ? "rgba(239,68,68,0.45)" : "rgba(16,185,129,0.45)"}`,
                        color: appliedMsg.startsWith("Error") ? "var(--crit-text)" : "var(--sem-emerald)",
                      }}
                    >
                      {!appliedMsg.startsWith("Error") && <Check className="w-3.5 h-3.5" />}
                      {appliedMsg}
                    </div>
                  )}
                </>
              )}
            </div>

            {/* Footer */}
            {!loading && !error && data?.recommended_rule_yaml && (
              <div
                className="flex items-center justify-end gap-2 px-5 py-3.5 border-t"
                style={{ background: "var(--bg-header)", borderColor: "var(--hairline-strong)" }}
              >
                <button
                  type="button"
                  onClick={onClose}
                  className="h-[34px] px-3.5 rounded text-[12px] font-semibold cursor-pointer"
                  style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
                >
                  Close
                </button>
                <button
                  type="button"
                  disabled={applying}
                  onClick={handleApply}
                  className="btn-amber h-[34px] px-4 rounded text-[12px] cursor-pointer disabled:opacity-50 inline-flex items-center gap-1.5"
                >
                  {applying ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Check className="w-3.5 h-3.5" />}
                  One-Click Apply Rule
                </button>
              </div>
            )}
          </motion.aside>
        </>
      )}
    </AnimatePresence>
  );
}

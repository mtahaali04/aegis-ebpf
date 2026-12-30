import React, { useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Check, Loader2, ScanSearch, ShieldAlert, X } from "lucide-react";

export default function TriageDrawer({ triageState, onClose, onApplyRuleYaml }) {
  const { open, loading, data, error } = triageState || {};
  const [applying, setApplying] = useState(false);
  const [appliedMsg, setAppliedMsg] = useState("");
  const bodyRef = useRef(null);

  useEffect(() => {
    setAppliedMsg("");
    setApplying(false);
    if (open && bodyRef.current) {
      bodyRef.current.scrollTop = 0;
    }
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
            style={{ background: "var(--backdrop)", backdropFilter: "blur(5px)", WebkitBackdropFilter: "blur(5px)" }}
          />
          <motion.aside
            role="dialog"
            aria-modal="true"
            aria-label="AEGIS Threat Triage Drawer"
            initial={{ x: "100%", opacity: 0.9 }}
            animate={{ x: 0, opacity: 1 }}
            exit={{ x: "100%", opacity: 0.9 }}
            transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
            className="fixed top-0 right-0 bottom-0 w-full max-w-[500px] z-[1100] flex flex-col border-l"
            style={{
              background: "var(--modal-bg)",
              borderColor: "var(--hairline-strong)",
              boxShadow: "-24px 0 64px rgba(15, 23, 42, 0.25)",
            }}
          >
            {/* Header */}
            <div
              className="flex-none flex items-center justify-between gap-3 px-5 py-3.5 border-b"
              style={{ background: "var(--bg-header)", borderColor: "var(--hairline-strong)" }}
            >
              <div className="flex items-center gap-2.5">
                <span
                  className="w-8 h-8 rounded-md grid place-items-center"
                  style={{ background: "var(--accent-soft)", border: "1px solid var(--accent-border)", color: "var(--accent)" }}
                >
                  <ScanSearch className="w-4 h-4" />
                </span>
                <h2 className="display-font m-0 text-[15px] font-bold" style={{ color: "var(--text-primary)" }}>
                  Threat Analysis &amp; Rule Authoring
                </h2>
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Close triage drawer"
                className="w-8 h-8 rounded-md grid place-items-center cursor-pointer transition-colors"
                style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Fitts's Law: Sticky Top Action Bar (Zero Scroll Jump on Apply) */}
            {!loading && !error && data?.recommended_rule_yaml && (
              <div
                className="flex-none sticky top-0 z-10 px-5 py-2.5 flex items-center justify-between gap-2.5 flex-wrap border-b"
                style={{ background: "var(--bg-panel)", borderColor: "var(--hairline)" }}
              >
                <div className="flex items-center gap-2 min-w-0">
                  {appliedMsg ? (
                    <span
                      className="mono px-2.5 py-1 rounded text-[10.5px] font-semibold inline-flex items-center gap-1.5"
                      style={{
                        background: appliedMsg.startsWith("Error") ? "var(--sem-crimson-soft)" : "var(--sem-emerald-soft)",
                        border: `1px solid ${appliedMsg.startsWith("Error") ? "rgba(239,68,68,0.45)" : "rgba(16,185,129,0.45)"}`,
                        color: appliedMsg.startsWith("Error") ? "var(--crit-text)" : "var(--emerald-text)",
                      }}
                    >
                      {!appliedMsg.startsWith("Error") && <Check className="w-3.5 h-3.5" />}
                      {appliedMsg}
                    </span>
                  ) : (
                    <span className="mono text-[10.5px]" style={{ color: "var(--text-muted)" }}>
                      Ready to hot-reload rule live
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={onClose}
                    className="h-[32px] px-3 rounded text-[11.5px] font-semibold cursor-pointer"
                    style={{ background: "var(--bg-control)", border: "1px solid var(--hairline-strong)", color: "var(--text-secondary)" }}
                  >
                    Close
                  </button>
                  <button
                    type="button"
                    disabled={applying}
                    onClick={handleApply}
                    className="btn-amber h-[32px] px-3.5 rounded text-[11.5px] cursor-pointer disabled:opacity-50 inline-flex items-center gap-1.5"
                  >
                    {applying ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Check className="w-3.5 h-3.5" />}
                    One-Click Apply Rule
                  </button>
                </div>
              </div>
            )}

            {/* Scrollable Body */}
            <div ref={bodyRef} className="flex-1 min-h-0 overflow-y-auto p-5 flex flex-col gap-4">
              {loading && (
                <div className="flex flex-col gap-4" aria-label="Analyzing threat telemetry">
                  <div className="p-4 rounded-lg flex flex-col gap-2.5" style={{ background: "var(--bg-well)", border: "1px solid var(--hairline)" }}>
                    <div className="flex items-center justify-between gap-2">
                      <div className="skeleton-bar h-5 w-44" />
                      <div className="skeleton-bar h-5 w-20" />
                    </div>
                    <div className="skeleton-bar h-2 w-full" />
                    <div className="skeleton-bar h-3 w-4/5" />
                  </div>
                  <div className="flex flex-col gap-2">
                    <div className="skeleton-bar h-3 w-32" />
                    <div className="skeleton-bar h-20 w-full" />
                  </div>
                  <div className="flex flex-col gap-2">
                    <div className="skeleton-bar h-3 w-32" />
                    <div className="skeleton-bar h-11 w-full" />
                    <div className="skeleton-bar h-11 w-full" />
                    <div className="skeleton-bar h-11 w-full" />
                  </div>
                  <div className="flex flex-col gap-2">
                    <div className="skeleton-bar h-3 w-44" />
                    <div className="skeleton-bar h-28 w-full" />
                  </div>
                  <div className="mono text-[10.5px] text-center" style={{ color: "var(--text-muted)" }}>
                    Correlating syscalls, lineage &amp; /proc snapshot…
                  </div>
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
                          background: data.mode === "ai" ? "var(--sem-emerald-soft)" : "var(--accent-soft)",
                          border: `1px solid ${data.mode === "ai" ? "rgba(16,185,129,0.4)" : "var(--accent-border)"}`,
                          color: data.mode === "ai" ? "var(--emerald-text)" : "var(--accent)",
                        }}
                      >
                        {data.mode === "ai" ? `AI TRIAGE (${data.provider})` : "HEURISTIC ANALYZER (OFFLINE)"}
                      </span>
                      <span className="mono text-[13px] font-bold" style={{ color: scoreColor }}>
                        Risk {score}/100
                      </span>
                    </div>
                    <div className="h-1.5 rounded-full overflow-hidden" style={{ background: "var(--bg-control)" }}>
                      <div
                        className="h-full w-full origin-left transition-transform duration-200"
                        style={{
                          transform: `scaleX(${Math.min(1, Math.max(0, score / 100))})`,
                          background: scoreColor,
                        }}
                      />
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
                            style={{ background: "var(--accent-soft)", color: "var(--accent)" }}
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
                      className="mono m-0 p-3.5 rounded-lg text-[11px] leading-relaxed overflow-x-auto"
                      style={{ background: "var(--code-bg)", border: "1px solid var(--hairline-strong)", color: "var(--code-fg)" }}
                    >
                      {data.recommended_rule_yaml}
                    </pre>
                  </div>
                </>
              )}
            </div>
          </motion.aside>
        </>
      )}
    </AnimatePresence>
  );
}

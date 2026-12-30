import React, { useCallback, useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { ChevronLeft, ChevronRight, X } from "lucide-react";

export const TOUR_STEPS = [
  {
    id: "event-stream",
    selector: '[data-tour="event-stream"]',
    tab: "monitor",
    title: "Event Stream",
    description: "Real-time eBPF syscalls filtered in-kernel for near-zero overhead.",
  },
  {
    id: "live-topology",
    selector: '[data-tour="live-topology"]',
    tab: "monitor",
    title: "Live System Topology",
    description: "Causal process graph showing exactly how an attack spreads—click any node to isolate its Blast Radius.",
  },
  {
    id: "event-forensics",
    selector: '[data-tour="event-forensics"]',
    tab: "monitor",
    title: "Event Forensics & Containment",
    description: "Unified response bar: inspect /proc state, run AI Triage, freeze, or hold-to-kill without accidental clicks.",
  },
  {
    id: "flight-recorder",
    selector: '[data-tour="flight-recorder"]',
    tab: "monitor",
    title: "Time-Travel Flight Recorder",
    description: "Scrub or step frame-by-frame to replay the entire attack chain on demand.",
  },
  {
    id: "kernel-inspector",
    selector: '[data-tour="kernel-inspector"]',
    tab: "kernel",
    title: "Kernel Inspector & Defense",
    description: "Live BPF hooks, Canary tripwires, Anti-Tamper watchdog, In-Kernel SIGKILL, and overhead benchmarks.",
  },
];

const PAD = 6;

export default function GuidedTour({ open, stepIndex, onStepChange, onClose, activeTab, onSwitchTab }) {
  const [rect, setRect] = useState(null);
  const returnTabRef = useRef("monitor");
  const prevOpenRef = useRef(false);

  const step = TOUR_STEPS[Math.max(0, Math.min(TOUR_STEPS.length - 1, stepIndex))];

  const finishTour = useCallback(() => {
    const ret = returnTabRef.current || "monitor";
    if (activeTab !== ret) onSwitchTab?.(ret);
    onClose?.();
  }, [activeTab, onClose, onSwitchTab]);

  // Capture starting tab when tour opens.
  useEffect(() => {
    if (open && !prevOpenRef.current) {
      returnTabRef.current = activeTab || "monitor";
    }
    prevOpenRef.current = open;
  }, [activeTab, open]);

  // Ensure correct tab is shown for the current step.
  useEffect(() => {
    if (!open || !step) return;
    if (activeTab !== step.tab) {
      onSwitchTab?.(step.tab);
    }
  }, [activeTab, onSwitchTab, open, step]);

  // Measure target rect using GPU-safe positioning.
  useEffect(() => {
    if (!open || !step) {
      setRect(null);
      return undefined;
    }

    const measure = () => {
      const el = document.querySelector(step.selector);
      if (!el) {
        setRect(null);
        return;
      }
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) {
        setRect(null);
        return;
      }
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      const top = Math.max(0, r.top - PAD);
      const left = Math.max(0, r.left - PAD);
      const right = Math.min(vw, r.right + PAD);
      const bottom = Math.min(vh, r.bottom + PAD);
      setRect({
        top,
        left,
        width: Math.max(0, right - left),
        height: Math.max(0, bottom - top),
        vw,
        vh,
      });
    };

    measure();
    const t1 = setTimeout(measure, 90);
    const t2 = setTimeout(measure, 240);
    window.addEventListener("resize", measure);
    return () => {
      clearTimeout(t1);
      clearTimeout(t2);
      window.removeEventListener("resize", measure);
    };
  }, [activeTab, open, step]);

  // Keyboard navigation: Esc closes, Left/Right navigate.
  useEffect(() => {
    if (!open) return undefined;
    const onKeyDown = (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        finishTour();
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        if (stepIndex >= TOUR_STEPS.length - 1) finishTour();
        else onStepChange?.(stepIndex + 1);
      } else if (e.key === "ArrowLeft") {
        e.preventDefault();
        if (stepIndex > 0) onStepChange?.(stepIndex - 1);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [finishTour, onStepChange, open, stepIndex]);

  const isFirst = stepIndex === 0;
  const isLast = stepIndex >= TOUR_STEPS.length - 1;
  const liftAboveFooter = step?.id === "flight-recorder";

  return (
    <AnimatePresence>
      {open && step && (
        <motion.div
          key="guided-tour-overlay"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
          className="fixed inset-0 z-[1300] pointer-events-auto"
          role="dialog"
          aria-modal="true"
          aria-label={`Guided tour step ${stepIndex + 1} of ${TOUR_STEPS.length}: ${step.title}`}
        >
          {/* 4-pane spotlight backdrop */}
          {rect ? (
            <>
              <div
                onClick={finishTour}
                style={{
                  position: "fixed",
                  top: 0,
                  left: 0,
                  right: 0,
                  height: rect.top,
                  background: "var(--backdrop)",
                }}
              />
              <div
                onClick={finishTour}
                style={{
                  position: "fixed",
                  top: rect.top + rect.height,
                  left: 0,
                  right: 0,
                  bottom: 0,
                  background: "var(--backdrop)",
                }}
              />
              <div
                onClick={finishTour}
                style={{
                  position: "fixed",
                  top: rect.top,
                  left: 0,
                  width: rect.left,
                  height: rect.height,
                  background: "var(--backdrop)",
                }}
              />
              <div
                onClick={finishTour}
                style={{
                  position: "fixed",
                  top: rect.top,
                  left: rect.left + rect.width,
                  right: 0,
                  height: rect.height,
                  background: "var(--backdrop)",
                }}
              />
              <motion.div
                key={`ring-${step.id}`}
                initial={{ opacity: 0, scale: 0.99 }}
                animate={{ opacity: 1, scale: 1 }}
                transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
                className="tour-spotlight-ring"
                style={{
                  position: "fixed",
                  top: rect.top,
                  left: rect.left,
                  width: rect.width,
                  height: rect.height,
                }}
              />
            </>
          ) : (
            <div className="fixed inset-0" onClick={finishTour} style={{ background: "var(--backdrop)" }} />
          )}

          {/* Floating bottom caption bar */}
          <motion.div
            key={`caption-${step.id}`}
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 8 }}
            transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
            className="fixed left-1/2 -translate-x-1/2 w-[min(92vw,680px)] z-[1310] rounded-xl px-5 py-3.5 flex items-center justify-between gap-4 flex-wrap"
            style={{
              bottom: liftAboveFooter ? "84px" : "24px",
              background: "var(--modal-bg)",
              border: "1px solid var(--accent-border)",
              boxShadow: "var(--specular), 0 18px 48px rgba(0,0,0,0.48)",
            }}
          >
            <div className="flex flex-col gap-1 flex-1 min-w-[240px]">
              <div className="flex items-center gap-2">
                <span
                  className="mono px-2 py-0.5 rounded-full text-[10px] font-bold"
                  style={{ background: "var(--accent-soft)", border: "1px solid var(--accent-border)", color: "var(--accent)" }}
                >
                  Step {stepIndex + 1} / {TOUR_STEPS.length}
                </span>
                <h3 className="display-font m-0 text-[14px] font-semibold" style={{ color: "var(--text-primary)" }}>
                  {step.title}
                </h3>
              </div>
              <p className="m-0 text-[12px] leading-relaxed" style={{ color: "var(--text-secondary)" }}>
                {step.description}
              </p>
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                onClick={finishTour}
                className="inline-flex items-center gap-1 h-[30px] px-2.5 rounded text-[11px] font-semibold cursor-pointer active:scale-[0.97] transition-transform duration-150"
                style={{
                  background: "var(--bg-control)",
                  border: "1px solid var(--hairline-strong)",
                  color: "var(--text-muted)",
                }}
              >
                <X className="w-3 h-3" />
                Skip
              </button>
              <button
                type="button"
                disabled={isFirst}
                onClick={() => onStepChange?.(stepIndex - 1)}
                className="inline-flex items-center gap-0.5 h-[30px] px-2.5 rounded text-[11px] font-semibold cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed active:scale-[0.97] transition-transform duration-150"
                style={{
                  background: "var(--bg-control)",
                  border: "1px solid var(--hairline-strong)",
                  color: "var(--text-primary)",
                }}
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                Prev
              </button>
              <button
                type="button"
                onClick={() => (isLast ? finishTour() : onStepChange?.(stepIndex + 1))}
                className="btn-amber inline-flex items-center gap-0.5 h-[30px] px-3 rounded text-[11px] cursor-pointer"
              >
                {isLast ? "Finish" : "Next"}
                {!isLast && <ChevronRight className="w-3.5 h-3.5" />}
              </button>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

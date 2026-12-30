import React, { useCallback, useEffect, useRef, useState } from "react";
import { Square } from "lucide-react";

const HOLD_MS = 600;
const RING_R = 7;
const RING_C = 2 * Math.PI * RING_R;

export default function HoldToKillButton({
  onConfirm,
  label = "Hold to Kill",
  title = "Press and hold for 600ms to terminate process (SIGKILL)",
  disabled = false,
  className = "",
  variant = "subtle",
  buttonRef = null,
}) {
  const [holding, setHolding] = useState(false);
  const [progress, setProgress] = useState(0);
  const rafRef = useRef(null);
  const startRef = useRef(0);
  const firedRef = useRef(false);

  const cancelHold = useCallback(() => {
    if (rafRef.current) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    setHolding(false);
    setProgress(0);
    firedRef.current = false;
  }, []);

  const tick = useCallback(
    (now) => {
      const elapsed = now - startRef.current;
      const pct = Math.min(1, elapsed / HOLD_MS);
      setProgress(pct);
      if (pct >= 1) {
        if (!firedRef.current) {
          firedRef.current = true;
          setHolding(false);
          setProgress(0);
          rafRef.current = null;
          onConfirm?.();
        }
        return;
      }
      rafRef.current = requestAnimationFrame(tick);
    },
    [onConfirm]
  );

  const startHold = useCallback(
    (e) => {
      if (disabled || holding) return;
      if (e.type === "pointerdown" && e.button !== 0) return;
      firedRef.current = false;
      setHolding(true);
      startRef.current = performance.now();
      rafRef.current = requestAnimationFrame(tick);
    },
    [disabled, holding, tick]
  );

  useEffect(() => () => {
    if (rafRef.current) cancelAnimationFrame(rafRef.current);
  }, []);

  const dashOffset = RING_C * (1 - progress);
  const isSolid = variant === "solid";

  return (
    <button
      ref={buttonRef}
      type="button"
      disabled={disabled}
      title={title}
      aria-label={`${label} (hold 600 milliseconds)`}
      onPointerDown={startHold}
      onPointerUp={cancelHold}
      onPointerLeave={cancelHold}
      onPointerCancel={cancelHold}
      onKeyDown={(e) => {
        if ((e.key === " " || e.key === "Enter") && !e.repeat) {
          e.preventDefault();
          startHold(e);
        }
      }}
      onKeyUp={(e) => {
        if (e.key === " " || e.key === "Enter") cancelHold();
      }}
      onBlur={cancelHold}
      onClick={(e) => e.preventDefault()}
      className={`relative inline-flex items-center gap-1.5 rounded font-semibold cursor-pointer select-none whitespace-nowrap disabled:opacity-35 disabled:cursor-not-allowed active:scale-[0.97] transition-[transform,opacity,background-color,border-color,color] duration-150 ${
        isSolid ? "h-[38px] px-4 text-[12px] text-white" : "h-[28px] px-2.5 text-[11px]"
      } ${className}`}
      style={
        isSolid
          ? {
              background: holding ? "#DC2626" : "#EF4444",
              border: "1px solid rgba(255,255,255,0.18)",
            }
          : {
              background: holding ? "rgba(239,68,68,0.24)" : "var(--sem-crimson-soft)",
              border: `1px solid ${holding ? "rgba(239,68,68,0.78)" : "rgba(239,68,68,0.42)"}`,
              color: "var(--crit-text)",
            }
      }
    >
      <span className="relative w-[18px] h-[18px] grid place-items-center shrink-0" aria-hidden="true">
        <svg viewBox="0 0 18 18" className="w-[18px] h-[18px] -rotate-90">
          <circle
            cx="9"
            cy="9"
            r={RING_R}
            fill="none"
            stroke={isSolid ? "rgba(255,255,255,0.28)" : "rgba(239,68,68,0.24)"}
            strokeWidth="2"
          />
          <circle
            cx="9"
            cy="9"
            r={RING_R}
            fill="none"
            stroke={isSolid ? "#FFFFFF" : "var(--sem-crimson)"}
            strokeWidth="2"
            strokeLinecap="round"
            strokeDasharray={RING_C}
            strokeDashoffset={dashOffset}
          />
        </svg>
        <Square className="w-1.5 h-1.5 fill-current absolute" />
      </span>
      <span>{holding ? "Hold…" : label}</span>
    </button>
  );
}

import React from "react";
import { motion } from "framer-motion";
import { Activity, BarChart3, Cpu, LayoutDashboard, Moon, Shield, ShieldCheck, Sun } from "lucide-react";

const TABS = [
  { id: "overview", label: "Overview", title: "Executive Overview", icon: LayoutDashboard },
  { id: "monitor", label: "Monitor", title: "Live Monitor", icon: Activity },
  { id: "analytics", label: "Analytics", title: "Analytics & Session Diff", icon: BarChart3 },
  { id: "rules", label: "Rules", title: "Policy & Rule Studio", icon: ShieldCheck },
  { id: "kernel", label: "Kernel", title: "eBPF Kernel Inspector", icon: Cpu },
];

export default function NavRail({ activeTab, onSwitchTab, enabledRulesCount, theme, onToggleTheme }) {
  return (
    <nav
      className="z-20 flex flex-row lg:flex-col items-center justify-between lg:justify-start gap-3 px-2.5 py-2 lg:px-0 lg:py-2.5 border-b lg:border-b-0 lg:border-r select-none backdrop-blur-md"
      style={{ background: "var(--bg-rail)", borderColor: "var(--hairline)" }}
      role="tablist"
      aria-label="Workspace views"
    >
      <div
        className="w-9 h-9 grid place-items-center rounded-lg shrink-0"
        title="AEGIS — Autonomous eBPF Guard & Inspection System"
        style={{ background: "var(--accent-soft)", border: "1px solid var(--accent-border)" }}
      >
        <Shield className="w-5 h-5 text-[var(--accent)]" strokeWidth={2} />
      </div>

      <div className="flex flex-row lg:flex-col items-center gap-1.5 lg:flex-1 lg:w-full lg:px-1.5">
        {TABS.map(({ id, label, title, icon: Icon }) => {
          const isActive = activeTab === id;
          return (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={isActive}
              title={title}
              onClick={() => onSwitchTab(id)}
              className="relative w-auto lg:w-full min-h-[38px] lg:min-h-[44px] px-2.5 lg:px-1 py-1.5 rounded-md flex flex-row lg:flex-col items-center justify-center gap-1.5 lg:gap-1 cursor-pointer transition-colors"
              style={{
                color: isActive ? "var(--accent)" : "var(--text-muted)",
                background: isActive ? "var(--accent-soft)" : "transparent",
                border: isActive ? "1px solid var(--accent-border)" : "1px solid transparent",
              }}
            >
              {isActive && (
                <motion.span
                  layoutId="railActiveBar"
                  transition={{ type: "spring", stiffness: 520, damping: 38 }}
                  className="hidden lg:block absolute -left-1.5 top-2 bottom-2 w-[2.5px] rounded-r"
                  style={{
                    background: "var(--accent)",
                    boxShadow: "0 0 10px var(--accent-ring)",
                  }}
                />
              )}
              <Icon className="w-4 h-4 shrink-0" strokeWidth={1.85} />
              <span className="text-[9.5px] font-semibold tracking-wide leading-none">{label}</span>
              {id === "rules" && (
                <span
                  className="mono absolute top-0.5 right-0.5 min-w-[15px] h-[15px] px-1 rounded-full text-[8.5px] font-bold leading-[13px] text-center"
                  style={{
                    background: "var(--bg-control)",
                    border: "1px solid var(--hairline-strong)",
                    color: "var(--text-secondary)",
                  }}
                >
                  {enabledRulesCount}
                </span>
              )}
            </button>
          );
        })}
      </div>

      <div className="lg:w-full lg:px-1.5">
        <button
          type="button"
          onClick={onToggleTheme}
          title={theme === "dark" ? "Switch to Sky/Lilac Light Mode" : "Switch to Carbon-Amber Dark Mode"}
          aria-label="Toggle color theme"
          className="w-9 lg:w-full h-9 rounded-md grid place-items-center cursor-pointer transition-colors hover:opacity-90"
          style={{
            color: "var(--text-secondary)",
            background: "var(--bg-control)",
            border: "1px solid var(--hairline)",
          }}
        >
          {theme === "dark" ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
        </button>
      </div>
    </nav>
  );
}

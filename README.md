# AEGIS — Autonomous eBPF Guard & Inspection System

> **AEGIS** (*Autonomous eBPF Guard & Inspection System*) is a real-time Linux kernel security, observability, and runtime containment platform powered by **eBPF (`libbpf` CO-RE + Ring Buffers, BCC fallback, and deterministic Mock Mode)** and a **React 19 + Vite + Tailwind CSS v4 + Framer Motion** command center. It traces processes at the syscall layer, detects **multi-step stateful attack chains** and **modern evasion techniques (`memfd_create`, `execveat`, `io_uring`)**, enforces **in-kernel blocking (`bpf_send_signal(SIGSTOP)` & optional `lsm/file_open`)**, dispatches **Discord/Slack webhook alerts with clickable deep-links**, and performs **AI / heuristic forensic triage with one-click rule authoring**.

![AEGIS Animated Walkthrough — Dark Carbon-Amber & Sky/Lilac Light Mode](docs/screenshots/aegis-demo.gif)

---

## Screenshots

| Live Monitor — Dark Carbon-Amber Mode (Scenario A) | Live Monitor — Sky/Lilac/Electric Blue Light Mode |
| :---: | :---: |
| ![AEGIS Live Monitor — Dark Carbon-Amber Mode](docs/screenshots/live-monitor-dark.png) | ![AEGIS Live Monitor — Sky/Lilac Light Mode](docs/screenshots/live-monitor-light.png) |

| Auto-Freeze Containment Modal (`SIGSTOP` + Border Beam) | AI / Heuristic Forensic Triage Drawer (Sticky Actions) |
| :---: | :---: |
| ![AEGIS Auto-Freeze Containment Modal](docs/screenshots/auto-freeze-modal.png) | ![AEGIS Forensic Triage Drawer](docs/screenshots/triage-drawer.png) |

| `io_uring` Evasion & In-Kernel Blocking (`+N` Badge Pills) | eBPF Kernel Inspector (CO-RE Maps & Live Toggles) |
| :---: | :---: |
| ![AEGIS io_uring Evasion and In-Kernel Blocking](docs/screenshots/evasion-iouring-light.png) | ![AEGIS eBPF Kernel Inspector](docs/screenshots/kernel-inspector.png) |

| Policy & Rule Studio (Stateful Rules & Live Toggles) | Analytics, Session Diff & Baseline Profile Generator |
| :---: | :---: |
| ![AEGIS Policy & Rule Studio](docs/screenshots/rules-studio.png) | ![AEGIS Analytics and Baseline Profile Generator](docs/screenshots/analytics-diff.png) |

---

## What's New Across Phases 1–3

### Phase 1 — Intelligence & Automation
- **Stateful Multi-Step Policies (`src/rules.py`, `src/rules.yaml`):** Per-PID and process-tree sliding-window sequence correlation with 5 built-in chains:
  - `stateful_credential_exfiltration` (`T1552 → T1041`)
  - `stateful_ransomware_staging_wipe` (`T1486`, 3+ `unlinkat` calls in 8s)
  - `stateful_reverse_shell_chain` (`T1059.004 → T1071`)
  - `stateful_fileless_ram_execution` (`T1620`, `memfd_create` → `execveat`)
  - `stateful_iouring_stealth_exfil` (`T1562.001 → T1041`)
- **Auto-Generated Least-Privilege Baseline Profiles:** Convert any clean session into both a hot-reloadable **AEGIS Baseline YAML** allowlist (flags future deviations) and a **Linux Seccomp JSON** (`SCMP_ACT_ERRNO` default-deny) profile.
- **Real-Time Webhook Alerts with Clickable Deep-Links (`src/alerts.py`):** Non-blocking, rate-limited (5s cooldown per rule+PID) Discord & Slack alerts with clickable embed title links and **Quick Actions** (`[Inspect Threat]`, `[Run AI Triage]`) pointing straight to `/?session=...&event=...`, `/?session=...&pid=...&triage=1`.
- **AI Forensic Triage & One-Click Rule Authoring (`src/triage.py`):** Powered by `GEMINI_API_KEY` (default **`gemini-3.8-flash`**, overridable via `GEMINI_MODEL`, with automatic fallback `gemini-3.8-flash → gemini-flash-latest → gemini-flash-lite-latest`) or `OPENAI_API_KEY`, plus a deterministic **offline heuristic analyzer** fallback. Generates executive summaries, attack narratives, risk scores (`0–100`), and ready-to-apply YAML rules with **One-Click Apply Rule**.

### Phase 2 — Production `libbpf` CO-RE Kernel Engine
- **Self-Contained CO-RE C Agent (`src/kernel/core/`):** `aegis_common.h`, `aegis.bpf.c`, `aegis_agent.c`, and `Makefile` using `vmlinux.h` BTF portability and **`BPF_MAP_TYPE_RINGBUF`** (`rb`) for strictly ordered, low-overhead streaming.
- **In-Kernel Filtering Maps & Per-CPU Counters:** `ignored_pids`, `filter_config` (live runtime toggle), bounded noise-path suppression (`/usr/lib/`, `/lib/`, `/lib64/`, `/etc/ld.so.cache`) *before* `bpf_ringbuf_reserve()`, and `BPF_MAP_TYPE_PERCPU_ARRAY` `kernel_stats`.
- **In-Kernel Blocking (Zero TOCTOU):** Calls `bpf_send_signal(SIGSTOP)` directly in kernel probes when enabled, plus an optional **`SEC("lsm/file_open")`** hook returning `-EPERM` (automatically enabled *only* when `/sys/kernel/security/lsm` contains `bpf`).
- **Modern Evasion Probes:** Hooks `sys_enter_memfd_create` / `sys_enter_execveat` (**T1620** fileless RAM execution) and `io_uring_submit_req` (**T1562.001** async syscall bypass).
- **Tri-Engine Auto-Selection (`src/collector.py`):** `(1) libbpf-core` (compiled `aegis-agent` subprocess streaming JSON lines + live `stdin` BPF map commands) → `(2) bcc` fallback → `(3) mock` mode on Windows/macOS/non-root hosts.
- **5 Built-In Safe Attack Scenarios (`demo/`):**
  - **A · Credential Stealer** (`demo/fake_calculator.py`)
  - **B · Ransomware Burst** (`demo/ransomware_sim.py`)
  - **C · Reverse Shell Backdoor** (`demo/revshell_sim.py`)
  - **D · Fileless Malware** (`demo/fileless_sim.py` — `memfd_create` + `execveat`)
  - **E · `io_uring` Stealth Exfiltration** (`demo/iouring_sim.py`)
  - **0 · Clean Calculator Baseline**

### Phase 3 — Dual-Theme UI/UX & Visual Overhaul
- **Dual-Theme Parity:**
  - **Dark Carbon-Amber Mode (Default):** `#141414` charcoal/carbon panels with `#F59E0B` Tactical Amber accents; crimson/amber glows reserved strictly for `CRITICAL`, `EVASION`, and `IN-KERNEL BLOCKED` states (*Von Restorff Effect*).
  - **Luminous Light Mode:** Crisp white → sky blue (`#E0F2FE`) → soft lilac (`#EDE9FE`) gradient canvas, frosted glassmorphic white cards (`backdrop-filter: blur(12px)`), Electric Blue (`#2563EB`) interactive accents, and deep-slate (`#0F172A`) WCAG AA typography.
- **Applied UX Laws:**
  - **Hick's Law:** Balanced single-row `1440×900` top command bar; multi-tag Event Stream rows show **1 highest-priority inline badge** (`BLOCKED` / `EVASION` / `STATEFUL CHAIN`) + compact **`+N`** pill with full tooltip so `TARGET` stays readable.
  - **Fitts's Law:** Sticky top **Incident Action Bar** inside **Event Forensics** (`Freeze`, `Kill`, `Analyze Threat`) and **Triage Drawer** (`Close`, `One-Click Apply Rule`), plus enlarged **Containment Modal** response buttons (`h-[38px]`).
  - **Auto-Fit Non-Intersecting Live System Topology:** DFS-ordered indented process lineage, collision-free `routeEdge()` routing, `DIR BURST` aggregation, exact bounding-box `viewBox` auto-fit (all 4 processes + 7 Scenario A resources visible at `1440×900`), non-passive `{ passive: false }` wheel zoom, click-drag pan, and crisp Light Mode dimmed nodes.
  - **Polish & Accessibility:** Skeleton loading states in AI Triage, zero scroll jumps on Baseline Generate/Apply, deep-link URL auto-loading (`?session=`, `?event=`, `?pid=`, `?triage=1`), explicit `id`/`name`/`<label htmlFor>` across every form control, and `0` console/passive/a11y warnings.

---

## Project Structure

```text
xray-vision/
├── src/
│   ├── kernel/
│   │   ├── probes.c             # BCC fallback eBPF C probes (BPF_PERCPU_ARRAY, BPF_PERF_OUTPUT)
│   │   └── core/                # Production libbpf CO-RE Ring Buffer C agent
│   │       ├── aegis_common.h   # Shared structs, event IDs & block method enums
│   │       ├── aegis.bpf.c      # Ringbuf, filtering maps, SIGSTOP/LSM, memfd/execveat/io_uring probes
│   │       ├── aegis_agent.c    # Userspace skeleton loader, JSON stdout stream, stdin map control
│   │       └── Makefile         # vmlinux, bpf, skel, aegis-agent build targets
│   ├── alerts.py                # Non-blocking Discord/Slack webhook dispatcher + deep-link embeds
│   ├── triage.py                # Gemini/OpenAI AI forensic triage + offline heuristic fallback
│   ├── collector.py             # Tri-engine collector (libbpf-core -> bcc -> mock) + Scenarios A–E/0
│   ├── rules.py                 # Risk scoring, stateful sequence engine, baseline generator, RuleStore
│   ├── rules.yaml               # Built-in policies, MITRE map & 5 stateful behavioral chains
│   ├── db.py                    # SQLite WAL flight recorder, session diff & print-ready HTML export
│   ├── controller.py            # Process signal control (SIGSTOP/SIGCONT/SIGKILL) & /proc inspector
│   ├── server.py                # Flask + Flask-SocketIO API & SPA static server (frontend/dist/)
│   └── cli.py                   # CLI entrypoint (run, attach, ui, report)
├── frontend/
│   ├── package.json             # React 19, Vite 6, Tailwind CSS v4, Framer Motion, Lucide, Socket.IO
│   ├── vite.config.js           # Dev proxy (/api, /socket.io -> :5050) & dist build config
│   ├── src/
│   │   ├── index.css            # Dual-theme tokens, Border Beam, Living Status Orb, skeletons, radar
│   │   ├── lib/telemetry.js     # Pure filtering, kill-chain, execution-chain & raw kernel helpers
│   │   ├── hooks/useAegisTelemetry.js  # Batched Socket.IO hook, deep-link loader & unified state
│   │   └── components/          # NavRail, TopHeader, TelemetryRibbon, EventStream, LiveTopology,
│   │                            # FlightRecorder, AnalyticsTab, RulesTab, KernelTab, FreezeModal, TriageDrawer
│   └── dist/                    # Prebuilt production bundle served directly by Flask
├── demo/                        # Safe simulators (fake_calculator, ransomware_sim, revshell_sim,
│                                # fileless_sim, iouring_sim)
├── tests/                       # pytest suite (32 tests: rules, DB, intelligence, core kernel, server)
├── docs/screenshots/            # Verified UI screenshots & animated demo GIF
├── .env.example                 # Safe committed template for secrets & dashboard deep-link URL
├── requirements.txt
└── ARCHITECTURE.md
```

---

## Quick Start & Configuration

### 1. Environment Variables (`.env`)
Copy `.env.example` to `.env` (`.env` is git-ignored so secrets are never committed):

```bash
cp .env.example .env
```

```env
AEGIS_WEBHOOK_URL=
AEGIS_WEBHOOK_ENABLED=true
AEGIS_DASHBOARD_URL=http://127.0.0.1:5050
# Optional: add GEMINI_API_KEY or OPENAI_API_KEY for live AI Triage
GEMINI_API_KEY=
# GEMINI_MODEL=gemini-3.8-flash
```

### 2. Run Immediately in Mock Mode (No Node.js Required)
Flask serves the prebuilt React bundle from `frontend/dist/` directly:

```bash
pip install -r requirements.txt
python -m src.cli ui --host 127.0.0.1 --port 5050 --mock
```
Open **`http://127.0.0.1:5050`**.

### 3. Build & Run Production `libbpf` CO-RE Agent on Ubuntu Linux
```bash
# Install kernel BTF & libbpf toolchain (+ optional BCC fallback)
sudo apt install -y clang llvm libbpf-dev libelf-dev zlib1g-dev linux-tools-common \
  linux-tools-$(uname -r) bpfcc-tools python3-bpfcc linux-headers-$(uname -r)

# Compile vmlinux.h, aegis.bpf.o, aegis.skel.h, and aegis-agent
cd src/kernel/core && make && cd ../../..

# Launch dashboard (auto-selects libbpf-core -> bcc -> mock)
sudo .venv/bin/python3 -m src.cli ui --host 0.0.0.0 --port 5050

# Or run CLI commands directly
sudo .venv/bin/python3 -m src.cli run --profile strict --auto-freeze python3 demo/fake_calculator.py
sudo .venv/bin/python3 -m src.cli attach --pid <PID> --profile strict
sudo .venv/bin/python3 -m src.cli report --list
sudo .venv/bin/python3 -m src.cli report <SESSION_ID> --format html --output report.html
```

### 4. Frontend Development (Optional)
```bash
cd frontend
npm install
npm run dev      # Vite dev server on http://127.0.0.1:5173 (proxies /api & /socket.io -> :5050)
npm run build    # Rebuilds frontend/dist/ served by Flask
```

---

## 5-Minute Live Presentation Demo Script

1. **0:00 – 0:45 | Command Center & Dual Themes:** Open `http://127.0.0.1:5050` in **Dark Carbon-Amber** mode; highlight the Living Status Orb, single-row `CMD/PID` bar, and docked Flight Recorder. Toggle to **Sky/Lilac/Electric Blue Light Mode** in the left rail.
2. **0:45 – 1:45 | Scenario A (`0.5x`) + Auto-Fit Topology:** Select **`A · Credential Stealer`**, click **Run**. Watch the Kill-Chain Stepper (`01` → `04`), Border Beam KPI, and auto-fitted 4-process + 7-resource topology animate with zero overlap. Click any row to inspect sticky **Event Forensics** (`Freeze` / `Kill` / `Analyze Threat`) and **`/proc` PCB & FDs**.
3. **1:45 – 2:45 | AI Triage & One-Click Rule Authoring:** Click **`Analyze Threat`** to open the slide-over Triage Drawer (live Gemini or offline heuristic), review the narrative & YAML, and click **`One-Click Apply Rule`** in the sticky top bar.
4. **2:45 – 3:45 | Auto-Freeze Containment (`SIGSTOP`):** Enable **`AUTO-FREEZE`**, run **`B · Ransomware Burst`**, showcase the frosted-glass Border Beam modal (`Analyze Threat`, `SIGKILL`, `SIGCONT`), then click **`Resume & Allow (SIGCONT)`**.
5. **3:45 – 5:00 | Evasion (`io_uring`), CO-RE Kernel Inspector, Baseline & Webhook Deep-Links:** Open **Kernel**, toggle **`In-Kernel Blocking (SIGSTOP/LSM)`** ON, run **`E · io_uring Stealth`** to show `BLOCKED +1`/`+2` pills and `In-Kernel Blocks` counters. Open **Analytics** to generate an allowlist YAML + Seccomp JSON baseline, and **Rules** to showcase stateful chains & Discord deep-link webhook test alerts.

---

## REST API & Socket.IO Reference

| Endpoint | Description |
|---|---|
| `GET /api/health` | Status, version (`3.0`), `mode` (`ebpf`/`mock`), `engine` (`libbpf-core`/`bcc`/`mock`) |
| `GET /api/profiles` | Available YAML profiles (`strict`, `dev`, `ransomware_watch`) |
| `GET /api/scenarios` | Built-in simulation scenarios (`A`–`E`) |
| `POST /api/session/start` | Launch command, attach PID, or run scenario (`speed`, `auto_freeze`) |
| `POST /api/session/<id>/stop` | Stop an active session |
| `POST /api/session/<id>/auto-freeze` | Toggle Auto-Freeze Defense live |
| `POST /api/session/<id>/speed` | Update playback speed (`0.25`–`4.0`) |
| `POST /api/process/<pid>/<action>` | Send `pause` (`SIGSTOP`), `resume` (`SIGCONT`), or `kill` (`SIGKILL`) |
| `GET /api/process/<pid>/internals` | Live `/proc/<pid>` or simulated PCB & open FD metadata |
| `GET /api/sessions` · `GET /api/sessions/<id>/events` | List sessions & retrieve replay events |
| `GET /api/sessions/diff` | Compare two sessions or `?preset=clean_vs_infected` |
| `POST /api/sessions/<id>/generate-profile` | Generate AEGIS Baseline YAML & Linux Seccomp JSON |
| `GET /api/policies/baseline` · `POST /api/policies/apply-baseline` | Inspect or hot-reload generated baseline allowlist |
| `GET /api/sessions/<id>/export` | Export standalone print-ready HTML or JSON forensic report |
| `GET /api/rules` · `POST /api/rules/toggle` · `POST /api/rules/add` · `POST /api/rules/apply-yaml` | Live Policy & Rule Studio + YAML hot-reload |
| `GET /api/settings/webhook` · `POST /api/settings/webhook` · `POST /api/settings/webhook/test` | Discord/Slack webhook configuration, deep-link base URL & test alert |
| `POST /api/triage` | AI forensic triage (Gemini/OpenAI + heuristic fallback) & YAML rule authoring |
| `GET /api/kernel/status` · `POST /api/kernel/config` | Engine, LSM status, hook hits, ringbuf counters, `tracked_pids`, live filter/block toggles |

**Deep-Link URL Params:** `/?session=<id>`, `/?session=<id>&event=<event_id>`, `/?session=<id>&pid=<pid>&triage=1`

**Socket.IO Events:**
- Server → Client: `server_status`, `session_started`, `telemetry_event`, `FREEZE_PROMPT`, `process_state`, `rules_updated`, `kernel_config_updated`, `kernel_stats_updated`, `session_completed`
- Client → Server: `freeze_decision`

---

## Testing & Verification

```bash
# Full backend, stateful rules, baseline, webhook deep-links, Gemini fallback, CO-RE parser & API suite
python -m pytest -v          # 32 passed

# Production React frontend build
cd frontend && npm run build
```

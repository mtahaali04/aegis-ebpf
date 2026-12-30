# AEGIS — Autonomous eBPF Guard & Inspection System

> **AEGIS** (*Autonomous eBPF Guard & Inspection System*) is a real-time Linux kernel security, observability, and runtime containment platform powered by **eBPF (`libbpf` CO-RE + Ring Buffers, BCC fallback, and deterministic Mock Mode)** and a **React 19 + Vite + Tailwind CSS v4 + Framer Motion** command center. It traces processes at the syscall layer, detects **multi-step stateful attack chains**, **canary tripwires**, **sensor tampering**, and **modern evasion techniques (`memfd_create`, `execveat`, `io_uring`)**, enforces **in-kernel blocking (`bpf_send_signal(SIGSTOP/SIGKILL)` & optional `lsm/file_open`)**, exports **SHA-256 forensic evidence bundles**, and performs **AI / heuristic forensic triage with one-click rule authoring**.

![AEGIS Overview Command Center drilldown into Live System Topology](docs/screenshots/demo-overview-drilldown.gif)

> **Mock Mode vs. Live Linux CO-RE Mode:** All screenshots and animated GIFs in this README were captured in deterministic **Mock Mode** on Windows (displaying simulated `Ubuntu Linux 6.8 MOCK` telemetry) so the full workflow is reproducible without root privileges. Full kernel-level tracing, `BPF_MAP_TYPE_RINGBUF` streaming, `unlink_burst` ransomware detection, `bpf_send_signal`, and optional `lsm/file_open` enforcement execute natively on Linux via the compiled `libbpf` CO-RE agent (`src/kernel/core/`).

---

## Live Demo GIFs

### 1. Executive Overview → Scenario A Drilldown
Launches **A · Credential Stealer** (`strict` profile) with **`In-Kernel SIGKILL`** armed, showing real-time escalation from *System Nominal* to *Active Threat Detected — 1 critical chain flagged*, then drills straight into **Monitor** with `python3` red **`KILLED`**, `sh`/`echo` green **`RUNNING`**, and `fake_id_rsa` crimson dashed **`BLOCKED`**.

![AEGIS Overview to Monitor drilldown GIF](docs/screenshots/demo-overview-drilldown.gif)

### 2. Ransomware Burst Halted Early by In-Kernel `SIGKILL`
Switches to **Ransomware Watch** (`ransomware_watch`) with **`In-Kernel SIGKILL`** ON and runs **B · Ransomware Burst**. The `unlink_burst` policy triggers at deletion #3 (`doc_03.pdf`, `7 / 7` events), terminating `python3` in kernel space instead of letting it wipe 20+ files.

![AEGIS Ransomware Burst halted early by In-Kernel SIGKILL](docs/screenshots/demo-ransomware-containment.gif)

### 3. 5-Tab Workspace Navigation & Dual-Theme Parity
Smoothly navigates across **Overview**, **Monitor**, **Analytics**, **Rules**, and **Kernel**, then toggles between **Dark Carbon-Amber Mode** (`#141414` / `#F59E0B`) and **Light Mode** (`Sky Blue / Lilac / Electric Blue`).

![AEGIS 5-tab navigation and Dark/Light theme toggle GIF](docs/screenshots/demo-navigation-themes.gif)

---

## Screenshots

| Overview Command Center — Dark Carbon-Amber Mode | Overview Command Center — Sky/Lilac Light Mode |
| :---: | :---: |
| ![AEGIS Overview Command Center in Dark Mode](docs/screenshots/overview-dark.png) | ![AEGIS Overview Command Center in Light Mode](docs/screenshots/overview-light.png) |

| Monitor — Topology, Per-Edge `BLOCKED` & Forensics | Monitor — Ransomware Burst Halted (`doc_03.pdf`) |
| :---: | :---: |
| ![AEGIS Live Monitor with Scenario A topology and forensics](docs/screenshots/live-monitor-dark.png) | ![AEGIS Monitor showing Ransomware Burst halted at doc_03.pdf](docs/screenshots/monitor-ransomware-halted.png) |

| Analytics & Session Diff (Live Telemetry Charts) | Policy & Rule Studio (38 Rules & Custom Watch Rule) |
| :---: | :---: |
| ![AEGIS Analytics Live Charts and Session Diff](docs/screenshots/analytics-diff.png) | ![AEGIS Policy and Rule Studio with 38 active rules](docs/screenshots/rules-studio.png) |

| eBPF Kernel Inspector (CO-RE Maps, Benchmark & Watchdog) |
| :---: |
| ![AEGIS eBPF Kernel Inspector with benchmark and tracked PIDs](docs/screenshots/kernel-inspector.png) |

---

## Capabilities (Phases 1–5)

### Phase 5 — Executive Overview Command Center
- **Default `Overview` Landing Tab (`OverviewTab.jsx`):** Calm 12-column Bento command center presenting **Host Telemetry**, **Protection Status** (`eBPF CO-RE Sensor`, `In-Kernel SIGKILL`, `Canary Tripwires`, `Anti-Tamper Watchdog`), **Findings** (highest-severity threat, MITRE tag, Risk score, `Trace Blast Radius`), **Just Happened** live activity feed, and **Session Forensics** (**Causal Chain Preview**, `Processes`, `Files & Sockets`, deduplicated unique-PID `Blocked / Killed` counter, `Time-Travel Replay`, `Evidence Bundle (.zip)`).
- **Dynamic Hero Posture Strip:** Quiet nominal state (*System Nominal*) shifting to Amber/Crimson strictly on active threat, canary trip, or tamper events, with a deduplicated critical-chain count (`1 critical chain flagged` rather than raw row inflation).
- **Single-Click Drilldown:** Clicking any finding or `Inspect Active Threat →` switches directly to **Monitor** focused on the relevant PID/event.
- **Per-Edge `BLOCKED` Attribution:** Only edges/events that actually matched a blocking, `in_kernel_killed`, canary-trip, or tamper action render crimson dashed **`BLOCKED`** styling (`prefs.json` stays amber with no `BLOCKED` badge).

### Phase 4 & 4.5 — Containment Cleanup, Replay, Canaries, Watchdog & Tour
- **Single-Source Containment Bar (`Event Forensics`):** Removed duplicate kill/pause buttons from the topology header; **Event Forensics** is the sole containment bar featuring **`Freeze` / `Resume`** (`SIGSTOP`/`SIGCONT`), a **`600ms Hold-to-Kill`** safety button (`HoldToKillButton.jsx`), and **`Analyze Threat`**.
- **Canary / Honeypot Tripwires (`src/canary.py`):** Deploys zero-false-positive decoy credential files (`/tmp/.aegis_canary_id_rsa`, `/tmp/.aegis_canary_aws_creds` on Linux; simulated parity in Mock Mode). Any `openat`/`unlinkat` immediately fires `CRITICAL` (`CANARY TRIPPED`, risk `100`, `T1552`/`T1486`), dispatches webhook alerts, and honors `In-Kernel SIGKILL`.
- **Time-Travel Attack Replay (`FlightRecorder.jsx`):** Frame-by-frame debugger with **Step Back (`<`)**, **Play / Pause**, **Step Forward (`>`)**, timeline scrubber, playback speeds (`0.5x`, `1x`, `2x`), and **Return to Live**, deriving topology & inspector state at event *k* of *N* via memoized selectors.
- **Anti-Tamper Watchdog (`src/watchdog.py`):** Monitors `/proc/<aegis_pid>` inspection and unauthorized signals against AEGIS PIDs plus runtime SHA-256 integrity checks on `rules.yaml`. Supports simulated tamper testing (`POST /api/watchdog/simulate-tamper`).
- **5-Step Guided Walkthrough (`▷ Tour`, `GuidedTour.jsx`):** GPU-composited spotlight tour stepping through Event Stream, Live System Topology, Event Forensics & Containment, Time-Travel Flight Recorder, and Kernel Inspector.
- **Live Host Health Pill (`src/host_health.py`, `/api/host/health`):** Polls OS release, CPU, RAM, and uptime every 5s. Mock Mode displays a consistent **`Ubuntu Linux 6.8 MOCK`** chip across both `Overview` and `Kernel`.
- **Responsive Header & Cache Safety:** `TopHeader.jsx` fits cleanly at `1280×720`, `1440×900`, and `1920×1080` with zero clipping of `AUTO-FREEZE` or `▷ Tour`. Flask returns `Cache-Control: no-cache, no-store, must-revalidate` for `index.html` while keeping hashed `/assets/*` cacheable.

### Phase 3.5 — In-Kernel `SIGKILL`, Evidence Bundles & Overhead Benchmark
- **Synchronous In-Kernel `SIGKILL` (`bpf_send_signal(9)`):** Optional live-toggleable `in_kernel_kill` mode in `filter_config` that terminates violating PIDs directly in kernel space and tags events `IN-KERNEL KILLED`. Backed in CO-RE C by the **`unlink_burst`** per-PID sliding-window map (halts ransomware bursts at deletion #3) and protected credential signatures (including `.kdbx` vaults, `/etc/shadow`, and `memfd_create` fileless execution).
- **One-Click Forensic Evidence Bundle (`GET /api/sessions/<id>/bundle`):** Streams an in-memory `.zip` containing `incident_report.html`, `telemetry.json`, `triage_and_policy.yaml`, and **`MANIFEST.sha256`** for Chain of Custody verification.
- **Built-In eBPF Overhead Benchmark (`src/benchmark.py`, `POST /api/benchmark/run`):** Compares **Baseline (No Agent)**, **Userspace Filtering**, and **In-Kernel eBPF Map Filtering** with throughput, latency delta, noise drop %, and speedup (`18.15x faster` in Mock Mode simulation).

### Phases 1–3 — Intelligence, CO-RE Engine & Dual-Theme UI
- **Stateful Multi-Step Policies (`src/rules.py`, `src/rules.yaml`):** 38 rules across `Strict`, `Dev`, and `Ransomware Watch` including 5 built-in behavioral chains (`stateful_credential_exfiltration`, `stateful_ransomware_staging_wipe`, `stateful_reverse_shell_chain`, `stateful_fileless_ram_execution`, `stateful_iouring_stealth_exfil`).
- **Auto-Generated Least-Privilege Baseline Profiles (`Rules` tab):** Exports **AEGIS Baseline YAML** (hot-reloadable allowlist) and **Linux Seccomp JSON** (`SCMP_ACT_ERRNO` default-deny) from any clean session.
- **Webhook Alerts with Clickable Deep-Links (`src/alerts.py`):** Non-blocking, rate-limited Discord & Slack notifications linking directly to `/?session=<id>&event=<event_id>` and `/?session=<id>&pid=<pid>&triage=1`.
- **AI Forensic Triage & One-Click Rule Authoring (`src/triage.py`):** Supports `GEMINI_API_KEY` (`gemini-3.8-flash` default, overridable via `GEMINI_MODEL`) or `OPENAI_API_KEY` with a deterministic offline heuristic fallback.
- **Production `libbpf` CO-RE Agent (`src/kernel/core/`):** Ring Buffer streaming (`BPF_MAP_TYPE_RINGBUF`), `ignored_pids`, `filter_config`, `kernel_stats` per-CPU counters, `blocked_targets`, `unlink_burst`, `memfd_create`/`execveat`/`io_uring` probes, and optional `SEC("lsm/file_open")` hook.
- **5 Safe Attack Scenarios (`demo/`):** `A · Credential Stealer`, `B · Ransomware Burst`, `C · Reverse Shell Backdoor`, `D · Fileless Malware`, `E · io_uring Stealth`, plus `0 · Clean Calculator Baseline`.

---

## Project Structure

```text
xray-vision/
├── src/
│   ├── kernel/
│   │   ├── probes.c             # BCC fallback eBPF C probes (BPF_PERCPU_ARRAY, BPF_PERF_OUTPUT)
│   │   └── core/                # Production libbpf CO-RE Ring Buffer C agent
│   │       ├── aegis_common.h   # Shared structs, event IDs & block method enums
│   │       ├── aegis.bpf.c      # Ringbuf, filtering, unlink_burst, SIGSTOP/SIGKILL/LSM & evasion probes
│   │       ├── aegis_agent.c    # Userspace skeleton loader, JSON stdout stream, stdin map control
│   │       └── Makefile         # vmlinux, bpf, skel, aegis-agent build targets
│   ├── alerts.py                # Non-blocking Discord/Slack webhook dispatcher + deep-link embeds
│   ├── benchmark.py             # Built-in eBPF overhead benchmark (Linux openat / Mock micro-bench)
│   ├── canary.py                # Zero-false-positive honeypot canary tripwires manager
│   ├── cli.py                   # CLI entrypoint (run, attach, ui, report)
│   ├── collector.py             # Tri-engine collector (libbpf-core -> bcc -> mock) + Scenarios A–E/0
│   ├── controller.py            # Process signal control (SIGSTOP/SIGCONT/SIGKILL) & /proc inspector
│   ├── db.py                    # SQLite WAL flight recorder, session diff & print-ready HTML export
│   ├── host_health.py           # Live OS release, CPU, RAM & uptime sampler (/api/host/health)
│   ├── rules.py                 # Risk scoring, stateful sequence engine, baseline generator, RuleStore
│   ├── rules.yaml               # Built-in policies (38 rules), MITRE map & 5 stateful chains
│   ├── server.py                # Flask + Flask-SocketIO API, bundle zip & SPA server (no-cache index)
│   ├── triage.py                # Gemini/OpenAI AI forensic triage + offline heuristic fallback
│   └── watchdog.py              # Anti-tamper watchdog (AEGIS PID + rules.yaml SHA-256 guard)
├── frontend/
│   ├── package.json             # React 19, Vite 6, Tailwind CSS v4, Framer Motion, Lucide, Socket.IO
│   ├── vite.config.js           # Dev proxy (/api, /socket.io -> :5050) & dist build config
│   ├── src/
│   │   ├── index.css            # Dual-theme tokens, Border Beam, Living Status Orb, GPU motion
│   │   ├── lib/telemetry.js     # Pure filtering, kill-chain, execution-chain & raw kernel helpers
│   │   ├── hooks/useAegisTelemetry.js  # Batched Socket.IO hook, deep-link loader & unified state
│   │   └── components/          # NavRail, TopHeader, OverviewTab, TelemetryRibbon, EventStream,
│   │                            # LiveTopology, FlightRecorder, HoldToKillButton, GuidedTour,
│   │                            # AnalyticsTab, RulesTab, KernelTab, FreezeModal, TriageDrawer
│   └── dist/                    # Prebuilt production bundle served directly by Flask
├── demo/                        # Safe simulators (fake_calculator, ransomware_sim, revshell_sim,
│                                # fileless_sim, iouring_sim)
├── tests/                       # pytest suite (53 tests across rules, DB, Phases 1–5 & server)
├── docs/screenshots/            # Verified Phase 5 PNG screenshots & 3 looping demo GIFs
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
> **Ubuntu VM Kernel Rebuild Note:** After pulling or merging `v2.1-motion-and-kernel`, recompile the CO-RE eBPF object with `cd src/kernel/core && make` before launching in Live eBPF Mode—`src/kernel/core/aegis.bpf.c` was updated with the **`unlink_burst`** per-PID ransomware sliding-window map and `.kdbx` vault protection.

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

1. **0:00 – 0:45 | Executive Overview & Dual Themes:** Open `http://127.0.0.1:5050` on the **Overview** tab (*System Nominal*). Run **`▷ Tour`** briefly or toggle between **Dark Carbon-Amber** and **Sky/Lilac Light Mode**. Point out the live **Host Health Pill**, **Protection Status**, and **In-Kernel SIGKILL** switch.
2. **0:45 – 1:45 | Scenario A Drilldown & Per-Edge Containment:** Ensure **`In-Kernel SIGKILL`** is ON, select **`Strict`** + **`A · Credential Stealer`**, and click **`Run`**. Watch the Hero Posture Strip escalate to *Active Threat Detected — 1 critical chain flagged* (`Blocked / Killed: 1`). Click **`Inspect Active Threat →`** to jump into **Monitor**: `python3` is red **`KILLED`**, `sh`/`echo` stay green **`RUNNING`**, `fake_id_rsa` is crimson dashed **`BLOCKED`**, and `prefs.json` stays amber with no `BLOCKED` badge.
3. **1:45 – 2:45 | Ransomware Halted Early & Time-Travel Replay:** Switch Policy to **`Ransomware`**, run **`B · Ransomware Burst`**, and show the burst halted at **`doc_03.pdf`** (`7 / 7` events, `T1486`, `3-step stateful chain`). Use the bottom **Flight Recorder** (`<`, Play/Pause, `>`, scrubber) to replay the attack frame-by-frame.
4. **2:45 – 3:45 | AI Triage, Hold-to-Kill & Evidence Bundle:** Click **`Analyze Threat`** in the single-source Event Forensics bar to open AI/heuristic triage and **One-Click Apply Rule**. Download **`Evidence (.zip)`** and note the included `MANIFEST.sha256`.
5. **3:45 – 5:00 | Rules, Canaries, Watchdog & Kernel Benchmark:** Open **Analytics** (live charts & Session Diff), **Rules** (38 rules, Custom Watch Rule, **Generate Baseline Profile** YAML/Seccomp), and **Kernel** (run **`Run Benchmark`**, test **`Simulate Tamper`** in the Anti-Tamper Watchdog, and show active hooks + `tracked_pids` map).

---

## REST API & Socket.IO Reference

| Endpoint | Description |
|---|---|
| `GET /api/health` | Status, version (`3.0`), `mode` (`ebpf`/`mock`), `engine` (`libbpf-core`/`bcc`/`mock`) |
| `GET /api/host/health` | Live OS release, CPU load, memory usage, uptime, and `mock` indicator |
| `GET /api/profiles` | Available YAML profiles (`strict`, `dev`, `ransomware_watch`) |
| `GET /api/scenarios` | Built-in simulation scenarios (`A`–`E`) |
| `POST /api/session/start` | Launch command, attach PID, or run scenario (`speed`, `auto_freeze`) |
| `POST /api/session/<id>/stop` | Stop an active session |
| `POST /api/session/<id>/auto-freeze` | Toggle Auto-Freeze Defense live |
| `POST /api/session/<id>/speed` | Update playback speed (`0.25`–`4.0`) |
| `POST /api/process/<pid>/<action>` | Send `pause` (`SIGSTOP`), `resume` (`SIGCONT`), or `kill` (`SIGKILL`) |
| `GET /api/process/<pid>/internals` | Live `/proc/<pid>` or simulated PCB & open FD metadata |
| `GET /api/sessions` · `GET /api/sessions/<id>/events` | List sessions & retrieve ordered replay events |
| `GET /api/sessions/diff` | Compare two sessions or `?preset=clean_vs_infected` |
| `POST /api/sessions/<id>/generate-profile` | Generate AEGIS Baseline YAML & Linux Seccomp JSON |
| `GET /api/policies/baseline` · `POST /api/policies/apply-baseline` | Inspect or hot-reload generated baseline allowlist |
| `GET /api/sessions/<id>/export` | Export standalone print-ready HTML or JSON forensic report |
| `GET /api/sessions/<id>/bundle` | Download `.zip` Evidence Bundle (`incident_report.html`, `telemetry.json`, `triage_and_policy.yaml`, `MANIFEST.sha256`) |
| `GET /api/rules` · `POST /api/rules/toggle` · `POST /api/rules/add` · `POST /api/rules/apply-yaml` | Live Policy & Rule Studio + YAML hot-reload |
| `GET /api/canaries` · `POST /api/canaries/toggle` · `POST /api/canaries/simulate` | Arm/disarm Canary Tripwires and simulate canary hits |
| `GET /api/watchdog/status` · `POST /api/watchdog/simulate-tamper` · `POST /api/watchdog/ack` | Anti-Tamper Watchdog status, tamper simulation & acknowledgement |
| `GET /api/settings/webhook` · `POST /api/settings/webhook` · `POST /api/settings/webhook/test` | Discord/Slack webhook configuration, deep-link base URL & test alert |
| `POST /api/triage` | AI forensic triage (Gemini/OpenAI + heuristic fallback) & YAML rule authoring |
| `GET /api/kernel/status` · `POST /api/kernel/config` | Engine, LSM status, hook hits, ringbuf counters, `tracked_pids`, live filter/block/kill toggles |
| `POST /api/benchmark/run` | Run repeatable overhead benchmark (Baseline vs. Userspace vs. In-Kernel eBPF Map) |

**Deep-Link URL Params:** `/?session=<id>`, `/?session=<id>&event=<event_id>`, `/?session=<id>&pid=<pid>&triage=1`

**Socket.IO Events:**
- Server → Client: `server_status`, `session_started`, `telemetry_event`, `FREEZE_PROMPT`, `process_state`, `rules_updated`, `kernel_config_updated`, `kernel_stats_updated`, `canaries_updated`, `sensor_tamper`, `sensor_tamper_cleared`, `session_completed`
- Client → Server: `freeze_decision`

---

## Testing & Verification

```bash
# Full backend, stateful rules, baseline, canaries, watchdog, benchmark, bundle, deep-links, CO-RE & API suite
python -m pytest -v          # 53 passed

# Production React frontend build
cd frontend && npm run build
```

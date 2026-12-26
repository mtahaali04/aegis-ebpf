# AEGIS — Autonomous eBPF Guard & Inspection System

> **AEGIS** (*Autonomous eBPF Guard & Inspection System*) is a real-time Linux kernel security, observability, and runtime containment suite powered by **eBPF** and a **React 19 + Vite + Tailwind CSS v4 + Framer Motion** command center. It traces any target application at the syscall layer—exposing file reads, hidden child processes, file deletions, and outbound IPv4 connections—and supports **Auto-Freeze (`SIGSTOP`) containment**, **MITRE ATT&CK forensics**, **live `/proc` PCB & FD inspection**, **Session Diff (Clean vs. Infected)**, **live rule hot-reloading**, and **print-ready Executive Forensic Reports**.

![AEGIS Live Monitor — Dark Obsidian Mode](docs/screenshots/live-monitor-dark.png)

---

## Screenshots

| Auto-Freeze Containment Modal (`SIGSTOP` + Border Beam) | Live Monitor — Light Tactical Mode |
| :---: | :---: |
| ![AEGIS Auto-Freeze Containment Modal](docs/screenshots/auto-freeze-modal.png) | ![AEGIS Live Monitor — Light Tactical Mode](docs/screenshots/live-monitor-light.png) |

| Analytics & Session Diff (Clean vs. Infected) | eBPF Kernel Inspector |
| :---: | :---: |
| ![AEGIS Analytics & Session Diff](docs/screenshots/analytics-session-diff.png) | ![AEGIS eBPF Kernel Inspector](docs/screenshots/ebpf-kernel-inspector.png) |
| ![AEGIS Analytics & Session Diff](docs/screenshots/analytics-diff.png) | ![AEGIS eBPF Kernel Inspector](docs/screenshots/kernel-inspector.png) |

---

## Key Features & Architecture

### Obsidian & Tactical Amber Command Center
- **Full-Bleed Desktop Shell (`100vw × 100vh`)**: Left icon navigation rail (`Monitor`, `Analytics`, `Rules`, `Kernel`, theme toggle), single `52px` top command bar with expanded `CMD/PID` launcher, unified telemetry ribbon, split Event Stream / Live System Topology workspace, and docked DAW-style Flight Recorder bar.
- **Dual Theme Parity**: Default **Dark Obsidian** (`#09090B` → `#121318` gradient with subtle 6% radial amber ambient glow, `#121316` / `#191B20` layered elevation, `1px solid rgba(255,255,255,0.07)` hairlines) and toggleable **Light Tactical** mode (`#EAECEF` → `#F4F5F7` with crisp `#FFFFFF` elevated surfaces).
- **Typography**: `Plus Jakarta Sans` + `Inter` for UI chrome, `JetBrains Mono` with `font-variant-numeric: tabular-nums` for PIDs, timestamps, syscalls, file paths, and `/proc` metrics.

### Signature Visual & Motion Craft
- **Living Status Orb**: Animated multi-ring pulsing orb next to the `LIVE EBPF` / `MOCK MODE` badge that shifts smoothly with threat level (`SAFE` emerald → `SUSPICIOUS` amber → `MALICIOUS` crimson).
- **Border Beam**: Rotating CSS `@property --beam-angle` conic light-beam border around the **Auto-Freeze Containment Modal** and the **`Critical` KPI counter** whenever critical alerts are active.
- **Non-Intersecting Live System Topology (`LiveTopology.jsx`)**:
  - **DFS-Ordered Indented Process Lineage**: Processes stack in cycle-safe depth-first tree order with horizontal indentation by lineage depth (`eBPF Hub` → `python3` → `sh` → `echo`, `curl`) and resources grouped beside their owning process row.
  - **Collision-Free Edge Routing**: Shared `routeEdge()` router draws smooth cubic Béziers in the left hub gutter, rounded bottom-left elbow stems for parent → child links (zero lines crossing through process boxes), and horizontal row exits into an open right gutter for file/socket curves.
  - **Smart File-Burst Aggregation**: Rapid deletions/reads in the same directory collapse into a single `DIR BURST` card (e.g., `/tmp/xray_calc_sandbox/*` with file-count badge).
  - **Animated Flow & Containment**: Traveling SVG `<animateMotion>` data-flow pulses on active edges, wheel zoom (`0.6x`–`2.8x`), click-drag pan, `Reset View`, opaque centered `FROZEN` / `BLOCKED` containment badges, and strict `0.48` dimming floor on non-focused nodes.

### High-Frequency Real-Time Safety
- **Batched Socket.IO Ingestion**: Buffers incoming `telemetry_event` payloads and flushes every **50ms** inside React `useTransition` (deduplicated and sorted by event ID), plus race-free hydration on session start.
- **Capped Live Stream**: `EventStream.jsx` is memoized with stable keys and caps the live rendered table to the latest **250** matching rows so rapid bursts never stall interactions or SVG animations.
- **Accessibility**: Keyboard navigation (`Enter`/`Space` on rows, kill-chain stages, and KPIs), visible `:focus-visible` rings, focus trap and restoration on the Auto-Freeze modal, and `prefers-reduced-motion` support.

### 4 Dedicated Workspace Views & Bidirectional Interactivity
Every control is live and cross-filtered via unified React state:
1. **Live Monitor**:
   - **Attack Kill-Chain Stepper** (`01 Execution` / `02 Recon` / `03 Subprocess` / `04 Impact`) — click any stage to filter and jump.
   - **Blast Radius Zone Pills** (`/usr/lib`, `/tmp`, `~/.ssh`, `/etc`, `/app`) — toggle directory filtering with active amber rings.
   - **KPI Counter Filters** (`Critical`, `Files`, `Processes`, `Network`) synced with category filter pills.
   - **Event Stream ↔ Topology Sync**: Clicking a row spotlights its process, edge, and resource node while populating the **Event Forensics Inspector** (C-style raw call, rule ID, MITRE ATT&CK tag, execution chain, risk score) and **`/proc` PCB & FD Inspector** (`PID/PPID`, `UID/User`, kernel state `R/T/Z`, RSS MB, threads, open FDs). Clicking `eBPF Hub` opens the Kernel Inspector; clicking a process or resource node toggles filtering.
   - **Flight Recorder Timeline**: Clickable **Event Density Sparkline**, range scrubber, Play/Pause replay, **`0.5x / 1x / 2x`** playback speed, `Live Edge` reset, and collapsible **`>_ Raw Kernel`** trace drawer with **Copy Log**.
2. **Analytics & Session Diff**:
   - **Live Charts**: Syscalls/second area chart, syscall distribution donut (`openat`, `execve`, `tcp_v4_connect`, `unlinkat`), and stacked severity timeline.
   - **Session Diff**: Compare any two recorded sessions (or **Quick Compare: Clean vs. Infected**) with behavioral delta chips and side-by-side syscall lists.
3. **Policy & Rule Studio**:
   - Inspect all rules across `strict`, `dev`, and `ransomware_watch` profiles, toggle rules live without restarting the server, and hot-reload custom watch rules with MITRE ATT&CK tags.
4. **eBPF Kernel Inspector**:
   - Live counters for events processed, ring-buffer utilization, dropped events (`0`), tracked PIDs, active tracepoint/kprobe hooks, and the `BPF_HASH(tracked_pids)` table.

### Exports & Auto-Freeze Defense
- **Auto-Freeze Mode**: On any `CRITICAL` alert, AEGIS sends `SIGSTOP` (or pauses the mock gate), emits `FREEZE_PROMPT`, displays `FROZEN` barriers on topology edges, and opens the frosted-glass **Containment Modal** with **Kill Process (`SIGKILL`)** and **Resume & Allow (`SIGCONT`)**.
- **Executive Forensic Reports**: `GET /api/sessions/<id>/export?format=html` serves a standalone, print-ready (`@media print`) incident brief with threat verdict, kill-chain summary, embedded SVG topology, MITRE matrix, and critical/warning syscall ledger. JSON export is also supported.

---

## Project Structure

```text
xray-vision/
├── src/
│   ├── kernel/probes.c          # Verifier-safe eBPF C probes (BCC, BPF_PERCPU_ARRAY, BPF_PERF_OUTPUT)
│   ├── collector.py             # Dual-mode BCC / deterministic Mock collector + Scenarios A/B/C/0
│   ├── rules.py                 # Risk scoring, MITRE ATT&CK enrichment, RuleStore hot-reload engine
│   ├── rules.yaml               # Configurable security policies (strict, dev, ransomware_watch)
│   ├── db.py                    # SQLite WAL flight recorder, session diff & HTML/JSON report export
│   ├── controller.py            # Process signal control (SIGSTOP/SIGCONT/SIGKILL) & /proc inspector
│   ├── server.py                # Flask + Flask-SocketIO backend serving compiled frontend/dist SPA
│   └── cli.py                   # CLI entrypoint (run, attach, ui, report)
├── frontend/
│   ├── package.json             # React 19, Vite 6, Tailwind CSS v4, Framer Motion, Lucide, Socket.IO
│   ├── vite.config.js           # Dev proxy (/api, /socket.io -> :5050) & dist build config
│   ├── index.html               # Vite entry HTML (Inter, Plus Jakarta Sans, JetBrains Mono)
│   ├── src/
│   │   ├── index.css            # Obsidian Amber / Light Tactical tokens, Border Beam, Status Orb, radar
│   │   ├── lib/telemetry.js     # Pure telemetry, filtering, kill-chain & execution-chain helpers
│   │   ├── hooks/useAegisTelemetry.js  # 50ms batched Socket.IO hook & unified cross-panel state
│   │   ├── components/          # NavRail, TopHeader, TelemetryRibbon, EventStream, LiveTopology,
│   │   │                        # FlightRecorder, AnalyticsTab, RulesTab, KernelTab, FreezeModal
│   │   ├── App.jsx
│   │   └── main.jsx
│   └── dist/                    # Prebuilt production bundle served directly by Flask (no Node needed)
├── demo/                        # Safe attack simulators (fake_calculator, ransomware_sim, revshell_sim)
├── tests/                       # pytest unit & integration suite (20 tests)
├── docs/screenshots/            # Verified UI screenshots
├── requirements.txt
└── ARCHITECTURE.md
```

---

## Quick Start & Ubuntu VM Deployment

### 1. Run Immediately (No Node.js Required)
The compiled React bundle in `frontend/dist/` is served natively by Flask:

```bash
cd xray-vision
pip install -r requirements.txt

# Mock mode (works on Windows, macOS, or non-root Linux)
python -m src.cli ui --host 127.0.0.1 --port 5050 --mock
```
Open **`http://127.0.0.1:5050`**.

### 2. Real Linux eBPF Mode (Ubuntu VM)
```bash
sudo apt install -y bpfcc-tools python3-bpfcc linux-headers-$(uname -r)

# Launch web dashboard with live kernel tracing
sudo .venv/bin/python3 -m src.cli ui --host 0.0.0.0 --port 5050

# Or trace a target directly from the CLI
sudo .venv/bin/python3 -m src.cli run --profile strict --auto-freeze python3 demo/fake_calculator.py
sudo .venv/bin/python3 -m src.cli attach --pid <PID> --profile strict
sudo .venv/bin/python3 -m src.cli report --list
sudo .venv/bin/python3 -m src.cli report <SESSION_ID> --format html --output report.html
```

### 3. Frontend Development (Optional)
Only needed if modifying the React UI under `frontend/src/`:

```bash
cd frontend
npm install
npm run dev      # Starts Vite on http://127.0.0.1:5173 (proxies /api & /socket.io -> :5050)
npm run build    # Updates frontend/dist/ served by Flask
```

---

## 5-Minute Live Presentation Demo Script

1. **0:00 – 0:45 | Command Center & Theme Parity**
   - Open `http://127.0.0.1:5050` in **Dark Obsidian** mode, point out the **Living Status Orb**, expanded `CMD/PID` trace bar, and docked **Flight Recorder**.
   - Toggle **Dark / Light** in the bottom of the left rail to demonstrate full contrast parity across inputs, tables, and the `eBPF Hub` node.
2. **0:45 – 2:00 | Credential Stealer (`0.5x`) + Kill-Chain + Topology**
   - Set playback speed to **`0.5x`**, select **`A · Credential Stealer`**, and click **Run**.
   - Watch the **Kill-Chain Stepper** (`01` → `04`) light up, the `Critical` KPI counter activate its **Border Beam**, and data-flow pulses travel along the **DFS-indented Live System Topology** with zero edge-box overlap.
   - Click `02 Recon` or `~/.ssh` to filter the Event Stream, then click any row or process node to inspect **Event Forensics** (MITRE ATT&CK) and **`/proc` PCB & FDs**.
3. **2:00 – 3:00 | Ransomware Burst + Auto-Freeze Containment**
   - Toggle **`AUTO-FREEZE`** ON, select **`B · Ransomware Burst`**, and click **Run**.
   - When the frosted-glass **`CONTAINMENT ACTIVE — SIGSTOP`** modal appears with its rotating **Border Beam**, highlight the `PAUSED` / `FROZEN` badges behind the scrim and click **`Resume & Allow (SIGCONT)`**.
   - Click spikes on the **Event Density Sparkline** to jump directly to deletion-burst events.
4. **3:00 – 4:00 | Raw Kernel Drawer, Analytics & Session Diff**
   - Toggle **`Raw Kernel`** in the Flight Recorder bar to show raw eBPF trace lines and **Copy Log**.
   - Open **Analytics** to show the 3 live charts, then switch to **Session Diff: Clean vs. Infected** and click **Quick Compare: Clean vs. Infected**.
5. **4:00 – 5:00 | Live Rule Studio, Kernel Inspector & Report Export**
   - Open **Rules** to toggle a policy rule or add a custom watch rule live.
   - Open **Kernel** to show active hook hit counts, `BPF_HASH(tracked_pids)`, ring-buffer utilization, and **`0` dropped events**.
   - Return to **Monitor** and click **Report** to open the print-ready Executive Forensic Report.

---

## REST API & Socket.IO Reference

| Endpoint | Description |
|---|---|
| `GET /api/health` | Service status, version (`3.0`), mode (`ebpf` / `mock`), active sessions |
| `GET /api/profiles` | Available YAML policy profiles (`strict`, `dev`, `ransomware_watch`) |
| `GET /api/scenarios` | Built-in attack simulation scenarios (`A`, `B`, `C`) |
| `POST /api/session/start` | Launch command, attach PID, or run scenario (supports `speed`, `auto_freeze`) |
| `POST /api/session/<id>/stop` | Stop an active tracing session |
| `POST /api/session/<id>/auto-freeze` | Toggle Auto-Freeze Defense live for a session |
| `POST /api/session/<id>/speed` | Update playback speed (`0.25`–`4.0`, UI presets `0.5x / 1x / 2x`) |
| `POST /api/process/<pid>/<action>` | Send `pause` (`SIGSTOP`), `resume` (`SIGCONT`), or `kill` (`SIGKILL`) |
| `GET /api/process/<pid>/internals` | Live Linux `/proc/<pid>` or simulated PCB & open FD metadata |
| `GET /api/sessions` | List recorded SQLite sessions |
| `GET /api/sessions/<id>/events` | Retrieve session events and summary (for replay) |
| `GET /api/sessions/diff` | Compare two sessions or `?preset=clean_vs_infected` |
| `GET /api/sessions/<id>/export` | Export standalone print-ready HTML or JSON forensic report |
| `GET /api/rules` · `POST /api/rules/toggle` · `POST /api/rules/add` | Live Policy & Rule Studio API |
| `GET /api/kernel/status` | Active hooks, `tracked_pids` map, and ring-buffer health metrics |

**Socket.IO Events:**
- Server → Client: `server_status`, `session_started`, `telemetry_event`, `FREEZE_PROMPT`, `process_state`, `rules_updated`, `session_completed`
- Client → Server: `freeze_decision`

---

## Testing & Verification

```bash
# Backend, rules engine, DB, API & Socket.IO tests
pytest -v                # 20 unit & integration tests

# Production React frontend build
cd frontend && npm run build
```

# AEGIS — Autonomous eBPF Guard & Inspection System

> **AEGIS** (*Autonomous eBPF Guard & Inspection System*) is a presentation-grade Linux Operating Systems security and observability suite powered by eBPF. Features a **reactive full-page animated mesh**, **Functional Live System Topology** with animated syscall packets and containment barriers, **MITRE ATT&CK forensics**, **live `/proc` PCB & FD inspection**, **Session Diff (Clean vs. Infected)**, **slow-motion presentation controls**, **live rule hot-reloading**, and **print-ready Executive Forensic Reports**.

---

## Signature v3.0 Features
1. **Deep Forest Top Hero Banner (Reactive Animated SVG Mesh)**: Full-width editorial cover banner anchored at the top in both Dark and Light modes with 28 slow-drifting nodes connected by proximity hairlines. Pulses terracotta/red on `CRITICAL` events or Auto-Freeze triggers, with a **Pause/Resume Mesh** button (respecting `prefers-reduced-motion`).
2. **Functional Live System Topology**: 3-column animated SVG graph (`eBPF Kernel Hub` → active processes → sensitive files & outbound sockets) with animated dashed connectors, moving packet dots, **hover-to-highlight syscall path**, and crisp **FROZEN / BLOCKED containment barriers** across paused/killed edges.
3. **Live Attack Kill-Chain Stepper**: 4-stage progression bar (`01 Execution` → `02 File Recon` → `03 Subprocess / Shell` → `04 Exfiltration / Impact`) illuminating dynamically in real time and during timeline scrubbing.
4. **Filesystem "Blast Radius" Map**: Interactive directory telemetry strip (`/usr/lib`, `/tmp`, `~/.ssh`, `/etc`, `/app`) with live hit counters and click-to-filter support.
5. **Event Density Sparkline & `>_ Raw Kernel View` Drawer**: Clickable color-coded spike bar above the Flight Recorder scrubber plus a collapsible monospace terminal drawer displaying raw eBPF trace lines with **Copy Log**.
6. **Slow-Motion Playback Speed (`0.5x / 1x / 2x`)**: Controls both live scenario pacing and Flight Recorder replay speed (`POST /api/session/<id>/speed`).
7. **Live `/proc` PCB & FD Inspector**: Click any process node in the topology to inspect `PID / PPID`, `UID / User`, `Kernel State (R/S/T/Z)`, `RSS (MB)`, `Threads`, and **Open File Descriptors** (`GET /api/process/<pid>/internals`).
8. **Side-by-Side "Clean vs. Infected" Session Diff**: Inside **Analytics & Session Diff**, compare any two sessions (or click **Quick Compare: Clean vs. Infected**) to view behavioral deltas (`+N Hidden Child Processes`, `+N Sensitive File Reads`, `+N Outbound Sockets`).
9. **Print-Ready Executive Forensic Report**: `GET /api/sessions/<id>/export?format=html` renders a standalone, `@media print`-optimized Warm Alabaster incident brief with Threat Verdict, Kill-Chain Summary, embedded SVG System Topology, MITRE ATT&CK matrix, and Critical/Warning syscall ledger.

---

## Prerequisites & Quick Start

```bash
cd xray-vision
pip install -r requirements.txt
pytest -v

# Start dashboard (auto-selects Live eBPF on root Linux, Mock Mode elsewhere)
python -m src.cli ui --host 127.0.0.1 --port 5050 --mock
```
Open **`http://127.0.0.1:5050`**.

For real Linux kernel tracing:
```bash
sudo apt install -y bpfcc-tools python3-bpfcc linux-headers-$(uname -r)
sudo python -m src.cli run --profile strict --auto-freeze python3 demo/fake_calculator.py
```

---

## 5-Minute Live Presentation Demo Script

1. **0:00 – 0:45 | Hero Banner & Theme Contrast**
   - Open `http://127.0.0.1:5050` showing the **Deep Forest Hero Mesh** and toggle **Light / Dark** to showcase the Warm Alabaster content surface anchored beneath the dark cover banner.
   - Briefly toggle **Pause Mesh** / **Resume Mesh**.
2. **0:45 – 2:00 | Slow-Motion Credential Stealer (`0.5x`) + Kill-Chain + Topology**
   - Set **Playback Speed** to **`0.5x`**, select **Scenario A — Credential Stealer**, and click **Run Scenario**.
   - Watch the **Kill-Chain Stepper** light up stage by stage, the **Hero Mesh** pulse red on `.ssh/fake_id_rsa`, and packets travel across the **Live System Topology**.
   - Hover a node to highlight its syscall path; click `python3` to open the **`/proc` PCB & FD Inspector** showing live RSS memory, threads, and open FDs.
   - Click `~/.ssh` in the **Blast Radius Map** to filter the Event Stream instantly.
3. **2:00 – 3:00 | Ransomware Burst + Auto-Freeze Containment Barrier**
   - Select **Scenario B — Ransomware Burst**, toggle **Auto-Freeze Defense ON**, and click **Run Scenario**.
   - When the **Containment Modal** triggers (`SIGSTOP`), notice the **FROZEN** barrier drawn directly across the offending node's edges in the topology and the **MITRE ATT&CK** tag in the modal.
   - Click **Resume & Allow PID (`SIGCONT`)** to let all 22 deletions finish and jump directly to spikes via the **Event Density Sparkline**.
4. **3:00 – 3:50 | `>_ Raw Kernel View` & Session Diff**
   - Open **`>_ Raw Kernel View`** in the Flight Recorder bar to show terminal-grade eBPF trace lines with **Copy Log**.
   - Switch to **Analytics & Session Diff** → **Session Diff: Clean vs. Infected** → click **Quick Compare: Clean vs. Infected** to spotlight the exact delta badges.
5. **3:50 – 5:00 | Live Rule Studio, eBPF Inspector & Executive Report**
   - Open **Policy & Rule Studio** and add a custom watch rule live (zero server restart).
   - Open **eBPF Kernel Inspector** to show live hook hits, `tracked_pids` hash map, `BPF_PERCPU_ARRAY` 512B stack safety, and **`0` dropped events**.
   - Return to **Live Monitor** and click **Export Report** to open the print-ready Warm Alabaster Executive Forensic Report.

---

## REST API Reference
| Endpoint | Description |
|---|---|
| `GET /api/health` | Service status, version (`3.0`), mode (`ebpf` / `mock`) |
| `GET /api/scenarios` | Attack simulation scenarios (A, B, C) |
| `POST /api/session/start` | Launch command, attach PID, or run scenario (supports `speed`) |
| `POST /api/session/<id>/speed` | Update playback speed (`0.5` / `1` / `2`) live mid-session |
| `GET /api/process/<pid>/internals` | Live `/proc/<pid>` or simulated PCB & FD inspector |
| `GET /api/sessions/diff` | Compare two sessions or `?preset=clean_vs_infected` |
| `GET /api/rules` / `POST /api/rules/toggle` / `POST /api/rules/add` | Live Policy & Rule Studio API |
| `GET /api/kernel/status` | Active hooks, `tracked_pids` map, ring buffer metrics |
| `GET /api/sessions/<id>/export` | Print-ready Executive HTML or JSON forensic report |

---

## Testing
```bash
pytest -v   # 19 unit & integration tests
```

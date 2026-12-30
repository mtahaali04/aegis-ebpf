# AEGIS — Architecture Deep Dive

This document details the **AEGIS** (*Autonomous eBPF Guard & Inspection System*) kernel-to-user-space telemetry pipeline, `libbpf` CO-RE ring-buffer design, BCC fallback and deterministic Mock Mode parity, stateful policy evaluation, autonomous containment subsystems (in-kernel `SIGSTOP`/`SIGKILL`, LSM, Auto-Freeze, Canary Tripwires, Anti-Tamper Watchdog), AI/heuristic forensic triage, Chain-of-Custody evidence bundles, and the full REST/Socket.IO contract.

---

## 1. End-to-End Architecture

```mermaid
flowchart TB
    subgraph Kernel["Linux Kernel Space (libbpf CO-RE: src/kernel/core/aegis.bpf.c)"]
        FORK["tp/sched/sched_process_fork"]
        EXIT["tp/sched/sched_process_exit"]
        OPEN["tp/syscalls/sys_enter_openat"]
        EXEC["tp/syscalls/sys_enter_execve"]
        UNLINK["tp/syscalls/sys_enter_unlinkat"]
        TCP["kprobe/tcp_v4_connect"]
        EVASION["memfd_create / execveat /\nio_uring_submit_req"]
        LSM["lsm/file_open (optional)\n-EPERM enforcement"]
        PIDS["BPF_HASH: tracked_pids & ignored_pids"]
        CFG["BPF_ARRAY: filter_config\n(filtering, blocking, kill)"]
        BURST["BPF_HASH: unlink_burst\n(per-PID deletion window)"]
        BLOCK["BPF_HASH: blocked_targets"]
        STATS["BPF_PERCPU_ARRAY: kernel_stats"]
        RB["BPF_MAP_TYPE_RINGBUF: rb"]

        FORK -->|inherit child PID| PIDS
        EXIT -->|prune exiting TGID| PIDS
        OPEN & EXEC & UNLINK & TCP & EVASION -->|filter & check config| PIDS
        OPEN & EXEC & UNLINK & TCP & EVASION --> CFG
        UNLINK --> BURST
        OPEN & LSM --> BLOCK
        OPEN & EXEC & UNLINK & TCP & EVASION -->|bpf_ringbuf_reserve| RB
        OPEN & EXEC & UNLINK & TCP & EVASION --> STATS
    end

    subgraph Collector["Tri-Engine Collector (src/collector.py)"]
        CORE["1. libbpf-core Agent\n(aegis-agent JSON stdout / stdin cmd)"]
        BCC["2. BCC Fallback\n(src/kernel/probes.c perf_buffer)"]
        MOCK["3. Deterministic Mock Mode\n(Windows/macOS/non-root + Scenarios A-E/0)"]
    end

    subgraph Core["Detection, Defense, Intelligence & Persistence"]
        RULES["RuleEngine & Stateful Correlator\n(src/rules.py + rules.yaml)"]
        CANARY["Canary Tripwires\n(src/canary.py)"]
        WATCHDOG["Anti-Tamper Watchdog\n(src/watchdog.py)"]
        CTRL["ProcessController\n(SIGSTOP/SIGCONT/SIGKILL & /proc)"]
        ALERTS["Webhook Dispatcher\n(src/alerts.py + deep-links)"]
        TRIAGE["AI / Heuristic Triage\n(src/triage.py)"]
        BENCH["Overhead Benchmark\n(src/benchmark.py)"]
        HEALTH["Host Health Sampler\n(src/host_health.py)"]
        DB["FlightRecorderDB\n(SQLite WAL + .zip MANIFEST.sha256)"]
        SRV["Flask + Flask-SocketIO\n(src/server.py)"]
    end

    subgraph Client["React 19 Command Center (frontend/dist/)"]
        WS["Batched Socket.IO Client\n(useAegisTelemetry.js)"]
        TABS["Overview · Monitor · Analytics\nRules · Kernel · Guided Tour"]
        MODAL["Freeze Modal & Triage Drawer"]
    end

    RB --> CORE
    CORE & BCC & MOCK --> RULES
    CANARY --> RULES
    WATCHDOG --> SRV
    RULES -->|"CRITICAL + auto_freeze / kill"| CTRL
    RULES -->|"CRITICAL webhook"| ALERTS
    RULES --> DB
    RULES --> SRV
    CTRL -->|"FREEZE_PROMPT / process_state"| SRV
    TRIAGE & BENCH & HEALTH --> SRV
    SRV <-->|"REST + WebSocket"| WS
    WS --> TABS
    WS --> MODAL
```

---

## 2. Tri-Engine Telemetry Strategy (`src/collector.py`)

AEGIS selects the highest-capability available engine automatically at startup:

1. **`libbpf-core` (Primary Linux Production Engine):** Spawns the compiled `src/kernel/core/aegis-agent` binary, reads strictly ordered JSON event lines and periodic `kernel_stats` snapshots from `stdout`, and writes live BPF map toggle commands (`filter_config`, `ignored_pids`, `blocked_targets`) to `stdin`.
2. **`bcc` (Legacy Linux Fallback):** Loads `src/kernel/probes.c` via `bcc.BPF` using `BPF_PERCPU_ARRAY(event_scratch)` and `BPF_PERF_OUTPUT(events)` if `aegis-agent` is not yet compiled.
3. **`mock` (Cross-Platform Deterministic Simulator):** Automatically activates on Windows, macOS, or non-root Linux (or with `--mock`), mirroring real kernel telemetry, `unlink_burst` halting, `in_kernel_kill` enforcement, `/proc` snapshots, and Scenarios `A`–`E`/`0`.

---

## 3. Production `libbpf` CO-RE Agent (`src/kernel/core/`)

### Hooks (`aegis.bpf.c`)
| Hook | Section | Purpose |
|---|---|---|
| `sched_process_fork` | `tp/sched/sched_process_fork` | Propagates `tracked_pids` from parent to child immediately at fork time |
| `sched_process_exit` | `tp/sched/sched_process_exit` | Emits exit event and prunes exiting TGID |
| `sys_enter_openat` | `tp/syscalls/sys_enter_openat` | File open telemetry, benign prefix filtering, sensitive/canary checks, optional `bpf_send_signal` |
| `sys_enter_execve` | `tp/syscalls/sys_enter_execve` | Child binary execution and `argv[1]` capture |
| `sys_enter_unlinkat` | `tp/syscalls/sys_enter_unlinkat` | File deletion capture + **`unlink_burst`** per-PID ransomware sliding-window detection |
| `tcp_v4_connect` | `kprobe/tcp_v4_connect` | Safely reads IPv4 `sockaddr_in` destination IP and port via `bpf_probe_read_kernel` |
| `sys_enter_memfd_create` | `tp/syscalls/sys_enter_memfd_create` | Fileless RAM payload creation (`MITRE T1620`) |
| `sys_enter_execveat` | `tp/syscalls/sys_enter_execveat` | Fileless execution detection (`MITRE T1620`) |
| `io_uring_submit_req` | `tp/io_uring/io_uring_submit_req` | Async `io_uring` syscall evasion detection (`MITRE T1562.001`) |
| `file_open` (LSM) | `lsm/file_open` | Optional `-EPERM` block hook; autoloaded **only** if `/sys/kernel/security/lsm` contains `bpf` |

### BPF Maps & Verifier Safety
- **`rb` (`BPF_MAP_TYPE_RINGBUF`):** Zero-copy, strictly ordered event stream to user space.
- **`tracked_pids` (`BPF_MAP_TYPE_HASH`, max 4096):** Active target PID tree allowlist.
- **`ignored_pids` (`BPF_MAP_TYPE_HASH`):** Suppresses AEGIS self-noise *before* `bpf_ringbuf_reserve()`.
- **`filter_config` (`BPF_MAP_TYPE_ARRAY`, 1 entry):** Live toggles for `filtering_enabled`, `in_kernel_blocking`, and `in_kernel_kill`.
- **`blocked_targets` (`BPF_MAP_TYPE_HASH`):** Sensitive paths (including `.ssh`, `.env`, `.kdbx`, canaries) checked directly inside kernel probes.
- **`unlink_burst` (`BPF_MAP_TYPE_HASH`, max 4096):** Tracks per-PID rapid `unlinkat` counts and window timestamps to halt ransomware staging/wiping directly in kernel space.
- **`kernel_stats` (`BPF_MAP_TYPE_PERCPU_ARRAY`, 1 entry):** Lock-free per-CPU counters for `events_emitted`, `events_filtered`, `ringbuf_drops`, `in_kernel_blocks`, and `in_kernel_kills`.
- **`path_scratch` & `key_scratch` (`BPF_MAP_TYPE_PERCPU_ARRAY`):** Keeps large string/key buffers off the **512-byte eBPF kernel stack**.

---

## 4. Detection, Containment & Intelligence Subsystems

### Stateful Multi-Step Rule Engine (`src/rules.py`, `src/rules.yaml`)
- **38 built-in rules** across `strict`, `dev`, and `ransomware_watch`, live-editable via `RuleStore` with instant hot-reload (`POST /api/rules/toggle`, `/add`, `/apply-yaml`).
- **5 stateful sliding-window chains** correlated per PID/process tree (`rule_type: "stateful"`, recording contributing `matched_steps`):
  1. `stateful_credential_exfiltration` (`T1552 → T1041`)
  2. `stateful_ransomware_staging_wipe` (`T1486`, 3+ `unlinkat` calls in short window)
  3. `stateful_reverse_shell_chain` (`T1059.004 → T1071`)
  4. `stateful_fileless_ram_execution` (`T1620`, `memfd_create → execveat`)
  5. `stateful_iouring_stealth_exfil` (`T1562.001 → T1041`)
- **Baseline Profile Generator:** Derives an **AEGIS Baseline YAML** allowlist and **Linux Seccomp JSON** (`SCMP_ACT_ERRNO` default-deny) profile from any clean session.

### Dual Containment Modes (`src/controller.py` + `aegis.bpf.c`)
- **In-Kernel `SIGKILL` (`in_kernel_kill`):** Terminates offending PIDs synchronously at policy trigger (`bpf_send_signal(9)` on Linux; halts mock scenario burst immediately at the triggering violation).
- **Auto-Freeze Defense (`SIGSTOP`):** Freezes offending PIDs (or closes mock `threading.Event` gates), emits `FREEZE_PROMPT`, and allows operator `SIGCONT` (with PID allow-listing to prevent modal fatigue) or `SIGKILL`.
- **Single-Source UI Containment:** The **Event Forensics** bar owns `Freeze`/`Resume`, `600ms Hold-to-Kill` (`HoldToKillButton.jsx`), and `Analyze Threat`.

### Canary Tripwires (`src/canary.py`) & Anti-Tamper Watchdog (`src/watchdog.py`)
- **Canary Tripwires:** Places harmless decoy credential files (Linux `/tmp/.aegis_canary_*`; simulated in Mock Mode). Any access fires `CRITICAL` (`CANARY TRIPPED`, risk `100`), notifies webhooks, and honors `in_kernel_kill` / `AUTO-FREEZE`.
- **Anti-Tamper Watchdog:** Tracks AEGIS server/agent PIDs against unauthorized inspection/signals and checks `rules.yaml` SHA-256 integrity. Emits `sensor_tamper` / `sensor_tamper_cleared` events and honors `in_kernel_kill` / `AUTO-FREEZE` on simulated or detected tampering.

### AI Forensic Triage, Alerts & Benchmark
- **`src/triage.py`:** Uses `GEMINI_API_KEY` (default `gemini-3.8-flash`, overridable via `GEMINI_MODEL`, automatic fallback chain) or `OPENAI_API_KEY`, falling back cleanly to a deterministic offline heuristic analyzer returning risk score, executive summary, narrative, and applicable YAML rules.
- **`src/alerts.py`:** Async rate-limited (5s cooldown per rule+PID) Discord/Slack webhook dispatcher embedding deep-links (`/?session=<id>&event=<event_id>`, `/?session=<id>&pid=<pid>&triage=1`). Runtime secrets live exclusively in git-ignored `.env`.
- **`src/benchmark.py`:** Runs repeatable syscall/filtering micro-benchmarks comparing Baseline, Userspace Filtering, and In-Kernel eBPF Map Filtering (clearly labeled as simulated in Mock Mode).

---

## 5. SQLite Flight Recorder & Evidence Bundles (`src/db.py`)

```mermaid
erDiagram
    SESSIONS ||--o{ EVENTS : records
    SESSIONS {
        TEXT id PK
        TEXT command
        INTEGER target_pid
        TEXT profile
        TEXT mode
        INTEGER auto_freeze
        TEXT status
        TEXT risk_level
        TEXT started_at
        TEXT ended_at
    }
    EVENTS {
        INTEGER id PK
        TEXT session_id FK
        TEXT timestamp
        INTEGER timestamp_ms
        INTEGER pid
        INTEGER ppid
        TEXT comm
        TEXT category
        TEXT syscall
        TEXT target
        TEXT details_json
        TEXT severity
        INTEGER risk_score
        TEXT rule_matched
        TEXT reason
    }
```

- Uses `PRAGMA journal_mode=WAL` and `PRAGMA foreign_keys=ON` for safe concurrent collector, REST, and WebSocket access.
- Supports session diffing (`GET /api/sessions/diff`), standalone HTML/JSON export (`GET /api/sessions/<id>/export`), and in-memory **Forensic Evidence Bundles** (`GET /api/sessions/<id>/bundle`) containing `incident_report.html`, `telemetry.json`, `triage_and_policy.yaml`, and **`MANIFEST.sha256`**.

---

## 6. REST API & Socket.IO Contract

### REST Endpoints (`src/server.py`)
| Method | Route | Purpose |
|---|---|---|
| `GET` | `/` · `/<path:asset_path>` | Serve Vite React SPA (`index.html` sent with `no-cache, no-store, must-revalidate`) |
| `GET` | `/api/health` | Server health, version (`3.0`), `mode`, `engine` (`libbpf-core`/`bcc`/`mock`) |
| `GET` | `/api/host/health` | Host OS release, CPU load, memory usage, uptime, `mock` flag |
| `GET` | `/api/profiles` | Policy profiles (`strict`, `dev`, `ransomware_watch`) |
| `GET` | `/api/scenarios` | Built-in simulation scenarios (`A`–`E`) |
| `POST` | `/api/session/start` | Start tracing a command, attach a PID, or launch a scenario |
| `POST` | `/api/session/<id>/stop` | Stop an active session collector |
| `POST` | `/api/session/<id>/auto-freeze` | Toggle Auto-Freeze Defense live |
| `POST` | `/api/session/<id>/speed` | Update playback speed (`0.25`–`4.0`) |
| `POST` | `/api/process/<pid>/<action>` | Dispatch `pause` (`SIGSTOP`), `resume` (`SIGCONT`), or `kill` (`SIGKILL`) |
| `GET` | `/api/process/<pid>/internals` | Live `/proc/<pid>` or simulated PCB & open FD metadata |
| `GET` | `/api/sessions` | List recorded sessions with aggregate counts |
| `GET` | `/api/sessions/<id>/events` | Ordered replay events (supports `category` & `severity` filters) |
| `GET` | `/api/sessions/diff` | Compare two sessions or `?preset=clean_vs_infected` |
| `POST` | `/api/sessions/<id>/generate-profile` | Generate AEGIS Baseline YAML & Linux Seccomp JSON |
| `GET` / `POST` | `/api/policies/baseline` · `/api/policies/apply-baseline` | Inspect or hot-reload baseline allowlist |
| `GET` | `/api/sessions/<id>/export` | Export standalone HTML or JSON forensic report |
| `GET` | `/api/sessions/<id>/bundle` | Download `.zip` Evidence Bundle with `MANIFEST.sha256` |
| `GET` / `POST` | `/api/rules` · `/toggle` · `/add` · `/apply-yaml` | Live Policy & Rule Studio CRUD + YAML hot-reload |
| `GET` / `POST` | `/api/canaries` · `/toggle` · `/simulate` | Canary Tripwire state, arm/disarm, and mock trip trigger |
| `GET` / `POST` | `/api/watchdog/status` · `/simulate-tamper` · `/ack` | Anti-Tamper Watchdog telemetry, simulation & acknowledgement |
| `GET` / `POST` | `/api/settings/webhook` · `/test` | Discord/Slack webhook configuration & deep-link test alert |
| `POST` | `/api/triage` | AI / heuristic forensic triage & recommended YAML rules |
| `GET` / `POST` | `/api/kernel/status` · `/api/kernel/config` | Kernel engine, LSM state, hooks, counters, `tracked_pids`, live toggles |
| `POST` | `/api/benchmark/run` | Overhead benchmark (Baseline vs. Userspace vs. In-Kernel eBPF Map) |

### Socket.IO Events
- **Server → Client:** `server_status`, `session_started`, `telemetry_event`, `FREEZE_PROMPT`, `process_state`, `rules_updated`, `kernel_config_updated`, `kernel_stats_updated`, `canaries_updated`, `sensor_tamper`, `sensor_tamper_cleared`, `session_completed`
- **Client → Server:** `freeze_decision`

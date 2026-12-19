# X-Ray Vision — Architecture Deep Dive

This document details the kernel-to-user-space telemetry pipeline, eBPF verifier-safety design, security policy evaluation, Auto-Freeze defense state machine, and SQLite flight-recorder storage model.

---

## 1. End-to-End Architecture

```mermaid
flowchart TB
    subgraph Kernel["Linux Kernel Space (eBPF / BCC)"]
        FORK["tracepoint: sched_process_fork"]
        EXIT["tracepoint: sched_process_exit"]
        OPEN["tracepoint: sys_enter_openat"]
        EXEC["tracepoint: sys_enter_execve"]
        UNLINK["tracepoint: sys_enter_unlinkat"]
        TCP["kprobe: tcp_v4_connect"]
        PIDS["BPF_HASH: tracked_pids\n(u32 pid -> u8 1, max 4096)"]
        SCRATCH["BPF_PERCPU_ARRAY: event_scratch\n(per-CPU struct event_t)"]
        PERF["BPF_PERF_OUTPUT: events"]

        FORK -->|inherit child PID| PIDS
        EXIT -->|prune exiting TGID| PIDS
        OPEN & EXEC & UNLINK & TCP -->|filter & inherit| PIDS
        OPEN & EXEC & UNLINK & TCP & EXIT --> SCRATCH
        SCRATCH -->|perf_submit| PERF
    end

    subgraph Collector["User-Space Collector (src/collector.py)"]
        EBPF_MODE["Live BCC Mode\nperf_buffer_poll()"]
        MOCK_MODE["Deterministic Mock Mode\n(non-Linux / --mock fallback)"]
    end

    subgraph Core["Detection, Defense & Persistence"]
        RULES["RuleEngine\n(src/rules.py + rules.yaml)"]
        CTRL["ProcessController\n(SIGSTOP/SIGCONT/SIGKILL\n& mock threading.Event gates)"]
        DB["FlightRecorderDB\n(SQLite WAL: xray_sessions.db)"]
        SRV["Flask + Flask-SocketIO\n(src/server.py)"]
    end

    subgraph Client["Web Dashboard (frontend/)"]
        WS["Socket.IO Client\n(+ HTTP polling fallback)"]
        UI["KPI Strip · Event Stream\nSVG Process Tree · Scrubber"]
        MODAL["Auto-Freeze Modal"]
    end

    PERF --> EBPF_MODE
    EBPF_MODE --> RULES
    MOCK_MODE --> RULES
    RULES -->|"CRITICAL + auto_freeze"| CTRL
    RULES --> DB
    RULES --> SRV
    CTRL -->|"FREEZE_PROMPT"| SRV
    SRV <-->|"REST + WebSocket"| WS
    WS --> UI
    WS --> MODAL
```

---

## 2. eBPF Kernel Probes (`src/kernel/probes.c`)

### Hook Selection
| Hook | Mechanism | Captured Data |
|---|---|---|
| `sched:sched_process_fork` | Tracepoint | Propagates tracking from `parent_pid` to `child_pid` immediately at fork time so no early child syscall is missed |
| `sched:sched_process_exit` | Tracepoint | Emits `EVENT_EXIT` when the thread group leader exits and removes its PID from `tracked_pids` |
| `syscalls:sys_enter_openat` | Tracepoint | `pid`, `ppid`, `uid`, `comm`, `filename`, `flags` |
| `syscalls:sys_enter_execve` | Tracepoint | `pid`, `ppid`, `uid`, `comm`, binary `filename`, and first CLI argument (`argv[1]`) |
| `tcp_v4_connect` | Kprobe | Safely reads `struct sockaddr_in` from `uaddr` via `bpf_probe_read_kernel` to extract IPv4 `daddr` and `bpf_ntohs(dport)` |
| `syscalls:sys_enter_unlinkat` | Tracepoint | `pid`, `ppid`, `uid`, `comm`, target `pathname`, and `flag` |

### Verifier Safety & the 512-Byte Stack Limit
The Linux eBPF verifier enforces a strict **512-byte stack limit** per program. Because `struct event_t` holds `filename[256]`, `args[128]`, `comm[16]`, and metadata (~440+ bytes total), allocating it directly on the stack risks verifier rejection alongside local variables like `struct sockaddr_in`.

X-Ray Vision solves this using a **per-CPU array map**:
```c
BPF_PERCPU_ARRAY(event_scratch, struct event_t, 1);
```
Every CPU gets its own isolated zero-overhead scratch slot (no lock contention, zero preemption race across CPUs), keeping stack usage minimal across all six probes.

### Dynamic Process Lineage Tracking
`tracked_pids` (`BPF_HASH(tracked_pids, u32, u8, 4096)`) serves as the single kernel-side allowlist:
1. User space inserts the root target PID into `tracked_pids`.
2. `sched_process_fork` immediately inserts every forked child PID.
3. As a defense-in-depth fallback, `is_tracked_or_inherit()` also inspects `task->real_parent->tgid` and inserts any untracked child whose parent is already tracked.
4. `sched_process_exit` deletes the TGID only when `pid == tid` (thread group leader exit) to avoid premature removal while sibling threads are still active.

---

## 3. Auto-Freeze Defense State Machine

```mermaid
stateDiagram-v2
    [*] --> Running: Session starts
    Running --> Evaluated: Syscall event arrives
    Evaluated --> Running: INFO / WARNING (stream + store)
    Evaluated --> Paused: CRITICAL & auto_freeze=ON\n& PID not allow-listed
    Paused --> FreezePrompt: Send SIGSTOP (or close mock gate)\nEmit FREEZE_PROMPT
    FreezePrompt --> Running: User clicks "Resume & Allow PID"\n(SIGCONT + add PID to allow-list)
    FreezePrompt --> Killed: User clicks "Kill Process"\n(SIGKILL / terminate)
    Running --> Killed: Manual Kill button
    Running --> Completed: Target exits cleanly
    Killed --> [*]
    Completed --> [*]
```

### Dual-Mode Gate Parity
In `src/controller.py`, each registered PID holds both:
- Real OS signal dispatch (`os.kill(pid, signal.SIGSTOP / SIGCONT / SIGKILL)` on POSIX)
- A `threading.Event` pause gate

In `--mock` mode, the collector thread blocks on `controller.wait_if_paused(pid)` before advancing to the next event. Clicking **Pause**, **Resume**, or **Kill** (or hitting **Auto-Freeze**) produces identical behavioral semantics on Windows, macOS, and Linux.

### Avoiding Modal Fatigue
When an operator clicks **Resume & Allow PID** inside the `FREEZE_PROMPT` modal, that specific PID is added to `_allowlisted_pids` for the remainder of the session so subsequent critical alerts from the same approved PID are still logged and scored as `CRITICAL` without spamming back-to-back modal interruptions. Any *other* spawned child PID that triggers a `CRITICAL` rule is still automatically frozen.

---

## 4. Rule Engine (`src/rules.py` & `src/rules.yaml`)

Each normalized event passes through `RuleEngine.evaluate(event)` and is enriched with:
- `severity`: `INFO` | `WARNING` | `CRITICAL`
- `risk_score`: integer `0–100`
- `rule_matched`: machine-readable rule identifier (e.g., `sensitive_path_critical`, `suspicious_outbound_port`, `rapid_deletion_burst`)
- `reason`: concise human-readable forensic explanation

### Rolling Deletion Burst Window
Deletion bursts are evaluated with a `collections.deque[int]` storing event timestamps (`timestamp_ms`). Events older than `window_seconds * 1000` are evicted on every `unlinkat` check; once `len(deque) >= max_deletes`, the event escalates to `CRITICAL` (`rapid_deletion_burst`). Using event `timestamp_ms` keeps tests deterministic with zero `sleep()` calls.

---

## 5. SQLite Flight Recorder Schema (`src/db.py`)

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

- Configured with `PRAGMA journal_mode=WAL` and `PRAGMA foreign_keys=ON` for safe concurrent reads/writes between the collector thread, REST handlers, and Socket.IO emitter.
- Indexed on `(session_id, id)` for fast ordered flight-recorder replay and timeline scrubbing, and `(session_id, severity)` for alert filtering.
- Supports both structured **JSON** export and print-ready standalone **HTML** forensic reports with embedded Warm Alabaster styling.

---

## 6. REST API & Socket.IO Event Contract

### REST Endpoints
| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/health` | Server health, active mode (`ebpf` / `mock`), eBPF availability reason |
| `GET` | `/api/profiles` | List policy profiles & descriptions |
| `POST` | `/api/session/start` | Start tracing a command, attach a PID, or launch Demo Simulator |
| `POST` | `/api/session/<id>/stop` | Stop an active session collector |
| `POST` | `/api/session/<id>/auto-freeze` | Toggle Auto-Freeze Defense live during a session |
| `POST` | `/api/process/<pid>/<action>` | Send `pause`, `resume`, or `kill` to a PID |
| `GET` | `/api/sessions` | List recorded sessions with aggregate counts |
| `GET` | `/api/sessions/<id>/events` | Retrieve ordered events with optional `category` & `severity` filters |
| `GET` | `/api/sessions/<id>/export` | Export standalone forensic report (`?format=html` or `?format=json`) |

### Socket.IO Events
- **Server → Client**:
  - `server_status`: active mode, eBPF availability, profiles
  - `session_started`: newly created session record
  - `telemetry_event`: `{ session_id, event, summary }`
  - `FREEZE_PROMPT`: `{ session_id, pid, ppid, comm, syscall, target, severity, rule_matched, reason, timestamp }`
  - `process_state`: `{ session_id, pid, state, action, signal }`
  - `session_completed`: `{ session_id, status, summary }`
- **Client → Server**:
  - `freeze_decision`: `{ session_id, pid, action, allow_remaining }`

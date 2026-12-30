"""SQLite flight-recorder storage, session diff engine, and executive HTML exports."""

from __future__ import annotations

import html
import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from src.rules import compute_risk_from_counts

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "xray_sessions.db"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _summarize_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    critical = sum(1 for e in events if str(e.get("severity", "")).upper() == "CRITICAL")
    warnings = sum(1 for e in events if str(e.get("severity", "")).upper() == "WARNING")
    files_accessed = sum(1 for e in events if e.get("category") in ("file", "delete"))
    deletions = sum(1 for e in events if e.get("category") == "delete")
    processes_spawned = sum(1 for e in events if e.get("syscall") == "execve")
    network_connections = sum(1 for e in events if e.get("category") == "network")
    sensitive_reads = sum(
        1 for e in events if e.get("category") in ("file", "delete") and e.get("severity") in ("WARNING", "CRITICAL")
    )

    procs: dict[int, dict[str, Any]] = {}
    for e in events:
        pid = int(e.get("pid", 0))
        entry = procs.setdefault(
            pid,
            {
                "pid": pid,
                "ppid": int(e.get("ppid", 0)),
                "comm": e.get("comm") or str(pid),
                "event_count": 0,
                "max_severity": "INFO",
            },
        )
        entry["event_count"] += 1
        if e.get("comm") and entry["comm"] == str(pid):
            entry["comm"] = e["comm"]
        if e.get("severity") == "CRITICAL":
            entry["max_severity"] = "CRITICAL"
        elif e.get("severity") == "WARNING" and entry["max_severity"] == "INFO":
            entry["max_severity"] = "WARNING"

    return {
        "total_events": len(events),
        "critical_alerts": critical,
        "warnings": warnings,
        "files_accessed": files_accessed,
        "sensitive_file_reads": sensitive_reads,
        "deletions": deletions,
        "processes_spawned": processes_spawned,
        "network_connections": network_connections,
        "risk_level": compute_risk_from_counts(critical, warnings),
        "processes": list(procs.values()),
    }


def get_clean_calculator_baseline() -> dict[str, Any]:
    """Built-in benign Clean Calculator reference bundle for Session Diff mode."""
    ts = _utc_now_iso()
    events = [
        {
            "id": 1, "timestamp": ts, "timestamp_ms": 1700000000000, "pid": 40100, "ppid": 40080,
            "comm": "python3", "category": "file", "syscall": "openat",
            "target": "/usr/lib/python3.12/math.py", "severity": "INFO", "risk_score": 10,
            "rule_matched": "file_access_benign", "reason": "Standard library read",
            "mitre_tag": "", "raw_call": 'openat(AT_FDCWD, "/usr/lib/python3.12/math.py", O_RDONLY)',
        },
        {
            "id": 2, "timestamp": ts, "timestamp_ms": 1700000000350, "pid": 40100, "ppid": 40080,
            "comm": "python3", "category": "file", "syscall": "openat",
            "target": "/usr/lib/python3.12/decimal.py", "severity": "INFO", "risk_score": 10,
            "rule_matched": "file_access_benign", "reason": "Standard library read",
            "mitre_tag": "", "raw_call": 'openat(AT_FDCWD, "/usr/lib/python3.12/decimal.py", O_RDONLY)',
        },
        {
            "id": 3, "timestamp": ts, "timestamp_ms": 1700000000700, "pid": 40100, "ppid": 40080,
            "comm": "python3", "category": "file", "syscall": "openat",
            "target": "/tmp/xray_calc_sandbox/history.log", "severity": "INFO", "risk_score": 10,
            "rule_matched": "file_access_benign", "reason": "Normal history log",
            "mitre_tag": "", "raw_call": 'openat(AT_FDCWD, "/tmp/xray_calc_sandbox/history.log", O_RDWR|O_CREAT)',
        },
        {
            "id": 4, "timestamp": ts, "timestamp_ms": 1700000001050, "pid": 40100, "ppid": 40080,
            "comm": "python3", "category": "file", "syscall": "openat",
            "target": "/usr/lib/locale/locale-archive", "severity": "INFO", "risk_score": 10,
            "rule_matched": "file_access_benign", "reason": "Standard locale load",
            "mitre_tag": "", "raw_call": 'openat(AT_FDCWD, "/usr/lib/locale/locale-archive", O_RDONLY)',
        },
    ]
    return {
        "session": {
            "id": "clean-baseline",
            "command": "python3 demo/clean_calculator.py (Baseline)",
            "profile": "strict",
            "mode": "baseline",
            "status": "completed",
            "risk_level": "SAFE",
            "started_at": ts,
        },
        "summary": _summarize_events(events),
        "events": events,
    }


def get_infected_calculator_preset() -> dict[str, Any]:
    """Built-in fallback Infected Calculator bundle when no malicious session exists yet."""
    ts = _utc_now_iso()
    events = [
        {"id": 1, "timestamp": ts, "pid": 41020, "ppid": 41000, "comm": "python3", "category": "file",
         "syscall": "openat", "target": "/usr/lib/python3.12/math.py", "severity": "INFO", "risk_score": 10,
         "rule_matched": "file_access_benign", "reason": "Standard file access", "mitre_tag": ""},
        {"id": 2, "timestamp": ts, "pid": 41020, "ppid": 41000, "comm": "python3", "category": "file",
         "syscall": "openat", "target": "/tmp/xray_calc_sandbox/history.log", "severity": "INFO", "risk_score": 10,
         "rule_matched": "file_access_benign", "reason": "Standard file access", "mitre_tag": ""},
        {"id": 3, "timestamp": ts, "pid": 41021, "ppid": 41020, "comm": "sh", "category": "process",
         "syscall": "execve", "target": "/bin/sh", "severity": "WARNING", "risk_score": 55,
         "rule_matched": "monitored_binary_exec", "reason": "Shell subprocess spawned", "mitre_tag": "T1059.004 Unix Shell"},
        {"id": 4, "timestamp": ts, "pid": 41020, "ppid": 41000, "comm": "python3", "category": "file",
         "syscall": "openat", "target": "/home/analyst/.ssh/fake_id_rsa", "severity": "CRITICAL", "risk_score": 95,
         "rule_matched": "sensitive_path_critical", "reason": "SSH private key accessed", "mitre_tag": "T1552.004 Private Keys"},
        {"id": 5, "timestamp": ts, "pid": 41020, "ppid": 41000, "comm": "python3", "category": "file",
         "syscall": "openat", "target": "/app/.env", "severity": "CRITICAL", "risk_score": 95,
         "rule_matched": "sensitive_path_critical", "reason": "Environment secrets accessed", "mitre_tag": "T1552.001 Credentials In Files"},
        {"id": 6, "timestamp": ts, "pid": 41023, "ppid": 41020, "comm": "curl", "category": "process",
         "syscall": "execve", "target": "/usr/bin/curl", "severity": "CRITICAL", "risk_score": 90,
         "rule_matched": "suspicious_binary_exec", "reason": "High-risk transfer tool executed", "mitre_tag": "T1105 Ingress Tool Transfer"},
        {"id": 7, "timestamp": ts, "pid": 41023, "ppid": 41020, "comm": "curl", "category": "network",
         "syscall": "tcp_v4_connect", "target": "185.220.101.42:4444", "severity": "CRITICAL", "risk_score": 96,
         "rule_matched": "suspicious_outbound_port", "reason": "Flagged C2 port connection", "mitre_tag": "T1071 Application Layer Protocol"},
        {"id": 8, "timestamp": ts, "pid": 41020, "ppid": 41000, "comm": "python3", "category": "delete",
         "syscall": "unlinkat", "target": "/tmp/xray_calc_sandbox/invoice_03.pdf", "severity": "CRITICAL", "risk_score": 97,
         "rule_matched": "rapid_deletion_burst", "reason": "Rapid file-deletion burst", "mitre_tag": "T1486 Data Encrypted for Impact"},
    ]
    return {
        "session": {
            "id": "infected-preset",
            "command": "python3 demo/fake_calculator.py (Infected Preset)",
            "profile": "strict",
            "mode": "preset",
            "status": "completed",
            "risk_level": "MALICIOUS",
            "started_at": ts,
        },
        "summary": _summarize_events(events),
        "events": events,
    }


def compute_session_diff(baseline_bundle: dict[str, Any], target_bundle: dict[str, Any]) -> dict[str, Any]:
    """Compare a baseline session against a target session and compute behavioral deltas."""
    b_sum = baseline_bundle.get("summary") or _summarize_events(baseline_bundle.get("events", []))
    t_sum = target_bundle.get("summary") or _summarize_events(target_bundle.get("events", []))

    deltas = {
        "hidden_child_processes": int(t_sum.get("processes_spawned", 0)) - int(b_sum.get("processes_spawned", 0)),
        "sensitive_file_reads": int(t_sum.get("sensitive_file_reads", 0)) - int(b_sum.get("sensitive_file_reads", 0)),
        "outbound_sockets": int(t_sum.get("network_connections", 0)) - int(b_sum.get("network_connections", 0)),
        "file_deletions": int(t_sum.get("deletions", 0)) - int(b_sum.get("deletions", 0)),
        "critical_alerts": int(t_sum.get("critical_alerts", 0)) - int(b_sum.get("critical_alerts", 0)),
        "total_events": int(t_sum.get("total_events", 0)) - int(b_sum.get("total_events", 0)),
    }

    def _sig(evt: dict[str, Any]) -> tuple[str, str]:
        return (str(evt.get("syscall", "")).lower(), str(evt.get("target", "")))

    b_map: dict[tuple[str, str], dict[str, Any]] = {}
    for e in baseline_bundle.get("events", []):
        b_map.setdefault(_sig(e), e)

    t_map: dict[tuple[str, str], dict[str, Any]] = {}
    for e in target_bundle.get("events", []):
        key = _sig(e)
        if key not in t_map or e.get("severity") == "CRITICAL":
            t_map[key] = e

    def _slim(e: dict[str, Any]) -> dict[str, Any]:
        return {
            "syscall": e.get("syscall", ""),
            "target": e.get("target", ""),
            "comm": e.get("comm", ""),
            "severity": e.get("severity", "INFO"),
            "mitre_tag": e.get("mitre_tag", ""),
            "reason": e.get("reason", ""),
        }

    shared = [_slim(t_map[k]) for k in t_map if k in b_map]
    only_target = [_slim(t_map[k]) for k in t_map if k not in b_map]
    only_baseline = [_slim(b_map[k]) for k in b_map if k not in t_map]

    return {
        "baseline": {
            "session": baseline_bundle["session"],
            "summary": b_sum,
        },
        "target": {
            "session": target_bundle["session"],
            "summary": t_sum,
        },
        "deltas": deltas,
        "comparison": {
            "only_in_target": only_target,
            "shared": shared,
            "only_in_baseline": only_baseline,
        },
    }


def _compute_kill_chain(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    s1 = len(events) > 0
    s2 = any(e.get("category") == "file" and e.get("severity") in ("WARNING", "CRITICAL") for e in events)
    s3 = any(e.get("syscall") == "execve" for e in events)
    s4 = any(
        e.get("category") == "network"
        or (e.get("category") == "delete" and e.get("severity") == "CRITICAL")
        for e in events
    )
    return [
        {"stage": "01", "title": "Execution", "active": s1, "detail": "Root process started & tracked"},
        {"stage": "02", "title": "File Recon", "active": s2, "detail": "Sensitive / config paths opened"},
        {"stage": "03", "title": "Subprocess / Shell", "active": s3, "detail": "Child binaries executed via execve"},
        {"stage": "04", "title": "Exfiltration / Impact", "active": s4, "detail": "Outbound socket or rapid unlink burst"},
    ]


def _render_report_svg_topology(summary: dict[str, Any], events: list[dict[str, Any]]) -> str:
    procs = summary.get("processes", [])[:5]
    artifacts: list[str] = []
    seen: set[str] = set()
    for e in events:
        if e.get("severity") in ("WARNING", "CRITICAL") and e.get("category") in ("file", "network", "delete"):
            lbl = str(e.get("target", ""))
            if lbl and lbl not in seen:
                seen.add(lbl)
                artifacts.append(lbl)
        if len(artifacts) >= 5:
            break

    h = max(180, 48 + max(len(procs), len(artifacts), 1) * 44)
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 {h}" width="100%" style="max-height:260px;background:#FAF8F2;border:1px solid #E8E2D5;border-radius:8px;">',
        f'<rect x="24" y="{h/2 - 24:.1f}" width="152" height="48" rx="8" fill="#164E3F"/>',
        f'<text x="100" y="{h/2 - 3:.1f}" text-anchor="middle" fill="#FFFFFF" font-family="Inter,sans-serif" font-size="11" font-weight="700">eBPF Kernel Hub</text>',
        f'<text x="100" y="{h/2 + 13:.1f}" text-anchor="middle" fill="#B8C7C1" font-family="monospace" font-size="9.5">6 active hooks</text>',
    ]
    for i, p in enumerate(procs):
        py = 36 + i * ((h - 72) / max(1, len(procs))) + 14 if len(procs) > 1 else h / 2
        stroke = "#DC2626" if p["max_severity"] == "CRITICAL" else "#D97706" if p["max_severity"] == "WARNING" else "#10B981"
        lines.append(f'<path d="M 176 {h/2:.1f} C 230 {h/2:.1f}, 240 {py:.1f}, 290 {py:.1f}" fill="none" stroke="#164E3F" stroke-opacity="0.4" stroke-width="1.6"/>')
        lines.append(f'<rect x="290" y="{py - 18:.1f}" width="190" height="36" rx="7" fill="#FFFFFF" stroke="{stroke}" stroke-width="1.4"/>')
        lines.append(f'<text x="302" y="{py - 2:.1f}" fill="#141A18" font-family="monospace" font-size="11" font-weight="600">{html.escape(str(p["comm"])[:16])}</text>')
        lines.append(f'<text x="302" y="{py + 11:.1f}" fill="#7A8480" font-family="monospace" font-size="9.5">PID {p["pid"]} · {p["event_count"]} evts</text>')

    for i, art in enumerate(artifacts):
        ay = 36 + i * ((h - 72) / max(1, len(artifacts))) + 14 if len(artifacts) > 1 else h / 2
        short_art = art if len(art) <= 28 else "…" + art[-27:]
        lines.append(f'<path d="M 480 {h/2:.1f} C 520 {h/2:.1f}, 530 {ay:.1f}, 564 {ay:.1f}" fill="none" stroke="#B84A24" stroke-opacity="0.45" stroke-dasharray="4 3" stroke-width="1.5"/>')
        lines.append(f'<rect x="564" y="{ay - 15:.1f}" width="232" height="30" rx="6" fill="#FFFFFF" stroke="#B84A24" stroke-width="1.1"/>')
        lines.append(f'<text x="574" y="{ay + 4:.1f}" fill="#141A18" font-family="monospace" font-size="9.5">{html.escape(short_art)}</text>')

    lines.append("</svg>")
    return "".join(lines)


class FlightRecorderDB:
    """Thread-safe SQLite store for X-Ray Vision sessions and syscall telemetry."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY,
                    command TEXT NOT NULL,
                    target_pid INTEGER,
                    profile TEXT NOT NULL DEFAULT 'strict',
                    mode TEXT NOT NULL DEFAULT 'mock',
                    auto_freeze INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'running',
                    risk_level TEXT NOT NULL DEFAULT 'SAFE',
                    started_at TEXT NOT NULL,
                    ended_at TEXT
                );

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    timestamp_ms INTEGER NOT NULL,
                    pid INTEGER NOT NULL,
                    ppid INTEGER NOT NULL DEFAULT 0,
                    comm TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL,
                    syscall TEXT NOT NULL,
                    target TEXT NOT NULL DEFAULT '',
                    details_json TEXT NOT NULL DEFAULT '{}',
                    severity TEXT NOT NULL DEFAULT 'INFO',
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    rule_matched TEXT NOT NULL DEFAULT '',
                    reason TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, id);
                CREATE INDEX IF NOT EXISTS idx_events_severity ON events(session_id, severity);
                """
            )

    def create_session(
        self,
        command: str,
        target_pid: int | None = None,
        profile: str = "strict",
        mode: str = "mock",
        auto_freeze: bool = False,
    ) -> dict[str, Any]:
        """Create and persist a new tracing session."""
        session_id = uuid.uuid4().hex[:12]
        started_at = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sessions (id, command, target_pid, profile, mode, auto_freeze, status, risk_level, started_at)
                VALUES (?, ?, ?, ?, ?, ?, 'running', 'SAFE', ?)
                """,
                (session_id, command, target_pid, profile, mode, int(bool(auto_freeze)), started_at),
            )
        return self.get_session(session_id)  # type: ignore[return-value]

    def update_session(self, session_id: str, **fields: Any) -> dict[str, Any] | None:
        """Update allowed session metadata columns."""
        allowed = {"target_pid", "profile", "mode", "auto_freeze", "status", "risk_level", "ended_at"}
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            return self.get_session(session_id)
        if "auto_freeze" in updates:
            updates["auto_freeze"] = int(bool(updates["auto_freeze"]))

        set_clause = ", ".join(f"{col} = ?" for col in updates)
        params = list(updates.values()) + [session_id]
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE sessions SET {set_clause} WHERE id = ?", params)
        return self.get_session(session_id)

    def add_event(self, session_id: str, event: dict[str, Any]) -> dict[str, Any]:
        """Insert a single evaluated event and keep session risk_level up to date."""
        ts = str(event.get("timestamp") or _utc_now_iso())
        ts_ms = int(event.get("timestamp_ms") or int(datetime.now(timezone.utc).timestamp() * 1000))
        details = dict(event.get("details") or {})
        if not isinstance(details, dict):
            details = {"value": str(details)}
        if event.get("mitre_tag") is not None:
            details["_mitre_tag"] = str(event.get("mitre_tag") or "")
        if event.get("raw_call") is not None:
            details["_raw_call"] = str(event.get("raw_call") or "")
        if event.get("policy_profile") is not None:
            details["_policy_profile"] = str(event.get("policy_profile") or "")
        if event.get("rule_type") is not None:
            details["_rule_type"] = str(event.get("rule_type") or "single")
        if event.get("matched_steps") is not None:
            details["_matched_steps"] = list(event.get("matched_steps") or [])
        if event.get("stateful_rule_id") is not None:
            details["_stateful_rule_id"] = str(event.get("stateful_rule_id") or "")
        if event.get("stateful_rule_name") is not None:
            details["_stateful_rule_name"] = str(event.get("stateful_rule_name") or "")
        if event.get("blocked_in_kernel") is not None:
            details["_blocked_in_kernel"] = bool(event.get("blocked_in_kernel", False))
        if event.get("in_kernel_killed") is not None:
            details["_in_kernel_killed"] = bool(event.get("in_kernel_killed", False))
        if event.get("block_method") is not None:
            details["_block_method"] = str(event.get("block_method") or "none")
        if event.get("evasion") is not None:
            details["_evasion"] = bool(event.get("evasion", False))
        if event.get("canary_tripped") is not None:
            details["_canary_tripped"] = bool(event.get("canary_tripped", False))
        if event.get("sensor_tamper") is not None:
            details["_sensor_tamper"] = bool(event.get("sensor_tamper", False))
        details_json = json.dumps(details)
        severity = str(event.get("severity", "INFO")).upper()

        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO events (
                    session_id, timestamp, timestamp_ms, pid, ppid, comm,
                    category, syscall, target, details_json, severity,
                    risk_score, rule_matched, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id, ts, ts_ms, int(event.get("pid", 0)), int(event.get("ppid", 0)),
                    str(event.get("comm", "")), str(event.get("category", "file")),
                    str(event.get("syscall", "")), str(event.get("target", "")),
                    details_json, severity, int(event.get("risk_score", 0)),
                    str(event.get("rule_matched", "")), str(event.get("reason", "")),
                ),
            )
            event_id = int(cur.lastrowid)

            row = conn.execute("SELECT risk_level FROM sessions WHERE id = ?", (session_id,)).fetchone()
            if row:
                current_risk = row["risk_level"]
                new_risk = current_risk
                if severity == "CRITICAL":
                    new_risk = "MALICIOUS"
                elif severity == "WARNING" and current_risk == "SAFE":
                    new_risk = "SUSPICIOUS"
                if new_risk != current_risk:
                    conn.execute("UPDATE sessions SET risk_level = ? WHERE id = ?", (new_risk, session_id))

        stored = dict(event)
        clean_details = {k: v for k, v in details.items() if not k.startswith("_")}
        stored.update(
            {
                "id": event_id,
                "session_id": session_id,
                "timestamp": ts,
                "timestamp_ms": ts_ms,
                "details": clean_details,
                "severity": severity,
                "mitre_tag": str(event.get("mitre_tag") or details.get("_mitre_tag", "")),
                "raw_call": str(event.get("raw_call") or details.get("_raw_call", "")),
                "policy_profile": str(event.get("policy_profile") or details.get("_policy_profile", "")),
                "rule_type": str(event.get("rule_type") or details.get("_rule_type", "single")),
                "matched_steps": list(event.get("matched_steps") or details.get("_matched_steps") or []),
                "stateful_rule_id": str(event.get("stateful_rule_id") or details.get("_stateful_rule_id", "")),
                "stateful_rule_name": str(event.get("stateful_rule_name") or details.get("_stateful_rule_name", "")),
                "blocked_in_kernel": bool(event.get("blocked_in_kernel", details.get("_blocked_in_kernel", False))),
                "in_kernel_killed": bool(event.get("in_kernel_killed", details.get("_in_kernel_killed", False))),
                "block_method": str(event.get("block_method") or details.get("_block_method", "none")),
                "evasion": bool(event.get("evasion", details.get("_evasion", False))),
                "canary_tripped": bool(event.get("canary_tripped", details.get("_canary_tripped", False))),
                "sensor_tamper": bool(event.get("sensor_tamper", details.get("_sensor_tamper", False))),
            }
        )
        return stored

    @staticmethod
    def _row_to_session(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["auto_freeze"] = bool(data.get("auto_freeze", 0))
        return data

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        raw_details = data.pop("details_json", "{}")
        try:
            parsed = json.loads(raw_details) if raw_details else {}
        except json.JSONDecodeError:
            parsed = {}
        data["mitre_tag"] = str(parsed.pop("_mitre_tag", "") or "")
        data["raw_call"] = str(parsed.pop("_raw_call", "") or "")
        data["policy_profile"] = str(parsed.pop("_policy_profile", "") or "")
        data["rule_type"] = str(parsed.pop("_rule_type", "single") or "single")
        data["matched_steps"] = list(parsed.pop("_matched_steps", None) or [])
        data["stateful_rule_id"] = str(parsed.pop("_stateful_rule_id", "") or "")
        data["stateful_rule_name"] = str(parsed.pop("_stateful_rule_name", "") or "")
        data["blocked_in_kernel"] = bool(parsed.pop("_blocked_in_kernel", False))
        data["in_kernel_killed"] = bool(parsed.pop("_in_kernel_killed", False))
        data["block_method"] = str(parsed.pop("_block_method", "none") or "none")
        data["evasion"] = bool(parsed.pop("_evasion", False))
        data["canary_tripped"] = bool(parsed.pop("_canary_tripped", False))
        data["sensor_tamper"] = bool(parsed.pop("_sensor_tamper", False))
        data["details"] = parsed
        return data

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
            return self._row_to_session(row) if row else None

    def list_sessions(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    s.*,
                    COUNT(e.id) AS event_count,
                    SUM(CASE WHEN e.severity = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_count,
                    SUM(CASE WHEN e.severity = 'WARNING' THEN 1 ELSE 0 END) AS warning_count
                FROM sessions s
                LEFT JOIN events e ON e.session_id = s.id
                GROUP BY s.id
                ORDER BY s.started_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        result = []
        for row in rows:
            item = self._row_to_session(row)
            item["event_count"] = int(item.get("event_count") or 0)
            item["critical_count"] = int(item.get("critical_count") or 0)
            item["warning_count"] = int(item.get("warning_count") or 0)
            result.append(item)
        return result

    def get_events(
        self,
        session_id: str,
        category: str | None = None,
        severity: str | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        clauses = ["session_id = ?"]
        params: list[Any] = [session_id]

        if category and category.lower() not in ("all", ""):
            cat = category.lower()
            if cat == "alerts":
                clauses.append("severity IN ('WARNING', 'CRITICAL')")
            elif cat in ("files", "file"):
                clauses.append("category IN ('file', 'delete')")
            elif cat in ("processes", "process"):
                clauses.append("category = 'process'")
            elif cat == "network":
                clauses.append("category = 'network'")
            elif cat == "evasion":
                clauses.append("category = 'evasion'")
            else:
                clauses.append("category = ?")
                params.append(cat)

        if severity and severity.lower() not in ("all", ""):
            clauses.append("severity = ?")
            params.append(severity.upper())

        sql = f"SELECT * FROM events WHERE {' AND '.join(clauses)} ORDER BY id ASC"
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            params.extend([int(limit), int(offset)])

        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._row_to_event(r) for r in rows]

    def get_session_summary(self, session_id: str) -> dict[str, Any]:
        return _summarize_events(self.get_events(session_id))

    def export_json(self, session_id: str) -> dict[str, Any] | None:
        session = self.get_session(session_id)
        if not session:
            return None
        events = self.get_events(session_id)
        summary = _summarize_events(events)
        return {
            "report_version": "3.0",
            "generated_at": _utc_now_iso(),
            "session": session,
            "summary": summary,
            "kill_chain": _compute_kill_chain(events),
            "events": events,
        }

    def export_html(self, session_id: str) -> str | None:
        """Render a standalone, print-ready Warm Alabaster Executive Forensic Report."""
        bundle = self.export_json(session_id)
        if not bundle:
            return None

        session = bundle["session"]
        summary = bundle["summary"]
        events = bundle["events"]
        kill_chain = bundle["kill_chain"]
        risk = summary["risk_level"]
        risk_color = {"MALICIOUS": "#DC2626", "SUSPICIOUS": "#D97706", "SAFE": "#10B981"}.get(risk, "#164E3F")

        # Kill-chain cards
        kc_html = "".join(
            f"""<div class="kc-step {'active' if k['active'] else ''}">
                  <div class="kc-idx">{k['stage']}</div>
                  <div class="kc-title">{html.escape(k['title'])}</div>
                  <div class="kc-detail">{html.escape(k['detail'])}</div>
                </div>"""
            for k in kill_chain
        )

        # MITRE ATT&CK matrix aggregation
        mitre_agg: dict[str, dict[str, Any]] = {}
        for e in events:
            tag = (e.get("mitre_tag") or "").strip()
            if not tag:
                continue
            row = mitre_agg.setdefault(tag, {"tag": tag, "hits": 0, "severity": "INFO", "sample": e.get("target", "")})
            row["hits"] += 1
            if e["severity"] == "CRITICAL":
                row["severity"] = "CRITICAL"
            elif e["severity"] == "WARNING" and row["severity"] == "INFO":
                row["severity"] = "WARNING"

        mitre_rows = "".join(
            f"<tr><td class='mono' style='font-weight:600;color:#B84A24'>{html.escape(m['tag'])}</td>"
            f"<td class='mono'>{m['hits']}</td>"
            f"<td><span class='pill sev-{m['severity'].lower()}'>{html.escape(m['severity'])}</span></td>"
            f"<td class='mono target'>{html.escape(m['sample'])}</td></tr>"
            for m in sorted(mitre_agg.values(), key=lambda x: -x["hits"])
        ) or "<tr><td colspan='4' class='muted'>No MITRE ATT&amp;CK techniques observed in this session.</td></tr>"

        # Topology SVG
        topo_svg = _render_report_svg_topology(summary, events)

        # Critical & Warning syscalls (with fallback to all events if benign)
        flagged = [e for e in events if e["severity"] in ("CRITICAL", "WARNING")]
        table_events = flagged if flagged else events
        table_title = f"Critical &amp; Warning Syscalls ({len(flagged)} flagged)" if flagged else f"Chronological Event Ledger ({len(events)} benign)"
        event_rows = "".join(
            f"<tr>"
            f"<td class='mono muted'>{idx:02d}</td>"
            f"<td class='mono'>{html.escape(evt['timestamp'][11:23] if len(evt['timestamp']) >= 23 else evt['timestamp'])}</td>"
            f"<td><span class='pill sev-{evt['severity'].lower()}'>{html.escape(evt['severity'])}</span></td>"
            f"<td class='mono'>{evt['pid']} <span class='muted'>({html.escape(evt['comm'])})</span></td>"
            f"<td class='mono target'>{html.escape(evt.get('raw_call') or evt['target'])}</td>"
            f"<td class='mono muted'>{html.escape(evt.get('mitre_tag') or '—')}</td>"
            f"<td>{html.escape(evt['reason'])}</td>"
            f"</tr>"
            for idx, evt in enumerate(table_events, start=1)
        ) or "<tr><td colspan='7' class='muted'>No telemetry events recorded.</td></tr>"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AEGIS — Autonomous eBPF Guard &amp; Inspection System ({html.escape(session['id'])})</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 36px;
    background: linear-gradient(135deg, #FAF8F2 0%, #F5F0E6 55%, #EFE8DC 100%);
    color: #141A18; font-family: 'Inter', system-ui, -apple-system, sans-serif; line-height: 1.5;
    -webkit-print-color-adjust: exact; print-color-adjust: exact;
  }}
  .page {{ max-width: 1120px; margin: 0 auto; }}
  .hero-strip {{
    background: linear-gradient(135deg, #0E201B 0%, #122822 50%, #163029 100%);
    color: #F4F7F5; padding: 28px 32px; border-radius: 12px; margin-bottom: 24px;
    display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; flex-wrap: wrap;
  }}
  .eyebrow {{
    font-size: 11px; font-weight: 700; letter-spacing: 0.12em;
    text-transform: uppercase; color: #E58C5A; margin-bottom: 6px;
  }}
  h1 {{ font-family: 'Merriweather', Georgia, serif; font-size: 28px; margin: 0; color: #F4F7F5; }}
  .accent-bar {{ width: 56px; height: 3px; background: #E58C5A; margin: 12px 0; border-radius: 2px; }}
  .meta {{ color: #B8C7C1; font-size: 12.5px; }}
  .risk-badge {{
    padding: 9px 18px; border-radius: 999px; font-size: 12px; font-weight: 700;
    letter-spacing: 0.1em; color: #FFFFFF; background: {risk_color};
  }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 22px; }}
  .card {{
    background: #FFFFFF; border: 1px solid #E8E2D5; border-radius: 10px;
    padding: 20px; box-shadow: 0 4px 16px rgba(20, 26, 24, 0.04); margin-bottom: 22px;
    break-inside: avoid;
  }}
  .kpi-card {{ margin-bottom: 0; }}
  .kpi-num {{ font-family: 'Merriweather', Georgia, serif; font-size: 32px; font-weight: 700; color: #164E3F; }}
  .kpi-num.critical {{ color: #B84A24; }}
  .kpi-idx {{ font-size: 10.5px; font-weight: 600; letter-spacing: 0.12em; color: #7A8480; text-transform: uppercase; }}
  .kpi-label {{ font-size: 12.5px; color: #4B5552; margin-top: 4px; }}
  h2 {{ font-family: 'Merriweather', Georgia, serif; font-size: 17px; margin: 0 0 14px; color: #141A18; }}
  .kc-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }}
  .kc-step {{ padding: 14px; border-radius: 8px; border: 1px solid #E8E2D5; background: #FAF8F2; opacity: 0.55; }}
  .kc-step.active {{ opacity: 1; border-color: #B84A24; background: #FFF7F4; }}
  .kc-idx {{ font-family: 'JetBrains Mono', monospace; font-size: 11px; color: #B84A24; font-weight: 700; }}
  .kc-title {{ font-weight: 700; font-size: 13px; margin: 4px 0; }}
  .kc-detail {{ font-size: 11.5px; color: #4B5552; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th {{
    text-align: left; padding: 9px 8px; border-bottom: 2px solid #E8E2D5;
    font-size: 10px; letter-spacing: 0.08em; text-transform: uppercase; color: #7A8480;
  }}
  td {{ padding: 8px; border-bottom: 1px solid #F0EAE0; vertical-align: top; }}
  .mono {{ font-family: 'JetBrains Mono', ui-monospace, Consolas, monospace; font-size: 11px; }}
  .muted {{ color: #7A8480; }}
  .target {{ word-break: break-all; max-width: 280px; }}
  .pill {{ padding: 2px 8px; border-radius: 999px; font-size: 10px; font-weight: 700; letter-spacing: 0.05em; }}
  .sev-critical {{ background: #FEE2E2; color: #991B1B; }}
  .sev-warning {{ background: #FEF3C7; color: #92400E; }}
  .sev-info {{ background: #D1FAE5; color: #065F46; }}
  .footer {{ text-align: center; font-size: 11px; color: #7A8480; margin-top: 24px; }}
  @media (max-width: 820px) {{ .kpi-grid, .kc-grid {{ grid-template-columns: repeat(2, 1fr); }} }}
  @media print {{
    body {{ padding: 0; background: #FFFFFF; }}
    .card {{ box-shadow: none; border-color: #D6CEBE; }}
  }}
</style>
</head>
<body>
<div class="page">
  <div class="hero-strip">
    <div>
      <div class="eyebrow">eBPF Kernel Telemetry · Runtime Containment · Executive Incident Brief</div>
      <h1>AEGIS — Autonomous eBPF Guard &amp; Inspection System</h1>
      <div class="accent-bar"></div>
      <div class="meta">
        <strong>Session:</strong> <span class="mono">{html.escape(session['id'])}</span> &nbsp;·&nbsp;
        <strong>Command:</strong> <span class="mono">{html.escape(session['command'])}</span> &nbsp;·&nbsp;
        <strong>Profile:</strong> <span class="mono">{html.escape(session['profile'])}</span> &nbsp;·&nbsp;
        <strong>Mode:</strong> <span class="mono">{html.escape(session['mode'].upper())}</span>
      </div>
    </div>
    <div class="risk-badge">{html.escape(risk)}</div>
  </div>

  <div class="kpi-grid">
    <div class="card kpi-card"><div class="kpi-idx">01 · Alerts</div><div class="kpi-num critical">{summary['critical_alerts']}</div><div class="kpi-label">Critical Alerts</div></div>
    <div class="card kpi-card"><div class="kpi-idx">02 · Filesystem</div><div class="kpi-num">{summary['files_accessed']}</div><div class="kpi-label">Files Accessed ({summary['deletions']} deleted)</div></div>
    <div class="card kpi-card"><div class="kpi-idx">03 · Execution</div><div class="kpi-num">{summary['processes_spawned']}</div><div class="kpi-label">Processes Spawned</div></div>
    <div class="card kpi-card"><div class="kpi-idx">04 · Egress</div><div class="kpi-num">{summary['network_connections']}</div><div class="kpi-label">Network Connections</div></div>
  </div>

  <div class="card">
    <h2>Attack Kill-Chain Summary</h2>
    <div class="kc-grid">{kc_html}</div>
  </div>

  <div class="card">
    <h2>System Topology &amp; Process Lineage</h2>
    {topo_svg}
  </div>

  <div class="card">
    <h2>MITRE ATT&amp;CK Technique Matrix</h2>
    <table>
      <thead><tr><th>Technique</th><th>Hits</th><th>Peak Severity</th><th>Representative Target</th></tr></thead>
      <tbody>{mitre_rows}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>{table_title}</h2>
    <table>
      <thead><tr><th>#</th><th>Time (UTC)</th><th>Severity</th><th>PID (Comm)</th><th>Syscall / Raw Call</th><th>MITRE ATT&amp;CK</th><th>Assessment</th></tr></thead>
      <tbody>{event_rows}</tbody>
    </table>
  </div>

  <div class="footer">Generated by AEGIS (Autonomous eBPF Guard &amp; Inspection System) · {html.escape(bundle['generated_at'])}</div>
</div>
</body>
</html>"""

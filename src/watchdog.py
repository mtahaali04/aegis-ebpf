"""Sensor self-protection anti-tamper watchdog for AEGIS."""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

TAMPER_MITRE = "T1562.001 — Impair Defenses"
SIGNAL_SYSCALLS = {"kill", "tkill", "tgkill", "ptrace"}
_PROC_PID_RE = re.compile(r"/proc/(\d+)(?:/|$)")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _file_sha256_and_mtime(path: Path) -> tuple[str, int | None]:
    if not path.is_file():
        return "", None
    stat = path.stat()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return digest, stat.st_mtime_ns


class SensorWatchdog:
    """Monitors AEGIS rules.yaml integrity and unauthorized probes against sensor PIDs."""

    def __init__(
        self,
        rules_path: str | Path,
        aegis_pid: int | None = None,
        on_tamper: Callable[[dict[str, Any]], None] | None = None,
        mock_mode: bool = False,
    ) -> None:
        self.rules_path = Path(rules_path)
        self.mock_mode = bool(mock_mode)
        self.display_rules_path = "/etc/aegis/rules.yaml" if self.mock_mode else str(self.rules_path)
        self.aegis_pid = int(aegis_pid if aegis_pid is not None else os.getpid())
        self.on_tamper = on_tamper

        self._lock = threading.RLock()
        self._agent_pids: set[int] = set()
        self._expected_hash, self._last_mtime_ns = _file_sha256_and_mtime(self.rules_path)
        self._tamper_detected = False
        self._tamper_count = 0
        self._alerts: deque[dict[str, Any]] = deque(maxlen=50)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def register_agent_pid(self, pid: int) -> None:
        """Track a helper agent PID (e.g., libbpf aegis-agent subprocess)."""
        if pid > 0:
            with self._lock:
                self._agent_pids.add(int(pid))

    def unregister_agent_pid(self, pid: int) -> None:
        with self._lock:
            self._agent_pids.discard(int(pid))

    def refresh_rules_hash(self) -> str:
        """Update expected rules.yaml SHA-256 after an authorized UI/API write."""
        with self._lock:
            digest, mtime_ns = _file_sha256_and_mtime(self.rules_path)
            self._expected_hash = digest
            self._last_mtime_ns = mtime_ns
            return digest

    def record_tamper_event(self, event: dict[str, Any], notify: bool = True) -> dict[str, Any]:
        """Record a tamper alert in watchdog state and optionally fire callback."""
        alert = {
            **event,
            "timestamp": str(event.get("timestamp") or _utc_now_iso()),
            "severity": "CRITICAL",
            "risk_score": 100,
            "sensor_tamper": True,
            "mitre_tag": str(event.get("mitre_tag") or TAMPER_MITRE),
        }
        with self._lock:
            self._tamper_detected = True
            self._tamper_count += 1
            self._alerts.append(alert)
        if notify and self.on_tamper:
            self.on_tamper(dict(alert))
        return alert

    def update_latest_alert(self, updated: dict[str, Any]) -> None:
        """Update the most recent recorded alert with containment metadata."""
        with self._lock:
            if self._alerts:
                self._alerts[-1] = {**self._alerts[-1], **updated}

    def check_rules_integrity(self) -> dict[str, Any] | None:
        """Verify rules.yaml mtime and SHA-256; emit CRITICAL tamper alert on mismatch."""
        with self._lock:
            expected = self._expected_hash
            last_mtime = self._last_mtime_ns
            disp_path = self.display_rules_path
            if not self.rules_path.is_file():
                if not expected:
                    return None
                self._expected_hash = ""
                self._last_mtime_ns = None
                event = {
                    "timestamp": _utc_now_iso(),
                    "timestamp_ms": int(time.time() * 1000),
                    "pid": 0,
                    "ppid": 0,
                    "comm": "external",
                    "category": "delete",
                    "syscall": "unlinkat",
                    "target": disp_path,
                    "severity": "CRITICAL",
                    "risk_score": 100,
                    "sensor_tamper": True,
                    "rule_matched": "sensor_tamper_rules_modified",
                    "mitre_tag": TAMPER_MITRE,
                    "reason": "CRITICAL: SENSOR TAMPERING — rules.yaml was deleted outside AEGIS",
                    "raw_call": f'sha256_verify("{disp_path}") -> MISSING',
                    "details": {"expected_sha256": expected, "actual_sha256": ""},
                }
            else:
                stat = self.rules_path.stat()
                if last_mtime is not None and stat.st_mtime_ns == last_mtime:
                    return None
                actual = hashlib.sha256(self.rules_path.read_bytes()).hexdigest()
                if actual == expected:
                    self._last_mtime_ns = stat.st_mtime_ns
                    return None
                self._expected_hash = actual
                self._last_mtime_ns = stat.st_mtime_ns
                event = {
                    "timestamp": _utc_now_iso(),
                    "timestamp_ms": int(time.time() * 1000),
                    "pid": 0,
                    "ppid": 0,
                    "comm": "external",
                    "category": "file",
                    "syscall": "openat",
                    "target": disp_path,
                    "severity": "CRITICAL",
                    "risk_score": 100,
                    "sensor_tamper": True,
                    "rule_matched": "sensor_tamper_rules_modified",
                    "mitre_tag": TAMPER_MITRE,
                    "reason": "CRITICAL: SENSOR TAMPERING — Unauthorized runtime modification to rules.yaml (SHA-256 mismatch)",
                    "raw_call": f'sha256_verify("{disp_path}") -> MISMATCH',
                    "details": {"expected_sha256": expected, "actual_sha256": actual},
                }

        return self.record_tamper_event(event, notify=True)

    def check_event_for_tamper(self, event: dict[str, Any]) -> dict[str, str] | None:
        """Inspect a traced event for probes/signals targeting AEGIS or rules.yaml deletion."""
        src_pid = int(event.get("pid", 0) or 0)
        syscall = str(event.get("syscall", "")).lower()
        target = str(event.get("target", "")).replace("\\", "/")
        details = event.get("details") or {}
        if not isinstance(details, dict):
            details = {}

        with self._lock:
            protected = {self.aegis_pid, *self._agent_pids}

        # Ignore AEGIS reading its own /proc entries.
        if src_pid in protected:
            return None

        # 1. /proc/<aegis_pid> inspection
        m = _PROC_PID_RE.search(target)
        if m:
            probed_pid = int(m.group(1))
            if probed_pid in protected:
                return {
                    "rule_matched": "sensor_tamper_agent_probe",
                    "mitre_tag": TAMPER_MITRE,
                    "reason": f"CRITICAL: SENSOR TAMPERING — Unauthorized /proc/{probed_pid} inspection by PID {src_pid} ({event.get('comm', 'unknown')})",
                }

        # 2. Unauthorized signals or ptrace targeting AEGIS PID
        if syscall in SIGNAL_SYSCALLS:
            tgt_pid = None
            raw_tpid = details.get("target_pid")
            if raw_tpid is not None:
                try:
                    tgt_pid = int(raw_tpid)
                except (TypeError, ValueError):
                    tgt_pid = None
            elif target.isdigit():
                tgt_pid = int(target)
            if tgt_pid in protected:
                return {
                    "rule_matched": "sensor_tamper_agent_probe",
                    "mitre_tag": TAMPER_MITRE,
                    "reason": f"CRITICAL: SENSOR TAMPERING — Unauthorized {syscall} targeting protected sensor PID {tgt_pid}",
                }

        # 3. Deletion or write-open of rules.yaml
        rules_name = self.rules_path.name.lower()
        if syscall == "unlinkat" and target.lower().endswith(rules_name):
            return {
                "rule_matched": "sensor_tamper_rules_modified",
                "mitre_tag": TAMPER_MITRE,
                "reason": f"CRITICAL: SENSOR TAMPERING — Deletion attempt on policy file '{target}'",
            }
        if syscall == "openat" and target.lower().endswith(rules_name):
            flags_str = str(details.get("flags", "")).upper()
            if any(f in flags_str for f in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")):
                return {
                    "rule_matched": "sensor_tamper_rules_modified",
                    "mitre_tag": TAMPER_MITRE,
                    "reason": f"CRITICAL: SENSOR TAMPERING — Unauthorized write attempt on policy file '{target}'",
                }

        return None

    def simulate_tamper(
        self,
        kind: str = "rules_yaml",
        offending_pid: int = 49152,
        comm: str = "tamper_sim",
    ) -> dict[str, Any]:
        """Generate a safe simulated SENSOR TAMPERING alert for live demos."""
        kind_low = str(kind or "rules_yaml").strip().lower()
        now_iso = _utc_now_iso()
        now_ms = int(time.time() * 1000)

        if kind_low == "proc_inspect":
            target = f"/proc/{self.aegis_pid}/maps"
            event = {
                "timestamp": now_iso,
                "timestamp_ms": now_ms,
                "pid": offending_pid,
                "ppid": 1,
                "comm": comm,
                "category": "file",
                "syscall": "openat",
                "target": target,
                "severity": "CRITICAL",
                "risk_score": 100,
                "sensor_tamper": True,
                "rule_matched": "sensor_tamper_agent_probe",
                "mitre_tag": TAMPER_MITRE,
                "reason": f"CRITICAL: SENSOR TAMPERING — Simulated /proc/{self.aegis_pid} memory inspection targeting AEGIS sensor",
                "raw_call": f'openat(AT_FDCWD, "{target}", O_RDONLY)',
                "details": {"simulated": True, "kind": "proc_inspect", "protected_pid": self.aegis_pid},
            }
        else:
            with self._lock:
                expected = self._expected_hash
                disp_path = self.display_rules_path
            event = {
                "timestamp": now_iso,
                "timestamp_ms": now_ms,
                "pid": offending_pid,
                "ppid": 1,
                "comm": comm,
                "category": "file",
                "syscall": "openat",
                "target": disp_path,
                "severity": "CRITICAL",
                "risk_score": 100,
                "sensor_tamper": True,
                "rule_matched": "sensor_tamper_rules_modified",
                "mitre_tag": TAMPER_MITRE,
                "reason": "CRITICAL: SENSOR TAMPERING — Simulated unauthorized runtime modification to rules.yaml (SHA-256 mismatch)",
                "raw_call": f'sha256_verify("{disp_path}") -> MISMATCH',
                "details": {"simulated": True, "kind": "rules_yaml", "expected_sha256": expected},
            }

        return self.record_tamper_event(event, notify=False)

    def acknowledge(self) -> dict[str, Any]:
        """Clear active tamper banner flag while preserving historical alert count."""
        with self._lock:
            self._tamper_detected = False
            return self.get_status()

    def start(self, interval: float = 2.0) -> None:
        """Start optional background integrity polling daemon thread."""
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop_event.clear()

            def _loop() -> None:
                while not self._stop_event.wait(max(0.25, interval)):
                    try:
                        self.check_rules_integrity()
                    except Exception:
                        pass

            self._thread = threading.Thread(target=_loop, name="aegis-watchdog", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            alerts = list(self._alerts)
            return {
                "active": True,
                "aegis_pid": self.aegis_pid,
                "agent_pids": sorted(self._agent_pids),
                "rules_path": self.display_rules_path,
                "rules_sha256": self._expected_hash,
                "tamper_detected": self._tamper_detected,
                "tamper_count": self._tamper_count,
                "latest_alert": dict(alerts[-1]) if alerts else None,
                "alerts": [dict(a) for a in alerts[-10:]],
            }

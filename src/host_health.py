"""Lightweight OS host health telemetry for AEGIS (Live Linux + Mock Mode)."""

from __future__ import annotations

import platform
import threading
import time
from pathlib import Path
from typing import Any


def _read_linux_distro() -> str:
    os_release = Path("/etc/os-release")
    if os_release.is_file():
        try:
            values: dict[str, str] = {}
            for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
                if "=" in line and not line.startswith("#"):
                    k, _, v = line.partition("=")
                    values[k.strip()] = v.strip().strip('"').strip("'")
            name = values.get("NAME") or values.get("PRETTY_NAME") or ""
            if name:
                return name.split()[0]
        except OSError:
            pass
    return platform.system() or "Linux"


def _read_linux_mem_pct() -> float:
    try:
        import psutil  # type: ignore

        return round(float(psutil.virtual_memory().percent), 1)
    except Exception:
        pass

    meminfo = Path("/proc/meminfo")
    if not meminfo.is_file():
        return 0.0
    try:
        parsed: dict[str, int] = {}
        for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].endswith(":"):
                parsed[parts[0][:-1]] = int(parts[1])
        total = parsed.get("MemTotal", 0)
        avail = parsed.get("MemAvailable", parsed.get("MemFree", 0))
        if total > 0:
            used_pct = ((total - avail) / float(total)) * 100.0
            return round(max(0.0, min(100.0, used_pct)), 1)
    except (OSError, ValueError):
        pass
    return 0.0


def _read_linux_uptime(fallback_seconds: int) -> int:
    uptime_path = Path("/proc/uptime")
    if uptime_path.is_file():
        try:
            raw = uptime_path.read_text(encoding="utf-8", errors="replace").split()[0]
            return max(0, int(float(raw)))
        except (OSError, ValueError, IndexError):
            pass
    return max(0, int(fallback_seconds))


def _short_kernel(release: str) -> str:
    parts = str(release or "").split(".")
    if len(parts) >= 2:
        return f"{parts[0]}.{parts[1]}"
    return release or "unknown"


class HostHealthMonitor:
    """Provides low-overhead OS host telemetry with deterministic Mock Mode parity."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._start_time = time.monotonic()
        self._prev_cpu: tuple[int, int] | None = None

    def _read_linux_cpu_pct(self) -> float:
        try:
            import psutil  # type: ignore

            return round(float(psutil.cpu_percent(interval=None)), 1)
        except Exception:
            pass

        stat_path = Path("/proc/stat")
        if not stat_path.is_file():
            return 0.0
        try:
            first = stat_path.read_text(encoding="utf-8", errors="replace").splitlines()[0]
            parts = first.split()
            if parts[0] != "cpu" or len(parts) < 5:
                return 0.0
            vals = [int(x) for x in parts[1:]]
            idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
            total = sum(vals)
            with self._lock:
                prev = self._prev_cpu
                self._prev_cpu = (idle, total)
            if prev is None:
                return 0.0
            d_idle = idle - prev[0]
            d_total = total - prev[1]
            if d_total <= 0:
                return 0.0
            pct = ((d_total - d_idle) / float(d_total)) * 100.0
            return round(max(0.0, min(100.0, pct)), 1)
        except (OSError, ValueError, IndexError):
            return 0.0

    def snapshot(self, mode: str = "mock", active_sessions: int = 0) -> dict[str, Any]:
        """Return compact host health JSON payload."""
        elapsed = max(0.0, time.monotonic() - self._start_time)
        if mode != "ebpf":
            cpu_val = 11 + (int(elapsed // 5) % 6)
            mem_val = 44
            return {
                "mode": "mock",
                "mock": True,
                "simulated": True,
                "distro": "Ubuntu",
                "kernel": "6.8",
                "kernel_release": "6.8.0-49-generic",
                "cpu_pct": float(cpu_val),
                "mem_pct": float(mem_val),
                "uptime_seconds": 3600 + int(elapsed),
                "active_sessions": int(active_sessions),
                "sensor_status": "MOCK",
                "label": f"Ubuntu · Linux 6.8 · CPU {cpu_val}% · MEM {mem_val}% · MOCK",
            }

        distro = _read_linux_distro()
        release = platform.release()
        short_k = _short_kernel(release)
        cpu_pct = self._read_linux_cpu_pct()
        mem_pct = _read_linux_mem_pct()
        uptime_s = _read_linux_uptime(int(elapsed))
        cpu_disp = int(round(cpu_pct))
        mem_disp = int(round(mem_pct))
        return {
            "mode": "ebpf",
            "mock": False,
            "simulated": False,
            "distro": distro,
            "kernel": short_k,
            "kernel_release": release,
            "cpu_pct": cpu_pct,
            "mem_pct": mem_pct,
            "uptime_seconds": uptime_s,
            "active_sessions": int(active_sessions),
            "sensor_status": "Sensor Live",
            "label": f"{distro} · Linux {short_k} · CPU {cpu_disp}% · MEM {mem_disp}% · Sensor Live",
        }

"""Canary / honeypot tripwire file manager for zero-false-positive detection."""

from __future__ import annotations

import hashlib
import os
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CANARY_SPECS: tuple[dict[str, str], ...] = (
    {
        "id": "ssh_key",
        "label": "Decoy SSH Private Key",
        "filename": ".aegis_canary_id_rsa",
        "canonical_path": "/tmp/.aegis_canary_id_rsa",
        "mitre_open": "T1552.004 Private Keys",
        "mitre_delete": "T1486 Data Encrypted for Impact",
        "content": (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "# AEGIS CANARY DECOY — DO NOT USE\n"
            "# Unauthorized access triggers CRITICAL CANARY TRIPPED containment.\n"
            "AEGIS-DECOY-KEY-MATERIAL-00000000000000000000\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        ),
    },
    {
        "id": "aws_creds",
        "label": "Decoy AWS Credentials",
        "filename": ".aegis_canary_aws_creds",
        "canonical_path": "/tmp/.aegis_canary_aws_creds",
        "mitre_open": "T1552.001 Credentials In Files",
        "mitre_delete": "T1486 Data Encrypted for Impact",
        "content": (
            "# AEGIS CANARY DECOY — DO NOT USE\n"
            "[default]\n"
            "aws_access_key_id = AKIA_AEGIS_CANARY_DECOY_0000\n"
            "aws_secret_access_key = aegis_canary_decoy_secret_do_not_use\n"
        ),
    },
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class CanaryManager:
    """Manages harmless decoy tripwire files and matches access/deletion events."""

    def __init__(self, base_dir: str | Path | None = None) -> None:
        if base_dir is not None:
            self.base_dir = Path(base_dir)
        elif os.name == "posix":
            self.base_dir = Path("/tmp")
        else:
            self.base_dir = Path(tempfile.gettempdir()) / "aegis_canaries"

        self._lock = threading.RLock()
        self._armed = False
        self._deployed: dict[str, dict[str, Any]] = {}
        self._trip_count = 0
        self._last_trip: dict[str, Any] | None = None

    @property
    def armed(self) -> bool:
        with self._lock:
            return self._armed

    def _file_path(self, spec: dict[str, str]) -> Path:
        return self.base_dir / spec["filename"]

    def arm(self) -> dict[str, Any]:
        """Deploy harmless decoy files and arm canary tripwire matching."""
        with self._lock:
            self.base_dir.mkdir(parents=True, exist_ok=True)
            deployed: dict[str, dict[str, Any]] = {}
            now = _utc_now_iso()
            for spec in CANARY_SPECS:
                fpath = self._file_path(spec)
                raw = spec["content"].encode("utf-8")
                fpath.write_bytes(raw)
                if os.name == "posix":
                    try:
                        os.chmod(fpath, 0o600)
                    except OSError:
                        pass
                deployed[spec["id"]] = {
                    "id": spec["id"],
                    "label": spec["label"],
                    "filename": spec["filename"],
                    "canonical_path": spec["canonical_path"],
                    "path": str(fpath),
                    "posix_path": str(fpath).replace("\\", "/"),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "created_at": now,
                    "deployed": True,
                }
            self._deployed = deployed
            self._armed = True
            return self.get_status()

    def disarm(self) -> dict[str, Any]:
        """Remove deployed decoy files and disarm canary tripwire matching."""
        with self._lock:
            for spec in CANARY_SPECS:
                fpath = self._file_path(spec)
                try:
                    fpath.unlink()
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
            self._deployed = {}
            self._armed = False
            return self.get_status()

    def toggle(self, armed: bool | None = None) -> dict[str, Any]:
        """Arm or disarm canary tripwires."""
        with self._lock:
            want = (not self._armed) if armed is None else bool(armed)
        return self.arm() if want else self.disarm()

    def get_watched_paths(self) -> list[str]:
        """Return deduplicated watched paths (canonical + deployed) while armed."""
        with self._lock:
            if not self._armed:
                return []
            seen: set[str] = set()
            paths: list[str] = []
            for spec in CANARY_SPECS:
                for candidate in (
                    spec["canonical_path"],
                    str(self._file_path(spec)).replace("\\", "/"),
                ):
                    if candidate not in seen:
                        seen.add(candidate)
                        paths.append(candidate)
            return paths

    def matches(self, target: str) -> dict[str, Any] | None:
        """Return matching canary spec if armed and target hits a decoy path."""
        clean = str(target or "").replace("\\", "/").strip()
        if not clean:
            return None
        low = clean.lower()
        with self._lock:
            if not self._armed:
                return None
            for spec in CANARY_SPECS:
                fname = spec["filename"].lower()
                canonical = spec["canonical_path"].lower()
                deployed = str(self._file_path(spec)).replace("\\", "/").lower()
                if low == deployed or low == canonical or low.endswith(f"/{fname}") or low == fname:
                    return {
                        **spec,
                        "path": str(self._file_path(spec)),
                    }
        return None

    def record_trip(self, path: str, pid: int, comm: str, syscall: str) -> None:
        """Increment tripwire counters and store last trip metadata."""
        with self._lock:
            self._trip_count += 1
            self._last_trip = {
                "path": str(path or ""),
                "pid": int(pid or 0),
                "comm": str(comm or "unknown"),
                "syscall": str(syscall or "openat"),
                "timestamp": _utc_now_iso(),
            }

    def get_status(self) -> dict[str, Any]:
        """Return serialized canary manager state for REST and Socket.IO."""
        with self._lock:
            files: list[dict[str, Any]] = []
            for spec in CANARY_SPECS:
                dep = self._deployed.get(spec["id"])
                fpath = self._file_path(spec)
                files.append({
                    "id": spec["id"],
                    "label": spec["label"],
                    "filename": spec["filename"],
                    "canonical_path": spec["canonical_path"],
                    "path": str(fpath),
                    "deployed": bool(self._armed and dep is not None and fpath.exists()),
                    "sha256": dep["sha256"] if dep else "",
                    "created_at": dep["created_at"] if dep else None,
                    "mitre_open": spec["mitre_open"],
                    "mitre_delete": spec["mitre_delete"],
                })
            return {
                "armed": self._armed,
                "base_dir": str(self.base_dir),
                "files": files,
                "watched_paths": self.get_watched_paths(),
                "trip_count": self._trip_count,
                "last_trip": dict(self._last_trip) if self._last_trip else None,
            }

"""Process signal control (SIGSTOP, SIGCONT, SIGKILL) and mock pause gates."""

from __future__ import annotations

import os
import signal
import subprocess
import threading
from typing import Any


class ProcessController:
    """Controls real OS processes via signals and mock processes via thread gates."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._states: dict[int, str] = {}
        self._is_mock: dict[int, bool] = {}
        self._procs: dict[int, subprocess.Popen[Any]] = {}
        self._gates: dict[int, threading.Event] = {}

    def register(self, pid: int, proc: subprocess.Popen[Any] | None = None, mock: bool = False) -> None:
        """Register a tracked PID with its initial 'running' state and pause gate."""
        with self._lock:
            self._states[pid] = "running"
            self._is_mock[pid] = mock
            if proc is not None:
                self._procs[pid] = proc
            gate = self._gates.get(pid)
            if gate is None:
                gate = threading.Event()
                gate.set()
                self._gates[pid] = gate
            else:
                gate.set()

    def pause(self, pid: int) -> dict[str, Any]:
        """Pause a process via SIGSTOP (POSIX real mode) and close its mock gate."""
        with self._lock:
            is_mock = self._is_mock.get(pid, True)
            gate = self._gates.setdefault(pid, threading.Event())
            gate.clear()

            signal_sent = "MOCK_PAUSE"
            if not is_mock:
                if hasattr(signal, "SIGSTOP"):
                    try:
                        os.kill(pid, signal.SIGSTOP)
                        signal_sent = "SIGSTOP"
                    except OSError as exc:
                        return {
                            "ok": False,
                            "pid": pid,
                            "action": "pause",
                            "state": self._states.get(pid, "unknown"),
                            "error": str(exc),
                        }
                else:
                    signal_sent = "GATE_PAUSE"

            self._states[pid] = "paused"
            return {"ok": True, "pid": pid, "action": "pause", "state": "paused", "signal": signal_sent}

    def resume(self, pid: int) -> dict[str, Any]:
        """Resume a paused process via SIGCONT (POSIX real mode) and open its mock gate."""
        with self._lock:
            if self._states.get(pid) == "killed":
                return {
                    "ok": False,
                    "pid": pid,
                    "action": "resume",
                    "state": "killed",
                    "error": f"PID {pid} has already been terminated",
                }

            is_mock = self._is_mock.get(pid, True)
            signal_sent = "MOCK_RESUME"
            if not is_mock:
                if hasattr(signal, "SIGCONT"):
                    try:
                        os.kill(pid, signal.SIGCONT)
                        signal_sent = "SIGCONT"
                    except OSError as exc:
                        return {
                            "ok": False,
                            "pid": pid,
                            "action": "resume",
                            "state": self._states.get(pid, "unknown"),
                            "error": str(exc),
                        }
                else:
                    signal_sent = "GATE_RESUME"

            self._states[pid] = "running"
            gate = self._gates.setdefault(pid, threading.Event())
            gate.set()
            return {"ok": True, "pid": pid, "action": "resume", "state": "running", "signal": signal_sent}

    def kill(self, pid: int) -> dict[str, Any]:
        """Terminate a process via SIGKILL (POSIX) or terminate/SIGTERM (Windows)."""
        with self._lock:
            is_mock = self._is_mock.get(pid, True)
            proc = self._procs.get(pid)
            signal_sent = "MOCK_KILL"

            if not is_mock:
                if hasattr(signal, "SIGKILL"):
                    try:
                        os.kill(pid, signal.SIGKILL)
                        signal_sent = "SIGKILL"
                    except ProcessLookupError:
                        signal_sent = "ALREADY_EXITED"
                    except OSError as exc:
                        return {
                            "ok": False,
                            "pid": pid,
                            "action": "kill",
                            "state": self._states.get(pid, "unknown"),
                            "error": str(exc),
                        }
                elif proc is not None:
                    try:
                        proc.terminate()
                        signal_sent = "TERMINATE"
                    except OSError:
                        signal_sent = "ALREADY_EXITED"
                else:
                    try:
                        os.kill(pid, signal.SIGTERM)
                        signal_sent = "SIGTERM"
                    except OSError:
                        signal_sent = "ALREADY_EXITED"

            self._states[pid] = "killed"
            gate = self._gates.setdefault(pid, threading.Event())
            gate.set()  # Unblock any thread waiting on this PID so it exits promptly.
            return {"ok": True, "pid": pid, "action": "kill", "state": "killed", "signal": signal_sent}

    def execute(self, pid: int, action: str) -> dict[str, Any]:
        """Dispatch a named control action ('pause', 'resume', 'kill')."""
        normalized = action.strip().lower()
        if normalized == "pause":
            return self.pause(pid)
        if normalized == "resume":
            return self.resume(pid)
        if normalized == "kill":
            return self.kill(pid)
        raise ValueError(f"Unsupported process action '{action}'. Use pause, resume, or kill.")

    def wait_if_paused(self, pid: int, timeout: float = 0.1) -> bool:
        """Block cleanly while PID is paused. Returns False if killed, True if runnable."""
        while True:
            with self._lock:
                state = self._states.get(pid, "running")
                if state == "killed":
                    return False
                gate = self._gates.setdefault(pid, threading.Event())
                if state == "running":
                    gate.set()
                    return True
            gate.wait(timeout=timeout)

    def get_state(self, pid: int) -> str:
        with self._lock:
            return self._states.get(pid, "unknown")

    def get_all_states(self) -> dict[int, str]:
        with self._lock:
            return dict(self._states)

    def inspect_process_internals(
        self,
        pid: int,
        events: list[dict[str, Any]] | None = None,
        mode: str = "mock",
    ) -> dict[str, Any]:
        """Read live Linux /proc/<pid> PCB & FD metadata, or return stateful simulated PCB data."""
        pid = int(pid)
        proc_dir = f"/proc/{pid}"

        if mode == "ebpf" and os.path.isdir(proc_dir):
            try:
                status_map: dict[str, str] = {}
                with open(f"{proc_dir}/status", "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        if ":" in line:
                            k, _, v = line.partition(":")
                            status_map[k.strip()] = v.strip()

                state_raw = status_map.get("State", "S (sleeping)")
                state_code = state_raw.split()[0] if state_raw else "S"
                uid_str = status_map.get("Uid", "0").split()[0]
                uid = int(uid_str) if uid_str.isdigit() else 0
                user = str(uid)
                try:
                    import pwd  # type: ignore

                    user = pwd.getpwuid(uid).pw_name
                except Exception:
                    pass

                rss_raw = status_map.get("VmRSS", "0 kB").split()[0]
                rss_mb = round((int(rss_raw) if rss_raw.isdigit() else 0) / 1024.0, 2)
                threads_raw = status_map.get("Threads", "1")
                threads = int(threads_raw) if threads_raw.isdigit() else 1
                ppid_raw = status_map.get("PPid", "0")
                ppid = int(ppid_raw) if ppid_raw.isdigit() else 0

                fds: list[dict[str, str]] = []
                fd_dir = f"{proc_dir}/fd"
                all_fd_names = sorted(os.listdir(fd_dir), key=lambda x: int(x) if x.isdigit() else 9999)
                for name in all_fd_names[:16]:
                    try:
                        target = os.readlink(f"{fd_dir}/{name}")
                    except OSError:
                        target = "(unreadable)"
                    fds.append({"fd": name, "target": target})

                return {
                    "pid": pid,
                    "ppid": ppid,
                    "comm": status_map.get("Name", f"pid-{pid}"),
                    "uid": uid,
                    "user": user,
                    "state_code": state_code,
                    "kernel_state": state_raw,
                    "rss_mb": rss_mb,
                    "threads": threads,
                    "fd_count": len(all_fd_names),
                    "fds": fds,
                    "source": "live_proc",
                }
            except OSError:
                pass

        # Cross-platform / Mock Mode stateful PCB simulation
        ctrl_state = self.get_state(pid)
        if ctrl_state == "paused":
            state_code, kernel_state = "T", "T (stopped - SIGSTOP)"
        elif ctrl_state == "killed":
            state_code, kernel_state = "Z", "Z (zombie - SIGKILL)"
        else:
            state_code, kernel_state = "R", "R (running)"

        pid_events = [e for e in (events or []) if int(e.get("pid", -1)) == pid]
        comm = "python3"
        ppid = max(1, pid - 20)
        if pid_events:
            comm = str(pid_events[-1].get("comm") or comm)
            ppid = int(pid_events[0].get("ppid") or ppid)

        comm_low = comm.lower()
        if "python" in comm_low:
            rss_mb, threads = 42.8, 4
        elif comm_low in ("curl", "wget", "nc", "ncat"):
            rss_mb, threads = 14.2, 2
        elif comm_low in ("sh", "bash", "dash", "zsh"):
            rss_mb, threads = 8.4, 1
        else:
            rss_mb, threads = 16.5, 1

        fds = [
            {"fd": "0", "target": "/dev/pts/0 (stdin)"},
            {"fd": "1", "target": "/dev/pts/0 (stdout)"},
            {"fd": "2", "target": "/dev/pts/0 (stderr)"},
        ]
        seen_targets: set[str] = set()
        next_fd = 3
        for evt in pid_events:
            sc = str(evt.get("syscall", "")).lower()
            tgt = str(evt.get("target", ""))
            if not tgt or tgt in seen_targets:
                continue
            if sc == "openat":
                seen_targets.add(tgt)
                fds.append({"fd": str(next_fd), "target": tgt})
                next_fd += 1
            elif sc == "tcp_v4_connect":
                seen_targets.add(tgt)
                fds.append({"fd": str(next_fd), "target": f"socket:[{40000 + next_fd * 17}] -> {tgt}"})
                next_fd += 1
            if len(fds) >= 13:
                break

        return {
            "pid": pid,
            "ppid": ppid,
            "comm": comm,
            "uid": 1000,
            "user": "analyst",
            "state_code": state_code,
            "kernel_state": kernel_state,
            "rss_mb": rss_mb,
            "threads": threads,
            "fd_count": len(fds),
            "fds": fds,
            "source": "simulated_proc",
        }

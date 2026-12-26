"""Harmless io_uring Async Evasion Simulator (Scenario E) for AEGIS Phase 2.

On Linux, invokes `SYS_io_uring_setup` (425 on x86_64/aarch64) via ctypes with a
zeroed `io_uring_params` structure and closes the ring FD immediately. If the
kernel disables io_uring (ENOSYS/EPERM), falls back cleanly with exit code 0.
On Windows/non-Linux hosts, prints a safe simulation summary and exits 0.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import os
import platform

SYS_IO_URING_SETUP = 425
IO_URING_PARAMS_SIZE = 120


def run_iouring_sim() -> str:
    if platform.system() != "Linux":
        return f"Simulated io_uring_setup() on {platform.system()} (no-op)"

    libc = ctypes.CDLL(None, use_errno=True)
    params = (ctypes.c_ubyte * IO_URING_PARAMS_SIZE)()
    fd = int(libc.syscall(SYS_IO_URING_SETUP, 8, ctypes.byref(params)))
    if fd >= 0:
        try:
            return f"Initialized io_uring ring FD {fd} (8 entries) and closed safely"
        finally:
            os.close(fd)

    err = ctypes.get_errno()
    if err in (errno.ENOSYS, errno.EPERM, errno.EACCES, errno.ENOMEM):
        return f"io_uring_setup returned errno={err} ({os.strerror(err)}); handled gracefully"
    return f"io_uring_setup unavailable (errno={err}: {os.strerror(err)})"


def main() -> int:
    parser = argparse.ArgumentParser(description="Harmless io_uring evasion simulator for AEGIS")
    parser.add_argument("--non-interactive", action="store_true", help="Run deterministically without prompts")
    _ = parser.parse_args()

    print("=== io_uring Stealth Evasion Simulator (Safe Local Demo) ===")
    summary = run_iouring_sim()
    print(summary)
    print("io_uring simulation finished safely.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

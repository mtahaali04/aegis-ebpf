"""Harmless Fileless Malware Simulator (Scenario D) for AEGIS Phase 2.

On Linux, allocates an anonymous RAM file descriptor via `os.memfd_create`
("aegis_memfd_test"), writes harmless shell text into it, inspects metadata,
and closes it cleanly without executing untrusted payloads.
On Windows/non-Linux hosts, prints a safe simulation summary and exits 0.
"""

from __future__ import annotations

import argparse
import os
import platform
from pathlib import Path


def run_fileless_sim() -> str:
    if platform.system() != "Linux" or not hasattr(os, "memfd_create"):
        return f"Simulated memfd_create('aegis_memfd_test') on {platform.system()} (no-op)"

    fd = os.memfd_create("aegis_memfd_test", getattr(os, "MFD_CLOEXEC", 1))
    try:
        payload = b"#!/bin/sh\necho aegis-memfd-harmless-probe\n"
        os.write(fd, payload)
        fd_path = Path(f"/proc/self/fd/{fd}")
        target_info = os.readlink(fd_path) if fd_path.exists() else "memfd:aegis_memfd_test"
        return f"Created and staged anonymous RAM FD {fd} ({target_info}, {len(payload)} bytes)"
    finally:
        os.close(fd)


def main() -> int:
    parser = argparse.ArgumentParser(description="Harmless fileless RAM staging simulator for AEGIS")
    parser.add_argument("--non-interactive", action="store_true", help="Run deterministically without prompts")
    _ = parser.parse_args()

    print("=== Fileless Malware Simulator (Safe Local Demo) ===")
    summary = run_fileless_sim()
    print(summary)
    print("Fileless simulation finished safely (nothing executed or persisted).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

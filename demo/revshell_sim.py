"""Harmless Reverse Shell Backdoor Simulator (Scenario C) for X-Ray Vision v2.0.

Safely simulates a multi-level execution chain strictly inside a temp sandbox:
  1. Spawns a harmless nested child process (`python` / `sh` echo probe).
  2. Writes & reads a dummy `passwd_copy` inside the temp directory.
  3. Attempts a brief localhost-only TCP connect to `127.0.0.1:4444` (expected refusal).
  4. Automatically removes its temporary sandbox on exit.

100% safe: never exposes a shell, reads real credentials, or contacts external hosts.
"""

from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path


def run_revshell_sim(sandbox: Path) -> None:
    # 1. Dummy passwd_copy read inside isolated temp directory.
    dummy_passwd = sandbox / "passwd_copy"
    dummy_passwd.write_text("demo_user:x:1000:1000:Demo:/home/demo:/bin/bash\n", encoding="utf-8")
    _ = dummy_passwd.read_text(encoding="utf-8")

    # 2. Harmless multi-level subprocess tree.
    if os.name == "nt":
        subprocess.run(
            [sys.executable, "-c", "import subprocess, sys; subprocess.run([sys.executable, '-c', 'print(\"stage2-ok\")'])"],
            check=False,
            capture_output=True,
        )
    else:
        subprocess.run(["sh", "-c", "echo stage2-ok"], check=False, capture_output=True)

    # 3. Short localhost-only socket probe on port 4444 (harmlessly catches refusal).
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.2)
    try:
        sock.connect(("127.0.0.1", 4444))
    except OSError:
        pass
    finally:
        sock.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Harmless reverse shell backdoor simulator for X-Ray Vision")
    parser.add_argument("--non-interactive", action="store_true", help="Run deterministically without prompts")
    args = parser.parse_args()
    _ = args

    print("=== Reverse Shell Backdoor Simulator (Safe Local Sandbox) ===")
    with tempfile.TemporaryDirectory(prefix="xray_revshell_sandbox_") as tmp_dir:
        run_revshell_sim(Path(tmp_dir))
    print("Reverse Shell simulation finished safely (sandbox cleaned up).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

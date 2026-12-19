"""Harmless demo script simulating suspicious behavior inside a temporary sandbox.

Acts like a simple CLI calculator while safely performing detectable syscalls:
  1. Creates and reads dummy `fake_id_rsa` and `.env` files inside a temp folder.
  2. Spawns a harmless subprocess (`echo` / Python print helper).
  3. Attempts a brief localhost socket connection to 127.0.0.1:9999 (no external traffic).
  4. Creates and deletes 3 temporary files to demonstrate deletion-burst detection.

100% safe: never touches real user credentials, SSH keys, or external networks.
"""

from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def run_demo_actions(sandbox: Path) -> None:
    """Execute harmless, easily observable syscalls inside an isolated temp directory."""
    # 1. Dummy credential/secret file access (sandboxed copies only).
    fake_ssh_dir = sandbox / ".ssh"
    fake_ssh_dir.mkdir(parents=True, exist_ok=True)
    fake_key = fake_ssh_dir / "fake_id_rsa"
    fake_key.write_text("-----BEGIN DUMMY KEY-----\nNOT-A-REAL-SECRET\n-----END DUMMY KEY-----\n", encoding="utf-8")
    _ = fake_key.read_text(encoding="utf-8")

    fake_env = sandbox / ".env"
    fake_env.write_text("DEMO_TOKEN=harmless_placeholder\n", encoding="utf-8")
    _ = fake_env.read_text(encoding="utf-8")

    # 2. Harmless child subprocess spawn.
    if os.name == "nt":
        subprocess.run([sys.executable, "-c", "print('calc-helper-ok')"], check=False, capture_output=True)
    else:
        subprocess.run(["echo", "calc-helper-ok"], check=False, capture_output=True)

    # 3. Short localhost-only TCP connect probe (connection refused is expected and harmless).
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.2)
    try:
        sock.connect(("127.0.0.1", 9999))
    except OSError:
        pass
    finally:
        sock.close()

    # 4. Rapid temporary file deletion burst (3 files inside sandbox).
    for i in range(1, 4):
        tmp_file = sandbox / f"temp_{i}.tmp"
        tmp_file.write_text(f"scratch {i}\n", encoding="utf-8")
        tmp_file.unlink()
        time.sleep(0.05)


def main() -> int:
    parser = argparse.ArgumentParser(description="Harmless fake calculator demo for X-Ray Vision")
    parser.add_argument("--interactive", action="store_true", help="Prompt for math expressions in terminal")
    parser.add_argument("--non-interactive", action="store_true", help="Run deterministic demo calculations")
    args = parser.parse_args()

    print("=== QuickCalc v1.0 (X-Ray Vision Safe Demo) ===")
    print("  12 + 30   = 42")
    print("  1024 * 64 = 65536")

    with tempfile.TemporaryDirectory(prefix="xray_calc_sandbox_") as tmp_dir:
        sandbox = Path(tmp_dir)
        run_demo_actions(sandbox)

    if args.interactive and not args.non_interactive and sys.stdin.isatty():
        print("\nEnter a simple addition like '5 + 7', or press Enter to quit.")
        while True:
            try:
                expr = input("calc> ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not expr:
                break
            parts = expr.split("+")
            if len(parts) == 2 and parts[0].strip().isdigit() and parts[1].strip().isdigit():
                print(f"  = {int(parts[0].strip()) + int(parts[1].strip())}")
            else:
                print("  (demo supports 'a + b')")

    print("QuickCalc completed safely (sandbox cleaned up).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

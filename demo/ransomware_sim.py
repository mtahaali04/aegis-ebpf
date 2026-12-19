"""Harmless Ransomware Burst Simulator (Scenario B) for X-Ray Vision v2.0.

Operates strictly inside a disposable temporary directory:
  1. Creates 22 dummy document files (`doc_01.pdf` .. `doc_22.pdf`).
  2. Writes harmless placeholder `.locked` markers and a dummy ransom note.
  3. Rapidly deletes all 22 dummy files to trigger high-frequency `unlinkat` alerts.
  4. Automatically removes its temporary sandbox on exit.

100% safe: never touches real user files or external networks.
"""

from __future__ import annotations

import argparse
import tempfile
import time
from pathlib import Path


def run_ransomware_sim(sandbox: Path, file_count: int = 22) -> None:
    docs: list[Path] = []
    for i in range(1, file_count + 1):
        p = sandbox / f"doc_{i:02d}.pdf"
        p.write_text(f"Harmless dummy invoice #{i}\n", encoding="utf-8")
        docs.append(p)

    note = sandbox / "README_RECOVER.txt"
    note.write_text("SIMULATION ONLY — NO REAL FILES WERE AFFECTED.\n", encoding="utf-8")

    # Simulate rapid encrypt-and-unlink burst strictly inside sandbox.
    for p in docs:
        locked = p.with_suffix(".pdf.locked")
        locked.write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
        p.unlink()
        time.sleep(0.01)


def main() -> int:
    parser = argparse.ArgumentParser(description="Harmless ransomware burst simulator for X-Ray Vision")
    parser.add_argument("--non-interactive", action="store_true", help="Run deterministically without prompts")
    parser.add_argument("--files", type=int, default=22, help="Number of dummy sandbox files to create and delete")
    args = parser.parse_args()

    print(f"=== Ransomware Burst Simulator ({args.files} dummy sandbox files) ===")
    with tempfile.TemporaryDirectory(prefix="xray_ransom_sandbox_") as tmp_dir:
        run_ransomware_sim(Path(tmp_dir), file_count=max(5, args.files))
    print("Ransomware Burst simulation finished safely (sandbox cleaned up).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

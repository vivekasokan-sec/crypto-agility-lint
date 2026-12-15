"""Fail when README.md drifts from a live measure of samples/."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

REQUIRED = (
    "score = max(0, 100 - sum over rules of min(30, severity_points * finding_count)); "
    "severity_points are high=15, medium=8, low=3, note=0",
    "crypto-agility-lint measure samples",
    "Authorized use: run this tool only on source code and configuration you own "
    "or are explicitly authorized to assess. It reads files on the local machine "
    "and does not contact network services.",
    "Built with AI assistance; designed, reviewed and validated by Vivek Asokan, "
    "security researcher and red teamer.",
    "Vivek A built a 3-machine lab:",
    "23/32",
)


def main() -> int:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    completed = subprocess.run(
        [sys.executable, "-m", "crypto_agility_lint", "measure", "samples"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    sys.stdout.write(completed.stdout)
    if completed.returncode != 0:
        sys.stderr.write(completed.stderr)
        return completed.returncode or 1
    missing = [
        line
        for line in completed.stdout.splitlines()
        if line.startswith(("Detection rate:", "Precision:", "Good-file false-positive rate:"))
        and line not in readme
    ]
    for line in missing:
        sys.stderr.write(f"README is missing the live measure line:\n{line}\n")
    for item in REQUIRED:
        if item not in readme:
            sys.stderr.write(f"README is missing: {item}\n")
            missing.append(item)
    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())

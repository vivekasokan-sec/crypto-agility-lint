"""Compare a live scan of lab/fixtures with docs/expected/lab.json."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from crypto_agility_lint.engine import scan

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    expected = json.loads((ROOT / "docs/expected/lab.json").read_text(encoding="utf-8"))
    result = scan([ROOT / "lab/fixtures"])
    got = sorted((item.path, item.line, item.rule_id) for item in result.findings)
    want = sorted((item["path"], item["line"], item["rule_id"]) for item in expected["findings"])
    problems: list[str] = []
    if result.files_scanned != expected["files_scanned"]:
        problems.append(f"files_scanned {result.files_scanned} != {expected['files_scanned']}")
    if result.files_skipped != expected["files_skipped"]:
        problems.append(f"files_skipped {result.files_skipped} != {expected['files_skipped']}")
    if result.score.value != expected["score"]:
        problems.append(f"score {result.score.value} != {expected['score']}")
    if list(result.policy_files) != expected["policy_files"]:
        problems.append(f"policy files {list(result.policy_files)} != {expected['policy_files']}")
    if got != want:
        problems.append(f"findings differ:\n  got {got}\n  want {want}")
    if problems:
        sys.stderr.write("\n".join(problems) + "\n")
        return 1
    print(
        f"lab ok: {result.files_scanned} files, score {result.score.value}, "
        f"{len(result.findings)} findings"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

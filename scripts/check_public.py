"""Clone the pinned public corpus and compare it with docs/expected/public.json.

The trees are downloaded at check time and are not committed. Counts are agility
smells under this tool's rules. They are not a vulnerability report.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

from crypto_agility_lint.engine import scan

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    expected = json.loads((ROOT / "docs/expected/public.json").read_text(encoding="utf-8"))
    hand = json.loads((ROOT / "docs/expected/hand-check.json").read_text(encoding="utf-8"))
    validation = (ROOT / "VALIDATION.md").read_text(encoding="utf-8")
    problems: list[str] = []
    if hand["precision"] not in validation:
        problems.append(f"VALIDATION.md is missing the hand-check precision {hand['precision']}")
    verdicts = Counter(case["verdict"] for case in hand["cases"])
    if verdicts["true_positive"] != hand["true_positives"]:
        problems.append("hand-check true_positive count does not match the cases")
    if verdicts["false_positive"] != hand["false_positives"]:
        problems.append("hand-check false_positive count does not match the cases")
    if len(hand["cases"]) != hand["sample_size"]:
        problems.append("hand-check sample_size does not match the cases")

    with tempfile.TemporaryDirectory(prefix="cal-public-") as tmp:
        base = Path(tmp)
        for repo in expected["repos"]:
            dest = base / repo["id"]
            _clone(repo, dest)
            commit = subprocess.check_output(
                ["git", "-C", str(dest), "rev-parse", "HEAD"], text=True
            ).strip()
            if commit != repo["commit"]:
                problems.append(f"{repo['id']} commit {commit} != {repo['commit']}")
                continue
            result = scan([dest])
            rules = dict(Counter(item.rule_id for item in result.findings))
            if result.files_scanned != repo["files_scanned"]:
                problems.append(f"{repo['id']} files {result.files_scanned} != {repo['files_scanned']}")
            if result.files_skipped != repo["files_skipped"]:
                problems.append(
                    f"{repo['id']} skipped {result.files_skipped} != {repo['files_skipped']}"
                )
            if len(result.findings) != repo["findings"]:
                problems.append(f"{repo['id']} findings {len(result.findings)} != {repo['findings']}")
            if result.score.value != repo["score"]:
                problems.append(f"{repo['id']} score {result.score.value} != {repo['score']}")
            if rules != repo["rules"]:
                problems.append(f"{repo['id']} rules {rules} != {repo['rules']}")
            present = {(item.path, item.line, item.rule_id) for item in result.findings}
            for case in hand["cases"]:
                if case["corpus"] != repo["id"]:
                    continue
                key = (case["path"], case["line"], case["rule_id"])
                if key not in present:
                    problems.append(f"hand-check case missing: {key}")
            print(
                f"{repo['id']}: {result.files_scanned} files, "
                f"{len(result.findings)} findings, score {result.score.value}"
            )
    if problems:
        sys.stderr.write("\n".join(problems) + "\n")
        return 1
    print(f"public ok: hand-check precision {hand['precision']}")
    return 0


def _clone(repo: dict[str, object], dest: Path) -> None:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    subprocess.run(
        [
            "git",
            "-c",
            "advice.detachedHead=false",
            "clone",
            "--depth",
            "1",
            "--branch",
            str(repo["tag"]),
            str(repo["url"]),
            str(dest),
        ],
        check=True,
        env=env,
    )


if __name__ == "__main__":
    raise SystemExit(main())

"""CLI help, exit codes, and the measure command."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from tests.conftest import ROOT, SAMPLES

from crypto_agility_lint.cli import main
from crypto_agility_lint.explain import AUTHORIZED_USE, FORMULA
from crypto_agility_lint.measure import measure_samples


def test_help_states_authorized_use() -> None:
    completed = subprocess.run(
        [sys.executable, "-m", "crypto_agility_lint", "--help"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0
    assert AUTHORIZED_USE in completed.stdout
    scan_help = subprocess.run(
        [sys.executable, "-m", "crypto_agility_lint", "scan", "--help"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert AUTHORIZED_USE in scan_help.stdout


def test_scan_exit_code(tmp_path: Path) -> None:
    path = tmp_path / "a.py"
    path.write_text('CIPHER = "AES-256-GCM"\n', encoding="utf-8")
    assert main(["scan", str(path), "--format", "json"]) == 1
    assert main(["scan", str(path), "--fail-on", "high"]) == 0
    assert main(["scan", str(path), "--fail-on", "none"]) == 0


def test_rules_list_ids() -> None:
    assert main(["rules"]) == 0


def test_measure_matches_library() -> None:
    report = measure_samples(SAMPLES)
    assert report.ok
    assert main(["measure", str(SAMPLES)]) == 0


def test_readme_records_the_measurement() -> None:
    report = measure_samples(SAMPLES)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert report.detection_line() in readme
    assert report.false_positive_line() in readme
    assert report.precision_line() in readme
    assert FORMULA in readme
    assert AUTHORIZED_USE in readme
    assert "crypto-agility-lint measure samples" in readme


def test_hook_is_valid_bash() -> None:
    hook = ROOT / "hooks" / "pre-commit"
    assert hook.stat().st_mode & 0o111
    completed = subprocess.run(
        ["bash", "-n", str(hook)], check=False, capture_output=True, text=True
    )
    assert completed.returncode == 0, completed.stderr
    text = hook.read_text(encoding="utf-8")
    assert "crypto-agility-lint" in text
    assert "fail-on" in text


def test_sarif_from_cli_is_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "a.py"
    path.write_text('CIPHER = "AES-256-GCM"\n', encoding="utf-8")
    assert main(["scan", str(path), "--format", "sarif"]) == 1
    document = json.loads(capsys.readouterr().out)
    assert document["version"] == "2.1.0"

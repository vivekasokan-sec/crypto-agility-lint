"""The lab oracle and the demo cast stay tied to a live scan."""

import json
import tarfile
import zipfile
from pathlib import Path

from crypto_agility_lint.engine import scan
from crypto_agility_lint.report import render

ROOT = Path(__file__).resolve().parents[1]


def test_lab_matches_the_checked_in_oracle() -> None:
    expected = json.loads((ROOT / "docs/expected/lab.json").read_text(encoding="utf-8"))
    result = scan([ROOT / "lab/fixtures"])
    got = sorted((item.path, item.line, item.rule_id) for item in result.findings)
    want = sorted((item["path"], item["line"], item["rule_id"]) for item in expected["findings"])
    assert result.files_scanned == expected["files_scanned"]
    assert result.files_skipped == expected["files_skipped"]
    assert result.score.value == expected["score"]
    assert list(result.policy_files) == expected["policy_files"]
    assert got == want


def test_demo_cast_is_the_viveka_prompt_and_the_live_report() -> None:
    cast = (ROOT / "docs/demo/scan.cast").read_text(encoding="utf-8")
    assert "viveka@viveka-lab:~$" in cast
    assert "vivekasokan" not in cast.lower()
    pieces: list[str] = []
    for line in cast.splitlines()[1:]:
        event = json.loads(line)
        if event[1] == "o":
            pieces.append(event[2])
    shown = "".join(pieces)
    rendered = render(scan([ROOT / "lab/fixtures"]), "text")
    assert rendered.replace("\n", "\r\n") in shown
    assert shown.startswith("viveka@viveka-lab:~$ ")


def test_notices_ship_in_sdist_and_wheel(tmp_path: Path) -> None:
    import subprocess
    import sys

    subprocess.run(
        [sys.executable, "-m", "hatchling", "build", "-d", str(tmp_path)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    wheels = list(tmp_path.glob("*.whl"))
    sdists = list(tmp_path.glob("*.tar.gz"))
    assert len(wheels) == 1
    assert len(sdists) == 1
    with zipfile.ZipFile(wheels[0]) as bundle:
        wheel_names = bundle.namelist()
    with tarfile.open(sdists[0]) as bundle:
        sdist_names = bundle.getnames()
    for names in (wheel_names, sdist_names):
        assert any(name.endswith("NOTICE") for name in names)
        assert any(name.endswith("THIRD_PARTY") for name in names)

"""Suppressions, policy files, skips, and report shape."""

import json
from pathlib import Path

from crypto_agility_lint.catalog import RULES
from crypto_agility_lint.config import Config
from crypto_agility_lint.engine import scan
from crypto_agility_lint.explain import AUTHORIZED_USE, FORMULA
from crypto_agility_lint.report import render

VERIFIED_CWE = {"CWE-326", "CWE-327", "CWE-328", "CWE-547"}


def test_catalog_cwe_ids_are_verified() -> None:
    for rule in RULES.values():
        assert set(rule.cwe) <= VERIFIED_CWE


def test_weak_rsa_adds_cwe_326(tmp_path: Path) -> None:
    path = tmp_path / "weak.py"
    path.write_text("rsa.generate(1024)\n", encoding="utf-8")
    result = scan([path])
    assert {finding.rule_id for finding in result.findings} == {"CAL002"}
    assert "CWE-326" in result.findings[0].cwe
    assert "CWE-547" in result.findings[0].cwe


def test_adequate_rsa_does_not_add_cwe_326(tmp_path: Path) -> None:
    path = tmp_path / "ok.py"
    path.write_text("rsa.generate(2048)\n", encoding="utf-8")
    result = scan([path])
    assert "CWE-326" not in result.findings[0].cwe


def test_disabled_rule(tmp_path: Path) -> None:
    path = tmp_path / "a.py"
    path.write_text('CIPHER = "AES-256-GCM"\n', encoding="utf-8")
    result = scan([path], Config(disabled_rules=frozenset({"CAL001"})))
    assert result.findings == ()
    assert result.score.value == 100


def test_yaml_alias_is_skipped(tmp_path: Path) -> None:
    path = tmp_path / "bomb.yaml"
    path.write_text("a: &a [1, 2]\nb: *a\n", encoding="utf-8")
    result = scan([path])
    assert result.findings == ()
    assert result.files_skipped == 1
    assert result.files_scanned == 0
    assert result.score.value is None


def test_symlink_is_not_followed(tmp_path: Path) -> None:
    real = tmp_path / "real.py"
    real.write_text("import hashlib\nhashlib.sha256(b'example')\n", encoding="utf-8")
    link = tmp_path / "link.py"
    link.symlink_to(real)
    result = scan([link])
    assert result.findings == ()
    assert result.files_skipped == 1


def test_oversized_file_is_skipped(tmp_path: Path) -> None:
    path = tmp_path / "big.py"
    path.write_text("x = 1\n" + ("# pad\n" * 50000), encoding="utf-8")
    assert path.stat().st_size > 256 * 1024
    result = scan([path])
    assert result.files_scanned == 0
    assert result.files_skipped == 1


def test_sarif_shape(tmp_path: Path) -> None:
    path = tmp_path / "a.py"
    path.write_text('CIPHER = "AES-256-GCM"\n', encoding="utf-8")
    result = scan([path])
    document = json.loads(render(result, "sarif"))
    assert document["version"] == "2.1.0"
    run = document["runs"][0]
    rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert rule_ids == set(RULES)
    assert run["results"][0]["ruleId"] == "CAL001"
    assert run["results"][0]["ruleId"] in rule_ids
    region = run["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert region["startLine"] >= 1
    assert run["results"][0]["level"] == "warning"
    assert run["invocations"][0]["properties"]["scoreFormula"] == FORMULA
    assert AUTHORIZED_USE in run["invocations"][0]["properties"]["authorizedUse"]
    uri = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert not Path(uri).is_absolute()


def test_json_report_has_score(tmp_path: Path) -> None:
    path = tmp_path / "a.py"
    path.write_text('CIPHER = "AES-256-GCM"\n', encoding="utf-8")
    payload = json.loads(render(scan([path]), "json"))
    assert payload["score"]["value"] == 92
    assert payload["findings"][0]["cwe"] == ["CWE-547"]
    assert "authorized_use" in payload


def test_text_report_explains_the_formula(tmp_path: Path) -> None:
    path = tmp_path / "a.py"
    path.write_text('CIPHER = "AES-256-GCM"\n', encoding="utf-8")
    text = render(scan([path]), "text")
    assert "Agility score: 92/100" in text
    assert FORMULA in text
    assert AUTHORIZED_USE in text


def test_syntax_error_does_not_raise(tmp_path: Path) -> None:
    path = tmp_path / "broken.py"
    path.write_text("def (\n", encoding="utf-8")
    result = scan([path])
    assert result.files_scanned == 1
    assert result.findings == ()

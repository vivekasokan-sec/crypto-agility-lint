"""Every labelled sample is a test. The manifest is the oracle."""

import json

import pytest
from tests.conftest import SAMPLES

from crypto_agility_lint.catalog import RULES
from crypto_agility_lint.engine import scan


def _entries() -> list[dict[str, object]]:
    manifest = json.loads((SAMPLES / "manifest.json").read_text(encoding="utf-8"))
    return list(manifest["files"])


@pytest.mark.parametrize("entry", _entries(), ids=lambda entry: str(entry["path"]))
def test_sample_matches_manifest(entry: dict[str, object]) -> None:
    path = SAMPLES / str(entry["path"])
    result = scan([path])
    got = {finding.rule_id for finding in result.findings}
    expect = entry["expect"]
    assert isinstance(expect, list)
    assert got == set(expect)


def test_every_rule_has_a_bad_sample() -> None:
    seen: set[str] = set()
    for entry in _entries():
        expect = entry["expect"]
        assert isinstance(expect, list)
        seen.update(str(rule_id) for rule_id in expect)
    assert seen == set(RULES)


def test_corpus_has_clean_near_misses() -> None:
    clean = [entry for entry in _entries() if entry["expect"] == []]
    assert len(clean) >= 10

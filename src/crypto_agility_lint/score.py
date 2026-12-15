"""Agility score. A penalty cap keeps one noisy rule from zeroing the repo."""

from collections import Counter

from crypto_agility_lint.catalog import RULES
from crypto_agility_lint.explain import FORMULA, band_for
from crypto_agility_lint.models import Finding, Penalty, Score, unscored

SEVERITY_POINTS = {"high": 15, "medium": 8, "low": 3, "note": 0}
PER_RULE_CAP = 30


def score_findings(findings: tuple[Finding, ...] | list[Finding], files_scanned: int) -> Score:
    if files_scanned <= 0:
        return unscored(files_scanned, FORMULA)
    counts: Counter[str] = Counter(finding.rule_id for finding in findings)
    penalties: list[Penalty] = []
    deducted = 0
    for rule_id in sorted(counts):
        meta = RULES[rule_id]
        if not meta.scored:
            continue
        count = counts[rule_id]
        raw = SEVERITY_POINTS[meta.severity] * count
        points = min(PER_RULE_CAP, raw)
        if points == 0:
            continue
        penalties.append(
            Penalty(
                rule_id=rule_id,
                severity=meta.severity,
                count=count,
                raw_points=raw,
                points=points,
                capped=raw > PER_RULE_CAP,
            )
        )
        deducted += points
    value = max(0, 100 - deducted)
    return Score(
        value=value,
        band=band_for(value),
        files_scanned=files_scanned,
        points_deducted=deducted,
        penalties=tuple(penalties),
        formula=FORMULA,
    )

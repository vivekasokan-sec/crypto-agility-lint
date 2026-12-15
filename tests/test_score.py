"""The score is a capped penalty. These cases lock the arithmetic."""

from crypto_agility_lint.explain import FORMULA
from crypto_agility_lint.models import Finding
from crypto_agility_lint.score import PER_RULE_CAP, score_findings


def _finding(rule_id: str, line: int = 1) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity="high" if rule_id == "CAL006" else "medium" if rule_id == "CAL001" else "note",
        path="a.py",
        line=line,
        column=1,
        message=f"{rule_id}-{line}",
        snippet="",
    )


def test_no_files_is_not_a_perfect_score() -> None:
    score = score_findings((), 0)
    assert score.value is None
    assert score.band == "not scored"


def test_clean_tree_scores_100() -> None:
    score = score_findings((), 4)
    assert score.value == 100
    assert score.band == "few or no agility smells"
    assert score.formula == FORMULA


def test_medium_findings_use_eight_points() -> None:
    score = score_findings([_finding("CAL001", i) for i in range(3)], 2)
    assert score.points_deducted == 24
    assert score.value == 76
    assert score.penalties[0].capped is False


def test_rule_cap_stops_one_rule_zeroing_the_score() -> None:
    score = score_findings([_finding("CAL006", i) for i in range(4)], 2)
    assert score.penalties[0].raw_points == 60
    assert score.penalties[0].points == PER_RULE_CAP
    assert score.penalties[0].capped is True
    assert score.value == 70


def test_notes_do_not_move_the_score() -> None:
    score = score_findings([_finding("CAL900", 1)], 1)
    assert score.value == 100
    assert score.penalties == ()

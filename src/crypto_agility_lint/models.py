"""Value types for one scan."""

from dataclasses import dataclass

from crypto_agility_lint.explain import NOT_SCORED


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    column: int
    message: str
    snippet: str
    cwe: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    name: str
    severity: str
    rationale: str
    guidance: str
    cwe: tuple[str, ...]
    # Note-level diagnostics (invalid suppressions) do not move the score.
    scored: bool = True


@dataclass(frozen=True, slots=True)
class Penalty:
    rule_id: str
    severity: str
    count: int
    raw_points: int
    points: int
    capped: bool


@dataclass(frozen=True, slots=True)
class Score:
    value: int | None
    band: str
    files_scanned: int
    points_deducted: int
    penalties: tuple[Penalty, ...]
    formula: str

    @property
    def scored(self) -> bool:
        return self.value is not None


@dataclass(frozen=True, slots=True)
class ScanResult:
    root: str
    files_scanned: int
    files_skipped: int
    findings: tuple[Finding, ...]
    score: Score
    policy_files: tuple[str, ...]


def unscored(files_scanned: int, formula: str) -> Score:
    return Score(
        value=None,
        band=NOT_SCORED,
        files_scanned=files_scanned,
        points_deducted=0,
        penalties=(),
        formula=formula,
    )

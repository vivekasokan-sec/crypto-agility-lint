"""Wording shared by the CLI, reports, and the README."""

AUTHORIZED_USE = (
    "Authorized use: run this tool only on source code and configuration you own "
    "or are explicitly authorized to assess. It reads files on the local machine "
    "and does not contact network services."
)

FORMULA = (
    "score = max(0, 100 - sum over rules of min(30, severity_points * finding_count)); "
    "severity_points are high=15, medium=8, low=3, note=0"
)

# Inclusive lower bound, then the label shown next to the score.
BANDS: tuple[tuple[int, str], ...] = (
    (90, "few or no agility smells"),
    (70, "localized smells"),
    (40, "scattered crypto decisions"),
    (0, "crypto choices are structural"),
)

NOT_SCORED = "not scored"


def band_for(score: int) -> str:
    for floor, label in BANDS:
        if score >= floor:
            return label
    return BANDS[-1][1]

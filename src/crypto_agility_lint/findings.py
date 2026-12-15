"""Build findings so every rule id carries the severity from the catalog.

Report text is single-line and free of terminal controls. A snippet is copied
from the file under scan, so a hostile line must not be able to rewrite the
report or hide the rule id.
"""

import re

from crypto_agility_lint.catalog import RULES
from crypto_agility_lint.models import Finding

# ESC, then a single Fe byte, a CSI sequence, or an OSC sequence ended by BEL.
# The dash in the Fe class is trailing so it is not a range that swallows "]".
_ANSI = re.compile(
    "\x1b(?:" r"[@-Z_\\-]" "|" r"\[[0-?]*[ -/]*[@-~]" "|" "\\].*?(?:\x07|\x1b\\\\)" ")"
)
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_CONTROLS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def make_finding(
    rule_id: str,
    *,
    path: str,
    line: int,
    column: int,
    message: str,
    snippet: str,
    extra_cwe: tuple[str, ...] = (),
) -> Finding:
    meta = RULES[rule_id]
    if rule_id == "CAL009":
        cwe: tuple[str, ...] = extra_cwe or meta.cwe
    else:
        cwe = tuple(dict.fromkeys((*meta.cwe, *extra_cwe)))
    clipped = sanitize_report_text(snippet)
    if len(clipped) > 180:
        clipped = clipped[:177] + "..."
    return Finding(
        rule_id=rule_id,
        severity=meta.severity,
        path=sanitize_path(path),
        line=max(line, 1),
        column=max(column, 1),
        message=sanitize_report_text(message),
        snippet=clipped,
        cwe=cwe,
    )


def sanitize_report_text(value: str) -> str:
    """One line, no ANSI, no bidi overrides, no other control bytes."""

    cleaned = _ANSI.sub("", value)
    cleaned = _BIDI.sub("", cleaned)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n").replace("\n", " ")
    cleaned = _CONTROLS.sub("", cleaned)
    return cleaned.strip()


def sanitize_path(path: str) -> str:
    """Keep slash-separated relative paths. Drop controls and parent segments."""

    cleaned = sanitize_report_text(path).replace("\\", "/")
    parts = [part for part in cleaned.split("/") if part not in ("", ".", "..")]
    return "/".join(parts)


def line_text(text: str, line: int) -> str:
    rows = text.splitlines()
    if line < 1 or line > len(rows):
        return ""
    return rows[line - 1]


def offset_line(text: str, base_line: int, offset: int) -> int:
    return base_line + text[:offset].count("\n")

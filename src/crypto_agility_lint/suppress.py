"""Inline suppressions. A reason is required; a broken comment does not hide the hit."""

import io
import re
import tokenize
from dataclasses import dataclass

from crypto_agility_lint.catalog import RULES
from crypto_agility_lint.constants import MIN_REASON_LENGTH
from crypto_agility_lint.lex import Comment
from crypto_agility_lint.models import Finding

_DIRECTIVE = re.compile(
    r"crypto-agility:\s*(ignore-file|ignore-next-line|ignore)\s+"
    r"([A-Za-z0-9,\s]+?)\s+reason\s*:\s*(\S.*?)\s*$",
    re.IGNORECASE,
)
_ATTEMPT = re.compile(
    r"crypto-agility:\s*(ignore-file|ignore-next-line|ignore)\b",
    re.IGNORECASE,
)
_POLICY = re.compile(r"crypto-agility:\s*policy\b", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class SuppressionState:
    file_rules: frozenset[str]
    line_rules: dict[int, frozenset[str]]

    def covers(self, rule_id: str, line: int) -> bool:
        if rule_id in self.file_rules:
            return True
        return rule_id in self.line_rules.get(line, frozenset())


def is_policy_text(text: str) -> bool:
    return _POLICY.search(text) is not None


def python_comments(text: str) -> tuple[Comment, ...]:
    comments: list[Comment] = []
    try:
        tokens = tokenize.tokenize(io.BytesIO(text.encode("utf-8")).readline)
        for token in tokens:
            if token.type == tokenize.COMMENT:
                comments.append(Comment(token.string, token.start[0]))
    except (tokenize.TokenError, SyntaxError, IndentationError):
        return tuple(comments)
    return tuple(comments)


def parse_suppressions(
    text: str,
    comments: tuple[Comment, ...],
    *,
    path: str,
    min_reason: int = MIN_REASON_LENGTH,
) -> tuple[SuppressionState, list[Finding]]:
    lines = text.splitlines() or [""]
    file_rules: set[str] = set()
    line_rules: dict[int, set[str]] = {}
    diagnostics: list[Finding] = []

    def add_line(line: int, rule_id: str) -> None:
        line_rules.setdefault(line, set()).add(rule_id)

    for comment in comments:
        match = _DIRECTIVE.search(comment.text)
        attempt = _ATTEMPT.search(comment.text)
        if attempt is None:
            continue
        if match is None:
            diagnostics.append(_invalid(path, comment.line, comment.text, "the reason is missing"))
            continue
        kind, raw_ids, reason = match.group(1).lower(), match.group(2), match.group(3).strip()
        if len(reason) < min_reason:
            diagnostics.append(
                _invalid(
                    path,
                    comment.line,
                    comment.text,
                    f"the reason is shorter than {min_reason} characters",
                )
            )
            continue
        ids = [part.strip().upper() for part in raw_ids.split(",") if part.strip()]
        unknown = [rule_id for rule_id in ids if rule_id not in RULES]
        if unknown or not ids:
            diagnostics.append(
                _invalid(
                    path,
                    comment.line,
                    comment.text,
                    "the rule id is not one this linter defines",
                )
            )
            continue
        if kind == "ignore-file":
            file_rules.update(ids)
            continue
        if kind == "ignore":
            target_line: int | None = comment.line
        else:
            target_line = _next_nonempty(lines, comment.line)
        if target_line is None:
            diagnostics.append(
                _invalid(path, comment.line, comment.text, "there is no following line to cover")
            )
            continue
        for rule_id in ids:
            add_line(target_line, rule_id)

    frozen = {line: frozenset(ids) for line, ids in line_rules.items()}
    return SuppressionState(frozenset(file_rules), frozen), diagnostics


def _next_nonempty(lines: list[str], after: int) -> int | None:
    index = after + 1
    while index <= len(lines):
        if lines[index - 1].strip():
            return index
        index += 1
    return None


def _invalid(path: str, line: int, text: str, why: str) -> Finding:
    snippet = " ".join(text.split())
    if len(snippet) > 180:
        snippet = snippet[:177] + "..."
    return Finding(
        rule_id="CAL900",
        severity="note",
        path=path,
        line=line,
        column=1,
        message=(
            f"Suppression was not applied: {why}. "
            "The finding it was meant to hide is still reported."
        ),
        snippet=snippet,
        cwe=(),
    )

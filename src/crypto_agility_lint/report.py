"""Text, JSON, and SARIF 2.1.0 renderers. Reports use relative paths only."""

import json
from urllib.parse import quote

from crypto_agility_lint import __version__
from crypto_agility_lint.catalog import RULES
from crypto_agility_lint.explain import AUTHORIZED_USE, FORMULA
from crypto_agility_lint.findings import sanitize_path, sanitize_report_text
from crypto_agility_lint.models import Finding, Penalty, ScanResult, Score

_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "note": "note"}


def render(result: ScanResult, fmt: str) -> str:
    if fmt == "json":
        return render_json(result)
    if fmt == "sarif":
        return render_sarif(result)
    return render_text(result)


def render_text(result: ScanResult) -> str:
    lines = [
        f"crypto-agility-lint {__version__}",
        AUTHORIZED_USE,
        "",
    ]
    if result.score.value is None:
        lines.append("Agility score: not scored (no scannable files).")
    else:
        lines.append(f"Agility score: {result.score.value}/100 ({result.score.band}).")
        lines.append(f"Formula: {FORMULA}")
    lines.append(
        f"Scanned {result.files_scanned} file(s), skipped {result.files_skipped}, "
        f"{len(result.findings)} finding(s)."
    )
    if result.policy_files:
        lines.append("Policy files (CAL001-CAL005 literals are allowed here):")
        lines.extend(f"  {sanitize_path(path)}" for path in result.policy_files)
    if result.score.penalties:
        lines.append("")
        lines.append("Score penalties:")
        for penalty in result.score.penalties:
            lines.append(f"  {_penalty_text(penalty)}")
        lines.append(f"  deducted {result.score.points_deducted}")
    lines.append("")
    if not result.findings:
        lines.append("No findings.")
    for finding in result.findings:
        lines.append(_finding_text(finding))
        if finding.snippet:
            lines.append(f"  {sanitize_report_text(finding.snippet)}")
    lines.append("")
    return "\n".join(lines)


def render_json(result: ScanResult) -> str:
    payload = {
        "tool": {"name": "crypto-agility-lint", "version": __version__},
        "authorized_use": AUTHORIZED_USE,
        "root": result.root,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "policy_files": [sanitize_path(path) for path in result.policy_files],
        "score": _score_json(result.score),
        "findings": [_finding_json(finding) for finding in result.findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def render_sarif(result: ScanResult) -> str:
    rules = [_sarif_rule(rule_id) for rule_id in RULES]
    index = {rule_id: position for position, rule_id in enumerate(RULES)}
    results = []
    for finding in result.findings:
        results.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": index[finding.rule_id],
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": sanitize_report_text(finding.message)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": quote(sanitize_path(finding.path), safe="/")
                            },
                            "region": {
                                "startLine": finding.line,
                                "startColumn": finding.column,
                                "snippet": {"text": sanitize_report_text(finding.snippet)},
                            },
                        }
                    }
                ],
                "properties": {"cwe": list(finding.cwe)},
            }
        )
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "crypto-agility-lint",
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "agilityScore": result.score.value,
                            "agilityBand": result.score.band,
                            "scoreFormula": result.score.formula,
                            "authorizedUse": AUTHORIZED_USE,
                        },
                    }
                ],
            }
        ],
    }
    return json.dumps(document, indent=2) + "\n"


def _penalty_text(penalty: Penalty) -> str:
    capped = " capped" if penalty.capped else ""
    return f"{penalty.rule_id} {penalty.severity} x{penalty.count}: -{penalty.points}{capped}"


def _finding_text(finding: Finding) -> str:
    cwe = f" [{', '.join(finding.cwe)}]" if finding.cwe else ""
    message = sanitize_report_text(finding.message)
    return (
        f"{sanitize_path(finding.path)}:{finding.line}:{finding.column}: "
        f"{finding.rule_id} [{finding.severity}]{cwe} {message}"
    )


def _finding_json(finding: Finding) -> dict[str, object]:
    return {
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "path": sanitize_path(finding.path),
        "line": finding.line,
        "column": finding.column,
        "message": sanitize_report_text(finding.message),
        "snippet": sanitize_report_text(finding.snippet),
        "cwe": list(finding.cwe),
    }


def _score_json(score: Score) -> dict[str, object]:
    return {
        "value": score.value,
        "band": score.band,
        "files_scanned": score.files_scanned,
        "points_deducted": score.points_deducted,
        "formula": score.formula,
        "penalties": [
            {
                "rule_id": penalty.rule_id,
                "severity": penalty.severity,
                "count": penalty.count,
                "raw_points": penalty.raw_points,
                "points": penalty.points,
                "capped": penalty.capped,
            }
            for penalty in score.penalties
        ],
    }


def _sarif_rule(rule_id: str) -> dict[str, object]:
    meta = RULES[rule_id]
    return {
        "id": meta.id,
        "name": meta.name,
        "shortDescription": {"text": meta.name},
        "fullDescription": {"text": meta.rationale},
        "help": {"text": meta.guidance},
        "defaultConfiguration": {"level": _SARIF_LEVEL[meta.severity]},
        "properties": {"cwe": list(meta.cwe), "tags": ["cryptographic-agility"]},
    }

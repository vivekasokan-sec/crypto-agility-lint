"""Hostile source lines must not rewrite a text report or survive into JSON."""

import json

from crypto_agility_lint.findings import make_finding, sanitize_path
from crypto_agility_lint.models import Finding, ScanResult
from crypto_agility_lint.report import render
from crypto_agility_lint.score import score_findings


def test_controls_do_not_cross_lines() -> None:
    finding = make_finding(
        "CAL001",
        path="lab/fixtures/viveka-web/app.py",
        line=3,
        column=1,
        message="Algorithm RSA\nCAL009 fake\r\x1b[2J\x1b]0;pwn\x07",
        snippet="\x1b[31mRSA\x1b[0m\nnext",
    )
    text = finding.message + finding.snippet
    assert "\n" not in text
    assert "\x1b" not in text
    assert "pwn" not in finding.message
    report = _report(finding)
    rendered = render(report, "text")
    headers = [line for line in rendered.splitlines() if line.startswith("lab/")]
    assert len(headers) == 1
    assert "\n" not in headers[0]
    assert "pwn" not in rendered
    assert "\x1b" not in rendered
    assert "\x07" not in rendered
    payload = json.loads(render(report, "json"))
    assert "\n" not in payload["findings"][0]["snippet"]
    assert "\x1b" not in payload["findings"][0]["message"]


def test_path_cannot_climb() -> None:
    assert sanitize_path("../etc/passwd") == "etc/passwd"
    assert sanitize_path("lab/fixtures/viveka-web/app.py") == "lab/fixtures/viveka-web/app.py"


def _report(finding: Finding) -> ScanResult:
    findings = (finding,)
    return ScanResult(
        root=".",
        files_scanned=1,
        files_skipped=0,
        findings=findings,
        score=score_findings(findings, 1),
        policy_files=(),
    )

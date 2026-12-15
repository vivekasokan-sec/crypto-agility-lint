"""Score the labelled corpus. A hit is a (file, rule id) pair, not a line."""

import json
from dataclasses import dataclass
from pathlib import Path

from crypto_agility_lint.config import Config
from crypto_agility_lint.constants import EXTENSIONS
from crypto_agility_lint.engine import scan


@dataclass(frozen=True, slots=True)
class MeasureReport:
    files: int
    expected: int
    true_positives: int
    false_negatives: int
    unexpected: int
    good_files: int
    good_files_with_findings: int
    missing: tuple[str, ...]
    unexpected_detail: tuple[str, ...]
    unlisted: tuple[str, ...]

    def detection_line(self) -> str:
        return (
            f"Detection rate: {_percent(self._rate(self.true_positives, self.expected))} "
            f"({self.true_positives}/{self.expected} expected rule hits)."
        )

    def precision_line(self) -> str:
        reported = self.true_positives + self.unexpected
        return (
            f"Precision: {_percent(self._rate(self.true_positives, reported))} "
            f"({self.true_positives}/{reported} reported rule hits were expected)."
        )

    def false_positive_line(self) -> str:
        return (
            "Good-file false-positive rate: "
            f"{_percent(self._rate(self.good_files_with_findings, self.good_files))} "
            f"({self.good_files_with_findings}/{self.good_files} files with an empty "
            "expectation produced a finding)."
        )

    @property
    def ok(self) -> bool:
        return (
            not self.unlisted
            and self.expected > 0
            and self.good_files > 0
            and self.false_negatives == 0
            and self.unexpected == 0
            and self.good_files_with_findings == 0
        )

    @staticmethod
    def _rate(numerator: int, denominator: int) -> float:
        if denominator == 0:
            return 0.0
        return numerator / denominator


def measure_samples(samples: Path) -> MeasureReport:
    manifest_path = samples / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = manifest["files"]
    if not isinstance(entries, list):
        raise MeasureError("manifest files must be a list")
    listed: dict[str, set[str]] = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise MeasureError("each manifest entry needs a path")
        expect = entry.get("expect", [])
        if not isinstance(expect, list) or not all(isinstance(item, str) for item in expect):
            raise MeasureError(f"{entry['path']} has an invalid expect list")
        listed[entry["path"]] = set(expect)
    on_disk = {
        path.relative_to(samples).as_posix()
        for path in samples.rglob("*")
        if path.is_file() and path.suffix.lower() in EXTENSIONS and path.name != "manifest.json"
    }
    unlisted = tuple(sorted(on_disk - set(listed)))
    missing_files = tuple(sorted(set(listed) - on_disk))
    result = scan([samples], Config(exclude=("manifest.json",)))
    got: dict[str, set[str]] = {}
    for finding in result.findings:
        got.setdefault(finding.path, set()).add(finding.rule_id)
    true_positives = 0
    false_negatives = 0
    unexpected = 0
    good_files = 0
    good_with = 0
    missing: list[str] = []
    unexpected_detail: list[str] = []
    for path in missing_files:
        missing.append(f"{path}: file listed in the manifest is not on disk")
        false_negatives += len(listed[path])
    for path, expect in sorted(listed.items()):
        if path in missing_files:
            continue
        found = got.get(path, set())
        hit = expect & found
        missed = expect - found
        extra = found - expect
        true_positives += len(hit)
        false_negatives += len(missed)
        unexpected += len(extra)
        for rule_id in sorted(missed):
            missing.append(f"{path}: expected {rule_id}")
        for rule_id in sorted(extra):
            unexpected_detail.append(f"{path}: unexpected {rule_id}")
        if not expect:
            good_files += 1
            if found:
                good_with += 1
    return MeasureReport(
        files=len(listed),
        expected=sum(len(rules) for rules in listed.values()),
        true_positives=true_positives,
        false_negatives=false_negatives,
        unexpected=unexpected,
        good_files=good_files,
        good_files_with_findings=good_with,
        missing=tuple(missing),
        unexpected_detail=tuple(unexpected_detail),
        unlisted=unlisted,
    )


def format_measure(report: MeasureReport) -> str:
    lines = [
        "crypto-agility-lint measure",
        f"files: {report.files}",
        f"expected rule hits: {report.expected}",
        f"true positives: {report.true_positives}",
        f"false negatives: {report.false_negatives}",
        f"unexpected rule hits: {report.unexpected}",
        report.detection_line(),
        report.precision_line(),
        f"good files: {report.good_files}",
        f"good files with findings: {report.good_files_with_findings}",
        report.false_positive_line(),
    ]
    if report.unlisted:
        lines.append("files on disk missing from the manifest:")
        lines.extend(f"  {path}" for path in report.unlisted)
    if report.missing:
        lines.append("missing:")
        lines.extend(f"  {item}" for item in report.missing)
    if report.unexpected_detail:
        lines.append("unexpected:")
        lines.extend(f"  {item}" for item in report.unexpected_detail)
    lines.append("")
    return "\n".join(lines)


def _percent(rate: float) -> str:
    return f"{rate * 100:.0f}%"


class MeasureError(Exception):
    """The manifest is the wrong shape."""

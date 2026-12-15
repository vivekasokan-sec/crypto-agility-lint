"""Command line. The authorized-use notice is part of --help, not only the README."""

import argparse
import sys
from pathlib import Path

from crypto_agility_lint import __version__
from crypto_agility_lint.catalog import RULES, SEVERITY_RANK
from crypto_agility_lint.config import Config, ConfigError, load_config
from crypto_agility_lint.engine import scan
from crypto_agility_lint.explain import AUTHORIZED_USE
from crypto_agility_lint.measure import MeasureError, format_measure, measure_samples
from crypto_agility_lint.report import render

_HELP = argparse.RawDescriptionHelpFormatter


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="crypto-agility-lint",
        description=(
            "Report design choices that make a later cryptographic migration "
            "expensive: scattered algorithm literals, classical fixed buffers, "
            "and schemas or messages with no version field. This is not an "
            "inventory of which algorithms a repository uses."
        ),
        epilog=AUTHORIZED_USE,
        formatter_class=_HELP,
    )
    parser.add_argument("--version", action="version", version=f"crypto-agility-lint {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_parser = sub.add_parser(
        "scan",
        help="scan files or directories",
        description="Scan source and config you are authorized to assess.",
        epilog=AUTHORIZED_USE,
        formatter_class=_HELP,
    )
    scan_parser.add_argument(
        "paths", nargs="*", type=Path, help="files or directories (default: .)"
    )
    scan_parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan_parser.add_argument("-o", "--output", type=Path, help="write the report to this path")
    scan_parser.add_argument(
        "--config", type=Path, help="YAML config (default: .crypto-agility.yml if present)"
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=("none", "note", "low", "medium", "high"),
        help="exit 1 when a finding is at least this severe (default: medium, or the config file)",
    )

    rules_parser = sub.add_parser(
        "rules",
        help="list rules",
        description="Print the rule catalog.",
        epilog=AUTHORIZED_USE,
        formatter_class=_HELP,
    )
    rules_parser.add_argument("--format", choices=("text", "json"), default="text")

    measure_parser = sub.add_parser(
        "measure",
        help="score a labelled samples directory",
        description=(
            "Compare findings with samples/manifest.json. "
            "A hit is a file plus a rule id, not every line."
        ),
        epilog=AUTHORIZED_USE,
        formatter_class=_HELP,
    )
    measure_parser.add_argument(
        "samples",
        nargs="?",
        type=Path,
        default=Path("samples"),
        help="directory that contains manifest.json (default: samples)",
    )

    args = parser.parse_args(argv)
    if args.command == "rules":
        sys.stdout.write(_render_rules(args.format))
        return 0
    if args.command == "measure":
        return _measure(args.samples)
    return _scan(args)


def _scan(args: argparse.Namespace) -> int:
    paths = list(args.paths) or [Path(".")]
    try:
        config = _resolve_config(args.config, paths)
    except ConfigError as exc:
        sys.stderr.write(f"crypto-agility-lint: {exc}\n")
        return 2
    fail_on = args.fail_on or config.fail_on
    result = scan(paths, config)
    report = render(result, args.format)
    if args.output is not None:
        try:
            args.output.write_text(report, encoding="utf-8")
        except OSError as exc:
            sys.stderr.write(f"crypto-agility-lint: could not write {args.output}: {exc}\n")
            return 2
    else:
        sys.stdout.write(report)
    if fail_on == "none" or result.score.value is None:
        return 0
    threshold = SEVERITY_RANK[fail_on]
    if any(SEVERITY_RANK[finding.severity] >= threshold for finding in result.findings):
        return 1
    return 0


def _measure(samples: Path) -> int:
    if not (samples / "manifest.json").is_file():
        sys.stderr.write(f"crypto-agility-lint: no manifest.json in {samples}\n")
        return 2
    try:
        report = measure_samples(samples)
    except (MeasureError, OSError, ValueError) as exc:
        sys.stderr.write(f"crypto-agility-lint: {exc}\n")
        return 2
    sys.stdout.write(format_measure(report))
    return 0 if report.ok else 1


def _resolve_config(explicit: Path | None, paths: list[Path]) -> Config:
    if explicit is not None:
        return load_config(explicit)
    root = paths[0] if len(paths) == 1 and paths[0].is_dir() else Path.cwd()
    candidate = root / ".crypto-agility.yml"
    if candidate.is_file():
        return load_config(candidate)
    return Config()


def _render_rules(fmt: str) -> str:
    if fmt == "json":
        import json

        payload = [
            {
                "id": rule.id,
                "name": rule.name,
                "severity": rule.severity,
                "cwe": list(rule.cwe),
                "scored": rule.scored,
                "rationale": rule.rationale,
                "guidance": rule.guidance,
            }
            for rule in RULES.values()
        ]
        return json.dumps(payload, indent=2) + "\n"
    lines = [AUTHORIZED_USE, ""]
    for rule in RULES.values():
        cwe = ", ".join(rule.cwe) if rule.cwe else "none"
        lines.append(f"{rule.id} {rule.name} [{rule.severity}] CWE: {cwe}")
        lines.append(f"  {rule.rationale}")
        lines.append(f"  Fix: {rule.guidance}")
        lines.append("")
    return "\n".join(lines)

"""Walk a tree, apply policy and suppressions, score what remains."""

import os
from pathlib import Path

from crypto_agility_lint.catalog import POLICY_EXEMPT
from crypto_agility_lint.config import Config, glob_match
from crypto_agility_lint.constants import EXTENSIONS, MAX_FILE_BYTES, SKIP_DIRS
from crypto_agility_lint.lex import Comment, lex_source
from crypto_agility_lint.models import Finding, ScanResult
from crypto_agility_lint.scan_config import ConfigScanError, scan_config
from crypto_agility_lint.scan_python import scan_python
from crypto_agility_lint.scan_source import scan_source
from crypto_agility_lint.score import score_findings
from crypto_agility_lint.suppress import is_policy_text, parse_suppressions, python_comments

_SOURCE = frozenset({"java", "go", "javascript", "typescript"})


def scan(paths: list[Path], config: Config | None = None) -> ScanResult:
    cfg = config or Config()
    root = _root(paths)
    files, skipped = _collect(paths, cfg)
    findings: list[Finding] = []
    policy: list[str] = []
    scanned = 0
    for file in files:
        rel = _relative(file, root)
        try:
            text = file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            skipped += 1
            continue
        if "\0" in text[:1024]:
            skipped += 1
            continue
        language = EXTENSIONS[file.suffix.lower()]
        policy_file = _is_policy(rel, text, cfg)
        try:
            raw = _dispatch(rel, text, language)
        except ConfigScanError:
            skipped += 1
            continue
        scanned += 1
        if policy_file:
            policy.append(rel)
        state, diagnostics = parse_suppressions(
            text,
            _comments(text, language),
            path=rel,
            min_reason=cfg.min_reason_length,
        )
        for finding in raw:
            if finding.rule_id in cfg.disabled_rules:
                continue
            if policy_file and finding.rule_id in POLICY_EXEMPT:
                continue
            if state.covers(finding.rule_id, finding.line):
                continue
            findings.append(finding)
        for diagnostic in diagnostics:
            if diagnostic.rule_id in cfg.disabled_rules:
                continue
            if state.covers(diagnostic.rule_id, diagnostic.line):
                continue
            findings.append(diagnostic)
    ordered = sorted(
        _dedupe(findings),
        key=lambda item: (item.path, item.line, item.column, item.rule_id, item.message),
    )
    return ScanResult(
        root=_display(root),
        files_scanned=scanned,
        files_skipped=skipped,
        findings=tuple(ordered),
        score=score_findings(ordered, scanned),
        policy_files=tuple(sorted(policy)),
    )


def _dispatch(path: str, text: str, language: str) -> list[Finding]:
    if language == "python":
        return scan_python(path, text)
    if language in _SOURCE:
        return scan_source(path, text, language)
    return scan_config(path, text, language)


def _comments(text: str, language: str) -> tuple[Comment, ...]:
    if language == "python":
        return python_comments(text)
    if language in _SOURCE:
        return lex_source(text, language).comments
    if language == "json":
        return ()
    return _hash_comments(text, language)


def _hash_comments(text: str, language: str) -> tuple[Comment, ...]:
    found: list[Comment] = []
    for number, line in enumerate(text.splitlines(), 1):
        if language == "ini":
            stripped = line.strip()
            if stripped[:1] in {"#", ";"} and "crypto-agility:" in stripped:
                found.append(Comment(stripped, number))
            continue
        comment = _yaml_hash(line)
        if comment is not None and "crypto-agility:" in comment:
            found.append(Comment(comment, number))
    return tuple(found)


def _yaml_hash(line: str) -> str | None:
    single = False
    double = False
    for index, char in enumerate(line):
        if char == "'" and not double:
            single = not single
        elif char == '"' and not single:
            double = not double
        elif char == "#" and not single and not double:
            return line[index:]
    return None


def _is_policy(rel: str, text: str, cfg: Config) -> bool:
    if any(glob_match(rel, pattern) for pattern in cfg.policy_globs):
        return True
    return is_policy_text(text)


def _collect(paths: list[Path], cfg: Config) -> tuple[list[Path], int]:
    found: list[Path] = []
    skipped = 0
    for path in paths:
        if path.is_symlink():
            skipped += 1
            continue
        if path.is_dir():
            extra, more_skipped = _walk(path, cfg)
            found.extend(extra)
            skipped += more_skipped
            continue
        if path.is_file():
            if not _wanted_file(path, cfg, base=path.parent):
                skipped += 1
                continue
            found.append(path)
            continue
        skipped += 1
    return found, skipped


def _walk(root: Path, cfg: Config) -> tuple[list[Path], int]:
    found: list[Path] = []
    skipped = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [
            name for name in dirnames if name not in SKIP_DIRS and not name.startswith(".")
        ]
        for name in filenames:
            path = Path(dirpath) / name
            if not _wanted_file(path, cfg, base=root):
                if path.suffix.lower() in EXTENSIONS or path.is_symlink():
                    skipped += 1
                continue
            found.append(path)
    return found, skipped


def _wanted_file(path: Path, cfg: Config, base: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    if path.suffix.lower() not in EXTENSIONS:
        return False
    try:
        size = path.stat().st_size
    except OSError:
        return False
    if size > MAX_FILE_BYTES:
        return False
    rel = _relative(path, base)
    return not any(glob_match(rel, pattern) for pattern in cfg.exclude)


def _root(paths: list[Path]) -> Path:
    if len(paths) == 1:
        path = paths[0]
        return path if path.is_dir() else path.parent
    return Path.cwd()


def _relative(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def _display(root: Path) -> str:
    try:
        rel = root.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return root.name or "."
    return rel or "."


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.path, finding.line, finding.message)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique

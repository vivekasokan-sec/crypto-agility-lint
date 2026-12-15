"""Project configuration. Absence of a file means the defaults."""

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from crypto_agility_lint.catalog import RULES, SEVERITY_RANK
from crypto_agility_lint.constants import DEFAULT_POLICY_GLOBS, MIN_REASON_LENGTH
from crypto_agility_lint.yamlutil import load_object


@dataclass(frozen=True, slots=True)
class Config:
    policy_globs: tuple[str, ...] = DEFAULT_POLICY_GLOBS
    exclude: tuple[str, ...] = ()
    disabled_rules: frozenset[str] = frozenset()
    min_reason_length: int = MIN_REASON_LENGTH
    fail_on: str = "medium"


def load_config(path: Path) -> Config:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Could not read config {path}: {exc}") from exc
    try:
        raw = load_object(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"Could not parse config {path}: {exc}") from exc
    if raw is None:
        return Config()
    if not isinstance(raw, dict):
        raise ConfigError(f"Config {path} must be a mapping")
    globs = _strings(raw.get("policy_globs"), DEFAULT_POLICY_GLOBS)
    exclude = _strings(raw.get("exclude"), ())
    disabled_raw = raw.get("disabled_rules", [])
    disabled: set[str] = set()
    if isinstance(disabled_raw, list):
        for item in disabled_raw:
            if isinstance(item, str) and item.upper() in RULES:
                disabled.add(item.upper())
    min_reason = raw.get("min_reason_length", MIN_REASON_LENGTH)
    if not isinstance(min_reason, int) or isinstance(min_reason, bool) or min_reason < 1:
        raise ConfigError("min_reason_length must be a positive integer")
    fail_on = raw.get("fail_on", "medium")
    if not isinstance(fail_on, str) or fail_on not in {*SEVERITY_RANK, "none"}:
        raise ConfigError("fail_on must be none, note, low, medium, or high")
    return Config(
        policy_globs=globs,
        exclude=exclude,
        disabled_rules=frozenset(disabled),
        min_reason_length=min_reason,
        fail_on=fail_on,
    )


def _strings(value: object, default: tuple[str, ...]) -> tuple[str, ...]:
    if value is None:
        return default
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError("policy_globs and exclude must be lists of strings")
    return tuple(value)


class ConfigError(Exception):
    """The config file was unreadable or the wrong shape."""


def glob_match(path: str, pattern: str) -> bool:
    """Match a relative posix path. ``**`` crosses directories; ``*`` does not."""

    return re.fullmatch(_glob_to_re(pattern), path) is not None


def _glob_to_re(pattern: str) -> str:
    parts: list[str] = []
    index = 0
    while index < len(pattern):
        if pattern.startswith("**/", index):
            parts.append("(?:.*/)?")
            index += 3
            continue
        if pattern.startswith("**", index):
            parts.append(".*")
            index += 2
            continue
        char = pattern[index]
        if char == "*":
            parts.append("[^/]*")
        elif char == "?":
            parts.append("[^/]")
        else:
            parts.append(re.escape(char))
        index += 1
    return "".join(parts)

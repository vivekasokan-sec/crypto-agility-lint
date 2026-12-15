"""YAML, JSON, and INI. Values are selections; mappings can be schemas or messages."""

import configparser
import json
import re

import yaml

from crypto_agility_lint.classify import classify_literal
from crypto_agility_lint.constants import CLASSICAL_SLOT_SIZES
from crypto_agility_lint.findings import line_text, make_finding
from crypto_agility_lint.models import Finding
from crypto_agility_lint.names import (
    name_is_algorithm_field,
    name_is_crypto_slot,
    name_is_key_size,
    name_is_version,
)
from crypto_agility_lint.sizes import buffer_message, is_key_size, key_size_cwe, key_size_message
from crypto_agility_lint.yamlutil import YNode, load_tree

_SCHEMA_KEYS = frozenset({"columns", "fields", "properties"})
_LENGTH = re.compile(r"(?i)\b(?:n?varchar|nvarchar|char|binary|varbinary|bit)\s*\(\s*(\d+)\s*\)")
_INI_LINE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*[=:]\s*(.*?)\s*$")


def scan_config(path: str, text: str, language: str) -> list[Finding]:
    if language == "yaml":
        return _scan_yaml(path, text)
    if language == "json":
        return _scan_json(path, text)
    if language == "ini":
        return _scan_ini(path, text)
    return []


def _scan_yaml(path: str, text: str) -> list[Finding]:
    try:
        tree = load_tree(text)
    except yaml.YAMLError as exc:
        raise ConfigScanError(str(exc)) from exc
    if tree is None:
        return []
    findings: list[Finding] = []
    _walk(tree, path, text, findings, parent_key=None)
    return findings


def _scan_json(path: str, text: str) -> list[Finding]:
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConfigScanError(str(exc)) from exc
    findings: list[Finding] = []
    _walk_json(document, path, text, findings, parent_key=None)
    return findings


def _scan_ini(path: str, text: str) -> list[Finding]:
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error as exc:
        raise ConfigScanError(str(exc)) from exc
    findings: list[Finding] = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if (
            not stripped
            or stripped.startswith("#")
            or stripped.startswith(";")
            or stripped.startswith("[")
        ):
            continue
        match = _INI_LINE.match(line)
        if match is None:
            continue
        key, raw_value = match.group(1), match.group(2)
        if name_is_key_size(key):
            try:
                bits = int(raw_value)
            except ValueError:
                bits = None
            if bits is not None and is_key_size(bits):
                findings.append(
                    make_finding(
                        "CAL002",
                        path=path,
                        line=number,
                        column=match.start(2) + 1,
                        message=key_size_message(bits),
                        snippet=line,
                        extra_cwe=key_size_cwe(bits),
                    )
                )
                continue
        findings.extend(_literal_findings(path, text, raw_value, number, match.start(2) + 1))
    return findings


class ConfigScanError(Exception):
    """The config file could not be parsed. The engine skips the file."""


def _line_of(text: str, needle: str) -> int:
    idx = text.find(needle)
    if idx < 0:
        return 1
    return text.count("\n", 0, idx) + 1


def _walk(
    node: YNode, path: str, text: str, findings: list[Finding], parent_key: str | None
) -> None:
    if isinstance(node.value, dict):
        if parent_key in _SCHEMA_KEYS:
            _schema(node, path, text, findings)
        else:
            _wire(node, path, text, findings)
        for key, child in node.value.items():
            if isinstance(child.value, str):
                findings.extend(_literal_findings(path, text, child.value, child.line, 1))
            elif (
                isinstance(child.value, int) and name_is_key_size(key) and is_key_size(child.value)
            ):
                findings.append(
                    make_finding(
                        "CAL002",
                        path=path,
                        line=child.line,
                        column=1,
                        message=key_size_message(child.value),
                        snippet=line_text(text, child.line),
                        extra_cwe=key_size_cwe(child.value),
                    )
                )
            elif isinstance(child.value, list):
                for item in child.value:
                    if isinstance(item.value, str):
                        findings.extend(_literal_findings(path, text, item.value, item.line, 1))
                    else:
                        _walk(item, path, text, findings, None)
            elif isinstance(child.value, dict):
                _walk(child, path, text, findings, key.lower())
        return
    if isinstance(node.value, list):
        for item in node.value:
            _walk(item, path, text, findings, parent_key)


def _walk_json(
    document: object,
    path: str,
    text: str,
    findings: list[Finding],
    parent_key: str | None,
) -> None:
    if isinstance(document, dict):
        wrapped = _json_mapping(document, text)
        if parent_key in _SCHEMA_KEYS:
            _schema(wrapped, path, text, findings)
        else:
            _wire(wrapped, path, text, findings)
        for key, child in document.items():
            if not isinstance(key, str):
                continue
            if isinstance(child, str):
                line = _line_of(text, json.dumps(child))
                findings.extend(_literal_findings(path, text, child, line, 1))
            elif isinstance(child, int) and not isinstance(child, bool) and name_is_key_size(key):
                if is_key_size(child):
                    line = _line_of(text, str(child))
                    findings.append(
                        make_finding(
                            "CAL002",
                            path=path,
                            line=line,
                            column=1,
                            message=key_size_message(child),
                            snippet=line_text(text, line),
                            extra_cwe=key_size_cwe(child),
                        )
                    )
            else:
                _walk_json(child, path, text, findings, key.lower())
        return
    if isinstance(document, list):
        for item in document:
            _walk_json(item, path, text, findings, parent_key)


def _json_mapping(document: dict[object, object], text: str) -> YNode:
    mapping: dict[str, YNode] = {}
    lines: list[int] = []
    for key, value in document.items():
        if not isinstance(key, str):
            continue
        line = _line_of(text, json.dumps(key))
        lines.append(line)
        if isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool)):
            mapping[key] = YNode(line, value)
        else:
            mapping[key] = YNode(line, None)
    origin = min(lines) if lines else 1
    return YNode(origin, mapping)


def _schema(node: YNode, path: str, text: str, findings: list[Finding]) -> None:
    if not isinstance(node.value, dict):
        return
    names = list(node.value)
    versioned = any(name_is_version(name) for name in names)
    has_alg = any(name_is_algorithm_field(name) for name in names)
    has_slot = any(name_is_crypto_slot(name) for name in names)
    if (has_alg or has_slot) and not versioned:
        findings.append(
            make_finding(
                "CAL007",
                path=path,
                line=node.line,
                column=1,
                message=(
                    "Schema mapping stores an algorithm or cryptographic value "
                    "without a version field."
                ),
                snippet=line_text(text, node.line),
            )
        )
    for name, child in node.value.items():
        size = _slot_width(name, child)
        if size is None:
            continue
        findings.append(
            make_finding(
                "CAL006",
                path=path,
                line=child.line,
                column=1,
                message=buffer_message(name, size),
                snippet=line_text(text, child.line),
            )
        )


def _wire(node: YNode, path: str, text: str, findings: list[Finding]) -> None:
    if not isinstance(node.value, dict):
        return
    names = list(node.value)
    if any(name_is_version(name) for name in names):
        return
    if not any(name_is_algorithm_field(name) for name in names):
        return
    if not any(name_is_crypto_slot(name) for name in names):
        return
    findings.append(
        make_finding(
            "CAL008",
            path=path,
            line=node.line,
            column=1,
            message=(
                "Message mapping carries an algorithm and a cryptographic value "
                "without a version field."
            ),
            snippet=line_text(text, node.line),
        )
    )


def _slot_width(name: str, node: YNode) -> int | None:
    if not name_is_crypto_slot(name):
        return None
    if isinstance(node.value, int) and node.value in CLASSICAL_SLOT_SIZES:
        return node.value
    if isinstance(node.value, str):
        match = _LENGTH.search(node.value)
        if match is not None and int(match.group(1)) in CLASSICAL_SLOT_SIZES:
            return int(match.group(1))
    return None


def _literal_findings(path: str, text: str, value: str, line: int, column: int) -> list[Finding]:
    findings: list[Finding] = []
    for hit in classify_literal(value):
        findings.append(
            make_finding(
                hit.rule_id,
                path=path,
                line=line,
                column=column,
                message=hit.message,
                snippet=line_text(text, line),
                extra_cwe=hit.cwe,
            )
        )
    return findings

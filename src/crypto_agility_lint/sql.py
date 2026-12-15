"""CREATE TABLE shapes. Column width is a slot; a missing version is a schema smell."""

import re
from dataclasses import dataclass

from crypto_agility_lint.constants import CLASSICAL_SLOT_SIZES
from crypto_agility_lint.names import name_is_algorithm_field, name_is_crypto_slot, name_is_version

_CREATE = re.compile(
    r"(?i)\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\("
)
_IDENT = re.compile(r"""^\s*["'`]?([A-Za-z_][A-Za-z0-9_]*)["'`]?""")
_LENGTH = re.compile(r"(?i)\b(?:n?varchar|nvarchar|char|binary|varbinary|bit)\s*\(\s*(\d+)\s*\)")
_SKIP = frozenset({"primary", "unique", "constraint", "foreign", "check", "index", "key"})


@dataclass(frozen=True, slots=True)
class TableShape:
    name: str
    start: int
    missing_version: bool
    fixed_slots: tuple[tuple[str, int], ...]
    has_algorithm: bool


def _split_columns(body: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for char in body:
        if char == "(":
            depth += 1
            buf.append(char)
        elif char == ")":
            depth = max(0, depth - 1)
            buf.append(char)
        elif char == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(char)
    if buf:
        parts.append("".join(buf))
    return parts


def _match_paren(text: str, open_index: int) -> int | None:
    depth = 0
    for index in range(open_index, len(text)):
        if text[index] == "(":
            depth += 1
        elif text[index] == ")":
            depth -= 1
            if depth == 0:
                return index
    return None


def find_tables(text: str) -> list[TableShape]:
    found: list[TableShape] = []
    for match in _CREATE.finditer(text):
        open_index = match.end() - 1
        close = _match_paren(text, open_index)
        if close is None:
            continue
        body = text[open_index + 1 : close]
        columns = _split_columns(body)
        names: list[str] = []
        slots: list[tuple[str, int]] = []
        for column in columns:
            ident = _IDENT.match(column)
            if ident is None:
                continue
            name = ident.group(1)
            if name.lower() in _SKIP:
                continue
            names.append(name)
            length = _LENGTH.search(column)
            if length is None:
                continue
            size = int(length.group(1))
            if name_is_crypto_slot(name) and size in CLASSICAL_SLOT_SIZES:
                slots.append((name, size))
        has_version = any(name_is_version(name) for name in names)
        has_algorithm = any(name_is_algorithm_field(name) for name in names)
        has_slot = bool(slots) or any(name_is_crypto_slot(name) for name in names)
        if not has_algorithm and not has_slot:
            continue
        found.append(
            TableShape(
                name=match.group(1),
                start=match.start(),
                missing_version=not has_version and (has_algorithm or has_slot),
                fixed_slots=tuple(slots),
                has_algorithm=has_algorithm,
            )
        )
    return found

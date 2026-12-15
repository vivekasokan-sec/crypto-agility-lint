"""Line scanner for Java, Go, and JavaScript/TypeScript.

Python has its own ast walker. Strings are classified from the lexer so a
mention inside a comment is not a finding.
"""

import re

from crypto_agility_lint.classify import classify_literal
from crypto_agility_lint.constants import KEY_SIZE_VALUES
from crypto_agility_lint.findings import line_text, make_finding
from crypto_agility_lint.lex import lex_source, line_col
from crypto_agility_lint.models import Finding
from crypto_agility_lint.names import name_is_algorithm_field, name_is_crypto_slot, name_is_version
from crypto_agility_lint.sizes import buffer_message, is_key_size, key_size_cwe, key_size_message
from crypto_agility_lint.sql import find_tables

_SIZE = r"(?P<size>64|65|128|256|384|512)"
_SLOT = (
    r"(?<![A-Za-z0-9])(?P<name>signature|public_key|publicKey|pubkey|ciphertext|"
    r"cipher_text|encapsulated_key|encapsulatedKey|sig)(?![A-Za-z0-9])"
)
_BUFFERS = (
    re.compile(rf"(?i){_SLOT}\s*=\s*new\s+byte\s*\[\s*{_SIZE}\s*\]"),
    re.compile(rf"(?i)byte\s*\[\s*\]\s*{_SLOT}\s*=\s*new\s+byte\s*\[\s*{_SIZE}\s*\]"),
    re.compile(rf"(?i){_SLOT}\s+\[{_SIZE}\]byte"),
    re.compile(rf"(?i){_SLOT}\s*:?=\s*make\s*\(\s*\[\]byte\s*,\s*{_SIZE}\s*\)"),
    re.compile(rf"(?i){_SLOT}\s*=\s*Buffer\.alloc\s*\(\s*{_SIZE}\s*\)"),
    re.compile(rf"(?i){_SLOT}\s*=\s*new\s+(?:Uint8Array|Buffer)\s*\(\s*{_SIZE}\s*\)"),
)
_KEY_NAME = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?P<name>key_size|key_length|keySize|keyLength|"
    r"modulus_length|modulusLength|modulus_bits|rsa_bits)(?![A-Za-z0-9])"
    r"\s*[:=]\s*(?P<size>128|192|256|512|768|1024|2048|3072|4096|8192)\b"
)
_RSA_GEN = re.compile(
    r"(?i)\brsa\.GenerateKey\s*\([^)\n]*,\s*(?P<size>512|768|1024|2048|3072|4096|8192)\s*\)"
)
_INITIALIZE = re.compile(r"\.initialize\s*\(\s*(?P<size>512|768|1024|2048|3072|4096|8192)\s*\)")
_INIT_CONTEXT = re.compile(
    r"(?i)KeyPair|KeyGenerator|KeyPairGenerator|AlgorithmParameters|ECGen|X509Encoded"
)
_APIS: tuple[tuple[re.Pattern[str], str, str, tuple[str, ...]], ...] = (
    (re.compile(r"\bsha256\.(?:New|Sum256)\b"), "CAL001", "SHA-256", ()),
    (re.compile(r"\bsha384\.(?:New|Sum384)\b"), "CAL001", "SHA-384", ()),
    (re.compile(r"\bsha512\.(?:New|Sum512)\b"), "CAL001", "SHA-512", ()),
    (re.compile(r"\bsha1\.(?:New|Sum)\b"), "CAL009", "SHA-1", ("CWE-327", "CWE-328")),
    (re.compile(r"\bmd5\.(?:New|Sum)\b"), "CAL009", "MD5", ("CWE-328",)),
    (re.compile(r"\belliptic\.P256\b"), "CAL003", "P-256", ()),
    (re.compile(r"\belliptic\.P384\b"), "CAL003", "P-384", ()),
    (re.compile(r"\belliptic\.P521\b"), "CAL003", "P-521", ()),
    (re.compile(r"\baes\.NewCipher\b"), "CAL001", "AES", ()),
    (re.compile(r"\bdes\.NewTripleDESCipher\b"), "CAL009", "3DES", ("CWE-327",)),
    (re.compile(r"\bdes\.NewCipher\b"), "CAL009", "DES", ("CWE-327",)),
    (re.compile(r"\brc4\.NewCipher\b"), "CAL009", "RC4", ("CWE-327",)),
    (re.compile(r"\bchacha20poly1305\.NewX\b"), "CAL001", "XChaCha20-Poly1305", ()),
    (re.compile(r"\bchacha20poly1305\.New\b"), "CAL001", "ChaCha20-Poly1305", ()),
)
_GO_STRUCT = re.compile(r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)\s+struct\s*\{")
_JAVA_CLASS = re.compile(r"\bclass\s+([A-Za-z_][A-Za-z0-9_]*)\b[^{]*\{")
# Whitespace before "{" is normal (`interface Token {`). The "=" form is
# `type Token = {`. The previous pattern required "=" whenever there was a space.
_TS_TYPE = re.compile(
    r"\b(?:export\s+)?(?:interface|type)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=\s*)?\{"
)
_GO_FIELD = re.compile(
    r"(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]+(?:\[[0-9]*\]byte|\[\]byte|\*?\w+)"
)
_JAVA_FIELD = re.compile(
    r"(?m)^[ \t]*(?:public|private|protected)[ \t]+(?:static[ \t]+)?(?:final[ \t]+)?"
    r"(?:String|byte\s*\[\s*\]|int|long|Integer)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*[=;]"
)
_TS_FIELD = re.compile(r"(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_]*)\??[ \t]*:")


def scan_source(path: str, text: str, language: str) -> list[Finding]:
    lexed = lex_source(text, language)
    findings: list[Finding] = []
    for literal in lexed.strings:
        findings.extend(_from_literal(path, text, literal.value, literal.start))
    findings.extend(_from_code(path, text, lexed.code, language))
    return findings


def _from_literal(path: str, file_text: str, value: str, start: int) -> list[Finding]:
    findings: list[Finding] = []
    base_line, base_col = line_col(file_text, start)
    for hit in classify_literal(value):
        line = base_line + value[: hit.start].count("\n")
        findings.append(
            make_finding(
                hit.rule_id,
                path=path,
                line=line,
                column=base_col,
                message=hit.message,
                snippet=line_text(file_text, line),
                extra_cwe=hit.cwe,
            )
        )
    for table in find_tables(value):
        line = base_line + value[: table.start].count("\n")
        if table.missing_version:
            findings.append(
                make_finding(
                    "CAL007",
                    path=path,
                    line=line,
                    column=1,
                    message=(
                        f"Table {table.name} stores an algorithm or cryptographic "
                        "value without a version column."
                    ),
                    snippet=line_text(file_text, line),
                )
            )
        for name, size in table.fixed_slots:
            findings.append(
                make_finding(
                    "CAL006",
                    path=path,
                    line=line,
                    column=1,
                    message=buffer_message(name, size),
                    snippet=line_text(file_text, line),
                )
            )
    return findings


def _from_code(path: str, text: str, code: str, language: str) -> list[Finding]:
    findings: list[Finding] = []
    code_lines = code.splitlines()
    for index, line in enumerate(code_lines):
        number = index + 1
        snippet = line_text(text, number)
        for pattern, rule_id, canonical, cwe in _APIS:
            if pattern.search(line) is None:
                continue
            if rule_id == "CAL009":
                message = (
                    f"{canonical} is selected by a language API. Replace it; "
                    "do not only wrap the call."
                )
            elif rule_id == "CAL003":
                message = (
                    f"Curve {canonical} is selected by a constructor. "
                    "Pass the curve in from the policy module."
                )
            else:
                message = f"{canonical} is selected by a language API outside the policy module."
            findings.append(
                make_finding(
                    rule_id,
                    path=path,
                    line=number,
                    column=1,
                    message=message,
                    snippet=snippet,
                    extra_cwe=cwe,
                )
            )
        for pattern in _BUFFERS:
            match = pattern.search(line)
            if match is None:
                continue
            size = int(match.group("size"))
            findings.append(
                make_finding(
                    "CAL006",
                    path=path,
                    line=number,
                    column=match.start() + 1,
                    message=buffer_message(match.group("name"), size),
                    snippet=snippet,
                )
            )
        for match in _KEY_NAME.finditer(line):
            size = int(match.group("size"))
            if not is_key_size(size):
                continue
            findings.append(
                make_finding(
                    "CAL002",
                    path=path,
                    line=number,
                    column=match.start() + 1,
                    message=key_size_message(size),
                    snippet=snippet,
                    extra_cwe=key_size_cwe(size),
                )
            )
        gen = _RSA_GEN.search(line)
        if gen is not None:
            size = int(gen.group("size"))
            findings.append(
                make_finding(
                    "CAL002",
                    path=path,
                    line=number,
                    column=gen.start() + 1,
                    message=key_size_message(size),
                    snippet=snippet,
                    extra_cwe=key_size_cwe(size),
                )
            )
        init = _INITIALIZE.search(line)
        if init is not None and _INIT_CONTEXT.search(_window(code_lines, index)):
            size = int(init.group("size"))
            if size in KEY_SIZE_VALUES:
                findings.append(
                    make_finding(
                        "CAL002",
                        path=path,
                        line=number,
                        column=init.start() + 1,
                        message=key_size_message(size),
                        snippet=snippet,
                        extra_cwe=key_size_cwe(size),
                    )
                )
    header = {
        "go": _GO_STRUCT,
        "java": _JAVA_CLASS,
        "typescript": _TS_TYPE,
        "javascript": _TS_TYPE,
    }.get(language)
    field = {
        "go": _GO_FIELD,
        "java": _JAVA_FIELD,
        "typescript": _TS_FIELD,
        "javascript": _TS_FIELD,
    }.get(language)
    if header is not None and field is not None:
        findings.extend(_structs(path, text, code, header, field))
    return findings


def _window(lines: list[str], index: int) -> str:
    start = max(0, index - 4)
    return "\n".join(lines[start : index + 1])


def _structs(
    path: str,
    text: str,
    code: str,
    header: re.Pattern[str],
    field: re.Pattern[str],
) -> list[Finding]:
    findings: list[Finding] = []
    for line, name, body in _blocks(code, header):
        names = [match.group(1) for match in field.finditer(body)]
        if any(name_is_version(item) for item in names):
            continue
        has_alg = any(name_is_algorithm_field(item) for item in names)
        has_slot = any(name_is_crypto_slot(item) for item in names)
        if not (has_alg and has_slot):
            continue
        findings.append(
            make_finding(
                "CAL008",
                path=path,
                line=line,
                column=1,
                message=(
                    f"Type {name} carries an algorithm field and a cryptographic "
                    "value without a version field."
                ),
                snippet=line_text(text, line),
            )
        )
    return findings


def _blocks(code: str, header: re.Pattern[str]) -> list[tuple[int, str, str]]:
    found: list[tuple[int, str, str]] = []
    for match in header.finditer(code):
        depth = 1
        index = match.end()
        while index < len(code) and depth:
            if code[index] == "{":
                depth += 1
            elif code[index] == "}":
                depth -= 1
            index += 1
        body = code[match.end() : index - 1 if depth == 0 else index]
        line = code.count("\n", 0, match.start()) + 1
        found.append((line, match.group(1), body))
    return found

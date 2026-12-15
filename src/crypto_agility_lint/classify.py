"""Classify a string literal. This is not an inventory of every algorithm."""

import re
from dataclasses import dataclass

from crypto_agility_lint.constants import (
    ALGORITHM_TOKENS,
    CURVE_TOKENS,
    DEPRECATED_TOKENS,
    OIDS,
    TokenSpec,
)

_SUITE_TLS = re.compile(r"(?i)(?<![A-Za-z0-9])TLS(?:_[A-Za-z0-9]+){3,}(?![A-Za-z0-9])")
_SUITE_OPENSSL = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:ECDHE|DHE|EECDH|ECDH)-(?:RSA|ECDSA|PSK|DSS)"
    r"-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+(?![A-Za-z0-9])"
)
_SHA1_SUITE = re.compile(r"(?i)(?:_|-)SHA$")
# Four or more numeric arcs. 1.3.101.112 (Ed25519, RFC 8410) is four arcs.
_OID = re.compile(r"(?<![0-9.])\d+(?:\.\d+){3,}(?![0-9.])")


@dataclass(frozen=True, slots=True)
class LiteralHit:
    rule_id: str
    canonical: str
    cwe: tuple[str, ...]
    start: int
    end: int
    message: str


def _boundary(token: str) -> re.Pattern[str]:
    # Underscore is part of an identifier (`testkey_rsa`), not a separator.
    # Hyphen stays a boundary so `AES-256-GCM` can still be one token.
    return re.compile(rf"(?i)(?<![A-Za-z0-9_]){re.escape(token)}(?![A-Za-z0-9_])")


def _loose_boundary(token: str) -> re.Pattern[str]:
    """Cipher-suite segments are separated by underscores, so `_3DES_` counts."""

    return re.compile(rf"(?i)(?<![A-Za-z0-9]){re.escape(token)}(?![A-Za-z0-9])")


def _ordered(specs: tuple[TokenSpec, ...]) -> tuple[tuple[TokenSpec, re.Pattern[str]], ...]:
    ordered = tuple(sorted(specs, key=lambda spec: (-len(spec.token), spec.token.lower())))
    return tuple((spec, _boundary(spec.token)) for spec in ordered)


_ALGORITHMS = _ordered(ALGORITHM_TOKENS)
_DEPRECATED = _ordered(DEPRECATED_TOKENS)
_CURVES = _ordered(CURVE_TOKENS)
_DEPRECATED_IN_SUITE = tuple(
    (spec, _loose_boundary(spec.token)) for spec, _pattern in _ordered(DEPRECATED_TOKENS)
)


def _occupy(length: int, start: int, end: int, taken: list[bool]) -> bool:
    if any(taken[start:end]):
        return False
    for index in range(start, end):
        taken[index] = True
    return True


def _find(
    text: str,
    compiled: tuple[tuple[TokenSpec, re.Pattern[str]], ...],
    taken: list[bool],
) -> list[tuple[TokenSpec, int, int]]:
    found: list[tuple[TokenSpec, int, int]] = []
    for spec, pattern in compiled:
        for match in pattern.finditer(text):
            if _occupy(len(text), match.start(), match.end(), taken):
                found.append((spec, match.start(), match.end()))
    return found


def _quote(text: str) -> str:
    compact = " ".join(text.split())
    if len(compact) > 80:
        compact = compact[:77] + "..."
    return compact


def classify_literal(text: str) -> list[LiteralHit]:
    """Return agility hits inside one literal.

    Strings that contain ``://`` are treated as URLs or prose links and are
    not scanned for algorithm names. Cipher-suite literals and OIDs are still
    specific enough that a URL exemption does not apply to them; those rarely
    appear inside URLs in this shape, and the OID list is exact.
    """

    if not text or text.strip() == "":
        return []
    hits: list[LiteralHit] = []
    taken_for_algorithms = [False] * len(text)

    for match in _OID.finditer(text):
        info = OIDS.get(match.group(0))
        if info is None:
            continue
        name, deprecated = info
        cwe = ("CWE-327",) if deprecated else ()
        extra = " The registered mode is ECB." if deprecated else ""
        hits.append(
            LiteralHit(
                rule_id="CAL004",
                canonical=name,
                cwe=cwe,
                start=match.start(),
                end=match.end(),
                message=(
                    f"OID {match.group(0)} ({name}) is hard-coded.{extra} "
                    "Keep object identifiers with the algorithm policy, not in "
                    "each encoder."
                ),
            )
        )
        _occupy(len(text), match.start(), match.end(), taken_for_algorithms)

    suite_spans: list[tuple[int, int, str]] = []
    for pattern in (_SUITE_TLS, _SUITE_OPENSSL):
        for match in pattern.finditer(text):
            if not _occupy(len(text), match.start(), match.end(), taken_for_algorithms):
                continue
            suite = match.group(0)
            suite_spans.append((match.start(), match.end(), suite))
            hits.append(
                LiteralHit(
                    rule_id="CAL005",
                    canonical=suite,
                    cwe=(),
                    start=match.start(),
                    end=match.end(),
                    message=(
                        f"Cipher suite {suite} is a literal. Keep the suite list "
                        "in the policy module so a migration edits it once."
                    ),
                )
            )

    if "://" in text:
        hits.sort(key=lambda hit: (hit.start, hit.rule_id))
        return hits

    # Deprecated primitives still count inside a suite (RC4, 3DES, trailing _SHA).
    # The strict matcher misses `_3DES_` because underscore is an identifier
    # character. Suite names are scanned again with underscore as a separator.
    deprecated_taken = [False] * len(text)
    for spec, start, end in _find(text, _DEPRECATED, deprecated_taken):
        hits.append(
            LiteralHit(
                rule_id="CAL009",
                canonical=spec.canonical,
                cwe=spec.cwe,
                start=start,
                end=end,
                message=(
                    f"{spec.canonical} is a deprecated or disallowed primitive "
                    f"in {_quote(text)!r}. Replace it; do not move it into policy "
                    "and keep using it."
                ),
            )
        )
        taken_for_algorithms[start:end] = [True] * (end - start)

    for suite_start, _suite_end, suite in suite_spans:
        for spec, start, end in _find(suite, _DEPRECATED_IN_SUITE, [False] * len(suite)):
            abs_start = suite_start + start
            if deprecated_taken[abs_start]:
                continue
            hits.append(
                LiteralHit(
                    rule_id="CAL009",
                    canonical=spec.canonical,
                    cwe=spec.cwe,
                    start=abs_start,
                    end=suite_start + end,
                    message=(
                        f"{spec.canonical} is a deprecated or disallowed primitive "
                        f"inside cipher suite {suite}. Replace the suite; do not only "
                        "move it into policy."
                    ),
                )
            )
            deprecated_taken[abs_start] = True

    for _start, end, suite in suite_spans:
        if _SHA1_SUITE.search(suite):
            hits.append(
                LiteralHit(
                    rule_id="CAL009",
                    canonical="SHA-1",
                    cwe=("CWE-327", "CWE-328"),
                    start=end - 3,
                    end=end,
                    message=(
                        f"Cipher suite {suite} ends in SHA, which in TLS names is "
                        "SHA-1. SP 800-131A Rev. 2 disallows SHA-1 for general "
                        "signature generation."
                    ),
                )
            )

    for spec, start, end in _find(text, _CURVES, taken_for_algorithms):
        weak = "CWE-326" in spec.cwe
        suffix = " That curve is under the 224-bit floor in SP 800-131A Rev. 2." if weak else ""
        hits.append(
            LiteralHit(
                rule_id="CAL003",
                canonical=spec.canonical,
                cwe=spec.cwe,
                start=start,
                end=end,
                message=(
                    f"Curve {spec.canonical} is hard-coded.{suffix} "
                    "Name it in the policy module instead of a one-curve constructor."
                ),
            )
        )

    for spec, start, end in _find(text, _ALGORITHMS, taken_for_algorithms):
        hits.append(
            LiteralHit(
                rule_id="CAL001",
                canonical=spec.canonical,
                cwe=spec.cwe,
                start=start,
                end=end,
                message=(
                    f"Algorithm {spec.canonical} is selected by a literal "
                    f"({_quote(text)!r}) outside the policy module."
                ),
            )
        )

    hits.sort(key=lambda hit: (hit.start, hit.rule_id, hit.canonical))
    return hits

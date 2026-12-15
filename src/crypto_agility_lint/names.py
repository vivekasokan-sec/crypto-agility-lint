"""Identifier checks shared by the language scanners."""

import re

_CAMEL = re.compile(r"([a-z0-9])([A-Z])")

_ALGORITHM_WORDS = frozenset({"alg", "algorithm", "cipher", "curve", "oid"})
_SLOT_WORDS = frozenset({"signature", "ciphertext", "pubkey", "sig", "encapsulated"})


def words(name: str) -> list[str]:
    spaced = _CAMEL.sub(r"\1_\2", name.replace("-", "_"))
    return [part for part in spaced.lower().split("_") if part]


def name_is_version(name: str) -> bool:
    parts = words(name)
    return "version" in parts or parts == ["ver"]


def name_is_algorithm_field(name: str) -> bool:
    return bool(_ALGORITHM_WORDS.intersection(words(name)))


def name_is_crypto_slot(name: str) -> bool:
    """A value slot, not an algorithm column.

    ``signature_algorithm`` names an algorithm. ``signature`` is the byte slot
    that becomes too small when the algorithm changes.
    """

    if name_is_algorithm_field(name):
        return False
    parts = words(name)
    if _SLOT_WORDS.intersection(parts):
        return True
    return "public" in parts and "key" in parts


def name_is_key_size(name: str) -> bool:
    parts = words(name)
    compact = "".join(parts)
    if compact in {"keysize", "keylength", "moduluslength", "modulusbits", "rsabits"}:
        return True
    if "modulus" in parts and ({"length", "bits", "size"}.intersection(parts)):
        return True
    if "key" in parts and ({"size", "length", "bits"}.intersection(parts)):
        return True
    return "rsa" in parts and "bits" in parts

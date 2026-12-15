"""Planted miss on VIVEKA-WEB: the algorithm is a parameter, not a literal."""

import hashlib


def digest(data: bytes, name: str) -> bytes:
    return hashlib.new(name).digest()

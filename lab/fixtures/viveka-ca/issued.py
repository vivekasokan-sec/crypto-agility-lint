"""Encoder outside the policy module on VIVEKA-CA. Fake values only."""

import hashlib

OID = "1.3.101.112"


def fingerprint(data: bytes) -> bytes:
    return hashlib.md5(data).digest()

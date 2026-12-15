"""Synthetic web service for web.viveka.lab (192.0.2.10).

Account svc-viveka-backup. These values are fake. Nothing here is a live system.
"""

import hashlib


def token_digest(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


SUITE = "TLS_RSA_WITH_3DES_EDE_CBC_SHA"
RSA_BITS = 1024
signature = bytearray(256)

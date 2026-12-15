
import hashlib

def checksum(data: bytes) -> bytes:
    hashlib.md5(data, usedforsecurity=False)
    return hashlib.new("sha1", usedforsecurity=False).digest()


# crypto-agility: ignore-file CAL001 reason: generated compatibility shim for one release
import hashlib

def checksum(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

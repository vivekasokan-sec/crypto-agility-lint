
import hashlib

def checksum(data: bytes) -> bytes:
    # crypto-agility: ignore-next-line CAL001 reason: pinned by a published test vector
    return hashlib.sha256(data).digest()

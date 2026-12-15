
import hashlib

def checksum(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()  # crypto-agility: ignore CAL001 reason: pinned by a published test vector

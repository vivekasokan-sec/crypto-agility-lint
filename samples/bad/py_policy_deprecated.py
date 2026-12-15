
# crypto-agility: policy
import hashlib

def legacy(data: bytes) -> bytes:
    return hashlib.md5(data).digest()


import hashlib

def digest(data: bytes, name: str) -> bytes:
    return hashlib.new(name).digest()

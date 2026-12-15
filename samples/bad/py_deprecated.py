
import hashlib

from Crypto.Cipher import DES

def legacy(data: bytes) -> bytes:
    hashlib.md5(data)
    return DES.new(b"01234567", DES.MODE_ECB).encrypt(data)

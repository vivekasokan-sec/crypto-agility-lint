
from dataclasses import dataclass

@dataclass
class Token:
    alg: str
    signature: bytes


from dataclasses import dataclass

@dataclass
class Token:
    format_version: int
    alg: str
    signature: bytes

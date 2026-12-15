"""Shared wording for key lengths and fixed buffers."""

from crypto_agility_lint.constants import KEY_SIZE_VALUES


def is_key_size(bits: int) -> bool:
    return bits in KEY_SIZE_VALUES


def is_weak_key_size(bits: int) -> bool:
    """128/192/256 are symmetric sizes. Anything else we recognize is an RSA-sized modulus."""

    return bits < 2048 and bits not in {128, 192, 256}


def key_size_message(bits: int) -> str:
    if is_weak_key_size(bits):
        return (
            f"Key length {bits} is hard-coded and is below the SP 800-131A Rev. 2 "
            "floor for applying new protection (RSA moduli under 2048 bits). "
            "Replace it; do not only relocate the literal."
        )
    return (
        f"Key length {bits} is a literal at the use site. Read it from the crypto "
        "policy so a migration changes it once."
    )


def key_size_cwe(bits: int) -> tuple[str, ...]:
    if is_weak_key_size(bits):
        return ("CWE-326",)
    return ()


def buffer_message(name: str, size: int) -> str:
    return (
        f"Buffer {name} is fixed at {size} bytes, a classical signature, point, or "
        "modulus width. ML-DSA signatures start at 2420 bytes (FIPS 204 Table 2) and "
        "ML-KEM ciphertexts start at 768 bytes (FIPS 203 Table 3); this slot cannot "
        "hold them. Use a dynamic or length-prefixed field."
    )

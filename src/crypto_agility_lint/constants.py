"""Literal tables. OIDs are limited to ones checked while writing this version."""

from dataclasses import dataclass

# Bit lengths the key-size rule is willing to call a key length.
# 128/192/256 are symmetric. 512 and up are treated as RSA moduli.
KEY_SIZE_VALUES = frozenset({128, 192, 256, 512, 768, 1024, 2048, 3072, 4096, 8192})

# Classical signature / point / modulus widths, in bytes.
# 32 is deliberately absent: digests and ML-KEM shared secrets stay 32 bytes.
CLASSICAL_SLOT_SIZES = frozenset({64, 65, 128, 256, 384, 512})

# SP 800-131A Rev. 2: RSA modulus for new signatures is at least 2048 bits.
RSA_MIN_BITS = 2048

MAX_FILE_BYTES = 256 * 1024
MIN_REASON_LENGTH = 12

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "vendor",
        "dist",
        "build",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "target",
        "bin",
        "obj",
    }
)

EXTENSIONS = {
    ".py": "python",
    ".java": "java",
    ".go": "go",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".ini": "ini",
    ".cfg": "ini",
}

DEFAULT_POLICY_GLOBS = (
    "**/crypto_policy.*",
    "**/crypto-policy.*",
    "crypto_policy.*",
    "crypto-policy.*",
)


@dataclass(frozen=True, slots=True)
class TokenSpec:
    token: str
    canonical: str
    rule_id: str
    cwe: tuple[str, ...]


def _alg(token: str, canonical: str | None = None) -> TokenSpec:
    return TokenSpec(token, canonical or token, "CAL001", ())


def _dep(token: str, canonical: str, cwe: tuple[str, ...]) -> TokenSpec:
    return TokenSpec(token, canonical, "CAL009", cwe)


def _curve(token: str, canonical: str, weak: bool = False) -> TokenSpec:
    cwe = ("CWE-326",) if weak else ()
    return TokenSpec(token, canonical, "CAL003", cwe)


# Longer tokens are matched first so SHA256withRSA is not also SHA256 and RSA.
ALGORITHM_TOKENS: tuple[TokenSpec, ...] = (
    _alg("AES-256-GCM"),
    _alg("AES-192-GCM"),
    _alg("AES-128-GCM"),
    _alg("AES-256-CBC"),
    _alg("AES-192-CBC"),
    _alg("AES-128-CBC"),
    _alg("AES-256-CCM"),
    _alg("AES-128-CCM"),
    _alg("AES-256"),
    _alg("AES-192"),
    _alg("AES-128"),
    _alg("AES/GCM/NoPadding", "AES/GCM/NoPadding"),
    _alg("AES/CBC/PKCS5Padding", "AES/CBC/PKCS5Padding"),
    _alg("AES/CTR/NoPadding", "AES/CTR/NoPadding"),
    _alg("ChaCha20-Poly1305"),
    _alg("XChaCha20-Poly1305"),
    _alg("HMAC-SHA512"),
    _alg("HMAC-SHA384"),
    _alg("HMAC-SHA256"),
    _alg("SHA256withRSA"),
    _alg("SHA384withRSA"),
    _alg("SHA512withRSA"),
    _alg("SHA256withECDSA"),
    _alg("SHA3-512"),
    _alg("SHA3-384"),
    _alg("SHA3-256"),
    _alg("SHA3-224"),
    _alg("SHA-512", "SHA-512"),
    _alg("SHA-384", "SHA-384"),
    _alg("SHA-256", "SHA-256"),
    _alg("SHA-224", "SHA-224"),
    _alg("SHA512", "SHA-512"),
    _alg("SHA384", "SHA-384"),
    _alg("SHA256", "SHA-256"),
    _alg("SHA224", "SHA-224"),
    _alg("SHAKE256"),
    _alg("SHAKE128"),
    _alg("RSA-OAEP"),
    _alg("RSA-PSS"),
    _alg("RS256"),
    _alg("RS384"),
    _alg("RS512"),
    _alg("PS256"),
    _alg("PS384"),
    _alg("PS512"),
    _alg("ES256"),
    _alg("ES384"),
    _alg("ES512"),
    _alg("XChaCha20"),
    _alg("ChaCha20"),
    _alg("Ed25519"),
    _alg("Ed448"),
    _alg("EdDSA"),
    _alg("ECDSA"),
    _alg("ECDH"),
    _alg("AES"),
    _alg("RSA"),
    _alg("DSA"),
)

_HASH = ("CWE-327", "CWE-328")
_CIPHER = ("CWE-327",)

DEPRECATED_TOKENS: tuple[TokenSpec, ...] = (
    _dep("SHA1withRSA", "SHA-1 with RSA", _HASH),
    _dep("MD5withRSA", "MD5 with RSA", _HASH),
    _dep("TripleDES", "3DES", _CIPHER),
    _dep("DESede", "3DES", _CIPHER),
    _dep("3DES", "3DES", _CIPHER),
    _dep("TDEA", "3DES", _CIPHER),
    _dep("Blowfish", "Blowfish", _CIPHER),
    _dep("ARCFOUR", "RC4", _CIPHER),
    _dep("ARC4", "RC4", _CIPHER),
    _dep("RC4", "RC4", _CIPHER),
    _dep("ARC2", "RC2", _CIPHER),
    _dep("RC2", "RC2", _CIPHER),
    _dep("SHA-1", "SHA-1", _HASH),
    _dep("SHA1", "SHA-1", _HASH),
    _dep("MD5", "MD5", ("CWE-328",)),
    _dep("MD4", "MD4", ("CWE-328",)),
    _dep("MD2", "MD2", ("CWE-328",)),
    _dep("ECB", "ECB", _CIPHER),
    _dep("DES", "DES", _CIPHER),
)

CURVE_TOKENS: tuple[TokenSpec, ...] = (
    _curve("brainpoolP256r1", "brainpoolP256r1"),
    _curve("brainpoolP384r1", "brainpoolP384r1"),
    _curve("prime256v1", "prime256v1"),
    _curve("prime192v1", "prime192v1", weak=True),
    _curve("secp256r1", "secp256r1"),
    _curve("secp384r1", "secp384r1"),
    _curve("secp521r1", "secp521r1"),
    _curve("secp256k1", "secp256k1"),
    _curve("secp192r1", "secp192r1", weak=True),
    _curve("P-521", "P-521"),
    _curve("P-384", "P-384"),
    _curve("P-256", "P-256"),
    _curve("P-192", "P-192", weak=True),
    _curve("X25519", "X25519"),
    _curve("X448", "X448"),
)


def _aes_oids() -> dict[str, tuple[str, bool]]:
    """NIST CSOR aes arc 2.16.840.1.101.3.4.1, as published on the CSOR page.

    128-bit ids are 1..9, 192-bit ids are 21..29, 256-bit ids are 41..49,
    in the order ECB, CBC, OFB, CFB, wrap, GCM, CCM, wrap-pad, GMAC.
    """

    modes = ("ECB", "CBC", "OFB", "CFB", "wrap", "GCM", "CCM", "wrap-pad", "GMAC")
    bases = ((128, 1), (192, 21), (256, 41))
    out: dict[str, tuple[str, bool]] = {}
    prefix = "2.16.840.1.101.3.4.1."
    for bits, start in bases:
        for offset, mode in enumerate(modes):
            name = f"id-aes{bits}-{mode}"
            out[prefix + str(start + offset)] = (name, mode == "ECB")
    return out


# RFC 8410 section 3, plus the NIST CSOR AES registrations.
OIDS: dict[str, tuple[str, bool]] = {
    "1.3.101.110": ("id-X25519", False),
    "1.3.101.111": ("id-X448", False),
    "1.3.101.112": ("id-Ed25519", False),
    "1.3.101.113": ("id-Ed448", False),
}
OIDS.update(_aes_oids())

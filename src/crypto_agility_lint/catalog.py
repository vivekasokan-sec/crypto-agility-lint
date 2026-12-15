"""Rule catalog. CWE ids here were checked against cwe.mitre.org on 2026-12-15."""

from crypto_agility_lint.models import Rule

# Scatter rules are allowed inside a designated policy file. The other rules
# still fire there: a policy module full of MD5, or a fixed 256-byte signature
# slot, is not agile.
POLICY_EXEMPT = frozenset({"CAL001", "CAL002", "CAL003", "CAL004", "CAL005"})

RULES: dict[str, Rule] = {
    "CAL001": Rule(
        id="CAL001",
        name="hardcoded-algorithm",
        severity="medium",
        cwe=("CWE-547",),
        rationale=(
            "An algorithm literal or algorithm-specific constructor outside the "
            "policy module has to be found and edited by hand when you migrate. "
            "CWE-547 is the maintainability weakness for hard-coded security-relevant "
            "constants, not a claim that the algorithm itself is broken. AES-256-GCM "
            "is a current choice and still fails this rule when it is copied into "
            "call sites."
        ),
        guidance=(
            "Put the algorithm id in one policy module: a file named crypto_policy.* "
            "or crypto-policy.*, or any file that contains the comment "
            "`crypto-agility: policy`. Call sites should import that symbol or take "
            "the algorithm as a parameter (`hashlib.new(name)`, not `hashlib.sha256`). "
            "Do not use the policy module as a place to keep a broken primitive."
        ),
    ),
    "CAL002": Rule(
        id="CAL002",
        name="hardcoded-key-size",
        severity="medium",
        cwe=("CWE-547",),
        rationale=(
            "A numeric key length at the call site (rsa.generate(2048), "
            "modulusLength: 2048, key_size=256) will be missed when the policy "
            "changes. Lengths that are also too small for new protection under "
            "NIST SP 800-131A Rev. 2 (RSA moduli under 2048 bits, or 512/768/1024) "
            "carry CWE-326 on the finding as well as CWE-547. The rule assumes "
            "these integers are bit lengths."
        ),
        guidance=(
            "Read the length from the policy module. If a protocol really cannot "
            "change the length yet, keep the constant beside a format version so "
            "the next length is a new version rather than a rewrite. Replace RSA "
            "moduli under 2048 bits; do not only relocate them."
        ),
    ),
    "CAL003": Rule(
        id="CAL003",
        name="hardcoded-curve",
        severity="medium",
        cwe=("CWE-547",),
        rationale=(
            "Curve choices such as P-256, secp256r1, and X25519 are usually baked "
            "into a constructor (elliptic.P256, ec.SECP256R1, ECGenParameterSpec). "
            "Swapping the curve, or leaving elliptic curves entirely, means finding "
            "every constructor. Curves under the SP 800-131A Rev. 2 floor of 224-bit "
            "order (P-192, secp192r1, prime192v1) also carry CWE-326."
        ),
        guidance=(
            "Name the curve once in the policy module and pass it into key "
            "generation. Avoid API wrappers that can only build one curve. Ed25519 "
            "is reported as an algorithm (CAL001), not as a curve, so it is not "
            "counted twice."
        ),
    ),
    "CAL004": Rule(
        id="CAL004",
        name="hardcoded-oid",
        severity="low",
        cwe=("CWE-547",),
        rationale=(
            "Object identifiers are easy to copy into encoders and then forget. "
            "The matcher uses an explicit list (RFC 8410 for Ed25519/X25519 and "
            "the NIST CSOR AES arc). It does not treat every dotted number as "
            "cryptographic. An OID whose registered mode is ECB also carries "
            "CWE-327; it is still this rule, not a second deprecated-primitive hit."
        ),
        guidance=(
            "Keep OIDs next to the algorithm names in the policy module. Retire "
            "OIDs for deprecated constructions instead of centralizing them. An "
            "OID that is not on the built-in list is a known false negative."
        ),
    ),
    "CAL005": Rule(
        id="CAL005",
        name="hardcoded-cipher-suite",
        severity="medium",
        cwe=("CWE-547",),
        rationale=(
            "TLS cipher suites (IANA TLS_* names and OpenSSL ECDHE-RSA-AES... "
            "names) list the key exchange, bulk cipher, and hash in one literal. "
            "A migration that changes any of those has to edit every list. Suites "
            "that still use SHA-1 (the TLS `_SHA` suffix) or RC4 are also "
            "reported as deprecated primitives."
        ),
        guidance=(
            "Keep one ordered suite list in the policy module. Everything else "
            "should reference that list. Drop suites that name a deprecated "
            "primitive instead of moving them into policy."
        ),
    ),
    "CAL006": Rule(
        id="CAL006",
        name="fixed-classical-buffer",
        severity="high",
        cwe=(),
        rationale=(
            "A signature, public key, or ciphertext slot sized for a classical "
            "object (64, 65, 128, 256, 384, or 512 bytes) cannot hold ML-DSA "
            "signatures (FIPS 204 Table 2: 2420 bytes and up) or ML-KEM "
            "ciphertexts (FIPS 203 Table 3: 768 bytes and up). There is no CWE "
            "that means 'this buffer is the wrong size for a future algorithm', "
            "so this rule is unmapped. Thirty-two-byte digest and shared-secret "
            "slots are intentionally ignored: those outputs do not grow under "
            "ML-KEM, and the size is too common to flag."
        ),
        guidance=(
            "Store signatures, public keys, and ciphertexts in a length-prefixed "
            "or dynamically sized field (Go slice, Java byte[] without a fixed "
            "new byte[N], Python bytearray without a classical N, SQL BYTEA / "
            "BLOB without a classical width). Put the maximum you are willing to "
            "accept in the policy, next to a format version, and set it from "
            "the largest algorithm you plan to accept rather than from RSA-2048 "
            "or Ed25519."
        ),
    ),
    "CAL007": Rule(
        id="CAL007",
        name="schema-without-version",
        severity="high",
        cwe=(),
        rationale=(
            "A table or schema that stores an algorithm name, or a cryptographic "
            "value, without a format/schema version column cannot grow a second "
            "representation. Consumers will infer the algorithm from whatever "
            "was true when the table was created. No CWE maps cleanly onto a "
            "missing schema version; this is a design smell, not a present-tense "
            "cryptographic failure."
        ),
        guidance=(
            "Add an explicit version column (format_version, schema_version, or "
            "a name ending in _version) in the same table as the algorithm or "
            "crypto value. Do not encode the algorithm by using a fixed column "
            "width. Keep algorithm identifiers in the policy module even after "
            "the column exists."
        ),
    ),
    "CAL008": Rule(
        id="CAL008",
        name="wire-without-version",
        severity="high",
        cwe=(),
        rationale=(
            "A serialized struct, dataclass, or TypeScript type that carries an "
            "algorithm field and a signature or ciphertext, and has no version "
            "field, has the same problem on the wire. Parsers will assume one "
            "layout forever. Unmapped for the same reason as CAL007."
        ),
        guidance=(
            "Add a version field and branch on it before reading the rest of the "
            "message. Prefer a dynamic buffer for the cryptographic value. A "
            "policy map that only names algorithms, with no signature or "
            "ciphertext sibling, is not treated as a message."
        ),
    ),
    "CAL009": Rule(
        id="CAL009",
        name="deprecated-primitive",
        severity="high",
        cwe=("CWE-327", "CWE-328"),
        rationale=(
            "DES, RC4, RC2, Blowfish, and ECB are reported under CWE-327 (broken "
            "or risky algorithm). MD5, MD4, MD2, and SHA-1 are reported under "
            "CWE-328 (weak hash); SHA-1 also carries CWE-327 because SP 800-131A "
            "Rev. 2 disallows it for general signature generation. Three-key TDEA "
            "is disallowed for encryption after 2023 in that publication. A "
            "finding lists only the CWE ids that fit that primitive. This is the "
            "one rule that overlaps Bandit and Semgrep; it is here so a migration "
            "report includes algorithms you should not carry forward."
        ),
        guidance=(
            "Replace the primitive. Do not relocate it into the policy module and "
            "keep using it. Python hashlib calls passed usedforsecurity=False are "
            "not reported: that flag is an explicit non-security use, and this "
            "linter does not try to second-guess it. SHA-1 in a context that "
            "NIST still allows (no collision resistance required) is a known "
            "false positive unless that flag is present."
        ),
    ),
    "CAL900": Rule(
        id="CAL900",
        name="invalid-suppression",
        severity="note",
        cwe=(),
        scored=False,
        rationale=(
            "A suppression comment was present but was not applied. Silent "
            "failure here would hide findings. This is a linter diagnostic, not "
            "a property of the code's cryptography, so it is not scored and it "
            "has no CWE."
        ),
        guidance=(
            "Use `crypto-agility: ignore CAL00N reason: <at least 12 characters>` "
            "on the same line, `ignore-next-line` on the preceding line, or "
            "`ignore-file` in a file-level comment. The reason should say why "
            "the exception is acceptable. Unknown rule ids are rejected."
        ),
    ),
}

SEVERITY_RANK = {"note": 0, "low": 1, "medium": 2, "high": 3}


def rule(rule_id: str) -> Rule:
    return RULES[rule_id]

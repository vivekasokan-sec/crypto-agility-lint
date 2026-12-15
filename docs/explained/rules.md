# Rules

## Beginner explanation

There are ten rules. The first five are scatter: a choice written down outside the [policy module](policy-module.md). The next three are layout: a buffer, a table, or a message that cannot grow a second algorithm. One rule reports a primitive you should not carry forward. The last rule reports a [suppression](suppression.md) that did not apply.

| ID | Name | Severity | CWE |
| --- | --- | --- | --- |
| CAL001 | hardcoded-algorithm | medium | CWE-547 |
| CAL002 | hardcoded-key-size | medium | CWE-547, and CWE-326 when the length is under the floor |
| CAL003 | hardcoded-curve | medium | CWE-547, and CWE-326 for a curve under that floor |
| CAL004 | hardcoded-oid | low | CWE-547, and CWE-327 when the OID is an ECB mode |
| CAL005 | hardcoded-cipher-suite | medium | CWE-547 |
| CAL006 | fixed-classical-buffer | high | none |
| CAL007 | schema-without-version | high | none |
| CAL008 | wire-without-version | high | none |
| CAL009 | deprecated-primitive | high | CWE-327, CWE-328, or both |
| CAL900 | invalid-suppression | note, not scored | none |

CWE ids were checked against cwe.mitre.org (CWE 5.0) on 2026-12-15.

- CWE-547, Use of Hard-coded, Security-relevant Constants. This is maintainability. AES-256-GCM fails CAL001 when it is copied into call sites.
- CWE-326, Inadequate Encryption Strength. Added on CAL002 for 512, 768, and 1024, and on CAL003 for P-192, secp192r1, and prime192v1.
- CWE-327, Use of a Broken or Risky Cryptographic Algorithm. DES, 3DES, RC2, RC4, Blowfish, ECB, and SHA-1.
- CWE-328, Use of Weak Hash. MD5, MD4, MD2, and SHA-1.

CAL006, CAL007, CAL008, and CAL900 have no CWE. A fixed buffer or a missing version is not a published weakness of that shape. Inventing an id would be worse than leaving it unmapped.

NIST SP 800-131A Rev. 2 is the source for the floors the messages cite: RSA moduli of at least 2048 bits for applying new protection, and ECDSA/EdDSA with `len(n) >= 224`. The same publication disallows SHA-1 for general signature generation and disallows three-key TDEA for encryption after 2023-12-31. DSA is CAL001, not CAL009: that publication still allows DSA at large enough (L, N). MD5 is reported under CWE-328. This tool does not attribute a stronger MD5 sentence to that SP than the document supports.

Buffer sizes cite FIPS 204 Table 2 (ML-DSA signatures start at 2420 bytes) and FIPS 203 Table 3 (ML-KEM ciphertexts start at 768 bytes). OWASP Top 10 2021 A02, Cryptographic Failures, is cited only for the broken primitives in CAL009. The agility rules are not OWASP findings. This tool does not use MITRE ATT&CK.

## A simple example

`lab/fixtures/viveka-web/app.py` trips four rules in a few lines: CAL001 (`hashlib.sha256`), CAL005 and two CAL009s (the suite names 3DES and ends in `_SHA`), CAL002 (`1024`), and CAL006 (`bytearray(256)`). The command and the full output are in the [README](../../README.md).

## What each rule is for

**CAL001.** An algorithm literal or an algorithm-specific constructor outside the policy module. `hashlib.sha256` fails. `hashlib.new(name)` does not. Ed25519 is an algorithm. The longest token wins: `SHA256withRSA` is not also `SHA256` and `RSA`. `ECDSA` is not also `DSA`. `AES-256-GCM` is not also `AES`. A cipher suite is CAL005, and AES inside that suite is not also CAL001.

**CAL002.** A numeric key length at the call site (`rsa.generate(2048)`, `modulusLength: 2048`). The integer is assumed to be bits. Lengths under the SP 800-131A Rev. 2 floor also carry CWE-326. 128, 192, and 256 are treated as symmetric sizes.

**CAL003.** A curve constructor (`ec.SECP256R1()`, `elliptic.P256`). X25519 is a curve. Ed25519 is CAL001, so it is not counted twice. Curves under a 224-bit order also carry CWE-326.

**CAL004.** An object identifier on an explicit list: RFC 8410 (`1.3.101.110` through `1.3.101.113`) and the NIST CSOR AES arc `2.16.840.1.101.3.4.1` (128-bit ids 1–9, 192-bit 21–29, 256-bit 41–49, in the order ECB, CBC, OFB, CFB, wrap, GCM, CCM, wrap-pad, GMAC). An ECB OID also carries CWE-327 and stays CAL004. `rsaEncryption` and the `prime256v1` OID are not on the list. A TEST-NET address such as `192.0.2.10` has the same dotted shape and is not on the list, so it does not fire.

**CAL005.** An IANA `TLS_*` name or an OpenSSL-style suite name. A modern suite is still a finding when it is a literal outside policy. A deprecated piece of the same suite is also CAL009: a trailing `_SHA` (SHA-1 in TLS names), or a deprecated token inside the suite such as `3DES` or `RC4`.

**CAL006.** A signature, public key, or ciphertext slot of 64, 65, 128, 256, 384, or 512 bytes. Thirty-two-byte slots are ignored. Those sizes are digests and ML-KEM shared secrets, and the number is too common to flag.

**CAL007.** A table or schema that stores an algorithm or a cryptographic value and has no version column in that same mapping. `format_version`, `schema_version`, or a name ending in `_version` counts. A sibling of `columns` does not.

**CAL008.** A serialized struct, dataclass, or TypeScript type that carries an algorithm field and a signature, public key, or ciphertext, and has no version field. A hasher with only an `alg` field is not this rule.

**CAL009.** DES, 3DES, RC4, RC2, Blowfish, ECB, MD5, MD4, MD2, and SHA-1. Replace the primitive. Moving it into the policy module does not clear the finding. `usedforsecurity=False` clears CAL009 only. SHA-1 used where collision resistance is not required is a known false positive unless that flag is present.

**CAL900.** The suppression comment was seen and was not applied.

## What this tool does not decide

An inventory of which algorithm names appear is a different question from the one these rules ask. A repository that names AES-256-GCM once, in the policy module, has no CAL001 finding for that name.

AES-128 and AES-256 are the same kind of finding if both are literals. PKCS#1 v1.5 versus PSS, certificate validation, random-number generators, and hardcoded keys or passwords are out of scope.

Bandit (Apache-2.0), Semgrep (LGPL-2.1 engine) and CodeQL look for broken primitives and other weaknesses. This project is not affiliated with them.

RSA-2048, P-256, and DSA are agility findings when they are hard-coded. They are not reported here as deprecated primitives. The numeric floors follow NIST SP 800-131A Rev. 2: an RSA modulus under 2048 bits, and a curve whose order is under 224 bits.

## Known misses and known noise

Misses, by design:

- An algorithm chosen through a variable, a config lookup the tool cannot see, reflection, a protobuf compiler, or a macro.
- Python that does not parse. The file counts as scanned and contributes no findings. An empty JSON file is skipped.
- A fixed buffer whose size is not on the same line as the name, or whose size is 32 bytes.
- A message that names an algorithm and does not also carry a signature, public key, or ciphertext.
- Object identifiers outside the list above.
- Java fields without an access modifier, and fields that are not `String`, `byte[]`, `int`, `long`, or `Integer`.
- INI files have no schema or wire rule.

Noise, by design:

- A prose string that contains `RSA` or `AES`. Comments are not flagged. Strings are.
- A filename such as `rsa-private.pem`. `_` is an identifier character, so `testkey_rsa` is not flagged. `-` is a boundary, so `AES-256-GCM` stays one token and a hyphenated filename splits.
- SHA-1 where collision resistance is not required, unless Python passes `usedforsecurity=False`.
- A number in a key-length position, treated as bits.

A URL is skipped for algorithm and curve names. An OID or a cipher suite written inside a URL is still reported.

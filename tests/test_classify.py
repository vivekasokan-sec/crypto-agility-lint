"""Literal classification, including the near-misses that should stay quiet."""

from crypto_agility_lint.classify import classify_literal
from crypto_agility_lint.constants import OIDS


def _rules(text: str) -> set[str]:
    return {hit.rule_id for hit in classify_literal(text)}


def _cwe(text: str, rule_id: str) -> set[str]:
    return {cwe for hit in classify_literal(text) if hit.rule_id == rule_id for cwe in hit.cwe}


def test_modern_suite_is_only_a_suite() -> None:
    assert _rules("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256") == {"CAL005"}


def test_sha1_suite_is_also_deprecated() -> None:
    assert _rules("TLS_RSA_WITH_AES_128_CBC_SHA") == {"CAL005", "CAL009"}


def test_3des_inside_a_suite_is_deprecated() -> None:
    hits = classify_literal("TLS_RSA_WITH_3DES_EDE_CBC_SHA")
    assert {hit.rule_id for hit in hits} == {"CAL005", "CAL009"}
    assert {hit.canonical for hit in hits if hit.rule_id == "CAL009"} == {"3DES", "SHA-1"}


def test_openssl_suite() -> None:
    assert _rules("ECDHE-ECDSA-AES128-GCM-SHA256") == {"CAL005"}


def test_aes_gcm_is_one_algorithm() -> None:
    hits = classify_literal("AES-256-GCM")
    assert [hit.rule_id for hit in hits] == ["CAL001"]
    assert hits[0].canonical == "AES-256-GCM"


def test_transformation_keeps_aes_and_ecb() -> None:
    assert _rules("AES/ECB/PKCS5Padding") == {"CAL001", "CAL009"}
    assert _rules("DES/ECB/PKCS5Padding") == {"CAL009"}


def test_ed25519_is_not_also_a_curve() -> None:
    assert _rules("Ed25519") == {"CAL001"}
    assert _rules("X25519") == {"CAL003"}
    assert _rules("P-256") == {"CAL003"}


def test_ecdsa_does_not_also_match_dsa() -> None:
    hits = classify_literal("ECDSA")
    assert [hit.canonical for hit in hits] == ["ECDSA"]


def test_identifier_suffix_is_not_an_algorithm() -> None:
    assert classify_literal("testkey_rsa") == []
    assert classify_literal("jwk_rsa_pub") == []
    assert _rules("crypto/rsa") == {"CAL001"}
    assert _rules("RSA") == {"CAL001"}


def test_words_and_urls_are_quiet() -> None:
    for text in (
        "please design the deserialization of this signal",
        "https://docs.viveka.lab/sha256-not-a-selection",
        "1.2.3.4.5.6",
        "description",
    ):
        assert classify_literal(text) == [], text


def test_ed25519_oid_and_ecb_oid() -> None:
    ed = classify_literal("1.3.101.112")
    assert [hit.rule_id for hit in ed] == ["CAL004"]
    assert ed[0].cwe == ()
    ecb = classify_literal("2.16.840.1.101.3.4.1.1")
    assert [hit.rule_id for hit in ecb] == ["CAL004"]
    assert ecb[0].cwe == ("CWE-327",)


def test_known_oids_include_rfc8410_and_aes_gcm() -> None:
    assert OIDS["1.3.101.112"][0] == "id-Ed25519"
    assert OIDS["1.3.101.110"][0] == "id-X25519"
    assert OIDS["2.16.840.1.101.3.4.1.46"] == ("id-aes256-GCM", False)
    assert OIDS["2.16.840.1.101.3.4.1.2"][0] == "id-aes128-CBC"


def test_weak_curve_carries_cwe_326() -> None:
    assert _cwe("secp192r1", "CAL003") == {"CWE-326"}
    assert _cwe("P-256", "CAL003") == set()

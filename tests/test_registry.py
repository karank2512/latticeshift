"""Unit tests for the immutable FIPS 203/204/205 and hybrid algorithm registry."""

from __future__ import annotations

import dataclasses

import pytest

from latticeshift.registry import (
    ALGORITHMS,
    BANNED_IDENTIFIERS,
    BANNED_TLS_CODEPOINTS,
    base64_size,
    base64url_size,
    get_algorithm,
    hex_size,
    is_banned_identifier,
    is_banned_tls_codepoint,
    jwt_token_size,
    list_algorithms,
    pem_size,
    pkcs8_der_size,
    spki_der_size,
)


def test_fips_203_ml_kem_exact_sizes_and_oids() -> None:
    """Verify FIPS 203 Table 3 byte sizes and NIST CSOR OIDs."""
    expected = {
        "ML-KEM-512": (800, 1632, 768, 32, 1, "2.16.840.1.101.3.4.4.1", 0x0200),
        "ML-KEM-768": (1184, 2400, 1088, 32, 3, "2.16.840.1.101.3.4.4.2", 0x0201),
        "ML-KEM-1024": (1568, 3168, 1568, 32, 5, "2.16.840.1.101.3.4.4.3", 0x0202),
    }
    for name, (pk, sk, ct, ss, cat, oid, codepoint) in expected.items():
        spec = ALGORITHMS[name]
        assert spec.standard == "FIPS 203"
        assert spec.kind == "kem"
        assert spec.public_key_bytes == pk
        assert spec.secret_key_bytes == sk
        assert spec.ciphertext_bytes == ct
        assert spec.shared_secret_bytes == ss
        assert spec.security_category == cat
        assert spec.oid == oid
        assert spec.tls_codepoint == codepoint


def test_fips_204_ml_dsa_exact_sizes_and_oids() -> None:
    """Verify FIPS 204 Table 2 byte sizes and NIST CSOR OIDs."""
    expected = {
        "ML-DSA-44": (1312, 2560, 2420, 2, "2.16.840.1.101.3.4.3.17"),
        "ML-DSA-65": (1952, 4032, 3309, 3, "2.16.840.1.101.3.4.3.18"),
        "ML-DSA-87": (2592, 4896, 4627, 5, "2.16.840.1.101.3.4.3.19"),
    }
    for name, (pk, sk, sig, cat, oid) in expected.items():
        spec = ALGORITHMS[name]
        assert spec.standard == "FIPS 204"
        assert spec.kind == "signature"
        assert spec.public_key_bytes == pk
        assert spec.secret_key_bytes == sk
        assert spec.signature_bytes == sig
        assert spec.security_category == cat
        assert spec.oid == oid


def test_fips_205_slh_dsa_exact_sizes_and_oids() -> None:
    """Verify all 12 FIPS 205 Table 2 and Figure 15 byte sizes and OIDs."""
    expected = {
        "SLH-DSA-SHA2-128s": (32, 64, 7856, 1, "2.16.840.1.101.3.4.3.20"),
        "SLH-DSA-SHA2-128f": (32, 64, 17088, 1, "2.16.840.1.101.3.4.3.21"),
        "SLH-DSA-SHA2-192s": (48, 96, 16224, 3, "2.16.840.1.101.3.4.3.22"),
        "SLH-DSA-SHA2-192f": (48, 96, 35664, 3, "2.16.840.1.101.3.4.3.23"),
        "SLH-DSA-SHA2-256s": (64, 128, 29792, 5, "2.16.840.1.101.3.4.3.24"),
        "SLH-DSA-SHA2-256f": (64, 128, 49856, 5, "2.16.840.1.101.3.4.3.25"),
        "SLH-DSA-SHAKE-128s": (32, 64, 7856, 1, "2.16.840.1.101.3.4.3.26"),
        "SLH-DSA-SHAKE-128f": (32, 64, 17088, 1, "2.16.840.1.101.3.4.3.27"),
        "SLH-DSA-SHAKE-192s": (48, 96, 16224, 3, "2.16.840.1.101.3.4.3.28"),
        "SLH-DSA-SHAKE-192f": (48, 96, 35664, 3, "2.16.840.1.101.3.4.3.29"),
        "SLH-DSA-SHAKE-256s": (64, 128, 29792, 5, "2.16.840.1.101.3.4.3.30"),
        "SLH-DSA-SHAKE-256f": (64, 128, 49856, 5, "2.16.840.1.101.3.4.3.31"),
    }
    for name, (pk, sk, sig, cat, oid) in expected.items():
        spec = ALGORITHMS[name]
        assert spec.standard == "FIPS 205"
        assert spec.kind == "signature"
        assert spec.public_key_bytes == pk
        assert spec.secret_key_bytes == sk
        assert spec.signature_bytes == sig
        assert spec.security_category == cat
        assert spec.oid == oid


def test_rfc_10024_hybrid_tls_exact_sizes_and_codepoints() -> None:
    """Verify RFC 10024 hybrid client/server shares, shared secrets, and IANA codepoints."""
    expected = {
        "X25519MLKEM768": (1216, 1120, 64, 3, 0x11EC),
        "SecP256r1MLKEM768": (1249, 1153, 64, 3, 0x11EB),
        "SecP384r1MLKEM1024": (1665, 1665, 80, 5, 0x11ED),
    }
    for name, (client_share, server_share, ss, cat, codepoint) in expected.items():
        spec = ALGORITHMS[name]
        assert spec.standard == "RFC 10024"
        assert spec.kind == "hybrid_kem"
        assert spec.public_key_bytes == client_share
        assert spec.ciphertext_bytes == server_share
        assert spec.shared_secret_bytes == ss
        assert spec.security_category == cat
        assert spec.tls_codepoint == codepoint


def test_encoding_budget_formulas_match_openssl_4() -> None:
    """Verify raw, hex, base64, base64url, SPKI DER/PEM, and PKCS#8 DER/PEM budgets."""
    assert hex_size(32) == 64
    assert base64_size(4627) == 6172
    assert base64url_size(4627) == 6170

    # Exact byte lengths cross-verified against OpenSSL 4.0.3 DER/PEM outputs.
    openssl_verified = {
        "ML-KEM-512": (822, 1166, 1730, 2399),
        "ML-KEM-768": (1206, 1686, 2498, 3439),
        "ML-KEM-1024": (1590, 2206, 3266, 4479),
        "ML-DSA-44": (1334, 1860, 2626, 3613),
        "ML-DSA-65": (1974, 2726, 4098, 5604),
        "ML-DSA-87": (2614, 3595, 4962, 6774),
        "SLH-DSA-SHA2-128s": (50, 122, 84, 168),
        "SLH-DSA-SHA2-192s": (66, 142, 116, 213),
        "SLH-DSA-SHA2-256f": (82, 166, 150, 258),
    }
    for name, (exp_spki_der, exp_spki_pem, exp_p8_der, exp_p8_pem) in openssl_verified.items():
        spec = ALGORITHMS[name]
        pk = spec.public_key_budget()
        sk = spec.secret_key_budget()
        assert sk is not None
        assert pk.der_bytes == exp_spki_der
        assert pk.pem_bytes == exp_spki_pem
        assert sk.der_bytes == exp_p8_der
        assert sk.pem_bytes == exp_p8_pem

    # ML-DSA-87 JWT exceeds standard 4096-byte HTTP cookie ceiling.
    ml_dsa_87_jwt = ALGORITHMS["ML-DSA-87"].jwt_budget()
    assert ml_dsa_87_jwt is not None
    assert ml_dsa_87_jwt > 6200
    assert jwt_token_size(4627, header_bytes=36, payload_bytes=64) == ml_dsa_87_jwt


def test_encoding_helpers_reject_invalid_inputs() -> None:
    with pytest.raises(ValueError):
        hex_size(-1)
    with pytest.raises(ValueError):
        base64_size(-1)
    with pytest.raises(ValueError):
        base64url_size(-1)
    with pytest.raises(ValueError):
        spki_der_size(0)
    with pytest.raises(ValueError):
        pkcs8_der_size(0)
    with pytest.raises(ValueError):
        pem_size(0, "PUBLIC KEY")
    with pytest.raises(ValueError):
        jwt_token_size(0)


def test_lookup_aliases_oids_and_listing() -> None:
    assert get_algorithm("ML-KEM-1024") is ALGORITHMS["ML-KEM-1024"]
    assert get_algorithm("mlkem1024") is ALGORITHMS["ML-KEM-1024"]
    assert get_algorithm("id-alg-ml-kem-1024") is ALGORITHMS["ML-KEM-1024"]
    assert get_algorithm("2.16.840.1.101.3.4.4.3") is ALGORITHMS["ML-KEM-1024"]
    assert get_algorithm("2.16.840.1.101.3.4.3.19") is ALGORITHMS["ML-DSA-87"]
    assert get_algorithm("x25519mlkem768") is ALGORITHMS["X25519MLKEM768"]
    assert get_algorithm("does-not-exist") is None
    assert get_algorithm("   ") is None

    assert len(list_algorithms()) == 21
    assert len(list_algorithms(kind="kem")) == 3
    assert len(list_algorithms(kind="signature")) == 15
    assert len(list_algorithms(kind="hybrid_kem")) == 3


def test_banned_draft_identifiers_oids_and_codepoints() -> None:
    for banned_val in (
        "Kyber512",
        "Kyber768",
        "kyber768_r3",
        "Kyber1024",
        "Dilithium2",
        "Dilithium3",
        "Dilithium5",
        "X25519Kyber768Draft00",
        "1.3.6.1.4.1.2.267.7.6.5",
        "1.3.6.1.4.1.22554.5.6.2",
        "0x6399",
        "25497",
        "0x639A",
    ):
        match = is_banned_identifier(banned_val)
        assert match is not None, f"Expected {banned_val} to be banned"
        assert match.replacement

    assert is_banned_tls_codepoint(0x6399) is not None
    assert is_banned_tls_codepoint(0x639A) is not None
    assert is_banned_tls_codepoint(0x11EC) is None
    assert is_banned_identifier("ML-KEM-1024") is None
    assert is_banned_identifier("X25519MLKEM768") is None


def test_registry_is_immutable() -> None:
    with pytest.raises(TypeError):
        ALGORITHMS["CUSTOM"] = ALGORITHMS["ML-KEM-1024"]  # type: ignore[index]
    with pytest.raises(TypeError):
        BANNED_IDENTIFIERS["FAKE"] = BANNED_IDENTIFIERS["Kyber768"]  # type: ignore[index]
    with pytest.raises(TypeError):
        BANNED_TLS_CODEPOINTS[0x9999] = BANNED_TLS_CODEPOINTS[0x6399]  # type: ignore[index]
    with pytest.raises(dataclasses.FrozenInstanceError):
        ALGORITHMS["ML-KEM-1024"].public_key_bytes = 0  # type: ignore[misc]

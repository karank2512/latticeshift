"""Unit tests for cnsa-2.0 and nist-hybrid-2027 compliance profiles."""

from __future__ import annotations

import dataclasses

import pytest

from latticeshift.profiles import (
    DEFAULT_PROFILE_ID,
    PROFILES,
    evaluate_algorithm,
    get_profile,
    list_profiles,
    required_budgets,
)


def test_default_profile_is_cnsa_2_0() -> None:
    assert DEFAULT_PROFILE_ID == "cnsa-2.0"
    assert [p.profile_id for p in list_profiles()] == ["cnsa-2.0", "nist-hybrid-2027"]


def test_cnsa_2_0_rules() -> None:
    profile = get_profile("cnsa-2.0")
    assert profile.default_kem == "ML-KEM-1024"
    assert profile.default_signature == "ML-DSA-87"
    assert profile.default_tls_group == "SecP384r1MLKEM1024"
    assert profile.allow_classical_only is False
    assert profile.allow_classical_fallback is False
    assert profile.min_security_category == 5
    assert profile.min_tls_version == "1.3"

    # Approved under CNSA 2.0
    for alg in (
        "ML-KEM-1024",
        "ML-DSA-87",
        "SecP384r1MLKEM1024",
        "AES-256",
        "AES-256-GCM",
        "SHA-384",
        "SHA-512",
    ):
        res = evaluate_algorithm("cnsa-2.0", alg)
        assert res.allowed is True, f"Expected {alg} allowed under cnsa-2.0"
        assert res.code == "ALGORITHM_ALLOWED"

    # Undersized PQC parameters rejected under CNSA 2.0
    for alg in ("ML-KEM-512", "ML-KEM-768", "ML-DSA-44", "ML-DSA-65", "X25519MLKEM768"):
        res = evaluate_algorithm("cnsa-2.0", alg)
        assert res.allowed is False
        assert res.code == "POLICY_PARAM_BELOW_PROFILE"
        assert res.recommended is not None

    # Weak symmetric and hash algorithms rejected under CNSA 2.0
    res_sha256 = evaluate_algorithm("cnsa-2.0", "SHA-256")
    assert res_sha256.allowed is False
    assert res_sha256.code == "HASH_ALGORITHM_DISALLOWED"
    assert res_sha256.recommended == "SHA-384"

    res_aes128 = evaluate_algorithm("cnsa-2.0", "AES-128-GCM")
    assert res_aes128.allowed is False
    assert res_aes128.code == "SYMMETRIC_ALGORITHM_DISALLOWED"

    # Classical-only asymmetric algorithms rejected
    for classical in ("RSA-2048", "ECDSA-P256", "X25519", "Ed25519"):
        res = evaluate_algorithm("cnsa-2.0", classical)
        assert res.allowed is False
        assert res.code == "CLASSICAL_ALGORITHM_FORBIDDEN"

    # Pre-FIPS draft identifiers and obsolete TLS codepoints banned
    for draft in ("Kyber1024", "Dilithium5", "0x6399"):
        res = evaluate_algorithm("cnsa-2.0", draft)
        assert res.allowed is False
        assert res.code == "DRAFT_IDENTIFIER_BANNED"


def test_nist_hybrid_2027_rules() -> None:
    profile = get_profile("nist-hybrid-2027")
    assert profile.default_kem == "ML-KEM-768"
    assert profile.default_signature == "ML-DSA-65"
    assert profile.default_tls_group == "X25519MLKEM768"
    assert profile.allow_classical_only is False
    assert profile.allow_classical_fallback is True
    assert profile.min_security_category == 3

    for alg in (
        "ML-KEM-768",
        "ML-KEM-1024",
        "ML-DSA-65",
        "ML-DSA-87",
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "SHA-256",
        "AES-128-GCM",
        "AES-256-GCM",
    ):
        res = evaluate_algorithm("nist-hybrid-2027", alg)
        assert res.allowed is True, f"Expected {alg} allowed under nist-hybrid-2027"

    # Category 1/2 PQC rejected under nist-hybrid-2027
    for undersized in ("ML-KEM-512", "ML-DSA-44"):
        res = evaluate_algorithm("nist-hybrid-2027", undersized)
        assert res.allowed is False
        assert res.code == "POLICY_PARAM_BELOW_PROFILE"

    # Classical-only and drafts still rejected
    rsa_res = evaluate_algorithm("nist-hybrid-2027", "RSA-2048")
    assert rsa_res.code == "CLASSICAL_ALGORITHM_FORBIDDEN"
    assert evaluate_algorithm("nist-hybrid-2027", "Kyber768").code == "DRAFT_IDENTIFIER_BANNED"


def test_required_budgets_and_serialization() -> None:
    cnsa_budgets = required_budgets("cnsa-2.0")
    assert cnsa_budgets["kem"]["algorithm"] == "ML-KEM-1024"
    assert cnsa_budgets["kem"]["public_key"]["raw_bytes"] == 1568
    assert cnsa_budgets["kem"]["public_key"]["pem_bytes"] == 2206
    assert cnsa_budgets["signature"]["algorithm"] == "ML-DSA-87"
    assert cnsa_budgets["signature"]["public_key"]["raw_bytes"] == 2592
    assert cnsa_budgets["signature"]["signature"]["raw_bytes"] == 4627
    assert cnsa_budgets["signature"]["signature"]["base64_chars"] == 6172
    assert cnsa_budgets["tls_group"]["algorithm"] == "SecP384r1MLKEM1024"
    assert cnsa_budgets["tls_group"]["client_share"]["raw_bytes"] == 1665

    hybrid_budgets = required_budgets("nist-hybrid-2027")
    assert hybrid_budgets["tls_group"]["algorithm"] == "X25519MLKEM768"
    assert hybrid_budgets["tls_group"]["client_share"]["raw_bytes"] == 1216
    assert hybrid_budgets["tls_group"]["server_share"]["raw_bytes"] == 1120


def test_unknown_profile_and_immutability() -> None:
    with pytest.raises(KeyError):
        get_profile("nonexistent-profile")

    with pytest.raises(TypeError):
        PROFILES["custom"] = PROFILES["cnsa-2.0"]  # type: ignore[index]

    with pytest.raises(dataclasses.FrozenInstanceError):
        PROFILES["cnsa-2.0"].allow_classical_fallback = True  # type: ignore[misc]

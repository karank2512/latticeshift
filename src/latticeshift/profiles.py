"""Immutable post-quantum compliance profiles (cnsa-2.0 and nist-hybrid-2027).

References:
* FIPS 203 (ML-KEM): https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
* FIPS 204 (ML-DSA): https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf
* FIPS 205 (SLH-DSA): https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf
* RFC 10024 (Hybrid ML-KEM for TLS 1.3): https://www.rfc-editor.org/rfc/rfc10024.txt
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from latticeshift.registry import (
    ALGORITHMS,
    AlgorithmSpec,
    get_algorithm,
    is_banned_identifier,
)

CLASSICAL_ASYMMETRIC_ALGORITHMS: frozenset[str] = frozenset(
    {
        "rsa",
        "rsa-1024",
        "rsa-2048",
        "rsa-3072",
        "rsa-4096",
        "dsa",
        "dh",
        "ecdh",
        "ecdsa",
        "ecdsa-p256",
        "ecdsa-p384",
        "ecdsa-p521",
        "ed25519",
        "ed448",
        "x25519",
        "x448",
        "secp256r1",
        "secp384r1",
        "secp521r1",
        "p-256",
        "p-384",
        "p-521",
    }
)


@dataclass(frozen=True, slots=True)
class ComplianceProfile:
    """Immutable PQC target policy and verification bounds."""

    profile_id: str
    display_name: str
    description: str
    default_kem: str
    default_signature: str
    default_tls_group: str
    allowed_kems: tuple[str, ...]
    allowed_signatures: tuple[str, ...]
    allowed_tls_groups: tuple[str, ...]
    allowed_symmetric: tuple[str, ...]
    allowed_hashes: tuple[str, ...]
    allow_classical_only: bool
    allow_classical_fallback: bool
    min_security_category: int
    min_tls_version: str
    max_cookie_bytes: int
    reference_urls: tuple[str, ...]

    def default_kem_spec(self) -> AlgorithmSpec:
        return ALGORITHMS[self.default_kem]

    def default_signature_spec(self) -> AlgorithmSpec:
        return ALGORITHMS[self.default_signature]

    def default_tls_group_spec(self) -> AlgorithmSpec:
        return ALGORITHMS[self.default_tls_group]

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "display_name": self.display_name,
            "description": self.description,
            "default_kem": self.default_kem,
            "default_signature": self.default_signature,
            "default_tls_group": self.default_tls_group,
            "allowed_kems": list(self.allowed_kems),
            "allowed_signatures": list(self.allowed_signatures),
            "allowed_tls_groups": list(self.allowed_tls_groups),
            "allowed_symmetric": list(self.allowed_symmetric),
            "allowed_hashes": list(self.allowed_hashes),
            "allow_classical_only": self.allow_classical_only,
            "allow_classical_fallback": self.allow_classical_fallback,
            "min_security_category": self.min_security_category,
            "min_tls_version": self.min_tls_version,
            "max_cookie_bytes": self.max_cookie_bytes,
            "reference_urls": list(self.reference_urls),
            "default_budgets": required_budgets(self.profile_id),
        }


@dataclass(frozen=True, slots=True)
class ProfileCheckResult:
    """Deterministic evaluation result for a single algorithm against a profile."""

    allowed: bool
    code: str
    message: str
    profile_id: str
    algorithm: str
    recommended: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "code": self.code,
            "message": self.message,
            "profile_id": self.profile_id,
            "algorithm": self.algorithm,
            "recommended": self.recommended,
        }


_CNSA_2_0 = ComplianceProfile(
    profile_id="cnsa-2.0",
    display_name="NSA CNSA 2.0",
    description=(
        "Strict NSA Commercial National Security Algorithm Suite 2.0 profile: "
        "requires ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/SHA-512, and "
        "forbids classical-only cryptography and classical TLS fallback."
    ),
    default_kem="ML-KEM-1024",
    default_signature="ML-DSA-87",
    default_tls_group="SecP384r1MLKEM1024",
    allowed_kems=("ML-KEM-1024",),
    allowed_signatures=("ML-DSA-87",),
    allowed_tls_groups=("SecP384r1MLKEM1024", "MLKEM1024"),
    allowed_symmetric=("AES-256-GCM", "AES-256"),
    allowed_hashes=("SHA-384", "SHA-512"),
    allow_classical_only=False,
    allow_classical_fallback=False,
    min_security_category=5,
    min_tls_version="1.3",
    max_cookie_bytes=4096,
    reference_urls=(
        "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf",
        "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf",
        "https://www.rfc-editor.org/rfc/rfc10024.txt",
    ),
)

_NIST_HYBRID_2027 = ComplianceProfile(
    profile_id="nist-hybrid-2027",
    display_name="NIST Hybrid 2027 Transition",
    description=(
        "Commercial and cloud hybrid transition profile: targets X25519MLKEM768 "
        "or SecP384r1MLKEM1024 for TLS, ML-KEM-768/1024, ML-DSA-65/87, and "
        "permits classical fallback during phased migration."
    ),
    default_kem="ML-KEM-768",
    default_signature="ML-DSA-65",
    default_tls_group="X25519MLKEM768",
    allowed_kems=("ML-KEM-768", "ML-KEM-1024"),
    allowed_signatures=(
        "ML-DSA-65",
        "ML-DSA-87",
        "SLH-DSA-SHA2-192s",
        "SLH-DSA-SHA2-192f",
        "SLH-DSA-SHA2-256s",
        "SLH-DSA-SHA2-256f",
        "SLH-DSA-SHAKE-192s",
        "SLH-DSA-SHAKE-192f",
        "SLH-DSA-SHAKE-256s",
        "SLH-DSA-SHAKE-256f",
    ),
    allowed_tls_groups=(
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "MLKEM768",
        "MLKEM1024",
    ),
    allowed_symmetric=("AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305", "AES-256"),
    allowed_hashes=("SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512"),
    allow_classical_only=False,
    allow_classical_fallback=True,
    min_security_category=3,
    min_tls_version="1.3",
    max_cookie_bytes=4096,
    reference_urls=(
        "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf",
        "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf",
        "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf",
        "https://www.rfc-editor.org/rfc/rfc10024.txt",
    ),
)

PROFILES: MappingProxyType[str, ComplianceProfile] = MappingProxyType(
    {
        _CNSA_2_0.profile_id: _CNSA_2_0,
        _NIST_HYBRID_2027.profile_id: _NIST_HYBRID_2027,
    }
)

DEFAULT_PROFILE_ID = "cnsa-2.0"


def get_profile(profile_id: str) -> ComplianceProfile:
    """Return a compliance profile by ID or raise KeyError."""
    normalized = profile_id.strip().lower()
    if normalized not in PROFILES:
        valid = ", ".join(sorted(PROFILES.keys()))
        raise KeyError(f"Unknown profile {profile_id!r}. Valid profiles: {valid}")
    return PROFILES[normalized]


def list_profiles() -> tuple[ComplianceProfile, ...]:
    """Return all registered compliance profiles in stable order."""
    return tuple(PROFILES.values())


def _recommendation_for_kind(profile: ComplianceProfile, kind: str | None) -> str:
    if kind == "signature":
        return profile.default_signature
    if kind in ("tls", "tls_group", "hybrid_kem"):
        return profile.default_tls_group
    if kind == "hash":
        return profile.allowed_hashes[0]
    if kind == "symmetric":
        return profile.allowed_symmetric[0]
    return profile.default_kem


def evaluate_algorithm(
    profile_id: str,
    algorithm_name: str,
    *,
    kind: str | None = None,
) -> ProfileCheckResult:
    """Deterministically evaluate whether algorithm_name complies with profile_id."""
    profile = get_profile(profile_id)
    raw = algorithm_name.strip()
    lower = raw.lower()

    banned = is_banned_identifier(raw)
    if banned is not None:
        return ProfileCheckResult(
            allowed=False,
            code="DRAFT_IDENTIFIER_BANNED",
            message=f"{raw} is banned: {banned.reason}",
            profile_id=profile.profile_id,
            algorithm=raw,
            recommended=banned.replacement,
        )

    # Check symmetric and hash algorithms first when explicitly matching known names.
    allowed_sym_map = {name.lower(): name for name in profile.allowed_symmetric}
    allowed_hash_map = {name.lower(): name for name in profile.allowed_hashes}
    if lower in allowed_sym_map:
        return ProfileCheckResult(
            allowed=True,
            code="ALGORITHM_ALLOWED",
            message=f"{allowed_sym_map[lower]} is approved under {profile.profile_id}.",
            profile_id=profile.profile_id,
            algorithm=allowed_sym_map[lower],
        )
    if lower in allowed_hash_map:
        return ProfileCheckResult(
            allowed=True,
            code="ALGORITHM_ALLOWED",
            message=f"{allowed_hash_map[lower]} is approved under {profile.profile_id}.",
            profile_id=profile.profile_id,
            algorithm=allowed_hash_map[lower],
        )
    if lower in {"aes-128", "aes-128-gcm", "aes-192", "aes-192-gcm", "3des", "des", "rc4"}:
        return ProfileCheckResult(
            allowed=False,
            code="SYMMETRIC_ALGORITHM_DISALLOWED",
            message=f"{raw} is not permitted under {profile.profile_id}.",
            profile_id=profile.profile_id,
            algorithm=raw,
            recommended=profile.allowed_symmetric[0],
        )
    if lower in {"md5", "sha-1", "sha1", "sha-224", "sha224", "sha-256", "sha256"}:
        return ProfileCheckResult(
            allowed=False,
            code="HASH_ALGORITHM_DISALLOWED",
            message=f"{raw} does not meet hash policy under {profile.profile_id}.",
            profile_id=profile.profile_id,
            algorithm=raw,
            recommended=profile.allowed_hashes[0],
        )

    if lower in CLASSICAL_ASYMMETRIC_ALGORITHMS:
        return ProfileCheckResult(
            allowed=False,
            code="CLASSICAL_ALGORITHM_FORBIDDEN",
            message=(
                f"Classical-only algorithm {raw} is forbidden as a target under "
                f"{profile.profile_id}."
            ),
            profile_id=profile.profile_id,
            algorithm=raw,
            recommended=_recommendation_for_kind(profile, kind),
        )

    spec = get_algorithm(raw)
    if spec is None:
        return ProfileCheckResult(
            allowed=False,
            code="ALGORITHM_UNKNOWN",
            message=(
                f"Algorithm {raw!r} is not in the standardized FIPS 203/204/205 "
                "or RFC 10024 registry."
            ),
            profile_id=profile.profile_id,
            algorithm=raw,
            recommended=_recommendation_for_kind(profile, kind),
        )

    if kind in ("tls", "tls_group") or spec.kind == "hybrid_kem":
        allowed_groups = {g.lower() for g in profile.allowed_tls_groups}
        group_name = spec.tls_group_name or spec.name
        if group_name.lower() in allowed_groups:
            return ProfileCheckResult(
                allowed=True,
                code="ALGORITHM_ALLOWED",
                message=f"TLS group {group_name} is approved under {profile.profile_id}.",
                profile_id=profile.profile_id,
                algorithm=group_name,
            )
        return ProfileCheckResult(
            allowed=False,
            code="POLICY_PARAM_BELOW_PROFILE",
            message=(
                f"TLS group {group_name} (category {spec.security_category}) is not "
                f"approved under {profile.profile_id}."
            ),
            profile_id=profile.profile_id,
            algorithm=group_name,
            recommended=profile.default_tls_group,
        )

    if spec.kind == "kem":
        if spec.name in profile.allowed_kems:
            return ProfileCheckResult(
                allowed=True,
                code="ALGORITHM_ALLOWED",
                message=f"{spec.name} is approved under {profile.profile_id}.",
                profile_id=profile.profile_id,
                algorithm=spec.name,
            )
        return ProfileCheckResult(
            allowed=False,
            code="POLICY_PARAM_BELOW_PROFILE",
            message=(
                f"{spec.name} (category {spec.security_category}) is below the "
                f"{profile.profile_id} minimum ({profile.default_kem})."
            ),
            profile_id=profile.profile_id,
            algorithm=spec.name,
            recommended=profile.default_kem,
        )

    if spec.kind == "signature":
        if spec.name in profile.allowed_signatures:
            return ProfileCheckResult(
                allowed=True,
                code="ALGORITHM_ALLOWED",
                message=f"{spec.name} is approved under {profile.profile_id}.",
                profile_id=profile.profile_id,
                algorithm=spec.name,
            )
        return ProfileCheckResult(
            allowed=False,
            code="POLICY_PARAM_BELOW_PROFILE",
            message=(
                f"{spec.name} (category {spec.security_category}) is not approved under "
                f"{profile.profile_id} (recommended: {profile.default_signature})."
            ),
            profile_id=profile.profile_id,
            algorithm=spec.name,
            recommended=profile.default_signature,
        )

    return ProfileCheckResult(
        allowed=False,
        code="ALGORITHM_UNKNOWN",
        message=f"Unsupported algorithm kind for {spec.name}.",
        profile_id=profile.profile_id,
        algorithm=spec.name,
        recommended=_recommendation_for_kind(profile, kind),
    )


def required_budgets(profile_id: str) -> dict[str, Any]:
    """Return exact byte budgets for the profile's default KEM, signature, and TLS group."""
    profile = get_profile(profile_id)
    kem = profile.default_kem_spec()
    sig = profile.default_signature_spec()
    tls = profile.default_tls_group_spec()
    return {
        "kem": {
            "algorithm": kem.name,
            "public_key": kem.public_key_budget().to_dict(),
            "secret_key": kem.secret_key_budget().to_dict() if kem.secret_key_bytes else None,
            "ciphertext": kem.ciphertext_budget().to_dict() if kem.ciphertext_bytes else None,
            "shared_secret_bytes": kem.shared_secret_bytes,
        },
        "signature": {
            "algorithm": sig.name,
            "public_key": sig.public_key_budget().to_dict(),
            "secret_key": sig.secret_key_budget().to_dict() if sig.secret_key_bytes else None,
            "signature": sig.signature_budget().to_dict() if sig.signature_bytes else None,
            "jwt_min_chars": sig.jwt_budget(),
        },
        "tls_group": {
            "algorithm": tls.name,
            "client_share": tls.public_key_budget().to_dict(),
            "server_share": tls.ciphertext_budget().to_dict() if tls.ciphertext_bytes else None,
            "shared_secret_bytes": tls.shared_secret_bytes,
        },
    }

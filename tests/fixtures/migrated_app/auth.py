"""Seeded already-migrated CNSA 2.0 Python fixture (zero classical asymmetric crypto)."""

from __future__ import annotations

KEM_ALGORITHM = "ML-KEM-1024"
SIGNATURE_ALGORITHM = "ML-DSA-87"
TLS_GROUP = "SecP384r1MLKEM1024"
SYMMETRIC_CIPHER = "AES-256-GCM"
HASH_ALGORITHM = "SHA-384"


def policy_summary() -> dict[str, str]:
    return {
        "kem": KEM_ALGORITHM,
        "signature": SIGNATURE_ALGORITHM,
        "tls_group": TLS_GROUP,
        "symmetric": SYMMETRIC_CIPHER,
        "hash": HASH_ALGORITHM,
    }

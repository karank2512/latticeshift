"""Acme Auth Service (after_verified): CNSA 2.0 compliant with opaque session cookies."""

from __future__ import annotations

KEM_ALGORITHM = "ML-KEM-1024"
SIGNATURE_ALGORITHM = "ML-DSA-87"
TLS_GROUP = "SecP384r1MLKEM1024"
SYMMETRIC_CIPHER = "AES-256-GCM"
HASH_ALGORITHM = "SHA-384"


def attach_session_cookie(response: object, opaque_session_ref: str) -> None:
    # Store a short opaque session identifier in the cookie; keep ML-DSA tokens server-side.
    response.set_cookie("sid", opaque_session_ref, httponly=True, secure=True)  # type: ignore[attr-defined]

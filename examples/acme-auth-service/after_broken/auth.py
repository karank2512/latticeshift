"""Acme Auth Service (after_broken): PQC names upgraded, but cookie + crypto glue broken."""

from __future__ import annotations

KEM_ALGORITHM = "ML-KEM-1024"
SIGNATURE_ALGORITHM = "ML-DSA-87"
TLS_GROUP = "SecP384r1MLKEM1024"


def attach_session_cookie(response: object, ml_dsa_jwt_token: str) -> None:
    # Bug: storing an ML-DSA-87 JWT (>6.2 KB) directly in an HTTP cookie overflows 4096 B.
    response.set_cookie("auth", ml_dsa_jwt_token, httponly=True, secure=True)  # type: ignore[attr-defined]

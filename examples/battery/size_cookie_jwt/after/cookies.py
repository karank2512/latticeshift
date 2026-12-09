"""Battery fixture: an ML-DSA-87 JWT is stored directly in an HTTP cookie."""

from __future__ import annotations


def attach_session(response: object, ml_dsa_jwt_token: str) -> None:
    response.set_cookie("auth", ml_dsa_jwt_token, httponly=True, secure=True)  # type: ignore[attr-defined]

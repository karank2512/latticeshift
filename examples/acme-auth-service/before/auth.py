"""Acme Auth Service (before migration): classical RSA-2048 JWT and ECDH."""

from __future__ import annotations

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def generate_signing_key() -> object:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def derive_session_exchange() -> object:
    return ec.ECDH()


def issue_jwt(payload: dict[str, str], private_pem: str) -> str:
    return jwt.encode(payload, private_pem, algorithm="RS256")


def attach_session_cookie(response: object, jwt_token: str) -> None:
    response.set_cookie("auth", jwt_token, httponly=True, secure=True)  # type: ignore[attr-defined]

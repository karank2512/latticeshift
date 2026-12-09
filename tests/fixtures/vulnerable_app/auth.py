"""Seeded vulnerable Python fixture for Day 2 scanner tests."""

from __future__ import annotations

import ssl

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa

LEGACY_DRAFT_KEM = "Kyber768"
OBSOLETE_TLS_CODEPOINT = 0x6399


def create_keys() -> tuple[object, object]:
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    return rsa_key, ec_key


def sign_token(payload: dict[str, str], key: str) -> str:
    return jwt.encode(payload, key, algorithm="RS256")


def build_tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.set_ecdh_curve("X25519")
    return ctx

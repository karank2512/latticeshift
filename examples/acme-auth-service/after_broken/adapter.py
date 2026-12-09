"""Broken PQC adapter reproducing PQCMigrate-Bench failure modes.

Two realistic silent bugs that pass naive self-tests:
1. ML-KEM-1024 shared secret is hashed with SHA3-256 on both encap and decap
   (two copies agree with each other, yet fail OpenSSL interop and NIST ACVP KATs).
2. ML-DSA-87 verifier slices extended signatures to 4627 bytes instead of rejecting
   trailing bytes (fails Oracle B negative-boundary checks).
"""

from __future__ import annotations

import hashlib

from latticeshift.oracles.openssl_peer import OpenSSLPeer

_PEER = OpenSSLPeer()


def kem_keygen(alg: str) -> tuple[bytes, bytes]:
    return _PEER.kem_keygen(alg)


def kem_encap(alg: str, pk: bytes) -> tuple[bytes, bytes]:
    ct, ss = _PEER.kem_encap(alg, pk)
    return ct, hashlib.sha3_256(ss).digest()


def kem_decap(alg: str, sk: bytes, ct: bytes) -> bytes:
    ss = _PEER.kem_decap(alg, sk, ct)
    return hashlib.sha3_256(ss).digest()


def dsa_keygen(alg: str) -> tuple[bytes, bytes]:
    return _PEER.dsa_keygen(alg)


def dsa_sign(alg: str, sk: bytes, msg: bytes, ctx: bytes = b"") -> bytes:
    return _PEER.dsa_sign(alg, sk, msg, ctx)


def dsa_verify(alg: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    trimmed = sig[:4627] if len(sig) > 4627 else sig
    return _PEER.dsa_verify(alg, pk, msg, trimmed, ctx)

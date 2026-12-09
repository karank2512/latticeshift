"""Wrong-hash bug: the ML-KEM shared secret is passed through SHA-256 with a label on both
encap and decap. The two sides agree with each other but not with an independent peer."""

from __future__ import annotations

import hashlib

from latticeshift.oracles.openssl_peer import OpenSSLPeer

_PEER = OpenSSLPeer()


def kem_keygen(alg: str) -> tuple[bytes, bytes]:
    return _PEER.kem_keygen(alg)


def kem_encap(alg: str, pk: bytes) -> tuple[bytes, bytes]:
    ct, ss = _PEER.kem_encap(alg, pk)
    return ct, hashlib.sha256(b"app-kdf-v1" + ss).digest()


def kem_decap(alg: str, sk: bytes, ct: bytes) -> bytes:
    ss = _PEER.kem_decap(alg, sk, ct)
    return hashlib.sha256(b"app-kdf-v1" + ss).digest()


def dsa_keygen(alg: str) -> tuple[bytes, bytes]:
    return _PEER.dsa_keygen(alg)


def dsa_sign(alg: str, sk: bytes, msg: bytes, ctx: bytes = b"") -> bytes:
    return _PEER.dsa_sign(alg, sk, msg, ctx)


def dsa_verify(alg: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    return _PEER.dsa_verify(alg, pk, msg, sig, ctx)

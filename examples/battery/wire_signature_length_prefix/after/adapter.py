"""Wire-encoding bug: the ML-DSA signature is emitted with a 2-byte big-endian length prefix
that is not part of FIPS 204 signature encoding."""

from __future__ import annotations

from latticeshift.oracles.openssl_peer import OpenSSLPeer

_PEER = OpenSSLPeer()


def kem_keygen(alg: str) -> tuple[bytes, bytes]:
    return _PEER.kem_keygen(alg)


def kem_encap(alg: str, pk: bytes) -> tuple[bytes, bytes]:
    return _PEER.kem_encap(alg, pk)


def kem_decap(alg: str, sk: bytes, ct: bytes) -> bytes:
    return _PEER.kem_decap(alg, sk, ct)


def dsa_keygen(alg: str) -> tuple[bytes, bytes]:
    return _PEER.dsa_keygen(alg)


def dsa_sign(alg: str, sk: bytes, msg: bytes, ctx: bytes = b"") -> bytes:
    sig = _PEER.dsa_sign(alg, sk, msg, ctx)
    return len(sig).to_bytes(2, "big") + sig


def dsa_verify(alg: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    return _PEER.dsa_verify(alg, pk, msg, sig, ctx)

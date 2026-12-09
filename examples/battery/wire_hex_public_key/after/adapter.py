"""Wire-encoding bug: the ML-KEM public key is returned hex-encoded as ASCII text instead of
raw FIPS 203 bytes, doubling its length."""

from __future__ import annotations

from latticeshift.oracles.openssl_peer import OpenSSLPeer

_PEER = OpenSSLPeer()


def kem_keygen(alg: str) -> tuple[bytes, bytes]:
    pk, sk = _PEER.kem_keygen(alg)
    return pk.hex().encode("ascii"), sk


def kem_encap(alg: str, pk: bytes) -> tuple[bytes, bytes]:
    return _PEER.kem_encap(alg, pk)


def kem_decap(alg: str, sk: bytes, ct: bytes) -> bytes:
    return _PEER.kem_decap(alg, sk, ct)


def dsa_keygen(alg: str) -> tuple[bytes, bytes]:
    return _PEER.dsa_keygen(alg)


def dsa_sign(alg: str, sk: bytes, msg: bytes, ctx: bytes = b"") -> bytes:
    return _PEER.dsa_sign(alg, sk, msg, ctx)


def dsa_verify(alg: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
    return _PEER.dsa_verify(alg, pk, msg, sig, ctx)

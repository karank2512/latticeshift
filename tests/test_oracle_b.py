"""Unit tests for Oracle B: hybrid TLS/fallback probes and negative-boundary battery."""

from __future__ import annotations

from pathlib import Path

from latticeshift.oracles.adapter import python_module_adapter
from latticeshift.oracles.negative import (
    verify_dsa_negative_boundaries,
    verify_kem_negative_boundaries,
)
from latticeshift.oracles.openssl_peer import OpenSSLPeer
from latticeshift.oracles.tls_oracle import LocalTLSServer, verify_tls_endpoint


def _write_compliant_adapter(tmp_path: Path) -> Path:
    path = tmp_path / "compliant_b_adapter.py"
    path.write_text(
        "\n".join(
            [
                "from latticeshift.oracles.openssl_peer import OpenSSLPeer",
                "_PEER = OpenSSLPeer()",
                "def kem_decap(alg, sk, ct): return _PEER.kem_decap(alg, sk, ct)",
                "def dsa_verify(alg, pk, msg, sig, ctx=b''):",
                "    return _PEER.dsa_verify(alg, pk, msg, sig, ctx)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return path


def _write_trailing_bytes_dsa_adapter(tmp_path: Path) -> Path:
    """Flawed ML-DSA verifier that slices extended signatures to 4627 bytes."""
    path = tmp_path / "trailing_bytes_dsa_adapter.py"
    path.write_text(
        "\n".join(
            [
                "from latticeshift.oracles.openssl_peer import OpenSSLPeer",
                "_PEER = OpenSSLPeer()",
                "def dsa_verify(alg, pk, msg, sig, ctx=b''):",
                "    trimmed = sig[:4627] if len(sig) > 4627 else sig",
                "    return _PEER.dsa_verify(alg, pk, msg, trimmed, ctx)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return path


def _write_broken_context_and_empty_dsa_adapter(tmp_path: Path) -> Path:
    """Flawed ML-DSA verifier accepting empty sigs and hardcoding context."""
    path = tmp_path / "broken_ctx_dsa_adapter.py"
    path.write_text(
        "\n".join(
            [
                "from latticeshift.oracles.openssl_peer import OpenSSLPeer",
                "_PEER = OpenSSLPeer()",
                "def dsa_verify(alg, pk, msg, sig, ctx=b''):",
                "    if len(sig) == 0:",
                "        return True",
                "    return _PEER.dsa_verify(alg, pk, msg, sig, b'latticeshift-ctx-a')",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return path


def _write_broken_kem_adapters(tmp_path: Path) -> tuple[Path, Path, Path]:
    # 1. Non-deterministic implicit rejection (returns random bytes on tampered ct)
    nondet_state = tmp_path / "nondet_first_ct.bin"
    nondet = tmp_path / "nondet_kem.py"
    nondet.write_text(
        "\n".join(
            [
                "import os",
                "from pathlib import Path",
                "from latticeshift.oracles.openssl_peer import OpenSSLPeer",
                "_PEER = OpenSSLPeer()",
                f"_STATE = Path({str(nondet_state)!r})",
                "def kem_decap(alg, sk, ct):",
                "    if not _STATE.exists():",
                "        _STATE.write_bytes(ct)",
                "        return _PEER.kem_decap(alg, sk, ct)",
                "    if ct != _STATE.read_bytes():",
                "        return os.urandom(32)",
                "    return _PEER.kem_decap(alg, sk, ct)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 2. Crashes / raises error instead of implicit rejection on bit-flipped ct
    crash_state = tmp_path / "crash_first_ct.bin"
    crashing = tmp_path / "crashing_kem.py"
    crashing.write_text(
        "\n".join(
            [
                "from pathlib import Path",
                "from latticeshift.oracles.openssl_peer import OpenSSLPeer",
                "_PEER = OpenSSLPeer()",
                f"_STATE = Path({str(crash_state)!r})",
                "def kem_decap(alg, sk, ct):",
                "    if not _STATE.exists():",
                "        _STATE.write_bytes(ct)",
                "        return _PEER.kem_decap(alg, sk, ct)",
                "    if ct != _STATE.read_bytes():",
                "        raise RuntimeError('explicit reject crash')",
                "    return _PEER.kem_decap(alg, sk, ct)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 3. Silently truncates extended ciphertext (ct[:1568]) and succeeds
    trunc = tmp_path / "trunc_ct_kem.py"
    trunc.write_text(
        "\n".join(
            [
                "from latticeshift.oracles.openssl_peer import OpenSSLPeer",
                "_PEER = OpenSSLPeer()",
                "def kem_decap(alg, sk, ct):",
                "    return _PEER.kem_decap(alg, sk, ct[:1568])",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return nondet, crashing, trunc


def test_tls_oracle_passes_compliant_nist_hybrid_2027_server() -> None:
    with LocalTLSServer(groups="X25519MLKEM768:X25519", tls13_only=True) as srv:
        res = verify_tls_endpoint(srv.host, srv.port, profile_id="nist-hybrid-2027")
        assert res.verdict == "PASS", res.to_dict()
        assert res.summary["failed"] == 0
        assert res.summary["passed"] == 4


def test_tls_oracle_passes_strict_cnsa_2_0_server() -> None:
    with LocalTLSServer(groups="SecP384r1MLKEM1024", tls13_only=True) as srv:
        res = verify_tls_endpoint(srv.host, srv.port, profile_id="cnsa-2.0")
        assert res.verdict == "PASS", res.to_dict()
        assert res.summary["failed"] == 0
        assert any(c.code == "TLS_CLASSICAL_FALLBACK_REJECTED" for c in res.checks)


def test_tls_oracle_catches_classical_x25519_only_server() -> None:
    with LocalTLSServer(groups="X25519", tls13_only=True) as srv:
        res = verify_tls_endpoint(srv.host, srv.port, profile_id="nist-hybrid-2027")
        assert res.verdict == "FAIL"
        assert any(c.code == "TLS_HYBRID_GROUP_NOT_NEGOTIATED" for c in res.checks)


def test_tls_oracle_catches_classical_fallback_under_strict_cnsa_2_0() -> None:
    with LocalTLSServer(groups="SecP384r1MLKEM1024:X25519", tls13_only=True) as srv:
        res = verify_tls_endpoint(srv.host, srv.port, profile_id="cnsa-2.0")
        assert res.verdict == "FAIL"
        assert any(c.code == "TLS_CLASSICAL_FALLBACK_ALLOWED" for c in res.checks)


def test_tls_oracle_catches_legacy_tls_1_2_server() -> None:
    with LocalTLSServer(
        groups="X25519MLKEM768:X25519",
        tls13_only=False,
        key_algorithm="EC-P256",
    ) as srv:
        res = verify_tls_endpoint(srv.host, srv.port, profile_id="nist-hybrid-2027")
        assert res.verdict == "FAIL"
        assert any(c.code == "TLS_LEGACY_PROTOCOL_ACCEPTED" for c in res.checks)


def test_negative_dsa_battery_passes_compliant_and_catches_extended_sig(tmp_path: Path) -> None:
    peer = OpenSSLPeer()

    compliant = python_module_adapter(_write_compliant_adapter(tmp_path), exec_adapter=True)
    ok_res = verify_dsa_negative_boundaries(compliant, "ML-DSA-87", peer=peer)
    assert ok_res.verdict == "PASS", ok_res.to_dict()
    assert ok_res.summary["passed"] == 7

    # Flawed verifier that ignores trailing bytes -> NEGATIVE_EXTENDED_SIG_ACCEPTED
    trailing = python_module_adapter(_write_trailing_bytes_dsa_adapter(tmp_path), exec_adapter=True)
    bad_ext = verify_dsa_negative_boundaries(trailing, "ML-DSA-87", peer=peer)
    assert bad_ext.verdict == "FAIL"
    assert any(c.code == "NEGATIVE_EXTENDED_SIG_ACCEPTED" for c in bad_ext.checks)

    # Flawed verifier that accepts empty sigs and ignores context
    bad_ctx_adapter = python_module_adapter(
        _write_broken_context_and_empty_dsa_adapter(tmp_path),
        exec_adapter=True,
    )
    bad_ctx = verify_dsa_negative_boundaries(bad_ctx_adapter, "ML-DSA-87", peer=peer)
    assert bad_ctx.verdict == "FAIL"
    fail_codes = {c.code for c in bad_ctx.checks if c.verdict == "FAIL"}
    assert "NEGATIVE_EMPTY_SIG_ACCEPTED" in fail_codes
    assert "NEGATIVE_WRONG_CONTEXT_SIG_ACCEPTED" in fail_codes


def test_negative_kem_battery_passes_compliant_and_catches_implicit_rejection_bugs(
    tmp_path: Path,
) -> None:
    peer = OpenSSLPeer()

    compliant = python_module_adapter(_write_compliant_adapter(tmp_path), exec_adapter=True)
    ok_res = verify_kem_negative_boundaries(compliant, "ML-KEM-1024", peer=peer)
    assert ok_res.verdict == "PASS", ok_res.to_dict()
    assert ok_res.summary["passed"] == 4

    nondet_path, crashing_path, trunc_path = _write_broken_kem_adapters(tmp_path)

    nondet = python_module_adapter(nondet_path, exec_adapter=True)
    nondet_res = verify_kem_negative_boundaries(nondet, "ML-KEM-1024", peer=peer)
    assert nondet_res.verdict == "FAIL"
    assert any(
        c.code == "NEGATIVE_KEM_IMPLICIT_REJECTION_NONDETERMINISTIC" for c in nondet_res.checks
    )

    crashing = python_module_adapter(crashing_path, exec_adapter=True)
    crash_res = verify_kem_negative_boundaries(crashing, "ML-KEM-1024", peer=peer)
    assert crash_res.verdict == "FAIL"
    assert any(c.code == "NEGATIVE_KEM_DECAP_CRASHED" for c in crash_res.checks)

    trunc = python_module_adapter(trunc_path, exec_adapter=True)
    trunc_res = verify_kem_negative_boundaries(trunc, "ML-KEM-1024", peer=peer)
    assert trunc_res.verdict == "FAIL"
    assert any(c.code == "NEGATIVE_KEM_EXTENDED_CT_ACCEPTED" for c in trunc_res.checks)

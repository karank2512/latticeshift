"""Unit tests for Oracle A: OpenSSL cross-peer interop, NDJSON adapters, and NIST ACVP KATs."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from latticeshift.oracles.acvp import (
    load_ml_dsa_vectors,
    load_ml_kem_vectors,
    verify_acvp_ml_dsa,
    verify_acvp_ml_kem,
)
from latticeshift.oracles.adapter import (
    NDJSONAdapter,
    python_module_adapter,
    scrub_environment,
)
from latticeshift.oracles.openssl_peer import (
    OpenSSLPeer,
    verify_dsa_interop,
    verify_kem_interop,
)


def _write_compliant_adapter(tmp_path: Path) -> Path:
    """Write a compliant Python adapter delegating to OpenSSLPeer."""
    path = tmp_path / "compliant_adapter.py"
    path.write_text(
        "\n".join(
            [
                "from latticeshift.oracles.openssl_peer import OpenSSLPeer",
                "_PEER = OpenSSLPeer()",
                "def kem_keygen(alg): return _PEER.kem_keygen(alg)",
                "def kem_encap(alg, pk): return _PEER.kem_encap(alg, pk)",
                "def kem_decap(alg, sk, ct): return _PEER.kem_decap(alg, sk, ct)",
                "def dsa_keygen(alg): return _PEER.dsa_keygen(alg)",
                "def dsa_sign(alg, sk, msg, ctx=b''): return _PEER.dsa_sign(alg, sk, msg, ctx)",
                "def dsa_verify(alg, pk, msg, sig, ctx=b''):",
                "    return _PEER.dsa_verify(alg, pk, msg, sig, ctx)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return path


def _write_sha3_broken_kem_adapter(tmp_path: Path) -> Path:
    """Reproduce the PQCMigrate-Bench SSH.NET bug: hashes shared secret with SHA3-256.

    Two copies of this broken adapter agree with each other, passing naive self-tests,
    yet fail independent cross-peer verification against OpenSSL and NIST ACVP vectors.
    """
    path = tmp_path / "broken_sha3_kem_adapter.py"
    path.write_text(
        "\n".join(
            [
                "import hashlib",
                "from latticeshift.oracles.openssl_peer import OpenSSLPeer",
                "_PEER = OpenSSLPeer()",
                "def kem_keygen(alg): return _PEER.kem_keygen(alg)",
                "def kem_encap(alg, pk):",
                "    ct, ss = _PEER.kem_encap(alg, pk)",
                "    return ct, hashlib.sha3_256(ss).digest()",
                "def kem_decap(alg, sk, ct):",
                "    ss = _PEER.kem_decap(alg, sk, ct)",
                "    return hashlib.sha3_256(ss).digest()",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return path


def _write_wrong_key_length_adapter(tmp_path: Path) -> Path:
    """Write a broken adapter returning truncated ML-KEM and ML-DSA keys."""
    path = tmp_path / "wrong_len_adapter.py"
    path.write_text(
        "\n".join(
            [
                "def kem_keygen(alg): return b'\\x01' * 64, b'\\x02' * 64",
                "def dsa_keygen(alg): return b'\\x01' * 64, b'\\x02' * 64",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return path


def _write_broken_dsa_adapter(tmp_path: Path) -> Path:
    """Write a broken ML-DSA adapter that corrupts signatures and always returns True on verify."""
    path = tmp_path / "broken_dsa_adapter.py"
    path.write_text(
        "\n".join(
            [
                "from latticeshift.oracles.openssl_peer import OpenSSLPeer",
                "_PEER = OpenSSLPeer()",
                "def dsa_keygen(alg): return _PEER.dsa_keygen(alg)",
                "def dsa_sign(alg, sk, msg, ctx=b''):",
                "    sig = bytearray(_PEER.dsa_sign(alg, sk, msg, ctx))",
                "    sig[0] ^= 0xFF",
                "    return bytes(sig)",
                "def dsa_verify(alg, pk, msg, sig, ctx=b''): return True",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return path


def test_oracle_a_compliant_adapter_passes_kem_and_dsa_interop(tmp_path: Path) -> None:
    adapter_file = _write_compliant_adapter(tmp_path)
    adapter = python_module_adapter(adapter_file, exec_adapter=True)
    peer = OpenSSLPeer()

    for kem_alg in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        res = verify_kem_interop(adapter, kem_alg, peer=peer)
        assert res.verdict == "PASS", res.to_dict()
        assert res.summary["failed"] == 0
        assert res.summary["passed"] == 3

    for dsa_alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        res = verify_dsa_interop(adapter, dsa_alg, peer=peer)
        assert res.verdict == "PASS", res.to_dict()
        assert res.summary["failed"] == 0
        assert res.summary["passed"] == 3


def test_oracle_a_catches_sha3_shared_secret_mismatch(tmp_path: Path) -> None:
    """Catch PQCMigrate-Bench self-consistent wrong-KDF bug with INTEROP_SHARED_SECRET_MISMATCH."""
    adapter_file = _write_sha3_broken_kem_adapter(tmp_path)
    adapter = python_module_adapter(adapter_file, exec_adapter=True)

    # First prove the broken adapter is self-consistent against itself (passes naive self-test).
    ek, dk = adapter.kem_keygen("ML-KEM-1024")
    ct, ss_encap = adapter.kem_encap("ML-KEM-1024", ek)
    ss_decap = adapter.kem_decap("ML-KEM-1024", dk, ct)
    assert ss_encap == ss_decap

    # Oracle A catches it immediately against OpenSSL in both directions.
    res = verify_kem_interop(adapter, "ML-KEM-1024")
    assert res.verdict == "FAIL"
    codes = {c.code for c in res.checks if c.verdict == "FAIL"}
    assert "INTEROP_SHARED_SECRET_MISMATCH" in codes
    assert res.summary["failed"] == 2


def test_oracle_a_catches_wrong_key_lengths(tmp_path: Path) -> None:
    adapter_file = _write_wrong_key_length_adapter(tmp_path)
    adapter = python_module_adapter(adapter_file, exec_adapter=True)

    kem_res = verify_kem_interop(adapter, "ML-KEM-1024")
    assert kem_res.verdict == "FAIL"
    assert any(c.code == "KEY_LENGTH_MISMATCH" for c in kem_res.checks)

    dsa_res = verify_dsa_interop(adapter, "ML-DSA-87")
    assert dsa_res.verdict == "FAIL"
    assert any(c.code == "KEY_LENGTH_MISMATCH" for c in dsa_res.checks)


def test_oracle_a_catches_corrupted_dsa_signature(tmp_path: Path) -> None:
    adapter_file = _write_broken_dsa_adapter(tmp_path)
    adapter = python_module_adapter(adapter_file, exec_adapter=True)

    res = verify_dsa_interop(adapter, "ML-DSA-87")
    assert res.verdict == "FAIL"
    assert any(c.code == "INTEROP_SIGNATURE_VERIFY_FAILED" for c in res.checks)


def test_oracle_a_acvp_fips_203_and_204_vectors_pass_and_catch_bugs(tmp_path: Path) -> None:
    peer = OpenSSLPeer()

    # Verify bundled official NIST ACVP vectors load cleanly
    kem_vecs = load_ml_kem_vectors()
    dsa_vecs = load_ml_dsa_vectors()
    assert len(kem_vecs) == 3
    assert len(dsa_vecs) == 4

    # 1. OpenSSL reference peer passes 100% of bundled NIST ACVP vectors
    kem_peer_res = verify_acvp_ml_kem(peer)
    assert kem_peer_res.verdict == "PASS", kem_peer_res.to_dict()
    assert kem_peer_res.summary["passed"] == 3

    dsa_peer_res = verify_acvp_ml_dsa(peer)
    assert dsa_peer_res.verdict == "PASS", dsa_peer_res.to_dict()
    assert dsa_peer_res.summary["passed"] == 4

    # 2. Compliant NDJSON adapter passes bundled NIST ACVP vectors
    compliant = python_module_adapter(_write_compliant_adapter(tmp_path), exec_adapter=True)
    assert verify_acvp_ml_kem(compliant).verdict == "PASS"
    assert verify_acvp_ml_dsa(compliant).verdict == "PASS"

    # 3. Broken SHA3 ML-KEM adapter fails ACVP KATs with ACVP_KAT_MISMATCH
    broken_kem = python_module_adapter(_write_sha3_broken_kem_adapter(tmp_path), exec_adapter=True)
    broken_kem_res = verify_acvp_ml_kem(broken_kem)
    assert broken_kem_res.verdict == "FAIL"
    assert all(c.code == "ACVP_KAT_MISMATCH" for c in broken_kem_res.checks)

    # 4. Always-True broken ML-DSA verifier fails the invalid ML-DSA-87 ACVP KAT
    broken_dsa = python_module_adapter(_write_broken_dsa_adapter(tmp_path), exec_adapter=True)
    broken_dsa_res = verify_acvp_ml_dsa(broken_dsa)
    assert broken_dsa_res.verdict == "FAIL"
    assert any(c.code == "ACVP_KAT_MISMATCH" for c in broken_dsa_res.checks)


def test_adapter_security_opt_in_env_scrubbing_and_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Dynamic adapter blocked unless exec_adapter=True
    adapter_file = _write_compliant_adapter(tmp_path)
    blocked_adapter = python_module_adapter(adapter_file, exec_adapter=False)
    blocked_res = verify_kem_interop(blocked_adapter, "ML-KEM-1024")
    assert blocked_res.verdict == "BLOCKED"
    assert blocked_res.checks[0].code == "EXEC_ADAPTER_REQUIRED"

    # 2. Sensitive env vars are stripped before spawning child adapter
    scrubbed = scrub_environment(
        {
            "PATH": "/usr/bin",
            "AWS_SECRET_ACCESS_KEY": "secret",
            "GITHUB_TOKEN": "ghp_secret",
            "OPENAI_API_KEY": "sk-secret",
            "ANTHROPIC_API_KEY": "sk-ant-secret",
            "SSH_AUTH_SOCK": "/tmp/agent.sock",
        }
    )
    assert scrubbed == {"PATH": "/usr/bin"}

    # Prove sensitive parent env var is invisible inside a live adapter child process
    monkeypatch.setenv("OPENAI_API_KEY", "sk-must-never-leak-to-adapter")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_must_never_leak")
    env_probe = tmp_path / "env_probe.py"
    env_probe.write_text(
        "\n".join(
            [
                "import os",
                "def handle_request(req):",
                "    return {'ok': True, 'keys': sorted(os.environ.keys())}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    probe_adapter = python_module_adapter(env_probe, exec_adapter=True)
    resp = probe_adapter.request({"op": "probe"})
    assert "OPENAI_API_KEY" not in resp["keys"]
    assert "GITHUB_TOKEN" not in resp["keys"]
    assert "OPENAI_API_KEY" in os.environ

    # 3. Strict wall-clock timeout catches hanging adapters
    hang_adapter = NDJSONAdapter(
        ["python3", "-c", "import time; time.sleep(5)"],
        exec_adapter=True,
        timeout_seconds=0.3,
    )
    timeout_res = verify_kem_interop(hang_adapter, "ML-KEM-1024")
    assert timeout_res.verdict == "FAIL"
    assert timeout_res.checks[0].code == "ADAPTER_TIMEOUT"

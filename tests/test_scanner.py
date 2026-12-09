"""Unit tests for the built-in static cryptographic scanner and key redaction."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from latticeshift.cbom import export_cbom
from latticeshift.cli import main
from latticeshift.planner import compile_plan
from latticeshift.scanner import scan_path

FIXTURES_DIR = Path(__file__).parent / "fixtures"
VULNERABLE_APP = FIXTURES_DIR / "vulnerable_app"
MIGRATED_APP = FIXTURES_DIR / "migrated_app"


def test_scanner_detects_all_seeded_vulnerable_fixtures() -> None:
    """Verify 100% detection of RSA-2048, ECDSA P-256, X25519 TLS, and draft Kyber."""
    result = scan_path(VULNERABLE_APP)
    assert result.files_scanned == 6

    found_pairs = {(f.path, f.algorithm, f.status) for f in result.findings}

    # Python AST detections
    assert ("auth.py", "RSA-2048", "quantum_vulnerable") in found_pairs
    assert ("auth.py", "ECDSA-P256", "quantum_vulnerable") in found_pairs
    assert ("auth.py", "X25519", "quantum_vulnerable") in found_pairs
    assert ("auth.py", "Kyber768", "banned_draft") in found_pairs
    assert ("auth.py", "0x6399", "banned_draft") in found_pairs

    # Go detections
    assert ("server.go", "RSA-2048", "quantum_vulnerable") in found_pairs
    assert ("server.go", "ECDSA-P256", "quantum_vulnerable") in found_pairs
    assert ("server.go", "X25519", "quantum_vulnerable") in found_pairs
    assert ("server.go", "TLS-1.2", "quantum_vulnerable") in found_pairs

    # Nginx detections
    assert ("nginx.conf", "X25519", "quantum_vulnerable") in found_pairs
    assert ("nginx.conf", "TLS-1.2", "quantum_vulnerable") in found_pairs

    # Envoy detections
    assert ("envoy.yaml", "X25519", "quantum_vulnerable") in found_pairs
    assert ("envoy.yaml", "TLS-1.2", "quantum_vulnerable") in found_pairs

    # OpenSSH detections
    assert ("sshd_config", "X25519", "quantum_vulnerable") in found_pairs
    assert ("sshd_config", "Ed25519", "quantum_vulnerable") in found_pairs

    # Dummy key file detected as redacted private key material
    assert ("dummy_rsa.key", "RSA", "private_key_material") in found_pairs


def test_scanner_zero_false_positives_on_migrated_app() -> None:
    """Verify zero vulnerable or draft findings on an already-migrated CNSA 2.0 fixture."""
    result = scan_path(MIGRATED_APP)
    assert result.files_scanned == 3
    assert result.vulnerable_findings == ()
    assert result.private_key_findings == ()

    pqc_algs = {f.algorithm for f in result.pqc_findings}
    assert "ML-KEM-1024" in pqc_algs
    assert "ML-DSA-87" in pqc_algs
    assert "SecP384r1MLKEM1024" in pqc_algs

    plan = compile_plan(result, profile_id="cnsa-2.0")
    assert plan.summary["actionable_total"] == 0
    assert plan.summary["already_compliant"] == len(result.findings)


def test_private_key_redaction_never_emits_any_key_bytes(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """Verify zero bytes from dummy .key fixture appear in scan, CBOM, plan, or CLI output."""
    dummy_key_path = VULNERABLE_APP / "dummy_rsa.key"
    raw_bytes = dummy_key_path.read_bytes()
    expected_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    # Forbidden substrings taken directly from the dummy key body lines.
    forbidden_tokens = [
        "SENTINEL_DUMMY_KEY_LINE_ALPHA_918273645_NOT_A_REAL_SECRET",
        "SENTINEL_DUMMY_KEY_LINE_OMEGA_564738291_NOT_A_REAL_SECRET",
        "SENTINEL_DUMMY_KEY",
        "918273645",
        "564738291",
        "BEGIN RSA PRIVATE KEY",
        "END RSA PRIVATE KEY",
    ]

    result = scan_path(VULNERABLE_APP)
    key_findings = [f for f in result.findings if f.path == "dummy_rsa.key"]
    assert len(key_findings) == 1
    assert key_findings[0].key_fingerprint_sha256 == expected_sha256

    serialized_outputs = [
        json.dumps(result.to_dict()),
        json.dumps(export_cbom(result)),
        json.dumps(compile_plan(result, profile_id="cnsa-2.0").to_dict()),
    ]

    # Exercise CLI scan (text, json, cbom) and plan (from cbom) and capture all stdout/stderr.
    cbom_out = tmp_path / "cbom.json"
    assert main(["scan", str(VULNERABLE_APP), "--format", "text"]) == 0
    cap_text = capsys.readouterr()
    serialized_outputs.extend([cap_text.out, cap_text.err])

    assert main(["scan", str(VULNERABLE_APP), "--format", "json"]) == 0
    cap_json = capsys.readouterr()
    serialized_outputs.extend([cap_json.out, cap_json.err])

    assert main(["scan", str(VULNERABLE_APP), "--format", "cbom", "--output", str(cbom_out)]) == 0
    cap_cbom = capsys.readouterr()
    serialized_outputs.extend([cap_cbom.out, cap_cbom.err, cbom_out.read_text(encoding="utf-8")])

    assert main(["plan", "--cbom", str(cbom_out), "--profile", "cnsa-2.0"]) == 0
    cap_plan = capsys.readouterr()
    serialized_outputs.extend([cap_plan.out, cap_plan.err])

    for blob in serialized_outputs:
        for token in forbidden_tokens:
            assert token not in blob, f"Key material token {token!r} leaked into output"


def test_scanner_deterministic_and_handles_missing_target() -> None:
    first = scan_path(VULNERABLE_APP)
    second = scan_path(VULNERABLE_APP)
    assert first == second

    with pytest.raises(FileNotFoundError):
        scan_path(VULNERABLE_APP / "does_not_exist.py")


def test_scanner_pycryptodome_ed25519_and_x25519(tmp_path: Path) -> None:
    sample = tmp_path / "crypto_mix.py"
    sample.write_text(
        "\n".join(
            [
                "from Crypto.PublicKey import RSA, ECC",
                "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey",
                "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey",
                "k1 = RSA.generate(3072)",
                "k2 = ECC.generate(curve='P-384')",
                "k3 = Ed25519PrivateKey.generate()",
                "k4 = X25519PrivateKey.generate()",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    res = scan_path(sample)
    algs = {f.algorithm for f in res.findings}
    assert {"RSA-3072", "ECDSA-P384", "Ed25519", "X25519"} <= algs

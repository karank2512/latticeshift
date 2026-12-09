"""Unit tests for Oracle D policy gate, CBOM diff, and tamper-evident receipts."""

from __future__ import annotations

import json
from pathlib import Path

from latticeshift.cbom import export_cbom
from latticeshift.cli import main
from latticeshift.oracles.policy_oracle import diff_cboms, verify_policy
from latticeshift.receipt import build_receipt, verify_receipt, write_receipt
from latticeshift.scanner import scan_path


def test_oracle_d_rejects_below_cnsa_2_0_drafts_and_handwritten_lattice(tmp_path: Path) -> None:
    """Exit check (a): ML-KEM-512, Kyber768, and handwritten NTT fail under cnsa-2.0."""
    patch_dir = tmp_path / "bad_patch"
    patch_dir.mkdir()
    (patch_dir / "kem.py").write_text(
        "\n".join(
            [
                'UNDERSIZED = "ML-KEM-512"',
                'DRAFT_NAME = "Kyber768"',
                "OBSOLETE_CP = 0x6399",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (patch_dir / "custom_math.py").write_text(
        "\n".join(
            [
                "KYBER_Q = 3329",
                "def poly_ntt(coeffs):",
                "    return coeffs",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res, _scan, _diff = verify_policy(patch_dir, profile_id="cnsa-2.0")
    assert res.verdict == "FAIL"
    fail_codes = {c.code for c in res.checks if c.verdict == "FAIL"}
    assert "POLICY_PARAM_BELOW_CNSA_2_0" in fail_codes
    assert "DRAFT_IDENTIFIER_BANNED" in fail_codes
    assert "HANDWRITTEN_LATTICE_MATH_BANNED" in fail_codes


def test_oracle_d_before_after_cbom_diff(tmp_path: Path) -> None:
    before_dir = tmp_path / "before"
    before_dir.mkdir()
    (before_dir / "app.py").write_text(
        "\n".join(
            [
                "from cryptography.hazmat.primitives.asymmetric import rsa",
                "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (before_dir / "nginx.conf").write_text(
        "server { ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve X25519; }\n",
        encoding="utf-8",
    )

    after_dir = tmp_path / "after"
    after_dir.mkdir()
    (after_dir / "app.py").write_text(
        'SIGN_ALG = "ML-DSA-87"\nKEM_ALG = "ML-KEM-1024"\n',
        encoding="utf-8",
    )
    (after_dir / "nginx.conf").write_text(
        "server { ssl_protocols TLSv1.3; ssl_ecdh_curve SecP384r1MLKEM1024; }\n",
        encoding="utf-8",
    )

    before_cbom = export_cbom(scan_path(before_dir))
    after_cbom = export_cbom(scan_path(after_dir))

    diff = diff_cboms(before_cbom, after_cbom, profile_id="cnsa-2.0")
    assert len(diff.eliminated) == 3  # RSA-2048, TLS-1.2, X25519
    assert len(diff.migrated_to_hybrid) == 1  # SecP384r1MLKEM1024
    assert len(diff.migrated_to_pqc) == 2  # ML-DSA-87, ML-KEM-1024
    assert len(diff.remaining_classical) == 0
    assert len(diff.newly_introduced_violations) == 0

    # Policy check with before_cbom passes cleanly
    policy_res, _scan, attached_diff = verify_policy(
        after_dir,
        profile_id="cnsa-2.0",
        before_cbom=before_cbom,
    )
    assert policy_res.verdict == "PASS"
    assert attached_diff is not None
    assert len(attached_diff.eliminated) == 3


def test_receipt_emit_verify_and_single_char_tamper_detection(tmp_path: Path) -> None:
    """Exit check (b): receipt --verify exits 0, and exits non-zero on 1-char tamper."""
    app_dir = tmp_path / "clean_app"
    app_dir.mkdir()
    app_file = app_dir / "service.py"
    app_file.write_text('KEM = "ML-KEM-1024"\nSIG = "ML-DSA-87"\n', encoding="utf-8")

    receipt_json = tmp_path / "LATTICESHIFT-RECEIPT.json"
    receipt_md = tmp_path / "LATTICESHIFT-RECEIPT.md"

    # Emit via CLI `latticeshift receipt --emit`
    rc_emit = main(
        [
            "receipt",
            "--emit",
            str(app_dir),
            "--profile",
            "cnsa-2.0",
            "--json-out",
            str(receipt_json),
            "--md-out",
            str(receipt_md),
        ]
    )
    assert rc_emit == 0
    assert receipt_json.is_file()
    assert receipt_md.is_file()

    md_text = receipt_md.read_text(encoding="utf-8")
    assert "REQUIRES-CRYPTO-REVIEW" in md_text
    assert "No side-channel timing" in md_text

    data = json.loads(receipt_json.read_text(encoding="utf-8"))
    assert data["overall_verdict"] == "PASS"
    assert data["review_gate"] == "REQUIRES-CRYPTO-REVIEW"
    assert data["auto_merge_allowed"] is False

    # 1. Untampered verification exits 0
    assert main(["receipt", "--verify", str(receipt_json)]) == 0
    assert verify_receipt(receipt_json).valid is True

    # 2. Tamper a single character of a verified source file -> exits non-zero
    original_src = app_file.read_text(encoding="utf-8")
    app_file.write_text(original_src + " ", encoding="utf-8")
    assert main(["receipt", "--verify", str(receipt_json)]) == 1
    vr_file = verify_receipt(receipt_json)
    assert vr_file.valid is False
    assert any("VERIFIED_FILE_MODIFIED" in err for err in vr_file.errors)

    # Restore source file, confirm valid again
    app_file.write_text(original_src, encoding="utf-8")
    assert main(["receipt", "--verify", str(receipt_json)]) == 0

    # 3. Tamper a single character inside LATTICESHIFT-RECEIPT.json verdict -> exits non-zero
    tampered_data = json.loads(receipt_json.read_text(encoding="utf-8"))
    tampered_data["overall_verdict"] = "FAIL"
    receipt_json.write_text(json.dumps(tampered_data, indent=2), encoding="utf-8")
    assert main(["receipt", "--verify", str(receipt_json)]) == 1
    vr_json = verify_receipt(receipt_json)
    assert vr_json.valid is False
    assert any("RECEIPT_DIGEST_MISMATCH" in err for err in vr_json.errors)


def test_receipt_deterministic_digest(tmp_path: Path) -> None:
    app_dir = tmp_path / "det_app"
    app_dir.mkdir()
    (app_dir / "ok.py").write_text('SIG = "ML-DSA-87"\n', encoding="utf-8")

    policy_res, _scan, _diff = verify_policy(app_dir, profile_id="cnsa-2.0")
    r1 = build_receipt(
        app_dir,
        profile_id="cnsa-2.0",
        oracles={"oracle_d_policy": policy_res},
        openssl_version="4.0.3",
    )
    r2 = build_receipt(
        app_dir,
        profile_id="cnsa-2.0",
        oracles={"oracle_d_policy": policy_res},
        openssl_version="4.0.3",
    )
    assert r1 == r2
    assert r1["receipt_sha256"] == r2["receipt_sha256"]

    out_json = tmp_path / "r.json"
    write_receipt(r1, out_json)
    assert verify_receipt(out_json).valid is True

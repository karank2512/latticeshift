"""Unit tests for CycloneDX 1.6 CBOM ingest/export and migration plan compilation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from latticeshift.cbom import export_cbom, import_cbom
from latticeshift.cli import main
from latticeshift.planner import compile_plan, compile_plan_from_cbom
from latticeshift.scanner import scan_path

FIXTURES_DIR = Path(__file__).parent / "fixtures"
VULNERABLE_APP = FIXTURES_DIR / "vulnerable_app"
MIGRATED_APP = FIXTURES_DIR / "migrated_app"


def test_cbom_export_is_valid_cyclonedx_1_6_and_deterministic() -> None:
    scan_res = scan_path(VULNERABLE_APP)
    cbom_a = export_cbom(scan_res)
    cbom_b = export_cbom(scan_res)

    assert cbom_a == cbom_b
    assert cbom_a["bomFormat"] == "CycloneDX"
    assert cbom_a["specVersion"] == "1.6"
    assert cbom_a["serialNumber"].startswith("urn:uuid:")
    assert cbom_a["version"] == 1
    assert len(cbom_a["components"]) == len(scan_res.findings)

    for comp in cbom_a["components"]:
        assert comp["type"] == "cryptographic-asset"
        assert "cryptoProperties" in comp
        assert "assetType" in comp["cryptoProperties"]
        assert comp["evidence"]["occurrences"]


def test_cbom_round_trip_and_plan_under_cnsa_2_0_and_nist_hybrid(tmp_path: Path) -> None:
    scan_res = scan_path(VULNERABLE_APP)
    cbom_path = tmp_path / "cbom.json"
    cbom_path.write_text(json.dumps(export_cbom(scan_res), indent=2), encoding="utf-8")

    imported = import_cbom(cbom_path)
    assert len(imported.findings) == len(scan_res.findings)

    # CNSA 2.0 plan
    cnsa_plan = compile_plan_from_cbom(cbom_path, profile_id="cnsa-2.0")
    assert cnsa_plan.profile_id == "cnsa-2.0"
    assert cnsa_plan.source == "cbom"
    assert cnsa_plan.summary["actionable_total"] == len(scan_res.findings)
    assert cnsa_plan.summary["banned_drafts"] >= 2
    assert cnsa_plan.summary["key_rotation_required"] == 1

    # Verify draft Kyber768 is upgraded to CNSA 2.0 ML-KEM-1024 (not undersized ML-KEM-768)
    kyber_items = [i for i in cnsa_plan.items if i.source_algorithm == "Kyber768"]
    assert len(kyber_items) == 1
    assert kyber_items[0].compliance_status == "banned_draft"
    assert kyber_items[0].policy_code == "DRAFT_IDENTIFIER_BANNED"
    assert kyber_items[0].target_algorithm == "ML-KEM-1024"
    assert kyber_items[0].required_byte_budget is not None
    assert kyber_items[0].required_byte_budget["public_key"]["raw_bytes"] == 1568

    # Verify RSA-2048 maps to ML-DSA-87 with exact signature byte budgets and all 4 oracles
    rsa_items = [i for i in cnsa_plan.items if i.source_algorithm == "RSA-2048"]
    assert len(rsa_items) >= 2
    for item in rsa_items:
        assert item.target_algorithm == "ML-DSA-87"
        assert item.required_byte_budget is not None
        assert item.required_byte_budget["signature"]["raw_bytes"] == 4627
        assert "oracle_a_interop" in item.required_oracles
        assert "oracle_c_size" in item.required_oracles

    # NIST Hybrid 2027 plan
    hybrid_plan = compile_plan_from_cbom(cbom_path, profile_id="nist-hybrid-2027")
    assert hybrid_plan.profile_id == "nist-hybrid-2027"
    x25519_items = [i for i in hybrid_plan.items if i.source_algorithm == "X25519"]
    assert len(x25519_items) >= 1
    assert all(i.target_algorithm == "X25519MLKEM768" for i in x25519_items)


def test_import_external_cbomkit_and_pqcensus_format() -> None:
    """Verify compatibility with external cbomkit / PQCensus CycloneDX 1.6 CBOM JSON."""
    external_cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "cbomkit-rsa-1",
                "name": "RSA",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.1.1.1",
                    "algorithmProperties": {
                        "primitive": "pke",
                        "parameterSetIdentifier": "2048",
                        "nistQuantumSecurityLevel": 0,
                    },
                },
                "evidence": {
                    "occurrences": [
                        {"location": "src/service.py", "line": 42},
                        {"location": "src/other.py", "line": 17},
                    ]
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "pqcensus-ecdsa-1",
                "name": "ECDSA",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "curve": "secp256r1",
                    },
                },
                "evidence": {
                    "occurrences": [{"location": "pkg/sign.go", "line": 88}],
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "pqcensus-mldsa-1",
                "name": "ML-DSA-87",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.3.19",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "nistQuantumSecurityLevel": 5,
                    },
                },
                "evidence": {
                    "occurrences": [{"location": "pkg/pqc.go", "line": 12}],
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "draft-oid-1",
                "name": "Kyber768",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.3.6.1.4.1.22554.5.6.2",
                    "algorithmProperties": {"primitive": "kem"},
                },
            },
        ],
    }

    imported = import_cbom(external_cbom)
    assert len(imported.findings) == 5

    plan = compile_plan(imported, profile_id="cnsa-2.0", source="cbom")
    assert plan.summary["already_compliant"] == 1
    assert plan.summary["banned_drafts"] == 1
    assert plan.summary["migration_required"] == 3


def test_import_cbom_rejects_invalid_format_or_old_spec() -> None:
    with pytest.raises(ValueError):
        import_cbom({"bomFormat": "SPDX", "specVersion": "2.3", "components": []})
    with pytest.raises(ValueError):
        import_cbom({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []})


def test_cli_scan_cbom_and_plan_end_to_end(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    cbom_file = tmp_path / "cbom.json"
    plan_file = tmp_path / "migration-plan.json"

    rc_scan = main(
        ["scan", str(VULNERABLE_APP), "--format", "cbom", "--output", str(cbom_file)]
    )
    assert rc_scan == 0
    cbom_data = json.loads(cbom_file.read_text(encoding="utf-8"))
    assert cbom_data["bomFormat"] == "CycloneDX"
    assert cbom_data["specVersion"] == "1.6"

    rc_plan = main(
        [
            "plan",
            "--cbom",
            str(cbom_file),
            "--profile",
            "cnsa-2.0",
            "--output",
            str(plan_file),
        ]
    )
    assert rc_plan == 0
    plan_data = json.loads(plan_file.read_text(encoding="utf-8"))
    assert plan_data["profile_id"] == "cnsa-2.0"
    assert plan_data["summary"]["actionable_total"] > 0

    # Direct --target scan+plan on migrated_app yields 0 actionable items
    rc_migrated = main(["plan", "--target", str(MIGRATED_APP), "--profile", "cnsa-2.0"])
    assert rc_migrated == 0
    migrated_plan = json.loads(capsys.readouterr().out)
    assert migrated_plan["summary"]["actionable_total"] == 0

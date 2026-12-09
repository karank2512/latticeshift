"""Tests for the offline failure-mode battery runner (latticeshift.battery)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from latticeshift import battery
from latticeshift.battery import (
    aggregate_verdict,
    default_manifest_path,
    format_markdown,
    load_manifest,
    oracle_letter,
    run_battery,
)
from latticeshift.cli import main
from latticeshift.doctor import resolve_openssl
from latticeshift.oracles import OracleCheck, build_oracle_result

_INFO = resolve_openssl()
OPENSSL_READY = _INFO.binary is not None and _INFO.meets_minimum
needs_openssl = pytest.mark.skipif(not OPENSSL_READY, reason="OpenSSL >= 3.5 not available")

BUNDLED = default_manifest_path()

REQUIRED_CATEGORIES = {
    "shared_secret_wrong_hash",
    "classical_fallback_broken",
    "size_overflow",
    "wire_encoding",
    "classical_only_downgrade",
}


def _write_pair(root: Path) -> tuple[Path, Path]:
    before = root / "before"
    before.mkdir(parents=True)
    (before / "nginx.conf").write_text(
        "server { ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve X25519; }\n",
        encoding="utf-8",
    )
    after_bad = root / "after_bad"
    after_bad.mkdir()
    (after_bad / "schema.sql").write_text(
        "CREATE TABLE users (\n    public_key VARCHAR(512) NOT NULL\n);\n",
        encoding="utf-8",
    )
    return before, after_bad


def _static_manifest(tmp_path: Path) -> Path:
    _write_pair(tmp_path)
    good = tmp_path / "after_good"
    good.mkdir()
    (good / "schema.sql").write_text(
        "CREATE TABLE users (\n    public_key TEXT NOT NULL\n);\n",
        encoding="utf-8",
    )
    doc: dict[str, Any] = {
        "schema": battery.MANIFEST_SCHEMA,
        "cases": [
            {
                "id": "bad_varchar",
                "category": "size_overflow",
                "description": "VARCHAR too small",
                "before": "before",
                "after": "after_bad",
                "expected_verdict": "FAIL",
                "expected_oracles": ["C"],
                "expected_codes": ["STORAGE_OVERFLOW_VARCHAR"],
            },
            {
                "id": "good_text",
                "category": "control",
                "description": "TEXT column",
                "before": "before",
                "after": "after_good",
                "expected_verdict": "PASS",
            },
        ],
    }
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _rewrite(path: Path, mutate: Any) -> Path:
    doc = json.loads(path.read_text(encoding="utf-8"))
    mutate(doc)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


# --- manifest loading and validation -------------------------------------------------------


def test_bundled_manifest_loads_and_covers_required_categories() -> None:
    assert BUNDLED is not None
    cases = load_manifest(BUNDLED)
    assert len({c.case_id for c in cases}) == len(cases)
    assert REQUIRED_CATEGORIES <= {c.category for c in cases}
    # Reuses the existing acme-auth-service pair and ships controls that must pass.
    ids = {c.case_id for c in cases}
    assert {"acme_after_broken", "acme_after_verified"} <= ids
    assert any(c.expected_verdict == "PASS" for c in cases)
    assert any(c.expected_verdict == "FAIL" for c in cases)


def test_manifest_rejects_bad_schema_and_missing_cases(tmp_path: Path) -> None:
    path = _static_manifest(tmp_path)
    _rewrite(path, lambda d: d.update(schema="nope"))
    with pytest.raises(ValueError, match="schema"):
        load_manifest(path)

    _rewrite(path, lambda d: d.update(schema=battery.MANIFEST_SCHEMA, cases=[]))
    with pytest.raises(ValueError, match="cases"):
        load_manifest(path)

    with pytest.raises(FileNotFoundError):
        load_manifest(tmp_path / "missing.json")


def test_manifest_rejects_inconsistent_cases(tmp_path: Path) -> None:
    path = _static_manifest(tmp_path)

    _rewrite(path, lambda d: d["cases"][1].update(id="bad_varchar"))
    with pytest.raises(ValueError, match="unique"):
        load_manifest(path)

    path = _static_manifest(tmp_path / "a")
    _rewrite(path, lambda d: d["cases"][1].update(expected_oracles=["C"]))
    with pytest.raises(ValueError, match="PASS case"):
        load_manifest(path)

    path = _static_manifest(tmp_path / "b")
    _rewrite(path, lambda d: d["cases"][0].update(expected_oracles=[]))
    with pytest.raises(ValueError, match="expected_oracles"):
        load_manifest(path)

    path = _static_manifest(tmp_path / "c")
    _rewrite(path, lambda d: d["cases"][0].update(expected_oracles=["Z"]))
    with pytest.raises(ValueError, match="expected_oracles"):
        load_manifest(path)

    path = _static_manifest(tmp_path / "d")
    _rewrite(path, lambda d: d["cases"][0].update(after="does_not_exist"))
    with pytest.raises(ValueError, match="does not exist"):
        load_manifest(path)

    path = _static_manifest(tmp_path / "e")
    _rewrite(path, lambda d: d["cases"][0].update(expected_verdict="MAYBE"))
    with pytest.raises(ValueError, match="expected_verdict"):
        load_manifest(path)


# --- helpers --------------------------------------------------------------------------------


def test_oracle_letter_and_aggregate_verdict() -> None:
    assert oracle_letter("oracle_a_kem_interop") == "A"
    assert oracle_letter("oracle_b_tls") == "B"
    assert oracle_letter("oracle_c_size") == "C"
    assert oracle_letter("oracle_d_policy") == "D"
    assert oracle_letter("surprise") == "?"

    def res(verdict: str) -> Any:
        return build_oracle_result("o", [OracleCheck("n", verdict, "CODE", "m")])

    assert aggregate_verdict({"a": res("PASS"), "b": res("PASS")}) == "PASS"
    assert aggregate_verdict({"a": res("PASS"), "b": res("BLOCKED")}) == "BLOCKED"
    assert aggregate_verdict({"a": res("BLOCKED"), "b": res("FAIL")}) == "FAIL"
    assert aggregate_verdict({}) == "BLOCKED"


# --- runner behaviour (static cases: no OpenSSL needed) ------------------------------------


def test_runner_matches_static_cases_and_reports_oracles(tmp_path: Path) -> None:
    results = run_battery(_static_manifest(tmp_path))
    assert results["passed"] is True
    assert results["summary"] == {"total": 2, "matched": 2, "mismatched": 0}
    by_id = {c["id"]: c for c in results["cases"]}
    assert by_id["bad_varchar"]["actual_verdict"] == "FAIL"
    assert by_id["bad_varchar"]["fired_oracles"] == ["C"]
    assert "STORAGE_OVERFLOW_VARCHAR" in by_id["bad_varchar"]["fail_codes"]
    assert by_id["good_text"]["actual_verdict"] == "PASS"
    assert by_id["good_text"]["fired_oracles"] == []
    assert "not PQCMigrate-Bench" in results["notice"]


def test_runner_fails_when_actual_verdict_differs_from_expected(tmp_path: Path) -> None:
    path = _static_manifest(tmp_path)
    # Claim the overflowing schema should PASS: the battery must refuse to pass.
    _rewrite(
        path,
        lambda d: d["cases"][0].update(
            expected_verdict="PASS", expected_oracles=[], expected_codes=[]
        ),
    )
    results = run_battery(path)
    assert results["passed"] is False
    bad = results["cases"][0]
    assert bad["expected_verdict"] == "PASS"
    assert bad["actual_verdict"] == "FAIL"
    assert bad["verdict_match"] is False
    assert bad["match"] is False
    assert results["summary"]["mismatched"] == 1
    assert "verdict FAIL != PASS" in format_markdown(results)


def test_runner_fails_when_wrong_oracle_or_code_fires(tmp_path: Path) -> None:
    path = _static_manifest(tmp_path)
    _rewrite(path, lambda d: d["cases"][0].update(expected_oracles=["D"]))
    results = run_battery(path)
    rec = results["cases"][0]
    assert rec["verdict_match"] is True
    assert rec["oracle_match"] is False
    assert rec["match"] is False
    assert results["passed"] is False

    path = _static_manifest(tmp_path / "codes")
    _rewrite(path, lambda d: d["cases"][0].update(expected_codes=["WIRE_OVERFLOW_HTTP_COOKIE"]))
    rec = run_battery(path)["cases"][0]
    assert rec["verdict_match"] is True
    assert rec["codes_match"] is False
    assert rec["match"] is False


def test_runner_is_deterministic(tmp_path: Path) -> None:
    path = _static_manifest(tmp_path)
    first = json.dumps(run_battery(path), sort_keys=True)
    second = json.dumps(run_battery(path), sort_keys=True)
    assert first == second


def test_runner_records_error_for_a_case_that_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _static_manifest(tmp_path)

    def boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("synthetic failure")

    monkeypatch.setattr(battery, "run_verification_suite", boom)
    results = run_battery(path)
    assert results["passed"] is False
    assert {c["actual_verdict"] for c in results["cases"]} == {"ERROR"}
    assert "RuntimeError: synthetic failure" in results["cases"][0]["error"]


def test_dynamic_cases_block_when_openssl_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _NoOpenSSL:
        binary = None
        meets_minimum = False

    monkeypatch.setattr(battery, "resolve_openssl", lambda *_a, **_k: _NoOpenSSL())
    assert BUNDLED is not None
    results = run_battery(BUNDLED)
    assert results["openssl_ready"] is False
    assert results["passed"] is False
    by_id = {c["id"]: c for c in results["cases"]}
    # A case that needs OpenSSL is BLOCKED and therefore a mismatch, never a silent pass.
    assert by_id["acme_after_broken"]["actual_verdict"] == "BLOCKED"
    assert by_id["acme_after_broken"]["match"] is False
    # Static-only cases still run and match.
    for static_id in ("size_go_buffer", "size_fixed_control", "downgrade_static_config"):
        assert by_id[static_id]["match"] is True, by_id[static_id]


# --- CLI and output files -------------------------------------------------------------------


def test_cli_writes_results_files_and_returns_zero_on_match(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _static_manifest(tmp_path)
    out_dir = tmp_path / "out"
    rc = main(["battery", "--manifest", str(path), "--out-dir", str(out_dir)])
    assert rc == 0
    printed = capsys.readouterr().out
    assert "| Case | Category | Expected | Actual | Oracles fired | Match |" in printed

    doc = json.loads((out_dir / "battery-results.json").read_text(encoding="utf-8"))
    assert doc["schema"] == battery.RESULTS_SCHEMA
    assert doc["passed"] is True
    assert [c["id"] for c in doc["cases"]] == ["bad_varchar", "good_text"]
    md = (out_dir / "battery-results.md").read_text(encoding="utf-8")
    assert "`bad_varchar`" in md
    assert "Battery: PASS" in md


def test_cli_returns_one_on_mismatch_and_two_on_bad_manifest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _static_manifest(tmp_path)
    _rewrite(path, lambda d: d["cases"][1].update(expected_verdict="FAIL", expected_oracles=["C"]))
    assert main(["battery", "--manifest", str(path), "--out-dir", str(tmp_path / "o")]) == 1
    capsys.readouterr()

    assert main(["battery", "--manifest", str(tmp_path / "nope.json")]) == 2
    assert "Error:" in capsys.readouterr().err


def test_cli_json_flag_prints_machine_readable_results(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _static_manifest(tmp_path)
    rc = main(["battery", "--manifest", str(path), "--out-dir", str(tmp_path / "o"), "--json"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["summary"]["total"] == 2


# --- the shipped battery --------------------------------------------------------------------


@needs_openssl
def test_bundled_battery_passes_end_to_end() -> None:
    assert BUNDLED is not None
    results = run_battery(BUNDLED)
    mismatches = [c for c in results["cases"] if not c["match"]]
    assert not mismatches, mismatches
    assert results["passed"] is True
    # Both a detection and a clean pass were exercised on every oracle family.
    fired = {o for c in results["cases"] for o in c["fired_oracles"]}
    assert fired == {"A", "B", "C", "D"}

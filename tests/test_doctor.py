"""Unit tests for `latticeshift doctor` and Day 1 CLI subcommands."""

from __future__ import annotations

import json

import pytest

from latticeshift.cli import main
from latticeshift.doctor import parse_openssl_version, run_doctor


def test_parse_openssl_version() -> None:
    assert parse_openssl_version("OpenSSL 4.0.3 29 Sep 2026 (Library: OpenSSL 4.0.3)") == (4, 0, 3)
    assert parse_openssl_version("OpenSSL 3.5.0 8 Apr 2025") == (3, 5, 0)
    assert parse_openssl_version("OpenSSL 3.6.5 29 Sep 2026") == (3, 6, 5)
    assert parse_openssl_version("LibreSSL 3.3.6") is None
    assert parse_openssl_version("") is None


def test_doctor_reports_local_openssl_pqc_readiness() -> None:
    report = run_doctor()
    assert report.status == "ok"
    assert report.exit_code == 0
    assert report.writes_host_state is False
    assert report.openssl.meets_minimum is True
    assert report.openssl.version_tuple is not None
    assert report.openssl.version_tuple >= (3, 5, 0)
    assert report.algorithms["ML-KEM-1024"] is True
    assert report.algorithms["ML-DSA-87"] is True
    assert report.algorithms["X25519MLKEM768"] is True
    assert report.algorithms["SecP384r1MLKEM1024"] is True
    assert report.profiles_ready["cnsa-2.0"] is True
    assert report.profiles_ready["nist-hybrid-2027"] is True


def test_doctor_missing_binary_returns_error() -> None:
    report = run_doctor(openssl_binary="/nonexistent/path/to/openssl")
    assert report.status == "error"
    assert report.exit_code == 1
    assert report.openssl.meets_minimum is False
    assert report.writes_host_state is False
    assert len(report.errors) >= 1


def test_cli_doctor_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["doctor", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["writes_host_state"] is False
    assert payload["openssl"]["meets_minimum"] is True
    assert payload["algorithms"]["ML-KEM-1024"] is True
    assert payload["algorithms"]["ML-DSA-87"] is True
    assert payload["algorithms"]["X25519MLKEM768"] is True


def test_cli_registry_and_profiles_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc_reg = main(["registry", "--algorithm", "ML-DSA-87", "--json"])
    assert rc_reg == 0
    reg_payload = json.loads(capsys.readouterr().out)
    assert reg_payload["name"] == "ML-DSA-87"
    assert reg_payload["oid"] == "2.16.840.1.101.3.4.3.19"
    assert reg_payload["signature"]["raw_bytes"] == 4627

    rc_prof = main(["profiles", "--profile", "cnsa-2.0", "--json"])
    assert rc_prof == 0
    prof_payload = json.loads(capsys.readouterr().out)
    assert prof_payload["profile_id"] == "cnsa-2.0"
    assert prof_payload["default_kem"] == "ML-KEM-1024"
    assert prof_payload["default_signature"] == "ML-DSA-87"

"""Unit tests for Oracle C: SQL DDL, ORM, fixed buffer, cookie/JWT, and runtime size checks."""

from __future__ import annotations

from pathlib import Path

from latticeshift.oracles.adapter import python_module_adapter
from latticeshift.oracles.size_oracle import (
    verify_adapter_payload_sizes,
    verify_storage_and_wire_sizes,
)


def _write_overflow_fixture_tree(root: Path) -> None:
    (root / "schema.sql").write_text(
        "\n".join(
            [
                "CREATE TABLE users (",
                "    id BIGSERIAL PRIMARY KEY,",
                "    email VARCHAR(255) NOT NULL,",
                "    public_key VARCHAR(512) NOT NULL",
                ");",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "signer.go").write_text(
        "\n".join(
            [
                "package auth",
                "",
                "func signPayload() []byte {",
                "    var sig [64]byte",
                "    return sig[:]",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "cookies.py").write_text(
        "\n".join(
            [
                "def attach_session(response, ml_dsa_jwt_token: str) -> None:",
                '    response.set_cookie("auth", ml_dsa_jwt_token, httponly=True, secure=True)',
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def _write_fixed_fixture_tree(root: Path) -> None:
    (root / "schema.sql").write_text(
        "\n".join(
            [
                "CREATE TABLE users (",
                "    id BIGSERIAL PRIMARY KEY,",
                "    email VARCHAR(255) NOT NULL,",
                "    public_key TEXT NOT NULL",
                ");",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "signer.go").write_text(
        "\n".join(
            [
                "package auth",
                "",
                "func signPayload() []byte {",
                "    var sig []byte",
                "    return sig",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "cookies.py").write_text(
        "\n".join(
            [
                "def attach_session(response, opaque_session_ref: str) -> None:",
                '    response.set_cookie("sid", opaque_session_ref, httponly=True, secure=True)',
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def test_oracle_c_flags_all_three_seeded_overflows_and_passes_after_fix(tmp_path: Path) -> None:
    """Exit check: SQL VARCHAR(512), Go [64]byte, and HTTP cookie ML-DSA-87 JWT overflow."""
    broken_dir = tmp_path / "broken"
    broken_dir.mkdir()
    _write_overflow_fixture_tree(broken_dir)

    res = verify_storage_and_wire_sizes(broken_dir, profile_id="cnsa-2.0")
    assert res.verdict == "FAIL"
    failed = [c for c in res.checks if c.verdict == "FAIL"]
    assert len(failed) == 3

    by_code = {c.code: c for c in failed}
    assert set(by_code.keys()) == {
        "STORAGE_OVERFLOW_VARCHAR",
        "BUFFER_OVERFLOW_FIXED_ARRAY",
        "WIRE_OVERFLOW_HTTP_COOKIE",
    }

    # 1. SQL VARCHAR(512) -> ML-DSA-87 SPKI PEM requires >= 3595 chars, exact file:line
    sql_check = by_code["STORAGE_OVERFLOW_VARCHAR"]
    assert sql_check.details is not None
    assert sql_check.details["file"] == "schema.sql"
    assert sql_check.details["line"] == 4
    assert sql_check.details["capacity"] == 512
    assert sql_check.details["required"] == 3595

    # Unrelated email VARCHAR(255) must NOT be flagged
    assert not any("email" in c.name for c in res.checks)

    # 2. Go [64]byte -> ML-DSA-87 raw signature requires >= 4627 bytes
    go_check = by_code["BUFFER_OVERFLOW_FIXED_ARRAY"]
    assert go_check.details is not None
    assert go_check.details["file"] == "signer.go"
    assert go_check.details["line"] == 4
    assert go_check.details["capacity"] == 64
    assert go_check.details["required"] == 4627

    # 3. HTTP cookie JWT -> ML-DSA-87 JWT exceeds 4096 B cookie ceiling
    cookie_check = by_code["WIRE_OVERFLOW_HTTP_COOKIE"]
    assert cookie_check.details is not None
    assert cookie_check.details["file"] == "cookies.py"
    assert cookie_check.details["line"] == 2
    assert cookie_check.details["capacity"] == 4096
    assert cookie_check.details["required"] > 6200

    # After migrating to TEXT, []byte slice, and opaque session-reference cookie -> PASS
    fixed_dir = tmp_path / "fixed"
    fixed_dir.mkdir()
    _write_fixed_fixture_tree(fixed_dir)

    fixed_res = verify_storage_and_wire_sizes(fixed_dir, profile_id="cnsa-2.0")
    assert fixed_res.verdict == "PASS", fixed_res.to_dict()
    assert fixed_res.summary["failed"] == 0


def test_oracle_c_orm_models_alter_table_c_arrays_and_annotations(tmp_path: Path) -> None:
    (tmp_path / "models.py").write_text(
        "\n".join(
            [
                "class KeyRecord:",
                "    username = Column(String(64))",
                "    public_key = Column(String(1024))",
                "    signature = models.CharField(max_length=256)",
                "    legacy_pub_key = Column(String(64))  # latticeshift:ignore",
                "    # latticeshift:pqc-field=ML-KEM-1024:ct:raw",
                "    kem_ct = Column(LargeBinary(2048))  "
                "# latticeshift:pqc-field=ML-KEM-1024:ct:raw",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "alter.sql").write_text(
        "ALTER TABLE sessions ADD COLUMN kem_ct VARBINARY(1024);\n",
        encoding="utf-8",
    )
    (tmp_path / "native.c").write_text(
        "uint8_t signature[64];\n",
        encoding="utf-8",
    )

    res = verify_storage_and_wire_sizes(tmp_path, profile_id="cnsa-2.0")
    assert res.verdict == "FAIL"

    failed_fields = {
        (c.details or {}).get("field"): c.code for c in res.checks if c.verdict == "FAIL"
    }
    assert failed_fields["public_key"] == "STORAGE_OVERFLOW_ORM"
    assert failed_fields["signature"] in ("STORAGE_OVERFLOW_ORM", "BUFFER_OVERFLOW_FIXED_ARRAY")
    assert failed_fields["sessions.kem_ct"] == "STORAGE_OVERFLOW_VARCHAR"

    # Ignored field and adequately sized kem_ct (2048 >= 1568) must not fail
    assert "legacy_pub_key" not in failed_fields
    assert "username" not in failed_fields
    assert any(
        c.verdict == "PASS" and "kem_ct" in c.name for c in res.checks
    )


def test_oracle_c_runtime_adapter_payload_size_mode(tmp_path: Path) -> None:
    adapter_file = tmp_path / "runtime_adapter.py"
    adapter_file.write_text(
        "\n".join(
            [
                "from latticeshift.oracles.openssl_peer import OpenSSLPeer",
                "_PEER = OpenSSLPeer()",
                "def kem_keygen(alg): return _PEER.kem_keygen(alg)",
                "def kem_encap(alg, pk): return _PEER.kem_encap(alg, pk)",
                "def dsa_keygen(alg): return _PEER.dsa_keygen(alg)",
                "def dsa_sign(alg, sk, msg, ctx=b''): return _PEER.dsa_sign(alg, sk, msg, ctx)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # Blocked without exec_adapter=True
    blocked = python_module_adapter(adapter_file, exec_adapter=False)
    blocked_res = verify_adapter_payload_sizes(blocked, profile_id="cnsa-2.0")
    assert blocked_res.verdict == "BLOCKED"
    assert blocked_res.checks[0].code == "EXEC_ADAPTER_REQUIRED"

    # Live adapter: ML-DSA-87 JWT exceeds 4096 B cookie ceiling -> FAIL
    adapter = python_module_adapter(adapter_file, exec_adapter=True)
    cookie_fail = verify_adapter_payload_sizes(
        adapter,
        profile_id="cnsa-2.0",
        algorithm="ML-DSA-87",
        max_cookie_bytes=4096,
    )
    assert cookie_fail.verdict == "FAIL"
    assert any(c.code == "WIRE_OVERFLOW_HTTP_COOKIE" for c in cookie_fail.checks)

    # Same ML-DSA-87 runtime check passes with an 8192 B header budget
    header_pass = verify_adapter_payload_sizes(
        adapter,
        profile_id="cnsa-2.0",
        algorithm="ML-DSA-87",
        max_cookie_bytes=8192,
    )
    assert header_pass.verdict == "PASS"

    # ML-KEM-1024 runtime payload sizes match exact FIPS 203 Table 3 lengths
    kem_pass = verify_adapter_payload_sizes(
        adapter,
        profile_id="cnsa-2.0",
        algorithm="ML-KEM-1024",
    )
    assert kem_pass.verdict == "PASS"

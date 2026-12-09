"""Oracle C: Static and runtime wire, buffer, SQL DDL, ORM, and cookie/JWT size oracle.

Prevents silent production truncation caused by larger post-quantum keys,
ciphertexts, and signatures (e.g. ML-KEM-1024 1568 B pk/ct, ML-DSA-87 2592 B pk
and 4627 B raw / 6172-char base64 signature / >6300-char JWT):

* SQL DDL (`CREATE TABLE`, `ALTER TABLE`): `VARCHAR(N)`, `CHARACTER VARYING(N)`,
  `CHAR(N)`, `VARBINARY(N)`, `BINARY(N)`.
* Python ORM fields: SQLAlchemy `String(N)` / `LargeBinary(N)`, Django
  `CharField(max_length=N)`.
* Go and C fixed byte arrays: `[N]byte`, `uint8_t name[N]`, `unsigned char name[N]`.
* HTTP cookie / JWT wire limits (4096-byte RFC 6265 cookie ceiling).
* Runtime payload size verification over `NDJSONAdapter`.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from latticeshift.oracles import OracleCheck, OracleResult, build_oracle_result
from latticeshift.oracles.adapter import (
    AdapterError,
    AdapterExecutionBlockedError,
    NDJSONAdapter,
)
from latticeshift.profiles import DEFAULT_PROFILE_ID, ComplianceProfile, get_profile
from latticeshift.registry import (
    ALGORITHMS,
    AlgorithmSpec,
    base64url_size,
    get_algorithm,
    jwt_token_size,
)

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "node_modules",
        "dist",
        "build",
    }
)

_IGNORE_MARKER = "latticeshift:ignore"
_BINDING_RE = re.compile(
    r"latticeshift:pqc-field\s*=\s*([A-Za-z0-9_-]+):([a-z_]+)(?::([a-z0-9_]+))?",
    re.IGNORECASE,
)

# High-confidence cryptographic column/field/variable name patterns to minimize false positives.
_CRYPTO_FIELD_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?:^|_)(?:public_key|pub_key|pubkey|encap_key|spki)(?:$|_)", re.I),
        "public_key",
    ),
    (
        re.compile(r"(?:^|_)(?:private_key|priv_key|secret_key|decap_key|pkcs8)(?:$|_)", re.I),
        "secret_key",
    ),
    (
        re.compile(
            r"(?:^|_)(?:signature|sig_bytes|sig_buf|sig_b64|sig_hex|sig|d_sig)(?:$|_)", re.I
        ),
        "signature",
    ),
    (
        re.compile(r"(?:^|_)(?:kem_ct|ciphertext|kem_ciphertext|encap_ct|ct_buf)(?:$|_)", re.I),
        "ciphertext",
    ),
    (re.compile(r"(?:^|_)(?:cert_pem|certificate|x509_cert)(?:$|_)", re.I), "public_key"),
    (
        re.compile(r"(?:^|_)(?:jwt|jwk|id_token|access_token|session_jwt|auth_jwt)(?:$|_)", re.I),
        "jwt",
    ),
)

_SQL_CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"\[]?([A-Za-z0-9_.-]+)[`\"\]]?",
    re.IGNORECASE,
)
_SQL_ALTER_TABLE_RE = re.compile(
    r"ALTER\s+TABLE\s+[`\"\[]?([A-Za-z0-9_.-]+)[`\"\]]?",
    re.IGNORECASE,
)
_SQL_COLUMN_TYPE_RE = re.compile(
    r"(?:ADD\s+(?:COLUMN\s+)?|ALTER\s+(?:COLUMN\s+)?|MODIFY\s+(?:COLUMN\s+)?)?"
    r"[`\"\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"\]]?\s+"
    r"(?:TYPE\s+)?"
    r"(CHARACTER\s+VARYING|VARCHAR2?|NVARCHAR|CHAR|NCHAR|VARBINARY|BINARY)\s*\(\s*(\d+)\s*\)",
    re.IGNORECASE,
)

_GO_FIXED_ARRAY_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s+(?:\[\s*(\d+)\s*\]byte\b|=\s*\[\s*(\d+)\s*\]byte\b)"
)
_GO_MAKE_FIXED_RE = re.compile(
    r"\bvar\s+([A-Za-z_][A-Za-z0-9_]*)\s+\[\s*(\d+)\s*\]byte\b"
)
_C_FIXED_ARRAY_RE = re.compile(
    r"\b(?:uint8_t|unsigned\s+char|char)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*(\d+)\s*\]"
)

_COOKIE_JWT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"set_cookie\s*\([^)]*(?:jwt|id_token|access_token|signed_token|pqc_token|ml_dsa)",
        re.IGNORECASE,
    ),
    re.compile(
        r"http\.SetCookie\s*\([^)]*(?:jwt|idToken|accessToken|signedToken)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:COOKIE_STORAGE|JWT_COOKIE|STORE_JWT_IN_COOKIE)\s*[:=]\s*(?:True|true|1|[\"']jwt[\"'])",
        re.IGNORECASE,
    ),
)


@dataclass(frozen=True, slots=True)
class FieldBinding:
    """Resolved cryptographic artifact and encoding expectation for a field."""

    algorithm: str
    artifact: str  # "public_key", "secret_key", "signature", "ciphertext", "jwt"
    encoding: str  # "raw", "hex", "base64", "base64url", "der", "pem", "jwt"


def _parse_inline_binding(line: str) -> FieldBinding | None:
    match = _BINDING_RE.search(line)
    if match is None:
        return None
    raw_alg, raw_art, raw_enc = match.group(1), match.group(2).lower(), match.group(3)
    spec = get_algorithm(raw_alg)
    alg_name = spec.name if spec is not None else raw_alg
    art_map = {
        "pk": "public_key",
        "pub": "public_key",
        "public_key": "public_key",
        "sk": "secret_key",
        "priv": "secret_key",
        "secret_key": "secret_key",
        "sig": "signature",
        "signature": "signature",
        "ct": "ciphertext",
        "ciphertext": "ciphertext",
        "jwt": "jwt",
    }
    artifact = art_map.get(raw_art, raw_art)
    encoding = raw_enc.lower() if raw_enc else ("jwt" if artifact == "jwt" else "raw")
    return FieldBinding(algorithm=alg_name, artifact=artifact, encoding=encoding)


def _infer_artifact_from_name(field_name: str) -> str | None:
    for pattern, artifact in _CRYPTO_FIELD_RULES:
        if pattern.search(field_name):
            return artifact
    return None


def _infer_encoding(field_name: str, artifact: str, *, is_binary: bool) -> str:
    lower = field_name.lower()
    if artifact == "jwt":
        return "jwt"
    if is_binary:
        return "raw"
    if "hex" in lower:
        return "hex"
    if "b64url" in lower or "base64url" in lower:
        return "base64url"
    if "b64" in lower or "base64" in lower:
        return "base64"
    if "pem" in lower or "cert" in lower:
        return "pem"
    if "der" in lower:
        return "der"
    if artifact in ("public_key", "secret_key"):
        return "pem"
    return "base64"


def _default_spec_for_artifact(profile: ComplianceProfile, artifact: str) -> AlgorithmSpec:
    if artifact == "ciphertext":
        return profile.default_kem_spec()
    if artifact in ("signature", "jwt"):
        return profile.default_signature_spec()
    # For public_key / secret_key columns, default to the profile's signature spec
    # (ML-DSA-87 pk=2592 B > ML-KEM-1024 pk=1568 B, giving the safe upper bound).
    return profile.default_signature_spec()


def required_size_for_binding(binding: FieldBinding) -> int:
    """Compute the exact minimum byte/character requirement for a FieldBinding."""
    spec = get_algorithm(binding.algorithm)
    if spec is None:
        raise ValueError(f"Unknown algorithm in size binding: {binding.algorithm!r}")

    if binding.artifact == "jwt":
        jwt_len = spec.jwt_budget()
        if jwt_len is None:
            raise ValueError(f"Algorithm {spec.name} does not produce signatures for JWTs.")
        return jwt_len

    if binding.artifact == "public_key":
        budget = spec.public_key_budget()
    elif binding.artifact == "secret_key":
        budget = spec.secret_key_budget()
    elif binding.artifact == "signature":
        budget = spec.signature_budget()
    elif binding.artifact == "ciphertext":
        budget = spec.ciphertext_budget()
    else:
        raise ValueError(f"Unsupported artifact kind: {binding.artifact!r}")

    if budget is None:
        raise ValueError(f"Algorithm {spec.name} has no {binding.artifact} budget.")

    enc = binding.encoding.lower()
    if enc == "raw":
        return budget.raw_bytes
    if enc == "hex":
        return budget.hex_chars
    if enc == "base64":
        return budget.base64_chars
    if enc == "base64url":
        return budget.base64url_chars
    if enc == "der":
        return budget.der_bytes if budget.der_bytes is not None else budget.raw_bytes
    if enc == "pem":
        return budget.pem_bytes if budget.pem_bytes is not None else budget.base64_chars
    return budget.base64_chars


def _resolve_binding(
    field_name: str,
    line: str,
    profile: ComplianceProfile,
    *,
    is_binary: bool,
) -> FieldBinding | None:
    explicit = _parse_inline_binding(line)
    if explicit is not None:
        return explicit
    artifact = _infer_artifact_from_name(field_name)
    if artifact is None:
        return None
    spec = _default_spec_for_artifact(profile, artifact)
    encoding = _infer_encoding(field_name, artifact, is_binary=is_binary)
    return FieldBinding(algorithm=spec.name, artifact=artifact, encoding=encoding)


def _check_sql_file(
    rel_path: str,
    text: str,
    profile: ComplianceProfile,
) -> list[OracleCheck]:
    checks: list[OracleCheck] = []
    current_table = ""
    for lineno, line in enumerate(text.splitlines(), start=1):
        if _IGNORE_MARKER in line.lower():
            continue
        m_create = _SQL_CREATE_TABLE_RE.search(line)
        if m_create:
            current_table = m_create.group(1)
        m_alter = _SQL_ALTER_TABLE_RE.search(line)
        if m_alter:
            current_table = m_alter.group(1)

        m_col = _SQL_COLUMN_TYPE_RE.search(line)
        if m_col is None:
            continue
        col_name = m_col.group(1)
        sql_type = m_col.group(2).upper()
        capacity = int(m_col.group(3))
        if col_name.upper() in ("CONSTRAINT", "PRIMARY", "UNIQUE", "FOREIGN", "CHECK", "INDEX"):
            continue

        is_binary = "BINARY" in sql_type
        binding = _resolve_binding(col_name, line, profile, is_binary=is_binary)
        if binding is None:
            continue

        required = required_size_for_binding(binding)
        qualified = f"{current_table}.{col_name}" if current_table else col_name
        unit = "bytes" if is_binary else "chars"
        check_name = f"size_sql_{rel_path}:{lineno}:{qualified}"

        if capacity < required:
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="FAIL",
                    code="STORAGE_OVERFLOW_VARCHAR",
                    message=(
                        f"{rel_path}:{lineno} {qualified} {sql_type}({capacity}) holds "
                        f"{capacity} {unit}, but {profile.profile_id} {binding.algorithm} "
                        f"{binding.artifact} ({binding.encoding}) requires >= {required} {unit}; "
                        "migrate to TEXT or BYTEA."
                    ),
                    algorithm=binding.algorithm,
                    details={
                        "file": rel_path,
                        "line": lineno,
                        "field": qualified,
                        "capacity": capacity,
                        "required": required,
                        "encoding": binding.encoding,
                        "artifact": binding.artifact,
                    },
                )
            )
        else:
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="PASS",
                    code="SIZE_BUDGET_OK",
                    message=(
                        f"{rel_path}:{lineno} {qualified} {sql_type}({capacity}) fits "
                        f"{binding.algorithm} {binding.artifact} ({required} {unit})."
                    ),
                    algorithm=binding.algorithm,
                    details={
                        "file": rel_path,
                        "line": lineno,
                        "field": qualified,
                        "capacity": capacity,
                        "required": required,
                    },
                )
            )
    return checks


def _extract_int_const(node: ast.expr | None) -> int | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    ):
        return node.value
    return None


def _dotted_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _check_python_orm_and_cookies(
    rel_path: str,
    text: str,
    profile: ComplianceProfile,
) -> list[OracleCheck]:
    checks: list[OracleCheck] = []
    lines = text.splitlines()
    line_map = dict(enumerate(lines, start=1))

    # 1. AST inspection for SQLAlchemy String(N)/LargeBinary(N) & Django CharField(max_length=N)
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError:
        tree = None

    if tree is not None:
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign) or len(node.targets) != 1:
                continue
            target = node.targets[0]
            if not isinstance(target, ast.Name):
                continue
            field_name = target.id
            lineno = getattr(node, "lineno", 1)
            src_line = line_map.get(lineno, "")
            if _IGNORE_MARKER in src_line.lower():
                continue

            capacity: int | None = None
            is_binary = False
            field_kind = ""

            for sub in ast.walk(node.value):
                if not isinstance(sub, ast.Call):
                    continue
                call_name = _dotted_name(sub.func).split(".")[-1]
                if call_name in ("String", "VARCHAR", "Unicode"):
                    cap = _extract_int_const(sub.args[0]) if sub.args else None
                    for kw in sub.keywords:
                        if kw.arg == "length":
                            cap = _extract_int_const(kw.value)
                    if cap is not None:
                        capacity = cap
                        field_kind = f"{call_name}({cap})"
                elif call_name == "LargeBinary":
                    cap = _extract_int_const(sub.args[0]) if sub.args else None
                    for kw in sub.keywords:
                        if kw.arg == "length":
                            cap = _extract_int_const(kw.value)
                    if cap is not None:
                        capacity = cap
                        is_binary = True
                        field_kind = f"LargeBinary({cap})"
                elif call_name == "CharField":
                    for kw in sub.keywords:
                        if kw.arg == "max_length":
                            cap = _extract_int_const(kw.value)
                            if cap is not None:
                                capacity = cap
                                field_kind = f"CharField(max_length={cap})"

            if capacity is None:
                continue

            binding = _resolve_binding(field_name, src_line, profile, is_binary=is_binary)
            if binding is None:
                continue

            required = required_size_for_binding(binding)
            check_name = f"size_orm_{rel_path}:{lineno}:{field_name}"
            if capacity < required:
                checks.append(
                    OracleCheck(
                        name=check_name,
                        verdict="FAIL",
                        code="STORAGE_OVERFLOW_ORM",
                        message=(
                            f"{rel_path}:{lineno} ORM field {field_name} ({field_kind}) holds "
                            f"{capacity}, but {profile.profile_id} {binding.algorithm} "
                            f"{binding.artifact} ({binding.encoding}) requires >= {required}; "
                            "migrate to Text / TextField / BinaryField."
                        ),
                        algorithm=binding.algorithm,
                        details={
                            "file": rel_path,
                            "line": lineno,
                            "field": field_name,
                            "capacity": capacity,
                            "required": required,
                            "encoding": binding.encoding,
                        },
                    )
                )
            else:
                checks.append(
                    OracleCheck(
                        name=check_name,
                        verdict="PASS",
                        code="SIZE_BUDGET_OK",
                        message=(
                            f"{rel_path}:{lineno} ORM field {field_name} ({field_kind}) fits "
                            f"{binding.algorithm} {binding.artifact} ({required})."
                        ),
                        algorithm=binding.algorithm,
                    )
                )

    # 2. HTTP cookie storing a PQC JWT exceeding profile.max_cookie_bytes (4096 B)
    checks.extend(_check_cookie_jwt_lines(rel_path, lines, profile))
    return checks


def _check_cookie_jwt_lines(
    rel_path: str,
    lines: list[str],
    profile: ComplianceProfile,
) -> list[OracleCheck]:
    checks: list[OracleCheck] = []
    sig_spec = profile.default_signature_spec()
    jwt_chars = sig_spec.jwt_budget()
    assert jwt_chars is not None

    for lineno, line in enumerate(lines, start=1):
        if _IGNORE_MARKER in line.lower():
            continue
        stripped = line.strip()
        if stripped.startswith(("#", "//", "--")):
            continue
        if any(pat.search(line) for pat in _COOKIE_JWT_PATTERNS):
            explicit = _parse_inline_binding(line)
            alg_name = explicit.algorithm if explicit is not None else sig_spec.name
            alg_spec = get_algorithm(alg_name) or sig_spec
            required_jwt = alg_spec.jwt_budget() or jwt_chars
            if required_jwt > profile.max_cookie_bytes:
                checks.append(
                    OracleCheck(
                        name=f"size_cookie_{rel_path}:{lineno}",
                        verdict="FAIL",
                        code="WIRE_OVERFLOW_HTTP_COOKIE",
                        message=(
                            f"{rel_path}:{lineno} HTTP cookie stores a {alg_spec.name} JWT "
                            f"(>= {required_jwt} bytes), exceeding the "
                            f"{profile.max_cookie_bytes}-byte HTTP cookie ceiling; "
                            "store an opaque session-reference token instead."
                        ),
                        algorithm=alg_spec.name,
                        details={
                            "file": rel_path,
                            "line": lineno,
                            "capacity": profile.max_cookie_bytes,
                            "required": required_jwt,
                            "artifact": "jwt",
                        },
                    )
                )
    return checks


def _check_go_or_c_file(
    rel_path: str,
    text: str,
    profile: ComplianceProfile,
    *,
    is_go: bool,
) -> list[OracleCheck]:
    checks: list[OracleCheck] = []
    lines = text.splitlines()
    line_map = dict(enumerate(lines, start=1))
    for lineno, line in enumerate(lines, start=1):
        if _IGNORE_MARKER in line.lower():
            continue
        code_part = line.split("//", 1)[0]
        if not code_part.strip():
            continue

        matches: list[tuple[str, int]] = []
        if is_go:
            for m in _GO_MAKE_FIXED_RE.finditer(code_part):
                matches.append((m.group(1), int(m.group(2))))
            if not matches:
                for m in _GO_FIXED_ARRAY_RE.finditer(code_part):
                    cap_str = m.group(2) or m.group(3)
                    if cap_str:
                        matches.append((m.group(1), int(cap_str)))
        else:
            for m in _C_FIXED_ARRAY_RE.finditer(code_part):
                matches.append((m.group(1), int(m.group(2))))

        for field_name, capacity in matches:
            binding = _resolve_binding(field_name, line, profile, is_binary=True)
            if binding is None:
                continue
            required = required_size_for_binding(binding)
            check_name = f"size_buf_{rel_path}:{lineno}:{field_name}"
            if capacity < required:
                remediation = (
                    "migrate to a dynamic []byte slice or resize buffer."
                    if is_go
                    else f"resize fixed buffer to >= {required} bytes."
                )
                checks.append(
                    OracleCheck(
                        name=check_name,
                        verdict="FAIL",
                        code="BUFFER_OVERFLOW_FIXED_ARRAY",
                        message=(
                            f"{rel_path}:{lineno} fixed buffer {field_name} holds "
                            f"{capacity} bytes, but {profile.profile_id} {binding.algorithm} "
                            f"{binding.artifact} ({binding.encoding}) requires >= {required} "
                            f"bytes; {remediation}"
                        ),
                        algorithm=binding.algorithm,
                        details={
                            "file": rel_path,
                            "line": lineno,
                            "field": field_name,
                            "capacity": capacity,
                            "required": required,
                            "encoding": binding.encoding,
                        },
                    )
                )
            else:
                checks.append(
                    OracleCheck(
                        name=check_name,
                        verdict="PASS",
                        code="SIZE_BUDGET_OK",
                        message=(
                            f"{rel_path}:{lineno} buffer {field_name} ({capacity} B) fits "
                            f"{binding.algorithm} {binding.artifact} ({required} B)."
                        ),
                        algorithm=binding.algorithm,
                    )
                )

    if is_go:
        checks.extend(_check_cookie_jwt_lines(rel_path, lines, profile))
    return checks


def verify_storage_and_wire_sizes(
    target: Path | str,
    *,
    profile_id: str = DEFAULT_PROFILE_ID,
) -> OracleResult:
    """Statically inspect SQL DDL, ORM models, Go/C buffers, and cookie/JWT limits."""
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Oracle C target does not exist: {target}")
    profile = get_profile(profile_id)

    files: list[Path]
    if root.is_file():
        files = [root]
    else:
        files = [
            p
            for p in sorted(root.rglob("*"))
            if p.is_file() and not any(part in _SKIP_DIRS for part in p.parts)
        ]

    checks: list[OracleCheck] = []
    files_inspected = 0

    for file_path in files:
        suffix = file_path.suffix.lower()
        if suffix not in (".sql", ".py", ".go", ".c", ".h", ".yaml", ".yml", ".conf"):
            continue
        rel_path = file_path.relative_to(root).as_posix() if file_path != root else file_path.name
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_inspected += 1

        if suffix == ".sql":
            checks.extend(_check_sql_file(rel_path, text, profile))
        elif suffix == ".py":
            checks.extend(_check_python_orm_and_cookies(rel_path, text, profile))
        elif suffix == ".go":
            checks.extend(_check_go_or_c_file(rel_path, text, profile, is_go=True))
        elif suffix in (".c", ".h"):
            checks.extend(_check_go_or_c_file(rel_path, text, profile, is_go=False))
        else:
            checks.extend(_check_cookie_jwt_lines(rel_path, text.splitlines(), profile))

    if not checks:
        checks.append(
            OracleCheck(
                name="size_oracle_scan_clean",
                verdict="PASS",
                code="SIZE_BUDGET_OK",
                message=(
                    f"Inspected {files_inspected} file(s) under {profile.profile_id}; "
                    "no storage, fixed-buffer, or cookie/JWT size overflows detected."
                ),
            )
        )

    return build_oracle_result("oracle_c_size", checks)


def verify_adapter_payload_sizes(
    adapter: NDJSONAdapter,
    *,
    profile_id: str = DEFAULT_PROFILE_ID,
    algorithm: str | None = None,
    max_cookie_bytes: int | None = None,
    check_jwt_cookie_cap: bool = True,
) -> OracleResult:
    """Runtime payload size check verifying emitted PQC payloads against wire caps."""
    profile = get_profile(profile_id)
    cap = profile.max_cookie_bytes if max_cookie_bytes is None else max_cookie_bytes
    sig_alg = algorithm or profile.default_signature
    spec = ALGORITHMS[sig_alg]
    checks: list[OracleCheck] = []

    try:
        if spec.kind == "signature":
            pk, sk = adapter.dsa_keygen(sig_alg)
            sig = adapter.dsa_sign(sig_alg, sk, b"latticeshift-runtime-size-check")
            emitted_jwt_len = jwt_token_size(len(sig))
            checks.append(
                OracleCheck(
                    name="runtime_signature_raw_size",
                    verdict="PASS" if len(sig) == spec.signature_bytes else "FAIL",
                    code="SIZE_BUDGET_OK"
                    if len(sig) == spec.signature_bytes
                    else "RUNTIME_SIGNATURE_LENGTH_MISMATCH",
                    message=(
                        f"Runtime {sig_alg} emitted pk={len(pk)} B, sig={len(sig)} B "
                        f"(b64url={base64url_size(len(sig))}, jwt={emitted_jwt_len} B)."
                    ),
                    algorithm=sig_alg,
                    details={
                        "public_key_bytes": len(pk),
                        "signature_bytes": len(sig),
                        "jwt_bytes": emitted_jwt_len,
                    },
                )
            )
            if check_jwt_cookie_cap:
                if emitted_jwt_len > cap:
                    checks.append(
                        OracleCheck(
                            name="runtime_jwt_cookie_ceiling",
                            verdict="FAIL",
                            code="WIRE_OVERFLOW_HTTP_COOKIE",
                            message=(
                                f"Runtime {sig_alg} JWT ({emitted_jwt_len} B) exceeds configured "
                                f"HTTP cookie ceiling ({cap} B)."
                            ),
                            algorithm=sig_alg,
                            details={"capacity": cap, "required": emitted_jwt_len},
                        )
                    )
                else:
                    checks.append(
                        OracleCheck(
                            name="runtime_jwt_cookie_ceiling",
                            verdict="PASS",
                            code="SIZE_BUDGET_OK",
                            message=(
                                f"Runtime {sig_alg} JWT ({emitted_jwt_len} B) fits within "
                                f"{cap}-byte ceiling."
                            ),
                            algorithm=sig_alg,
                        )
                    )
        elif spec.kind == "kem":
            ek, _dk = adapter.kem_keygen(sig_alg)
            ct, ss = adapter.kem_encap(sig_alg, ek)
            ok_len = (
                len(ek) == spec.public_key_bytes
                and len(ct) == spec.ciphertext_bytes
                and len(ss) == spec.shared_secret_bytes
            )
            checks.append(
                OracleCheck(
                    name="runtime_kem_payload_sizes",
                    verdict="PASS" if ok_len else "FAIL",
                    code="SIZE_BUDGET_OK" if ok_len else "RUNTIME_KEM_LENGTH_MISMATCH",
                    message=(
                        f"Runtime {sig_alg} emitted ek={len(ek)} B, ct={len(ct)} B, "
                        f"ss={len(ss)} B."
                    ),
                    algorithm=sig_alg,
                    details={
                        "public_key_bytes": len(ek),
                        "ciphertext_bytes": len(ct),
                        "shared_secret_bytes": len(ss),
                    },
                )
            )
    except AdapterExecutionBlockedError as exc:
        checks.append(
            OracleCheck(
                name="runtime_payload_sizes",
                verdict="BLOCKED",
                code=exc.code,
                message=str(exc),
                algorithm=sig_alg,
            )
        )
    except AdapterError as exc:
        checks.append(
            OracleCheck(
                name="runtime_payload_sizes",
                verdict="FAIL",
                code=exc.code,
                message=str(exc),
                algorithm=sig_alg,
            )
        )

    return build_oracle_result("oracle_c_runtime_size", checks)

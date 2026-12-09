"""Lightweight local static cryptographic scanner with strict private-key redaction.

Supports:
* Python AST inspection (cryptography, PyCryptodome, PyJWT, ssl, draft/PQC strings)
* Go source parsing (crypto/* imports, tls.Config CurvePreferences and MinVersion)
* Nginx, Envoy, and OpenSSH TLS/KEX configuration parsing
* Private key file and PEM header detection with SHA-256 fingerprinting only
  (zero private key bytes are ever stored, logged, or emitted)
"""

from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from latticeshift.registry import (
    BANNED_IDENTIFIERS,
    get_algorithm,
    is_banned_identifier,
)

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "node_modules",
        "dist",
        "build",
    }
)

_KEY_FILE_SUFFIXES: frozenset[str] = frozenset({".key", ".pem", ".p8", ".priv"})
_MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024

_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN\s+([A-Z0-9 ]*PRIVATE KEY)-----"
)

_PQC_HYBRID_TLS_GROUPS: frozenset[str] = frozenset(
    {
        "x25519mlkem768",
        "secp256r1mlkem768",
        "secp384r1mlkem1024",
        "mlkem512",
        "mlkem768",
        "mlkem1024",
    }
)

_OPENSSH_PQC_KEX: frozenset[str] = frozenset(
    {
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
    }
)

_JWT_CLASSICAL_ALGS: dict[str, tuple[str, str]] = {
    "RS256": ("RSA-2048", "signature"),
    "RS384": ("RSA-3072", "signature"),
    "RS512": ("RSA-4096", "signature"),
    "PS256": ("RSA-2048", "signature"),
    "PS384": ("RSA-3072", "signature"),
    "PS512": ("RSA-4096", "signature"),
    "ES256": ("ECDSA-P256", "signature"),
    "ES384": ("ECDSA-P384", "signature"),
    "ES512": ("ECDSA-P521", "signature"),
    "EdDSA": ("Ed25519", "signature"),
}

_CURVE_NAME_MAP: dict[str, str] = {
    "SECP256R1": "ECDSA-P256",
    "SECP384R1": "ECDSA-P384",
    "SECP521R1": "ECDSA-P521",
    "P-256": "ECDSA-P256",
    "P-384": "ECDSA-P384",
    "P-521": "ECDSA-P521",
    "PRIME256V1": "ECDSA-P256",
}

# Precompile regex matching known banned draft identifiers and OIDs on word boundaries.
_BANNED_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_.])("
    + "|".join(re.escape(ident) for ident in sorted(BANNED_IDENTIFIERS, key=len, reverse=True))
    + r")(?![A-Za-z0-9_.])",
    re.IGNORECASE,
)

_PQC_LITERAL_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"ML-KEM-(?:512|768|1024)|ML-DSA-(?:44|65|87)|"
    r"SLH-DSA-(?:SHA2|SHAKE)-(?:128|192|256)[sf]|"
    r"X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|"
    r"MLKEM(?:512|768|1024)"
    r")(?![A-Za-z0-9_-])"
)


@dataclass(frozen=True, slots=True)
class CryptoFinding:
    """Single deterministic cryptographic finding from a scan or CBOM import."""

    finding_id: str
    path: str
    line: int
    language: str
    category: str
    algorithm: str
    primitive: str
    asset_type: str
    status: str  # "quantum_vulnerable", "banned_draft", "pqc_standardized", "private_key_material"
    detector: str
    detail: str
    oid: str | None = None
    key_fingerprint_sha256: str | None = None
    nist_quantum_security_level: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "path": self.path,
            "line": self.line,
            "language": self.language,
            "category": self.category,
            "algorithm": self.algorithm,
            "primitive": self.primitive,
            "asset_type": self.asset_type,
            "status": self.status,
            "detector": self.detector,
            "detail": self.detail,
            "oid": self.oid,
            "key_fingerprint_sha256": self.key_fingerprint_sha256,
            "nist_quantum_security_level": self.nist_quantum_security_level,
        }


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Deterministic static scan result for a repository or file."""

    target: str
    files_scanned: int
    findings: tuple[CryptoFinding, ...]
    skipped_files: tuple[str, ...] = ()

    @property
    def vulnerable_findings(self) -> tuple[CryptoFinding, ...]:
        return tuple(
            f for f in self.findings if f.status in ("quantum_vulnerable", "banned_draft")
        )

    @property
    def private_key_findings(self) -> tuple[CryptoFinding, ...]:
        return tuple(f for f in self.findings if f.status == "private_key_material")

    @property
    def pqc_findings(self) -> tuple[CryptoFinding, ...]:
        return tuple(f for f in self.findings if f.status == "pqc_standardized")

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "summary": {
                "total_findings": len(self.findings),
                "quantum_vulnerable": sum(
                    1 for f in self.findings if f.status == "quantum_vulnerable"
                ),
                "banned_drafts": sum(1 for f in self.findings if f.status == "banned_draft"),
                "pqc_standardized": sum(
                    1 for f in self.findings if f.status == "pqc_standardized"
                ),
                "private_keys_redacted": sum(
                    1 for f in self.findings if f.status == "private_key_material"
                ),
            },
            "findings": [f.to_dict() for f in self.findings],
            "skipped_files": list(self.skipped_files),
        }


def make_finding_id(path: str, line: int, algorithm: str, category: str, detector: str) -> str:
    """Return a deterministic short SHA-256 identifier for a finding."""
    payload = f"{path}|{line}|{algorithm}|{category}|{detector}".encode()
    return hashlib.sha256(payload).hexdigest()[:16]


def _make_finding(
    *,
    path: str,
    line: int,
    language: str,
    category: str,
    algorithm: str,
    primitive: str,
    asset_type: str,
    status: str,
    detector: str,
    detail: str,
    oid: str | None = None,
    key_fingerprint_sha256: str | None = None,
    nist_quantum_security_level: int = 0,
) -> CryptoFinding:
    return CryptoFinding(
        finding_id=make_finding_id(path, line, algorithm, category, detector),
        path=path,
        line=line,
        language=language,
        category=category,
        algorithm=algorithm,
        primitive=primitive,
        asset_type=asset_type,
        status=status,
        detector=detector,
        detail=detail,
        oid=oid,
        key_fingerprint_sha256=key_fingerprint_sha256,
        nist_quantum_security_level=nist_quantum_security_level,
    )


def _infer_key_algorithm_from_header(header_label: str) -> str:
    upper = header_label.upper()
    if "RSA" in upper:
        return "RSA"
    if "EC " in upper or upper.startswith("EC "):
        return "ECDSA"
    if "DSA" in upper:
        return "DSA"
    if "OPENSSH" in upper:
        return "OPENSSH-PRIVATE-KEY"
    return "PRIVATE-KEY"


def _scan_private_key_file(rel_path: str, raw_bytes: bytes) -> list[CryptoFinding]:
    """Detect private key files and emit SHA-256 fingerprint only (zero key bytes)."""
    fingerprint = hashlib.sha256(raw_bytes).hexdigest()
    text = raw_bytes.decode("utf-8", errors="ignore")
    match = _PRIVATE_KEY_HEADER_RE.search(text)
    if match is not None:
        line = text[: match.start()].count("\n") + 1
        alg = _infer_key_algorithm_from_header(match.group(1))
    else:
        line = 1
        alg = "PRIVATE-KEY"
    return [
        _make_finding(
            path=rel_path,
            line=line,
            language="key_file",
            category="private_key",
            algorithm=alg,
            primitive="other",
            asset_type="related-crypto-material",
            status="private_key_material",
            detector="private_key_redacted",
            detail=(
                "Private key file detected and redacted; recorded SHA-256 fingerprint "
                "only with zero key bytes emitted."
            ),
            key_fingerprint_sha256=fingerprint,
            nist_quantum_security_level=0,
        )
    ]


def _get_call_dotted_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_call_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _int_constant(node: ast.expr | None) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(
        node.value, bool
    ):
        return node.value
    return None


def _str_constant(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _scan_python(rel_path: str, source: str) -> list[CryptoFinding]:
    """AST-based static crypto scanner for Python source files."""
    findings: list[CryptoFinding] = []
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return findings

    # Track imported symbol aliases so `from cryptography... import rsa as r` works.
    alias_map: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name
                alias_map[local] = alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                local = alias.asname or alias.name
                alias_map[local] = f"{mod}.{alias.name}" if mod else alias.name

    def resolve(name: str) -> str:
        parts = name.split(".")
        if parts and parts[0] in alias_map:
            return ".".join([alias_map[parts[0]], *parts[1:]])
        return name

    def add_pqc_from_spec(line: int, raw_name: str, detector: str) -> None:
        spec = get_algorithm(raw_name)
        if spec is None:
            return
        cat = "tls_group" if spec.kind == "hybrid_kem" else spec.kind
        prim = "signature" if spec.kind == "signature" else "kem"
        findings.append(
            _make_finding(
                path=rel_path,
                line=line,
                language="python",
                category=cat,
                algorithm=spec.name,
                primitive=prim,
                asset_type="algorithm",
                status="pqc_standardized",
                detector=detector,
                detail=f"Standardized {spec.standard} algorithm {spec.name} detected.",
                oid=spec.oid,
                nist_quantum_security_level=spec.security_category,
            )
        )

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            raw_call = _get_call_dotted_name(node.func)
            resolved = resolve(raw_call)
            lower_call = resolved.lower()
            lineno = getattr(node, "lineno", 1)

            # 1. RSA key generation (cryptography or PyCryptodome)
            if resolved.endswith("rsa.generate_private_key") or resolved.endswith(
                "RSA.generate"
            ):
                key_size: int | None = None
                for kw in node.keywords:
                    if kw.arg in ("key_size", "bits"):
                        key_size = _int_constant(kw.value)
                if key_size is None and node.args:
                    if resolved.endswith("RSA.generate"):
                        key_size = _int_constant(node.args[0])
                    elif len(node.args) >= 2:
                        key_size = _int_constant(node.args[1])
                alg = f"RSA-{key_size}" if key_size else "RSA-2048"
                findings.append(
                    _make_finding(
                        path=rel_path,
                        line=lineno,
                        language="python",
                        category="signature",
                        algorithm=alg,
                        primitive="pke",
                        asset_type="algorithm",
                        status="quantum_vulnerable",
                        detector="python_ast:rsa_keygen",
                        detail=f"Classical RSA key generation ({alg}) via {raw_call}.",
                    )
                )

            # 2. ECDSA / ECDH key generation (cryptography or PyCryptodome)
            elif resolved.endswith("ec.generate_private_key") or resolved.endswith(
                "ECC.generate"
            ):
                curve_alg = "ECDSA-P256"
                arg_expr = node.args[0] if node.args else None
                for kw in node.keywords:
                    if kw.arg == "curve":
                        arg_expr = kw.value
                if isinstance(arg_expr, ast.Call):
                    curve_name = _get_call_dotted_name(arg_expr.func).split(".")[-1].upper()
                    curve_alg = _CURVE_NAME_MAP.get(curve_name, "ECDSA-P256")
                elif isinstance(arg_expr, ast.Constant) and isinstance(arg_expr.value, str):
                    curve_alg = _CURVE_NAME_MAP.get(arg_expr.value.upper(), "ECDSA-P256")
                findings.append(
                    _make_finding(
                        path=rel_path,
                        line=lineno,
                        language="python",
                        category="signature",
                        algorithm=curve_alg,
                        primitive="signature",
                        asset_type="algorithm",
                        status="quantum_vulnerable",
                        detector="python_ast:ec_keygen",
                        detail=(
                            f"Classical elliptic-curve key generation ({curve_alg}) "
                            f"via {raw_call}."
                        ),
                    )
                )

            # 3. Explicit ECDH exchange
            elif resolved.endswith("ec.ECDH"):
                findings.append(
                    _make_finding(
                        path=rel_path,
                        line=lineno,
                        language="python",
                        category="kem",
                        algorithm="ECDH",
                        primitive="key-agree",
                        asset_type="algorithm",
                        status="quantum_vulnerable",
                        detector="python_ast:ecdh",
                        detail="Classical ECDH key agreement detected.",
                    )
                )

            # 4. Ed25519 / Ed448 / X25519 / X448
            elif "ed25519privatekey" in lower_call or "ed448privatekey" in lower_call:
                alg = "Ed448" if "ed448" in lower_call else "Ed25519"
                findings.append(
                    _make_finding(
                        path=rel_path,
                        line=lineno,
                        language="python",
                        category="signature",
                        algorithm=alg,
                        primitive="signature",
                        asset_type="algorithm",
                        status="quantum_vulnerable",
                        detector="python_ast:edwards_sig",
                        detail=f"Classical {alg} signature key detected.",
                    )
                )
            elif "x25519privatekey" in lower_call or "x448privatekey" in lower_call:
                alg = "X448" if "x448" in lower_call else "X25519"
                findings.append(
                    _make_finding(
                        path=rel_path,
                        line=lineno,
                        language="python",
                        category="kem",
                        algorithm=alg,
                        primitive="key-agree",
                        asset_type="algorithm",
                        status="quantum_vulnerable",
                        detector="python_ast:montgomery_kex",
                        detail=f"Classical {alg} key exchange detected.",
                    )
                )

            # 5. PyJWT encode/decode with classical RS*/ES*/PS*/EdDSA algorithms
            elif raw_call in ("jwt.encode", "jwt.decode") or resolved in (
                "jwt.encode",
                "jwt.decode",
            ):
                jwt_algs: list[str] = []
                for kw in node.keywords:
                    if kw.arg == "algorithm":
                        val = _str_constant(kw.value)
                        if val:
                            jwt_algs.append(val)
                    elif kw.arg == "algorithms" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        for elt in kw.value.elts:
                            val = _str_constant(elt)
                            if val:
                                jwt_algs.append(val)
                if raw_call.endswith("encode") and len(node.args) >= 3:
                    val = _str_constant(node.args[2])
                    if val:
                        jwt_algs.append(val)
                for jwt_alg in jwt_algs:
                    if jwt_alg in _JWT_CLASSICAL_ALGS:
                        mapped_alg, cat = _JWT_CLASSICAL_ALGS[jwt_alg]
                        findings.append(
                            _make_finding(
                                path=rel_path,
                                line=lineno,
                                language="python",
                                category=cat,
                                algorithm=mapped_alg,
                                primitive="signature",
                                asset_type="algorithm",
                                status="quantum_vulnerable",
                                detector="python_ast:pyjwt",
                                detail=f"Classical JWT signing algorithm {jwt_alg} ({mapped_alg}).",
                            )
                        )

            # 6. Python ssl.SSLContext.set_ecdh_curve with classical-only curve
            elif raw_call.endswith(".set_ecdh_curve"):
                curve = _str_constant(node.args[0]) if node.args else None
                if curve:
                    banned = is_banned_identifier(curve)
                    if banned is not None:
                        findings.append(
                            _make_finding(
                                path=rel_path,
                                line=lineno,
                                language="python",
                                category="draft_banned",
                                algorithm=banned.identifier,
                                primitive="kem",
                                asset_type="algorithm",
                                status="banned_draft",
                                detector="python_ast:ssl_ecdh_curve",
                                detail=banned.reason,
                            )
                        )
                    elif curve.lower() not in _PQC_HYBRID_TLS_GROUPS:
                        findings.append(
                            _make_finding(
                                path=rel_path,
                                line=lineno,
                                language="python",
                                category="tls_group",
                                algorithm=curve,
                                primitive="key-agree",
                                asset_type="protocol",
                                status="quantum_vulnerable",
                                detector="python_ast:ssl_ecdh_curve",
                                detail=f"Classical-only TLS ECDH curve {curve} configured.",
                            )
                        )

        # 7. String constants and integer literals for banned drafts or standardized PQC
        elif isinstance(node, ast.Constant):
            lineno = getattr(node, "lineno", 1)
            if isinstance(node.value, str):
                for banned_match in _BANNED_PATTERN.finditer(node.value):
                    banned = is_banned_identifier(banned_match.group(1))
                    if banned is not None:
                        findings.append(
                            _make_finding(
                                path=rel_path,
                                line=lineno,
                                language="python",
                                category="draft_banned",
                                algorithm=banned.identifier,
                                primitive="other",
                                asset_type="algorithm",
                                status="banned_draft",
                                detector="python_ast:draft_identifier",
                                detail=banned.reason,
                            )
                        )
                for pqc_match in _PQC_LITERAL_PATTERN.finditer(node.value):
                    add_pqc_from_spec(lineno, pqc_match.group(1), "python_ast:pqc_identifier")
            elif isinstance(node.value, int) and not isinstance(node.value, bool):
                if node.value in (0x6399, 0x639A):
                    banned = is_banned_identifier(f"0x{node.value:04X}")
                    if banned is not None:
                        findings.append(
                            _make_finding(
                                path=rel_path,
                                line=lineno,
                                language="python",
                                category="draft_banned",
                                algorithm=banned.identifier,
                                primitive="kem",
                                asset_type="protocol",
                                status="banned_draft",
                                detector="python_ast:obsolete_tls_codepoint",
                                detail=banned.reason,
                            )
                        )

    return findings


_GO_IMPORT_MAP: dict[str, tuple[str, str, str]] = {
    "crypto/rsa": ("RSA-2048", "signature", "pke"),
    "crypto/ecdsa": ("ECDSA-P256", "signature", "signature"),
    "crypto/ed25519": ("Ed25519", "signature", "signature"),
    "crypto/ecdh": ("ECDH", "kem", "key-agree"),
    "crypto/dsa": ("DSA", "signature", "signature"),
}

_GO_CURVE_TOKEN_RE = re.compile(r"\btls\.([A-Za-z0-9_]+)")


def _strip_c_comments(source: str) -> list[tuple[int, str]]:
    """Return (lineno, code_without_comments) lines for Go source."""
    result: list[tuple[int, str]] = []
    in_block = False
    for lineno, raw_line in enumerate(source.splitlines(), start=1):
        line = raw_line
        if in_block:
            end_idx = line.find("*/")
            if end_idx == -1:
                continue
            line = line[end_idx + 2 :]
            in_block = False
        while "/*" in line:
            start_idx = line.index("/*")
            end_idx = line.find("*/", start_idx + 2)
            if end_idx == -1:
                line = line[:start_idx]
                in_block = True
                break
            line = line[:start_idx] + " " + line[end_idx + 2 :]
        if "//" in line:
            line = line.split("//", 1)[0]
        if line.strip():
            result.append((lineno, line))
    return result


def _scan_go(rel_path: str, source: str) -> list[CryptoFinding]:
    """Structured static scanner for Go crypto imports and tls.Config settings."""
    findings: list[CryptoFinding] = []
    code_lines = _strip_c_comments(source)

    for lineno, line in code_lines:
        # Classical stdlib crypto imports
        for pkg, (alg, cat, prim) in _GO_IMPORT_MAP.items():
            if f'"{pkg}"' in line:
                findings.append(
                    _make_finding(
                        path=rel_path,
                        line=lineno,
                        language="go",
                        category=cat,
                        algorithm=alg,
                        primitive=prim,
                        asset_type="algorithm",
                        status="quantum_vulnerable",
                        detector="go_import",
                        detail=f'Classical Go package "{pkg}" imported.',
                    )
                )

        # tls.Config CurvePreferences
        if "CurvePreferences" in line:
            curves = [
                m.group(1)
                for m in _GO_CURVE_TOKEN_RE.finditer(line)
                if m.group(1) != "CurveID"
            ]
            pqc_curves = [c for c in curves if c.lower() in _PQC_HYBRID_TLS_GROUPS]
            classical_curves = [
                c
                for c in curves
                if c.lower() not in _PQC_HYBRID_TLS_GROUPS
                and is_banned_identifier(c) is None
            ]
            for curve in pqc_curves:
                spec = get_algorithm(curve)
                if spec is not None:
                    findings.append(
                        _make_finding(
                            path=rel_path,
                            line=lineno,
                            language="go",
                            category="tls_group",
                            algorithm=spec.name,
                            primitive="kem",
                            asset_type="protocol",
                            status="pqc_standardized",
                            detector="go_tls_curve_preferences",
                            detail=f"Go TLS hybrid/PQC curve {spec.name} configured.",
                            nist_quantum_security_level=spec.security_category,
                        )
                    )
            if not pqc_curves and classical_curves:
                for curve in classical_curves:
                    alg_name = curve.replace("Curve", "secp").replace("P256", "256r1")
                    if curve == "X25519":
                        alg_name = "X25519"
                    elif curve == "CurveP384":
                        alg_name = "secp384r1"
                    elif curve == "CurveP521":
                        alg_name = "secp521r1"
                    findings.append(
                        _make_finding(
                            path=rel_path,
                            line=lineno,
                            language="go",
                            category="tls_group",
                            algorithm=alg_name,
                            primitive="key-agree",
                            asset_type="protocol",
                            status="quantum_vulnerable",
                            detector="go_tls_curve_preferences",
                            detail=f"Classical-only Go tls.Config CurvePreferences ({curve}).",
                        )
                    )

        # Deprecated TLS MinVersion
        for old_ver, label in (
            ("tls.VersionTLS10", "TLS-1.0"),
            ("tls.VersionTLS11", "TLS-1.1"),
            ("tls.VersionTLS12", "TLS-1.2"),
        ):
            if old_ver in line and "MinVersion" in line:
                findings.append(
                    _make_finding(
                        path=rel_path,
                        line=lineno,
                        language="go",
                        category="protocol",
                        algorithm=label,
                        primitive="other",
                        asset_type="protocol",
                        status="quantum_vulnerable",
                        detector="go_tls_min_version",
                        detail=f"Go tls.Config MinVersion allows {label} (< TLS 1.3).",
                    )
                )

        # Banned draft identifiers
        for match in _BANNED_PATTERN.finditer(line):
            banned = is_banned_identifier(match.group(1))
            if banned is not None:
                findings.append(
                    _make_finding(
                        path=rel_path,
                        line=lineno,
                        language="go",
                        category="draft_banned",
                        algorithm=banned.identifier,
                        primitive="other",
                        asset_type="algorithm",
                        status="banned_draft",
                        detector="go_draft_identifier",
                        detail=banned.reason,
                    )
                )

    return findings


def _scan_nginx(rel_path: str, source: str) -> list[CryptoFinding]:
    """Parse Nginx ssl_ecdh_curve and ssl_protocols directives."""
    findings: list[CryptoFinding] = []
    for lineno, raw_line in enumerate(source.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue

        ecdh_match = re.search(r"\bssl_ecdh_curve\s+([^;]+);", line)
        if ecdh_match:
            tokens = [t.strip() for t in re.split(r"[:\s]+", ecdh_match.group(1)) if t.strip()]
            has_pqc = False
            classical_tokens: list[str] = []
            for tok in tokens:
                banned = is_banned_identifier(tok)
                if banned is not None:
                    findings.append(
                        _make_finding(
                            path=rel_path,
                            line=lineno,
                            language="nginx",
                            category="draft_banned",
                            algorithm=banned.identifier,
                            primitive="kem",
                            asset_type="protocol",
                            status="banned_draft",
                            detector="nginx_ssl_ecdh_curve",
                            detail=banned.reason,
                        )
                    )
                elif tok.lower() in _PQC_HYBRID_TLS_GROUPS:
                    has_pqc = True
                    spec = get_algorithm(tok)
                    if spec is not None:
                        findings.append(
                            _make_finding(
                                path=rel_path,
                                line=lineno,
                                language="nginx",
                                category="tls_group",
                                algorithm=spec.name,
                                primitive="kem",
                                asset_type="protocol",
                                status="pqc_standardized",
                                detector="nginx_ssl_ecdh_curve",
                                detail=f"Nginx hybrid/PQC TLS group {spec.name} configured.",
                                nist_quantum_security_level=spec.security_category,
                            )
                        )
                else:
                    classical_tokens.append(tok)
            if not has_pqc and classical_tokens:
                for tok in classical_tokens:
                    findings.append(
                        _make_finding(
                            path=rel_path,
                            line=lineno,
                            language="nginx",
                            category="tls_group",
                            algorithm=tok,
                            primitive="key-agree",
                            asset_type="protocol",
                            status="quantum_vulnerable",
                            detector="nginx_ssl_ecdh_curve",
                            detail=f"Nginx ssl_ecdh_curve uses classical-only group {tok}.",
                        )
                    )

        proto_match = re.search(r"\bssl_protocols\s+([^;]+);", line)
        if proto_match:
            protos = proto_match.group(1).split()
            for proto in protos:
                if proto in ("TLSv1", "TLSv1.1", "TLSv1.2", "SSLv3"):
                    normalized = proto.replace("TLSv", "TLS-")
                    findings.append(
                        _make_finding(
                            path=rel_path,
                            line=lineno,
                            language="nginx",
                            category="protocol",
                            algorithm=normalized,
                            primitive="other",
                            asset_type="protocol",
                            status="quantum_vulnerable",
                            detector="nginx_ssl_protocols",
                            detail=f"Nginx ssl_protocols permits legacy protocol {proto}.",
                        )
                    )

    return findings


def _scan_envoy(rel_path: str, source: str) -> list[CryptoFinding]:
    """Parse Envoy YAML/JSON TLS ecdh_curves and tls_minimum_protocol_version."""
    findings: list[CryptoFinding] = []
    for lineno, raw_line in enumerate(source.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if "ecdh_curves" in line:
            parts = line.split(":", 1)[-1].strip().strip("[]\"' ")
            tokens = [t.strip().strip("\"'") for t in re.split(r"[,:\s]+", parts) if t.strip()]
            has_pqc = any(t.lower() in _PQC_HYBRID_TLS_GROUPS for t in tokens)
            for tok in tokens:
                banned = is_banned_identifier(tok)
                if banned is not None:
                    findings.append(
                        _make_finding(
                            path=rel_path,
                            line=lineno,
                            language="envoy",
                            category="draft_banned",
                            algorithm=banned.identifier,
                            primitive="kem",
                            asset_type="protocol",
                            status="banned_draft",
                            detector="envoy_ecdh_curves",
                            detail=banned.reason,
                        )
                    )
                elif tok.lower() in _PQC_HYBRID_TLS_GROUPS:
                    spec = get_algorithm(tok)
                    if spec is not None:
                        findings.append(
                            _make_finding(
                                path=rel_path,
                                line=lineno,
                                language="envoy",
                                category="tls_group",
                                algorithm=spec.name,
                                primitive="kem",
                                asset_type="protocol",
                                status="pqc_standardized",
                                detector="envoy_ecdh_curves",
                                detail=f"Envoy hybrid/PQC TLS group {spec.name} configured.",
                                nist_quantum_security_level=spec.security_category,
                            )
                        )
                elif not has_pqc and tok:
                    findings.append(
                        _make_finding(
                            path=rel_path,
                            line=lineno,
                            language="envoy",
                            category="tls_group",
                            algorithm=tok,
                            primitive="key-agree",
                            asset_type="protocol",
                            status="quantum_vulnerable",
                            detector="envoy_ecdh_curves",
                            detail=f"Envoy ecdh_curves uses classical-only group {tok}.",
                        )
                    )
        if "tls_minimum_protocol_version" in line:
            for old_ver, label in (
                ("TLSv1_0", "TLS-1.0"),
                ("TLSv1_1", "TLS-1.1"),
                ("TLSv1_2", "TLS-1.2"),
            ):
                if old_ver in line:
                    findings.append(
                        _make_finding(
                            path=rel_path,
                            line=lineno,
                            language="envoy",
                            category="protocol",
                            algorithm=label,
                            primitive="other",
                            asset_type="protocol",
                            status="quantum_vulnerable",
                            detector="envoy_tls_min_version",
                            detail=f"Envoy tls_minimum_protocol_version allows {old_ver}.",
                        )
                    )
    return findings


def _scan_openssh(rel_path: str, source: str) -> list[CryptoFinding]:
    """Parse OpenSSH sshd_config / ssh_config KexAlgorithms and HostKeyAlgorithms."""
    findings: list[CryptoFinding] = []
    for lineno, raw_line in enumerate(source.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue

        kex_match = re.match(r"KexAlgorithms\s+(.+)$", line, re.IGNORECASE)
        if kex_match:
            algs = [a.strip() for a in kex_match.group(1).split(",") if a.strip()]
            has_pqc = any(a.lower() in _OPENSSH_PQC_KEX for a in algs)
            if has_pqc:
                for a in algs:
                    if a.lower() in _OPENSSH_PQC_KEX:
                        findings.append(
                            _make_finding(
                                path=rel_path,
                                line=lineno,
                                language="openssh",
                                category="tls_group",
                                algorithm="X25519MLKEM768"
                                if "mlkem768" in a.lower()
                                else a,
                                primitive="kem",
                                asset_type="protocol",
                                status="pqc_standardized",
                                detector="openssh_kex",
                                detail=f"OpenSSH hybrid PQC KEX {a} configured.",
                                nist_quantum_security_level=3,
                            )
                        )
            else:
                for a in algs:
                    mapped = "X25519" if "curve25519" in a.lower() else a
                    findings.append(
                        _make_finding(
                            path=rel_path,
                            line=lineno,
                            language="openssh",
                            category="tls_group",
                            algorithm=mapped,
                            primitive="key-agree",
                            asset_type="protocol",
                            status="quantum_vulnerable",
                            detector="openssh_kex",
                            detail=f"OpenSSH KexAlgorithms uses classical-only KEX {a}.",
                        )
                    )

        hk_match = re.match(r"HostKeyAlgorithms\s+(.+)$", line, re.IGNORECASE)
        if hk_match:
            algs = [a.strip() for a in hk_match.group(1).split(",") if a.strip()]
            for a in algs:
                lower = a.lower()
                if "rsa" in lower:
                    mapped = "RSA-2048"
                elif "ecdsa" in lower:
                    mapped = "ECDSA-P256"
                elif "ed25519" in lower:
                    mapped = "Ed25519"
                else:
                    continue
                findings.append(
                    _make_finding(
                        path=rel_path,
                        line=lineno,
                        language="openssh",
                        category="signature",
                        algorithm=mapped,
                        primitive="signature",
                        asset_type="algorithm",
                        status="quantum_vulnerable",
                        detector="openssh_host_key",
                        detail=f"OpenSSH HostKeyAlgorithms uses classical algorithm {a}.",
                    )
                )

    return findings


def _is_openssh_config(path: Path, text: str) -> bool:
    name = path.name.lower()
    if name in ("sshd_config", "ssh_config") or name.endswith(
        (".sshd_config", ".ssh_config")
    ):
        return True
    return bool(re.search(r"^\s*(?:KexAlgorithms|HostKeyAlgorithms)\s+", text, re.MULTILINE))


def _is_nginx_config(path: Path, text: str) -> bool:
    name = path.name.lower()
    if name.endswith(".conf") or "nginx" in name:
        return "ssl_ecdh_curve" in text or "ssl_protocols" in text
    return False


def _is_envoy_config(path: Path, text: str) -> bool:
    if path.suffix.lower() in (".yaml", ".yml", ".json"):
        return "ecdh_curves" in text or "tls_minimum_protocol_version" in text
    return False


def _scan_single_file(path: Path, root: Path) -> tuple[list[CryptoFinding], bool]:
    """Scan one file and return (findings, was_scanned)."""
    rel_path = path.relative_to(root).as_posix() if path != root else path.name
    try:
        size = path.stat().st_size
    except OSError:
        return [], False
    if size > _MAX_SCAN_FILE_BYTES:
        return [], False

    try:
        raw_bytes = path.read_bytes()
    except OSError:
        return [], False

    # Step 1: Private key redaction takes absolute precedence over all other parsers.
    if path.suffix.lower() in _KEY_FILE_SUFFIXES or b"PRIVATE KEY-----" in raw_bytes:
        return _scan_private_key_file(rel_path, raw_bytes), True

    # Skip binary files (NUL byte heuristic).
    if b"\x00" in raw_bytes[:4096]:
        return [], False

    text = raw_bytes.decode("utf-8", errors="ignore")
    suffix = path.suffix.lower()

    if suffix == ".py":
        return _scan_python(rel_path, text), True
    if suffix == ".go":
        return _scan_go(rel_path, text), True
    if _is_nginx_config(path, text):
        return _scan_nginx(rel_path, text), True
    if _is_envoy_config(path, text):
        return _scan_envoy(rel_path, text), True
    if _is_openssh_config(path, text):
        return _scan_openssh(rel_path, text), True

    return [], True


def scan_path(target: Path | str) -> ScanResult:
    """Scan a file or directory tree deterministically without executing target code."""
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    files: list[Path] = []
    if root.is_file():
        files = [root]
    else:
        for item in sorted(root.rglob("*")):
            if any(part in _SKIP_DIRS for part in item.parts):
                continue
            if item.is_file():
                files.append(item)

    all_findings: list[CryptoFinding] = []
    skipped: list[str] = []
    scanned_count = 0

    for file_path in files:
        file_findings, was_scanned = _scan_single_file(file_path, root)
        if was_scanned:
            scanned_count += 1
            all_findings.extend(file_findings)
        else:
            rel = file_path.relative_to(root).as_posix() if file_path != root else file_path.name
            skipped.append(rel)

    # Deduplicate by finding_id and sort deterministically.
    unique: dict[str, CryptoFinding] = {f.finding_id: f for f in all_findings}
    ordered = tuple(
        sorted(
            unique.values(),
            key=lambda f: (f.path, f.line, f.algorithm, f.category, f.detector),
        )
    )
    return ScanResult(
        target=str(target),
        files_scanned=scanned_count,
        findings=ordered,
        skipped_files=tuple(sorted(skipped)),
    )

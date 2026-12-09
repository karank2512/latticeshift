"""Oracle D: Policy gate, draft-OID ban, handwritten-lattice ban, and CBOM diff.

Enforces deterministic compliance policy on a repository or patch:
1. Bans pre-FIPS draft names, OIDs, and obsolete TLS codepoints (`Kyber`,
   `Dilithium`, `0x6399`, `0x639A`, draft OQS/IBM OIDs) -> `DRAFT_IDENTIFIER_BANNED`.
2. Disallows handwritten pure-Python/pure-Go lattice math primitives
   (custom NTT / Montgomery reduction / Kyber/Dilithium moduli `3329` / `8380417`)
   -> `HANDWRITTEN_LATTICE_MATH_BANNED`.
3. Enforces compliance profile parameter floors (`cnsa-2.0` ->
   `POLICY_PARAM_BELOW_CNSA_2_0`; other profiles -> `POLICY_PARAM_BELOW_PROFILE`)
   and rejects classical-only asymmetric algorithms (`CLASSICAL_ALGORITHM_FORBIDDEN`).
4. Computes deterministic before/after CycloneDX 1.6 CBOM diffs
   (`eliminated`, `migrated_to_hybrid`, `migrated_to_pqc`, `remaining_classical`,
   `newly_introduced_violations`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from latticeshift.cbom import export_cbom, import_cbom
from latticeshift.oracles import OracleCheck, OracleResult, build_oracle_result
from latticeshift.profiles import DEFAULT_PROFILE_ID, evaluate_algorithm, get_profile
from latticeshift.registry import get_algorithm
from latticeshift.scanner import CryptoFinding, ScanResult, scan_path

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

# Heuristics catching custom handwritten Kyber/ML-KEM or Dilithium/ML-DSA lattice arithmetic.
_HANDWRITTEN_LATTICE_FUNC_RE = re.compile(
    r"\b(?:def|func)\s+(?:poly_?ntt|inv_?ntt|ntt_?forward|ntt_?inverse|montgomery_?reduce|"
    r"barrett_?reduce|poly_?basemul|poly_?tomont|polyvec_?ntt|kyber_?ntt|dilithium_?ntt)\s*\(",
    re.IGNORECASE,
)
_LATTICE_MODULUS_RE = re.compile(
    r"\b(?:Q|KYBER_Q|MLKEM_Q|DILITHIUM_Q|MLDSA_Q)\s*=\s*(?:3329|8380417)\b"
)
_NTT_KEYWORDS_RE = re.compile(
    r"\b(?:zetas|montgomery_reduce|barrett_reduce|inv_ntt|poly_ntt)\b", re.I
)


@dataclass(frozen=True, slots=True)
class CBOMDiff:
    """Deterministic before/after CycloneDX 1.6 CBOM migration diff."""

    profile_id: str
    eliminated: tuple[dict[str, Any], ...]
    migrated_to_hybrid: tuple[dict[str, Any], ...]
    migrated_to_pqc: tuple[dict[str, Any], ...]
    remaining_classical: tuple[dict[str, Any], ...]
    newly_introduced_violations: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "summary": {
                "eliminated": len(self.eliminated),
                "migrated_to_hybrid": len(self.migrated_to_hybrid),
                "migrated_to_pqc": len(self.migrated_to_pqc),
                "remaining_classical": len(self.remaining_classical),
                "newly_introduced_violations": len(self.newly_introduced_violations),
            },
            "eliminated": list(self.eliminated),
            "migrated_to_hybrid": list(self.migrated_to_hybrid),
            "migrated_to_pqc": list(self.migrated_to_pqc),
            "remaining_classical": list(self.remaining_classical),
            "newly_introduced_violations": list(self.newly_introduced_violations),
        }


def _finding_key(finding: CryptoFinding) -> tuple[str, str, str]:
    return (finding.path, finding.algorithm, finding.category)


def _finding_summary(finding: CryptoFinding) -> dict[str, Any]:
    return {
        "path": finding.path,
        "line": finding.line,
        "algorithm": finding.algorithm,
        "category": finding.category,
        "status": finding.status,
    }


def _policy_code_for_below_profile(profile_id: str) -> str:
    if profile_id == "cnsa-2.0":
        return "POLICY_PARAM_BELOW_CNSA_2_0"
    return "POLICY_PARAM_BELOW_PROFILE"


def _detect_handwritten_lattice_math(root: Path) -> list[OracleCheck]:
    """Scan Python and Go files for custom handwritten lattice arithmetic."""
    files = [root] if root.is_file() else [
        p
        for p in sorted(root.rglob("*"))
        if p.is_file() and not any(part in _SKIP_DIRS for part in p.parts)
    ]
    checks: list[OracleCheck] = []
    for path in files:
        if path.suffix.lower() not in (".py", ".go"):
            continue
        rel = path.relative_to(root).as_posix() if path != root else path.name
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        hit_line: int | None = None
        hit_reason = ""
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith(("#", "//")):
                continue
            if _HANDWRITTEN_LATTICE_FUNC_RE.search(line):
                hit_line = lineno
                hit_reason = "custom lattice NTT/modular reduction function"
                break
        if hit_line is None and _LATTICE_MODULUS_RE.search(text) and _NTT_KEYWORDS_RE.search(text):
            for lineno, line in enumerate(text.splitlines(), start=1):
                if _LATTICE_MODULUS_RE.search(line):
                    hit_line = lineno
                    hit_reason = "custom ML-KEM/ML-DSA modulus with NTT arithmetic"
                    break

        if hit_line is not None:
            checks.append(
                OracleCheck(
                    name=f"policy_handwritten_lattice_{rel}:{hit_line}",
                    verdict="FAIL",
                    code="HANDWRITTEN_LATTICE_MATH_BANNED",
                    message=(
                        f"{rel}:{hit_line} appears to implement {hit_reason}; "
                        "use a vetted FIPS 203/204/205 library instead of handwritten lattice math."
                    ),
                    details={"file": rel, "line": hit_line},
                )
            )
    return checks


def diff_cboms(
    before_cbom: dict[str, Any] | Path | str,
    after_cbom: dict[str, Any] | Path | str,
    *,
    profile_id: str = DEFAULT_PROFILE_ID,
) -> CBOMDiff:
    """Compute a deterministic before/after CycloneDX 1.6 CBOM migration diff."""
    profile = get_profile(profile_id)
    before_scan = import_cbom(before_cbom)
    after_scan = import_cbom(after_cbom)

    before_keys = {_finding_key(f) for f in before_scan.findings}
    after_keys = {_finding_key(f) for f in after_scan.findings}

    eliminated: list[dict[str, Any]] = []
    migrated_to_hybrid: list[dict[str, Any]] = []
    migrated_to_pqc: list[dict[str, Any]] = []
    remaining_classical: list[dict[str, Any]] = []
    newly_introduced: list[dict[str, Any]] = []

    for f in before_scan.findings:
        if f.status in ("quantum_vulnerable", "banned_draft") and _finding_key(f) not in after_keys:
            eliminated.append(_finding_summary(f))

    for f in after_scan.findings:
        is_new = _finding_key(f) not in before_keys
        if f.status == "banned_draft":
            if is_new:
                newly_introduced.append(_finding_summary(f))
            else:
                remaining_classical.append(_finding_summary(f))
            continue

        if f.status == "quantum_vulnerable":
            if is_new:
                newly_introduced.append(_finding_summary(f))
            else:
                remaining_classical.append(_finding_summary(f))
            continue

        if f.status == "pqc_standardized":
            eval_kind = f.category if f.category != "draft_banned" else None
            check = evaluate_algorithm(profile.profile_id, f.algorithm, kind=eval_kind)
            if not check.allowed:
                if is_new:
                    newly_introduced.append(_finding_summary(f))
                else:
                    remaining_classical.append(_finding_summary(f))
                continue
            spec = get_algorithm(f.algorithm)
            if is_new:
                if spec is not None and spec.kind == "hybrid_kem":
                    migrated_to_hybrid.append(_finding_summary(f))
                else:
                    migrated_to_pqc.append(_finding_summary(f))

    return CBOMDiff(
        profile_id=profile.profile_id,
        eliminated=tuple(eliminated),
        migrated_to_hybrid=tuple(migrated_to_hybrid),
        migrated_to_pqc=tuple(migrated_to_pqc),
        remaining_classical=tuple(remaining_classical),
        newly_introduced_violations=tuple(newly_introduced),
    )


def verify_policy(
    target: Path | str,
    *,
    profile_id: str = DEFAULT_PROFILE_ID,
    before_cbom: dict[str, Any] | Path | str | None = None,
) -> tuple[OracleResult, ScanResult, CBOMDiff | None]:
    """Run Oracle D policy gate on target and optionally compute a before/after CBOM diff."""
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Oracle D target does not exist: {target}")

    profile = get_profile(profile_id)
    scan_res = scan_path(root)
    checks: list[OracleCheck] = []

    # 1. Handwritten lattice math ban
    checks.extend(_detect_handwritten_lattice_math(root))

    # 2. Evaluate every detected crypto finding against profile floors and draft bans
    for finding in scan_res.findings:
        check_name = f"policy_{finding.path}:{finding.line}:{finding.algorithm}"

        if finding.status == "private_key_material":
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="FAIL",
                    code="PRIVATE_KEY_MATERIAL_IN_TREE",
                    message=(
                        f"{finding.path}:{finding.line} contains private key material "
                        f"(SHA-256 {finding.key_fingerprint_sha256}); remove secrets from repo."
                    ),
                    algorithm=finding.algorithm,
                    details={
                        "file": finding.path,
                        "line": finding.line,
                        "sha256": finding.key_fingerprint_sha256,
                    },
                )
            )
            continue

        if finding.category == "protocol" and finding.algorithm.startswith("TLS-"):
            target_proto = f"TLS-{profile.min_tls_version}"
            if finding.algorithm != target_proto:
                checks.append(
                    OracleCheck(
                        name=check_name,
                        verdict="FAIL",
                        code="TLS_VERSION_BELOW_MINIMUM",
                        message=(
                            f"{finding.path}:{finding.line} allows {finding.algorithm}; "
                            f"{profile.profile_id} requires {target_proto}."
                        ),
                        algorithm=finding.algorithm,
                        details={"file": finding.path, "line": finding.line},
                    )
                )
            continue

        eval_kind = finding.category if finding.category != "draft_banned" else None
        ev = evaluate_algorithm(profile.profile_id, finding.algorithm, kind=eval_kind)
        if ev.allowed:
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="PASS",
                    code="POLICY_COMPLIANT",
                    message=(
                        f"{finding.path}:{finding.line} {ev.algorithm} complies with "
                        f"{profile.profile_id}."
                    ),
                    algorithm=ev.algorithm,
                    details={"file": finding.path, "line": finding.line},
                )
            )
        else:
            code = ev.code
            if code == "POLICY_PARAM_BELOW_PROFILE":
                code = _policy_code_for_below_profile(profile.profile_id)
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="FAIL",
                    code=code,
                    message=f"{finding.path}:{finding.line} {ev.message}",
                    algorithm=finding.algorithm,
                    details={
                        "file": finding.path,
                        "line": finding.line,
                        "recommended": ev.recommended,
                    },
                )
            )

    # 3. Optional before/after CycloneDX 1.6 CBOM diff
    cbom_diff: CBOMDiff | None = None
    if before_cbom is not None:
        after_cbom = export_cbom(scan_res)
        cbom_diff = diff_cboms(before_cbom, after_cbom, profile_id=profile.profile_id)
        if cbom_diff.newly_introduced_violations:
            checks.append(
                OracleCheck(
                    name="policy_cbom_diff_regressions",
                    verdict="FAIL",
                    code="CBOM_DIFF_NEW_VIOLATIONS",
                    message=(
                        f"Before/after CBOM diff detected "
                        f"{len(cbom_diff.newly_introduced_violations)} newly introduced "
                        f"violation(s) under {profile.profile_id}."
                    ),
                    details=cbom_diff.to_dict()["summary"],
                )
            )
        else:
            checks.append(
                OracleCheck(
                    name="policy_cbom_diff_regressions",
                    verdict="PASS",
                    code="CBOM_DIFF_CLEAN",
                    message=(
                        f"Before/after CBOM diff: eliminated={len(cbom_diff.eliminated)}, "
                        f"migrated_to_hybrid={len(cbom_diff.migrated_to_hybrid)}, "
                        f"migrated_to_pqc={len(cbom_diff.migrated_to_pqc)}, "
                        f"remaining_classical={len(cbom_diff.remaining_classical)}."
                    ),
                    details=cbom_diff.to_dict()["summary"],
                )
            )

    if not checks:
        checks.append(
            OracleCheck(
                name="policy_scan_clean",
                verdict="PASS",
                code="POLICY_COMPLIANT",
                message=f"No policy violations found under {profile.profile_id}.",
            )
        )

    return build_oracle_result("oracle_d_policy", checks), scan_res, cbom_diff

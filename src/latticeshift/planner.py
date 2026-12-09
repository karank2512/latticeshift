"""Migration plan compiler mapping scan or CBOM findings to target PQC budgets and oracles."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from latticeshift.cbom import import_cbom
from latticeshift.profiles import (
    DEFAULT_PROFILE_ID,
    ComplianceProfile,
    evaluate_algorithm,
    get_profile,
    required_budgets,
)
from latticeshift.registry import get_algorithm
from latticeshift.scanner import CryptoFinding, ScanResult, scan_path


@dataclass(frozen=True, slots=True)
class MigrationPlanItem:
    """Single actionable or compliant migration plan entry."""

    finding_id: str
    path: str
    line: int
    language: str
    category: str
    source_algorithm: str
    compliance_status: str
    policy_code: str
    target_algorithm: str
    required_byte_budget: dict[str, Any] | None
    required_oracles: tuple[str, ...]
    remediation: str
    key_fingerprint_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "path": self.path,
            "line": self.line,
            "language": self.language,
            "category": self.category,
            "source_algorithm": self.source_algorithm,
            "compliance_status": self.compliance_status,
            "policy_code": self.policy_code,
            "target_algorithm": self.target_algorithm,
            "required_byte_budget": self.required_byte_budget,
            "required_oracles": list(self.required_oracles),
            "remediation": self.remediation,
            "key_fingerprint_sha256": self.key_fingerprint_sha256,
        }


@dataclass(frozen=True, slots=True)
class MigrationPlan:
    """Deterministic migration-plan.json document produced by `latticeshift plan`."""

    schema_version: str
    profile_id: str
    source: str
    target: str
    items: tuple[MigrationPlanItem, ...]
    summary: dict[str, int]
    profile_budgets: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "profile_id": self.profile_id,
            "source": self.source,
            "target": self.target,
            "summary": self.summary,
            "profile_budgets": self.profile_budgets,
            "items": [item.to_dict() for item in self.items],
        }


def _default_target_for_category(profile: ComplianceProfile, category: str) -> str:
    if category == "signature":
        return profile.default_signature
    if category in ("tls_group", "hybrid_kem"):
        return profile.default_tls_group
    if category == "protocol":
        return f"TLS-{profile.min_tls_version}"
    if category == "hash":
        return profile.allowed_hashes[0]
    if category == "symmetric":
        return profile.allowed_symmetric[0]
    return profile.default_kem


def _oracles_for_category(category: str) -> tuple[str, ...]:
    if category in ("kem", "signature"):
        return (
            "oracle_a_interop",
            "oracle_b_negative",
            "oracle_c_size",
            "oracle_d_policy",
        )
    if category in ("tls_group", "hybrid_kem", "protocol"):
        return ("oracle_b_tls", "oracle_d_policy")
    if category == "private_key":
        return ("oracle_c_size", "oracle_d_policy")
    if category == "draft_banned":
        return (
            "oracle_a_interop",
            "oracle_b_negative",
            "oracle_c_size",
            "oracle_d_policy",
        )
    return ("oracle_d_policy",)


def _budget_for_algorithm(algorithm: str, profile: ComplianceProfile) -> dict[str, Any] | None:
    spec = get_algorithm(algorithm)
    if spec is None:
        if algorithm.startswith("TLS-"):
            tls_spec = profile.default_tls_group_spec()
            return {
                "algorithm": tls_spec.name,
                "client_share": tls_spec.public_key_budget().to_dict(),
                "server_share": (
                    tls_spec.ciphertext_budget().to_dict()
                    if tls_spec.ciphertext_bytes
                    else None
                ),
                "shared_secret_bytes": tls_spec.shared_secret_bytes,
            }
        return None
    budget: dict[str, Any] = {
        "algorithm": spec.name,
        "public_key": spec.public_key_budget().to_dict(),
    }
    if spec.secret_key_bytes is not None:
        sk = spec.secret_key_budget()
        if sk is not None:
            budget["secret_key"] = sk.to_dict()
    if spec.ciphertext_bytes is not None:
        ct = spec.ciphertext_budget()
        if ct is not None:
            budget["ciphertext"] = ct.to_dict()
    if spec.shared_secret_bytes is not None:
        budget["shared_secret_bytes"] = spec.shared_secret_bytes
    if spec.signature_bytes is not None:
        sig = spec.signature_budget()
        if sig is not None:
            budget["signature"] = sig.to_dict()
        budget["jwt_min_chars"] = spec.jwt_budget()
    return budget


def _resolve_compliant_target(
    profile: ComplianceProfile,
    candidate: str | None,
    category: str,
) -> str:
    """Ensure a recommended replacement itself satisfies the selected profile."""
    if candidate:
        # Handle replacement annotations like "0x11EC (X25519MLKEM768)".
        cleaned = candidate.split("(")[-1].rstrip(")").strip()
        spec = get_algorithm(cleaned)
        if spec is not None:
            eval_kind = "tls_group" if spec.kind == "hybrid_kem" else spec.kind
            recheck = evaluate_algorithm(profile.profile_id, spec.name, kind=eval_kind)
            if recheck.allowed:
                return spec.name
            return _default_target_for_category(profile, eval_kind)
        recheck_raw = evaluate_algorithm(profile.profile_id, cleaned, kind=category)
        if recheck_raw.allowed:
            return recheck_raw.algorithm
    return _default_target_for_category(profile, category)


def _plan_item_for_finding(
    finding: CryptoFinding,
    profile: ComplianceProfile,
) -> MigrationPlanItem:
    if finding.status == "private_key_material":
        target_alg = profile.default_signature
        return MigrationPlanItem(
            finding_id=finding.finding_id,
            path=finding.path,
            line=finding.line,
            language=finding.language,
            category=finding.category,
            source_algorithm=finding.algorithm,
            compliance_status="key_rotation_required",
            policy_code="PRIVATE_KEY_ROTATION_REQUIRED",
            target_algorithm=target_alg,
            required_byte_budget=_budget_for_algorithm(target_alg, profile),
            required_oracles=_oracles_for_category("private_key"),
            remediation=(
                f"Rotate private key material (SHA-256 {finding.key_fingerprint_sha256}) "
                f"to {target_alg} and verify storage capacity for PKCS#8 PEM."
            ),
            key_fingerprint_sha256=finding.key_fingerprint_sha256,
        )

    if finding.category == "protocol" and finding.algorithm.startswith("TLS-"):
        target_proto = f"TLS-{profile.min_tls_version}"
        if finding.algorithm == target_proto:
            return MigrationPlanItem(
                finding_id=finding.finding_id,
                path=finding.path,
                line=finding.line,
                language=finding.language,
                category=finding.category,
                source_algorithm=finding.algorithm,
                compliance_status="compliant",
                policy_code="PROTOCOL_ALLOWED",
                target_algorithm=target_proto,
                required_byte_budget=_budget_for_algorithm(target_proto, profile),
                required_oracles=_oracles_for_category("protocol"),
                remediation=f"Protocol {finding.algorithm} meets {profile.profile_id}.",
            )
        return MigrationPlanItem(
            finding_id=finding.finding_id,
            path=finding.path,
            line=finding.line,
            language=finding.language,
            category=finding.category,
            source_algorithm=finding.algorithm,
            compliance_status="migration_required",
            policy_code="TLS_VERSION_BELOW_MINIMUM",
            target_algorithm=target_proto,
            required_byte_budget=_budget_for_algorithm(target_proto, profile),
            required_oracles=_oracles_for_category("protocol"),
            remediation=(
                f"Upgrade minimum TLS protocol from {finding.algorithm} to {target_proto} "
                f"with group {profile.default_tls_group}."
            ),
        )

    eval_kind = finding.category if finding.category != "draft_banned" else None
    result = evaluate_algorithm(profile.profile_id, finding.algorithm, kind=eval_kind)

    if result.allowed:
        return MigrationPlanItem(
            finding_id=finding.finding_id,
            path=finding.path,
            line=finding.line,
            language=finding.language,
            category=finding.category,
            source_algorithm=finding.algorithm,
            compliance_status="compliant",
            policy_code=result.code,
            target_algorithm=result.algorithm,
            required_byte_budget=_budget_for_algorithm(result.algorithm, profile),
            required_oracles=_oracles_for_category(finding.category),
            remediation=f"{result.algorithm} complies with {profile.profile_id}.",
        )

    target_alg = _resolve_compliant_target(profile, result.recommended, finding.category)
    compliance_status = (
        "banned_draft" if result.code == "DRAFT_IDENTIFIER_BANNED" else "migration_required"
    )
    return MigrationPlanItem(
        finding_id=finding.finding_id,
        path=finding.path,
        line=finding.line,
        language=finding.language,
        category=finding.category,
        source_algorithm=finding.algorithm,
        compliance_status=compliance_status,
        policy_code=result.code,
        target_algorithm=target_alg,
        required_byte_budget=_budget_for_algorithm(target_alg, profile),
        required_oracles=_oracles_for_category(finding.category),
        remediation=(
            f"Replace {finding.algorithm} with {target_alg} for {profile.profile_id} "
            f"({result.code})."
        ),
    )


def compile_plan(
    scan_result: ScanResult,
    profile_id: str = DEFAULT_PROFILE_ID,
    *,
    source: str = "scan",
) -> MigrationPlan:
    """Compile a deterministic MigrationPlan from a ScanResult."""
    profile = get_profile(profile_id)
    items = tuple(_plan_item_for_finding(f, profile) for f in scan_result.findings)
    migration_required = sum(1 for i in items if i.compliance_status == "migration_required")
    banned_drafts = sum(1 for i in items if i.compliance_status == "banned_draft")
    key_rotation = sum(1 for i in items if i.compliance_status == "key_rotation_required")
    compliant = sum(1 for i in items if i.compliance_status == "compliant")

    summary = {
        "total_findings": len(items),
        "migration_required": migration_required,
        "banned_drafts": banned_drafts,
        "key_rotation_required": key_rotation,
        "already_compliant": compliant,
        "actionable_total": migration_required + banned_drafts + key_rotation,
    }
    return MigrationPlan(
        schema_version="1.0",
        profile_id=profile.profile_id,
        source=source,
        target=scan_result.target,
        items=items,
        summary=summary,
        profile_budgets=required_budgets(profile.profile_id),
    )


def compile_plan_from_cbom(
    cbom_path: Path | str,
    profile_id: str = DEFAULT_PROFILE_ID,
) -> MigrationPlan:
    """Import a CycloneDX 1.6+ CBOM file and compile a MigrationPlan."""
    scan_result = import_cbom(cbom_path)
    return compile_plan(scan_result, profile_id=profile_id, source="cbom")


def compile_plan_from_path(
    target_path: Path | str,
    profile_id: str = DEFAULT_PROFILE_ID,
) -> MigrationPlan:
    """Scan a directory/file directly and compile a MigrationPlan."""
    scan_result = scan_path(target_path)
    return compile_plan(scan_result, profile_id=profile_id, source="scan")

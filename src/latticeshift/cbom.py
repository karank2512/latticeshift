"""CycloneDX 1.6+ CBOM JSON importer and deterministic exporter.

Compatible with CycloneDX 1.6+ cryptographic-asset outputs produced by
cbomkit, PQCensus, and LatticeShift itself.

Reference:
* CycloneDX v1.6 Specification (Cryptography / CBOM):
  https://cyclonedx.org/docs/1.6/json/
"""

from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

from latticeshift import __version__
from latticeshift.profiles import CLASSICAL_ASYMMETRIC_ALGORITHMS
from latticeshift.registry import get_algorithm, is_banned_identifier
from latticeshift.scanner import CryptoFinding, ScanResult, make_finding_id

CYCLONEDX_SPEC_VERSION = "1.6"


def _component_from_finding(finding: CryptoFinding) -> dict[str, Any]:
    """Convert a CryptoFinding into a CycloneDX 1.6 cryptographic-asset component."""
    crypto_props: dict[str, Any] = {"assetType": finding.asset_type}
    if finding.oid is not None:
        crypto_props["oid"] = finding.oid

    if finding.asset_type == "algorithm":
        crypto_props["algorithmProperties"] = {
            "primitive": finding.primitive,
            "nistQuantumSecurityLevel": finding.nist_quantum_security_level,
        }
    elif finding.asset_type == "protocol":
        proto_type = "ssh" if finding.language == "openssh" else "tls"
        proto_version = (
            finding.algorithm.removeprefix("TLS-")
            if finding.algorithm.startswith("TLS-")
            else "1.3"
        )
        crypto_props["protocolProperties"] = {
            "type": proto_type,
            "version": proto_version,
        }
    elif finding.asset_type == "related-crypto-material":
        # Strictly emit SHA-256 fingerprint only; never store or emit raw key bytes.
        crypto_props["relatedCryptoMaterialProperties"] = {
            "type": "private-key",
            "id": finding.key_fingerprint_sha256 or "",
            "state": "active",
            "format": "PEM",
        }

    return {
        "bom-ref": f"crypto/{finding.asset_type}/{finding.finding_id}",
        "type": "cryptographic-asset",
        "name": finding.algorithm,
        "cryptoProperties": crypto_props,
        "evidence": {
            "occurrences": [
                {
                    "location": finding.path,
                    "line": finding.line,
                }
            ]
        },
        "properties": [
            {"name": "latticeshift:category", "value": finding.category},
            {"name": "latticeshift:detector", "value": finding.detector},
            {"name": "latticeshift:language", "value": finding.language},
            {"name": "latticeshift:status", "value": finding.status},
        ],
    }


def export_cbom(scan_result: ScanResult) -> dict[str, Any]:
    """Export a ScanResult as a deterministic CycloneDX 1.6 CBOM dictionary."""
    components = [_component_from_finding(f) for f in scan_result.findings]
    canonical_components = json.dumps(components, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical_components.encode("utf-8")).hexdigest()
    serial = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'https://latticeshift.dev/cbom/{digest}')}"

    return {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "latticeshift",
                        "version": __version__,
                    }
                ]
            }
        },
        "components": components,
    }


def _parse_spec_version(raw: Any) -> tuple[int, int]:
    if not isinstance(raw, str):
        raise ValueError(f"Invalid CycloneDX specVersion: {raw!r}")
    parts = raw.strip().split(".")
    if len(parts) < 2:
        raise ValueError(f"Invalid CycloneDX specVersion: {raw!r}")
    try:
        return (int(parts[0]), int(parts[1]))
    except ValueError as exc:
        raise ValueError(f"Invalid CycloneDX specVersion: {raw!r}") from exc


def _normalize_external_algorithm(
    name: str,
    alg_props: dict[str, Any],
    oid: str | None,
) -> str:
    """Normalize cbomkit / PQCensus component names with parameter sets or curves."""
    cleaned = name.strip()
    if oid:
        spec_by_oid = get_algorithm(oid)
        if spec_by_oid is not None:
            return spec_by_oid.name
        banned_oid = is_banned_identifier(oid)
        if banned_oid is not None:
            return banned_oid.identifier

    spec_by_name = get_algorithm(cleaned)
    if spec_by_name is not None:
        return spec_by_name.name

    param = str(alg_props.get("parameterSetIdentifier", "")).strip()
    curve = str(alg_props.get("curve", "")).strip()
    upper = cleaned.upper()

    if upper == "RSA" and param.isdigit():
        return f"RSA-{param}"
    if upper in ("ECDSA", "EC") and curve:
        c_upper = curve.upper()
        if "256" in c_upper:
            return "ECDSA-P256"
        if "384" in c_upper:
            return "ECDSA-P384"
        if "521" in c_upper:
            return "ECDSA-P521"
    return cleaned


def _infer_category_and_status(
    algorithm: str,
    asset_type: str,
    primitive: str,
    oid: str | None,
    prop_map: dict[str, str],
) -> tuple[str, str, int]:
    """Infer (category, status, nist_quantum_security_level) for a CBOM component."""
    if "latticeshift:category" in prop_map and "latticeshift:status" in prop_map:
        spec = get_algorithm(algorithm)
        q_level = spec.security_category if spec is not None else 0
        return prop_map["latticeshift:category"], prop_map["latticeshift:status"], q_level

    if asset_type == "related-crypto-material":
        return "private_key", "private_key_material", 0

    if is_banned_identifier(algorithm) is not None or (
        oid is not None and is_banned_identifier(oid) is not None
    ):
        return "draft_banned", "banned_draft", 0

    spec = get_algorithm(algorithm) or (get_algorithm(oid) if oid else None)
    if spec is not None:
        cat = "tls_group" if spec.kind == "hybrid_kem" else spec.kind
        return cat, "pqc_standardized", spec.security_category

    lower = algorithm.lower()
    if asset_type == "protocol":
        if lower.startswith("tls-1.0") or lower.startswith("tls-1.1") or lower.startswith(
            "tls-1.2"
        ):
            return "protocol", "quantum_vulnerable", 0
        if lower in CLASSICAL_ASYMMETRIC_ALGORITHMS:
            return "tls_group", "quantum_vulnerable", 0
        return "protocol", "quantum_vulnerable", 0

    if primitive in ("kem", "key-agree"):
        cat = "kem"
    elif primitive in ("signature", "pke"):
        cat = "signature"
    elif primitive == "hash":
        cat = "hash"
    elif primitive in ("ae", "aead", "block-cipher"):
        cat = "symmetric"
    elif lower.startswith(("x25519", "x448", "ecdh", "dh")):
        cat = "kem"
    else:
        cat = "signature"

    if lower in CLASSICAL_ASYMMETRIC_ALGORITHMS or lower.startswith(("rsa", "ecdsa", "dsa")):
        return cat, "quantum_vulnerable", 0
    if lower in {"md5", "sha-1", "sha1", "sha-256", "sha256", "aes-128", "aes-128-gcm"}:
        return cat, "quantum_vulnerable", 0
    return cat, "quantum_vulnerable", 0


def import_cbom(source: dict[str, Any] | Path | str) -> ScanResult:
    """Import a CycloneDX 1.6+ CBOM dictionary or JSON file into a ScanResult."""
    if isinstance(source, (str, Path)):
        path_obj = Path(source)
        data = json.loads(path_obj.read_text(encoding="utf-8"))
        target_label = str(source)
    else:
        data = source
        target_label = "cbom"

    if not isinstance(data, dict):
        raise ValueError("CBOM root JSON value must be an object.")
    if data.get("bomFormat") != "CycloneDX":
        raise ValueError(
            f"Unsupported bomFormat: {data.get('bomFormat')!r} (expected 'CycloneDX')."
        )

    spec_tuple = _parse_spec_version(data.get("specVersion"))
    if spec_tuple < (1, 6):
        raise ValueError(
            "CycloneDX specVersion >= 1.6 is required for CBOM support; "
            f"got {data.get('specVersion')!r}."
        )

    components = data.get("components", [])
    if not isinstance(components, list):
        raise ValueError("CBOM 'components' field must be a list.")

    findings: list[CryptoFinding] = []
    seen_locations: set[str] = set()

    for comp in components:
        if not isinstance(comp, dict) or comp.get("type") != "cryptographic-asset":
            continue

        crypto_props = comp.get("cryptoProperties") or {}
        if not isinstance(crypto_props, dict):
            continue

        asset_type = str(crypto_props.get("assetType", "algorithm")).strip() or "algorithm"
        oid_raw = crypto_props.get("oid")
        oid = str(oid_raw).strip() if isinstance(oid_raw, str) and oid_raw.strip() else None
        alg_props = crypto_props.get("algorithmProperties") or {}
        if not isinstance(alg_props, dict):
            alg_props = {}
        rcm_props = crypto_props.get("relatedCryptoMaterialProperties") or {}
        if not isinstance(rcm_props, dict):
            rcm_props = {}

        # Extract optional LatticeShift properties for lossless round-trip.
        prop_map: dict[str, str] = {}
        for prop in comp.get("properties") or []:
            if isinstance(prop, dict) and "name" in prop and "value" in prop:
                prop_map[str(prop["name"])] = str(prop["value"])

        raw_name = str(comp.get("name", "")).strip() or "UNKNOWN"
        algorithm = _normalize_external_algorithm(raw_name, alg_props, oid)
        primitive = str(alg_props.get("primitive", "other")).strip() or "other"
        category, status, q_level = _infer_category_and_status(
            algorithm, asset_type, primitive, oid, prop_map
        )
        if "nistQuantumSecurityLevel" in alg_props and isinstance(
            alg_props["nistQuantumSecurityLevel"], int
        ):
            q_level = max(q_level, alg_props["nistQuantumSecurityLevel"])

        fingerprint: str | None = None
        if asset_type == "related-crypto-material":
            raw_id = rcm_props.get("id")
            if isinstance(raw_id, str) and raw_id.strip():
                fingerprint = raw_id.strip()

        detector = prop_map.get("latticeshift:detector", "cbom_import")
        language = prop_map.get("latticeshift:language", "cbom")

        evidence = comp.get("evidence") or {}
        occurrences = evidence.get("occurrences") if isinstance(evidence, dict) else None
        if not isinstance(occurrences, list) or not occurrences:
            occurrences = [{"location": str(comp.get("bom-ref", "cbom")), "line": 1}]

        for occ in occurrences:
            if not isinstance(occ, dict):
                continue
            loc = str(occ.get("location", "cbom")).strip() or "cbom"
            raw_line = occ.get("line", 1)
            line = int(raw_line) if isinstance(raw_line, int) and raw_line >= 1 else 1
            seen_locations.add(loc)
            fid = make_finding_id(loc, line, algorithm, category, detector)
            findings.append(
                CryptoFinding(
                    finding_id=fid,
                    path=loc,
                    line=line,
                    language=language,
                    category=category,
                    algorithm=algorithm,
                    primitive=primitive,
                    asset_type=asset_type,
                    status=status,
                    detector=detector,
                    detail=f"Imported CycloneDX 1.6 cryptographic-asset ({algorithm}).",
                    oid=oid,
                    key_fingerprint_sha256=fingerprint,
                    nist_quantum_security_level=q_level,
                )
            )

    unique = {f.finding_id: f for f in findings}
    ordered = tuple(
        sorted(
            unique.values(),
            key=lambda f: (f.path, f.line, f.algorithm, f.category, f.detector),
        )
    )
    return ScanResult(
        target=target_label,
        files_scanned=len(seen_locations),
        findings=ordered,
    )

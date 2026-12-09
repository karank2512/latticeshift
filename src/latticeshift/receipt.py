"""Tamper-evident SHA-256 verification receipt emitter and verifier.

Generates deterministic `LATTICESHIFT-RECEIPT.json` and PR-ready
`LATTICESHIFT-RECEIPT.md` artifacts stamped `REQUIRES-CRYPTO-REVIEW`
(never auto-merging). `verify_receipt` recomputes both the canonical receipt
digest and the live SHA-256 hash of every verified file on disk.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from latticeshift import __version__
from latticeshift.doctor import resolve_openssl
from latticeshift.oracles import OracleResult
from latticeshift.oracles.policy_oracle import CBOMDiff

RECEIPT_SCHEMA_VERSION = "1.0"
REVIEW_GATE_HEADER = "REQUIRES-CRYPTO-REVIEW"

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

_SKIP_FILENAMES: frozenset[str] = frozenset(
    {
        "LATTICESHIFT-RECEIPT.json",
        "LATTICESHIFT-RECEIPT.md",
    }
)

EXPLICIT_NON_GOALS: tuple[str, ...] = (
    "No side-channel timing, cache, or power analysis.",
    "No hardware fault-injection testing.",
    "No FIPS 140-3 CMVP cryptographic module certification.",
    "No automatic pull request merge or production KMS/HSM key rotation.",
)


@dataclass(frozen=True, slots=True)
class ReceiptVerificationResult:
    """Result of verifying a tamper-evident LATTICESHIFT-RECEIPT.json file."""

    valid: bool
    receipt_sha256: str
    files_checked: int
    errors: tuple[str, ...]

    @property
    def exit_code(self) -> int:
        return 0 if self.valid else 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "receipt_sha256": self.receipt_sha256,
            "files_checked": self.files_checked,
            "errors": list(self.errors),
        }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _collect_verified_files(target: Path) -> list[dict[str, str]]:
    root = target.resolve()
    if not root.exists():
        raise FileNotFoundError(f"Receipt target does not exist: {target}")
    if root.is_file():
        return [{"path": root.name, "sha256": _sha256_file(root)}]

    entries: list[dict[str, str]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.name in _SKIP_FILENAMES:
            continue
        rel = path.relative_to(root).as_posix()
        entries.append({"path": rel, "sha256": _sha256_file(path)})
    return entries


def compute_file_chain_sha256(verified_files: list[dict[str, str]]) -> str:
    """Compute a deterministic running SHA-256 hash chain over verified files."""
    chain = "0" * 64
    for entry in sorted(verified_files, key=lambda e: e["path"]):
        step = f"{chain}|{entry['path']}|{entry['sha256']}".encode()
        chain = hashlib.sha256(step).hexdigest()
    return chain


def compute_receipt_sha256(body: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest of a receipt body (excluding receipt_sha256)."""
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_receipt(
    target: Path | str,
    *,
    profile_id: str,
    oracles: dict[str, OracleResult],
    cbom_diff: CBOMDiff | None = None,
    openssl_version: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic, hash-chained verification receipt dictionary."""
    root = Path(target).resolve()
    verified_files = _collect_verified_files(root)
    file_chain = compute_file_chain_sha256(verified_files)

    if openssl_version is None:
        info = resolve_openssl()
        openssl_version = info.version_string or "unavailable"

    oracle_dicts = {name: res.to_dict() for name, res in sorted(oracles.items())}
    verdicts = [res.verdict for res in oracles.values()]
    if any(v == "FAIL" for v in verdicts):
        overall = "FAIL"
    elif any(v == "BLOCKED" for v in verdicts) or not verdicts:
        overall = "BLOCKED"
    else:
        overall = "PASS"

    body: dict[str, Any] = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "tool_version": __version__,
        "review_gate": REVIEW_GATE_HEADER,
        "auto_merge_allowed": False,
        "profile_id": profile_id,
        "target": str(root),
        "openssl_version": openssl_version,
        "overall_verdict": overall,
        "oracles": oracle_dicts,
        "cbom_diff": cbom_diff.to_dict() if cbom_diff is not None else None,
        "verified_files": verified_files,
        "file_chain_sha256": file_chain,
        "not_verified": list(EXPLICIT_NON_GOALS),
    }
    digest = compute_receipt_sha256(body)
    return {**body, "receipt_sha256": digest}


def render_receipt_markdown(receipt: dict[str, Any]) -> str:
    """Render a PR-ready ASCII Markdown verification receipt."""
    lines: list[str] = [
        f"# LatticeShift Verification Receipt ({receipt['review_gate']})",
        "",
        f"* **Overall Verdict:** `{receipt['overall_verdict']}`",
        f"* **Profile:** `{receipt['profile_id']}`",
        f"* **OpenSSL Reference Peer:** `{receipt['openssl_version']}`",
        f"* **Verified Files:** `{len(receipt['verified_files'])}`",
        f"* **File Chain SHA-256:** `{receipt['file_chain_sha256']}`",
        f"* **Receipt SHA-256:** `{receipt['receipt_sha256']}`",
        f"* **Auto-Merge Allowed:** `{receipt['auto_merge_allowed']}` "
        "(human cryptographic review required)",
        "",
        "## Oracle Verdicts",
        "",
        "| Oracle | Verdict | Passed | Failed | Blocked |",
        "| :--- | :--- | ---: | ---: | ---: |",
    ]
    for name, oracle_data in sorted(receipt.get("oracles", {}).items()):
        summary = oracle_data.get("summary", {})
        lines.append(
            f"| `{name}` | `{oracle_data.get('verdict', 'UNKNOWN')}` | "
            f"{summary.get('passed', 0)} | {summary.get('failed', 0)} | "
            f"{summary.get('blocked', 0)} |"
        )

    cbom_diff = receipt.get("cbom_diff")
    if isinstance(cbom_diff, dict):
        ds = cbom_diff.get("summary", {})
        lines.extend(
            [
                "",
                "## Before/After CBOM Diff",
                "",
                f"* Eliminated vulnerable/draft findings: `{ds.get('eliminated', 0)}`",
                f"* Migrated to hybrid PQC: `{ds.get('migrated_to_hybrid', 0)}`",
                f"* Migrated to pure PQC: `{ds.get('migrated_to_pqc', 0)}`",
                f"* Remaining classical findings: `{ds.get('remaining_classical', 0)}`",
                f"* Newly introduced violations: `{ds.get('newly_introduced_violations', 0)}`",
            ]
        )

    lines.extend(["", "## Explicit Non-Goals (Not Verified)", ""])
    for item in receipt.get("not_verified", EXPLICIT_NON_GOALS):
        lines.append(f"* {item}")

    return "\n".join(lines) + "\n"


def write_receipt(
    receipt: dict[str, Any],
    json_path: Path | str,
    *,
    md_path: Path | str | None = None,
) -> tuple[Path, Path | None]:
    """Write `LATTICESHIFT-RECEIPT.json` and optionally `LATTICESHIFT-RECEIPT.md`."""
    jp = Path(json_path)
    jp.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    mp: Path | None = None
    if md_path is not None:
        mp = Path(md_path)
        mp.write_text(render_receipt_markdown(receipt), encoding="utf-8")
    return jp, mp


def verify_receipt(
    receipt_path: Path | str,
    *,
    root_dir: Path | str | None = None,
) -> ReceiptVerificationResult:
    """Verify receipt SHA-256 integrity and recompute every verified file hash on disk."""
    rp = Path(receipt_path)
    if not rp.is_file():
        return ReceiptVerificationResult(
            valid=False,
            receipt_sha256="",
            files_checked=0,
            errors=(f"RECEIPT_NOT_FOUND: {rp}",),
        )

    try:
        data = json.loads(rp.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return ReceiptVerificationResult(
            valid=False,
            receipt_sha256="",
            files_checked=0,
            errors=(f"RECEIPT_PARSE_ERROR: {exc}",),
        )

    if not isinstance(data, dict) or "receipt_sha256" not in data:
        return ReceiptVerificationResult(
            valid=False,
            receipt_sha256="",
            files_checked=0,
            errors=("RECEIPT_SCHEMA_INVALID: missing receipt_sha256",),
        )

    errors: list[str] = []
    recorded_digest = str(data["receipt_sha256"])
    body = {k: v for k, v in data.items() if k != "receipt_sha256"}
    expected_digest = compute_receipt_sha256(body)
    if recorded_digest != expected_digest:
        errors.append(
            f"RECEIPT_DIGEST_MISMATCH: recorded={recorded_digest} computed={expected_digest}"
        )

    verified_files = data.get("verified_files", [])
    if not isinstance(verified_files, list):
        errors.append("RECEIPT_SCHEMA_INVALID: verified_files must be a list")
        verified_files = []

    expected_chain = compute_file_chain_sha256(verified_files)
    if data.get("file_chain_sha256") != expected_chain:
        errors.append(
            f"FILE_CHAIN_MISMATCH: recorded={data.get('file_chain_sha256')} "
            f"computed={expected_chain}"
        )

    target_root = (
        Path(root_dir).resolve()
        if root_dir is not None
        else Path(str(data.get("target", ""))).resolve()
    )
    files_checked = 0
    for entry in verified_files:
        if not isinstance(entry, dict) or "path" not in entry or "sha256" not in entry:
            errors.append("RECEIPT_SCHEMA_INVALID: malformed verified_files entry")
            continue
        rel = str(entry["path"])
        recorded_hash = str(entry["sha256"])
        file_path = target_root if target_root.is_file() else target_root / rel
        if not file_path.is_file():
            errors.append(f"VERIFIED_FILE_MISSING: {rel}")
            continue
        files_checked += 1
        actual_hash = _sha256_file(file_path)
        if actual_hash != recorded_hash:
            errors.append(
                f"VERIFIED_FILE_MODIFIED: {rel} recorded={recorded_hash} actual={actual_hash}"
            )

    return ReceiptVerificationResult(
        valid=len(errors) == 0,
        receipt_sha256=recorded_digest,
        files_checked=files_checked,
        errors=tuple(errors),
    )

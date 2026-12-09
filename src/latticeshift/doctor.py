"""Read-only environment diagnostics for local OpenSSL 3.5+/4.0 PQC availability.

This module never writes files, temporary keys, or configuration to host storage.
All checks execute read-only OpenSSL CLI inspection subcommands with strict timeouts.
"""

from __future__ import annotations

import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MIN_OPENSSL_VERSION: tuple[int, int, int] = (3, 5, 0)
_SUBPROCESS_TIMEOUT_SECONDS = 5

_FALLBACK_OPENSSL_PATHS: tuple[str, ...] = (
    "/opt/homebrew/bin/openssl",
    "/opt/homebrew/opt/openssl@3/bin/openssl",
    "/usr/local/bin/openssl",
    "/usr/local/opt/openssl@3/bin/openssl",
)

TRACKED_KEMS: tuple[str, ...] = ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")
TRACKED_SIGNATURES: tuple[str, ...] = (
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-256s",
)
TRACKED_TLS_GROUPS: tuple[str, ...] = (
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
)

REQUIRED_DOCTOR_ALGORITHMS: tuple[str, ...] = (
    "ML-KEM-1024",
    "ML-DSA-87",
    "X25519MLKEM768",
)

_OPENSSL_VERSION_RE = re.compile(r"\bOpenSSL\s+(\d+)\.(\d+)\.(\d+)")


@dataclass(frozen=True, slots=True)
class OpenSSLInfo:
    """Detected local OpenSSL binary and version metadata."""

    binary: str | None
    version_raw: str | None
    version_tuple: tuple[int, int, int] | None
    meets_minimum: bool

    @property
    def version_string(self) -> str | None:
        if self.version_tuple is None:
            return None
        return ".".join(str(part) for part in self.version_tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "binary": self.binary,
            "version_raw": self.version_raw,
            "version": self.version_string,
            "meets_minimum": self.meets_minimum,
            "minimum_version": ".".join(str(part) for part in MIN_OPENSSL_VERSION),
        }


@dataclass(frozen=True, slots=True)
class DoctorReport:
    """Structured result of `latticeshift doctor`."""

    status: str  # "ok" or "error"
    python_version: str
    openssl: OpenSSLInfo
    algorithms: dict[str, bool]
    required_checks: dict[str, bool]
    profiles_ready: dict[str, bool]
    errors: tuple[str, ...]
    writes_host_state: bool = False

    @property
    def exit_code(self) -> int:
        return 0 if self.status == "ok" else 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "python_version": self.python_version,
            "openssl": self.openssl.to_dict(),
            "algorithms": self.algorithms,
            "required_checks": self.required_checks,
            "profiles_ready": self.profiles_ready,
            "errors": list(self.errors),
            "writes_host_state": self.writes_host_state,
        }


def parse_openssl_version(version_output: str) -> tuple[int, int, int] | None:
    """Extract (major, minor, patch) from `openssl version` output.

    Returns None for LibreSSL or unparseable strings.
    """
    match = _OPENSSL_VERSION_RE.search(version_output)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _run_readonly_cmd(args: list[str]) -> tuple[int, str, str]:
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            check=False,
            timeout=_SUBPROCESS_TIMEOUT_SECONDS,
        )
        return completed.returncode, completed.stdout, completed.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", str(exc)


def _probe_openssl_binary(binary: str) -> OpenSSLInfo:
    rc, stdout, stderr = _run_readonly_cmd([binary, "version"])
    raw = (stdout or stderr).strip() or None
    if rc != 0 or raw is None:
        return OpenSSLInfo(
            binary=binary,
            version_raw=raw,
            version_tuple=None,
            meets_minimum=False,
        )
    parsed = parse_openssl_version(raw)
    meets_min = parsed is not None and parsed >= MIN_OPENSSL_VERSION
    return OpenSSLInfo(
        binary=binary,
        version_raw=raw,
        version_tuple=parsed,
        meets_minimum=meets_min,
    )


def resolve_openssl(explicit_binary: str | None = None) -> OpenSSLInfo:
    """Locate a local OpenSSL binary without modifying host state."""
    if explicit_binary is not None:
        return _probe_openssl_binary(explicit_binary)

    candidates: list[str] = []
    from_path = shutil.which("openssl")
    if from_path is not None:
        candidates.append(from_path)
    for fallback in _FALLBACK_OPENSSL_PATHS:
        if fallback not in candidates and Path(fallback).is_file():
            candidates.append(fallback)

    if not candidates:
        return OpenSSLInfo(
            binary=None,
            version_raw=None,
            version_tuple=None,
            meets_minimum=False,
        )

    best_info: OpenSSLInfo | None = None
    for candidate in candidates:
        info = _probe_openssl_binary(candidate)
        if info.meets_minimum:
            return info
        if best_info is None:
            best_info = info
    assert best_info is not None
    return best_info


def _tokenize_algorithm_listing(output: str) -> set[str]:
    """Extract normalized algorithm names from `openssl list` output."""
    tokens: set[str] = set()
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        # Remove provider suffix like " @ default".
        head = stripped.split("@", 1)[0].strip()
        if head.startswith("{") and head.endswith("}"):
            head = head[1:-1]
        for part in re.split(r"[,:\s]+", head):
            token = part.strip()
            if token:
                tokens.add(token.lower())
    return tokens


def _tokenize_tls_groups(output: str) -> set[str]:
    """Extract normalized TLS group names from `openssl list -tls-groups` output."""
    tokens: set[str] = set()
    for line in output.splitlines():
        for part in re.split(r"[:,\s]+", line.strip()):
            token = part.strip()
            if token:
                tokens.add(token.lower())
    return tokens


def run_doctor(openssl_binary: str | None = None) -> DoctorReport:
    """Run read-only environment checks for OpenSSL >= 3.5 and PQC algorithms."""
    python_ver = platform.python_version()
    openssl_info = resolve_openssl(openssl_binary)
    errors: list[str] = []

    kem_tokens: set[str] = set()
    sig_tokens: set[str] = set()
    group_tokens: set[str] = set()

    if openssl_info.binary is None:
        errors.append("OpenSSL binary not found on PATH or standard Homebrew paths.")
    elif not openssl_info.meets_minimum:
        errors.append(
            f"OpenSSL >= 3.5.0 is required; detected: {openssl_info.version_raw or 'unknown'} "
            f"at {openssl_info.binary}."
        )
    else:
        rc_kem, out_kem, err_kem = _run_readonly_cmd(
            [openssl_info.binary, "list", "-kem-algorithms"]
        )
        if rc_kem == 0:
            kem_tokens = _tokenize_algorithm_listing(out_kem)
        else:
            errors.append(f"Failed to query KEM algorithms: {err_kem.strip()}")

        rc_sig, out_sig, err_sig = _run_readonly_cmd(
            [openssl_info.binary, "list", "-signature-algorithms"]
        )
        if rc_sig == 0:
            sig_tokens = _tokenize_algorithm_listing(out_sig)
        else:
            errors.append(f"Failed to query signature algorithms: {err_sig.strip()}")

        rc_grp, out_grp, err_grp = _run_readonly_cmd(
            [openssl_info.binary, "list", "-tls-groups"]
        )
        if rc_grp == 0:
            group_tokens = _tokenize_tls_groups(out_grp)
        else:
            errors.append(f"Failed to query TLS groups: {err_grp.strip()}")

    algorithms: dict[str, bool] = {}
    for alg in TRACKED_KEMS:
        algorithms[alg] = alg.lower() in kem_tokens
    for alg in TRACKED_SIGNATURES:
        algorithms[alg] = alg.lower() in sig_tokens
    for grp in TRACKED_TLS_GROUPS:
        algorithms[grp] = grp.lower() in group_tokens

    required_checks: dict[str, bool] = {
        "openssl_min_version": openssl_info.meets_minimum,
        **{alg: algorithms.get(alg, False) for alg in REQUIRED_DOCTOR_ALGORITHMS},
    }
    for alg in REQUIRED_DOCTOR_ALGORITHMS:
        if openssl_info.meets_minimum and not algorithms.get(alg, False):
            errors.append(f"Required PQC algorithm unavailable in local OpenSSL: {alg}")

    profiles_ready: dict[str, bool] = {
        "cnsa-2.0": (
            openssl_info.meets_minimum
            and algorithms.get("ML-KEM-1024", False)
            and algorithms.get("ML-DSA-87", False)
            and algorithms.get("SecP384r1MLKEM1024", False)
        ),
        "nist-hybrid-2027": (
            openssl_info.meets_minimum
            and algorithms.get("ML-KEM-768", False)
            and algorithms.get("ML-DSA-65", False)
            and algorithms.get("X25519MLKEM768", False)
        ),
    }

    status = "ok" if all(required_checks.values()) and not errors else "error"
    return DoctorReport(
        status=status,
        python_version=python_ver,
        openssl=openssl_info,
        algorithms=algorithms,
        required_checks=required_checks,
        profiles_ready=profiles_ready,
        errors=tuple(errors),
        writes_host_state=False,
    )


def format_doctor_text(report: DoctorReport) -> str:
    """Render a concise ASCII human-readable summary of a DoctorReport."""
    lines: list[str] = [
        f"LatticeShift Doctor: {report.status.upper()}",
        f"Python: {report.python_version}",
        f"OpenSSL: {report.openssl.version_raw or 'not found'} ({report.openssl.binary or 'n/a'})",
        f"OpenSSL >= 3.5.0: {'PASS' if report.openssl.meets_minimum else 'FAIL'}",
        "Required PQC algorithms:",
    ]
    for alg in REQUIRED_DOCTOR_ALGORITHMS:
        state = "PASS" if report.algorithms.get(alg, False) else "FAIL"
        lines.append(f"  {alg}: {state}")
    lines.append("Profiles ready:")
    for profile_id, ready in report.profiles_ready.items():
        lines.append(f"  {profile_id}: {'READY' if ready else 'NOT_READY'}")
    if report.errors:
        lines.append("Errors:")
        for err in report.errors:
            lines.append(f"  * {err}")
    return "\n".join(lines)

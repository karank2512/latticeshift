"""Command-line entry point for LatticeShift."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from latticeshift import __version__
from latticeshift.cbom import export_cbom
from latticeshift.doctor import format_doctor_text, run_doctor
from latticeshift.planner import compile_plan_from_cbom, compile_plan_from_path
from latticeshift.profiles import DEFAULT_PROFILE_ID, get_profile, list_profiles
from latticeshift.registry import get_algorithm, list_algorithms
from latticeshift.scanner import ScanResult, scan_path


def _emit_output(text: str, output_path: str | None) -> None:
    if output_path is not None:
        Path(output_path).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)


def _format_scan_text(result: ScanResult) -> str:
    lines: list[str] = [
        f"LatticeShift Scan: {result.target}",
        f"Files scanned: {result.files_scanned}",
        f"Total findings: {len(result.findings)} "
        f"(vulnerable={len(result.vulnerable_findings)}, "
        f"private_keys_redacted={len(result.private_key_findings)}, "
        f"pqc_standardized={len(result.pqc_findings)})",
    ]
    for f in result.findings:
        extra = (
            f" sha256={f.key_fingerprint_sha256}"
            if f.key_fingerprint_sha256 is not None
            else ""
        )
        lines.append(
            f"  {f.path}:{f.line} [{f.status}] {f.algorithm} ({f.category}, {f.detector}){extra}"
        )
    return "\n".join(lines)


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = run_doctor(openssl_binary=args.openssl)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(format_doctor_text(report))
    return report.exit_code


def _cmd_scan(args: argparse.Namespace) -> int:
    try:
        result = scan_path(args.target)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.format == "cbom":
        payload = json.dumps(export_cbom(result), indent=2, sort_keys=True)
        _emit_output(payload, args.output)
    elif args.format == "json":
        payload = json.dumps(result.to_dict(), indent=2, sort_keys=True)
        _emit_output(payload, args.output)
    else:
        _emit_output(_format_scan_text(result), args.output)
    return 0


def _cmd_plan(args: argparse.Namespace) -> int:
    if bool(args.cbom) == bool(args.target):
        print("Error: specify exactly one of --cbom PATH or --target PATH", file=sys.stderr)
        return 2
    try:
        if args.cbom:
            plan = compile_plan_from_cbom(args.cbom, profile_id=args.profile)
        else:
            plan = compile_plan_from_path(args.target, profile_id=args.profile)
    except (FileNotFoundError, KeyError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    payload = json.dumps(plan.to_dict(), indent=2, sort_keys=True)
    _emit_output(payload, args.output)
    return 0


def _cmd_registry(args: argparse.Namespace) -> int:
    if args.algorithm:
        spec = get_algorithm(args.algorithm)
        if spec is None:
            print(f"Error: unknown algorithm {args.algorithm!r}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(spec.to_dict(), indent=2, sort_keys=True))
        else:
            pk = spec.public_key_budget()
            print(f"{spec.name} ({spec.standard}, category {spec.security_category})")
            if spec.oid:
                print(f"  OID: {spec.oid} ({spec.oid_name})")
            print(
                f"  Public key: raw={pk.raw_bytes} B, b64={pk.base64_chars} chars"
                + (f", spki_pem={pk.pem_bytes} B" if pk.pem_bytes else "")
            )
            if spec.ciphertext_bytes is not None:
                ct = spec.ciphertext_budget()
                assert ct is not None
                print(f"  Ciphertext/share: raw={ct.raw_bytes} B, b64={ct.base64_chars} chars")
            if spec.signature_bytes is not None:
                sig = spec.signature_budget()
                assert sig is not None
                print(
                    f"  Signature: raw={sig.raw_bytes} B, b64={sig.base64_chars} chars, "
                    f"jwt_min={spec.jwt_budget()} chars"
                )
        return 0

    specs = list_algorithms(kind=args.kind)
    if args.json:
        print(json.dumps([spec.to_dict() for spec in specs], indent=2, sort_keys=True))
    else:
        for spec in specs:
            oid_text = spec.oid or (
                f"TLS 0x{spec.tls_codepoint:04X}" if spec.tls_codepoint is not None else "n/a"
            )
            print(f"{spec.name:20s} {spec.standard:10s} cat={spec.security_category} {oid_text}")
    return 0


def _cmd_profiles(args: argparse.Namespace) -> int:
    if args.profile:
        try:
            profile = get_profile(args.profile)
        except KeyError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(profile.to_dict(), indent=2, sort_keys=True))
        else:
            print(f"{profile.profile_id} ({profile.display_name})")
            print(f"  Default KEM: {profile.default_kem}")
            print(f"  Default Signature: {profile.default_signature}")
            print(f"  Default TLS Group: {profile.default_tls_group}")
            print(f"  Classical fallback allowed: {profile.allow_classical_fallback}")
        return 0

    profiles = list_profiles()
    if args.json:
        print(json.dumps([p.to_dict() for p in profiles], indent=2, sort_keys=True))
    else:
        for profile in profiles:
            print(
                f"{profile.profile_id:18s} kem={profile.default_kem:12s} "
                f"sig={profile.default_signature:10s} tls={profile.default_tls_group}"
            )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="latticeshift",
        description="Deterministic cryptographic verification oracles for PQC migrations.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"latticeshift {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Verify local OpenSSL >= 3.5 PQC algorithm availability without writing host state.",
    )
    doctor_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    doctor_parser.add_argument(
        "--openssl",
        default=None,
        help="Explicit path to an OpenSSL binary to inspect.",
    )
    doctor_parser.set_defaults(func=_cmd_doctor)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a file or repository for classical/PQC crypto and emit JSON or CycloneDX CBOM.",
    )
    scan_parser.add_argument(
        "target",
        help="Path to the repository or file to scan.",
    )
    scan_parser.add_argument(
        "--format",
        choices=("cbom", "json", "text"),
        default="json",
        help="Output format (default: json).",
    )
    scan_parser.add_argument(
        "--output",
        default=None,
        help="Optional output file path (defaults to stdout).",
    )
    scan_parser.set_defaults(func=_cmd_scan)

    plan_parser = subparsers.add_parser(
        "plan",
        help="Compile a migration plan from a CycloneDX 1.6+ CBOM or target path.",
    )
    plan_parser.add_argument(
        "--cbom",
        default=None,
        help="Path to a CycloneDX 1.6+ CBOM JSON file.",
    )
    plan_parser.add_argument(
        "--target",
        default=None,
        help="Path to a repository or file to scan directly.",
    )
    plan_parser.add_argument(
        "--profile",
        default=DEFAULT_PROFILE_ID,
        help=f"Target compliance profile (default: {DEFAULT_PROFILE_ID}).",
    )
    plan_parser.add_argument(
        "--output",
        default=None,
        help="Optional output file path for migration-plan.json (defaults to stdout).",
    )
    plan_parser.set_defaults(func=_cmd_plan)

    registry_parser = subparsers.add_parser(
        "registry",
        help="Inspect exact FIPS 203/204/205 and hybrid byte budgets and OIDs.",
    )
    registry_parser.add_argument(
        "--algorithm",
        default=None,
        help="Inspect a single algorithm by name, TLS group, or OID.",
    )
    registry_parser.add_argument(
        "--kind",
        choices=("kem", "signature", "hybrid_kem"),
        default=None,
        help="Filter listed algorithms by kind.",
    )
    registry_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    registry_parser.set_defaults(func=_cmd_registry)

    profiles_parser = subparsers.add_parser(
        "profiles",
        help="Inspect compliance profiles (cnsa-2.0, nist-hybrid-2027).",
    )
    profiles_parser.add_argument(
        "--profile",
        default=None,
        help="Inspect a single compliance profile by ID.",
    )
    profiles_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    profiles_parser.set_defaults(func=_cmd_profiles)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

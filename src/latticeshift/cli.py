"""Command-line entry point for LatticeShift."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from latticeshift import __version__
from latticeshift.doctor import format_doctor_text, run_doctor
from latticeshift.profiles import get_profile, list_profiles
from latticeshift.registry import get_algorithm, list_algorithms


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = run_doctor(openssl_binary=args.openssl)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(format_doctor_text(report))
    return report.exit_code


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

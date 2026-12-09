"""Command-line entry point for LatticeShift."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from latticeshift import __version__
from latticeshift.battery import (
    default_manifest_path,
    format_markdown,
    run_battery,
    write_results,
)
from latticeshift.cbom import export_cbom
from latticeshift.doctor import format_doctor_text, run_doctor
from latticeshift.mcp_server import run_verification_suite, serve_stdio
from latticeshift.planner import compile_plan_from_cbom, compile_plan_from_path
from latticeshift.profiles import DEFAULT_PROFILE_ID, get_profile, list_profiles
from latticeshift.receipt import build_receipt, verify_receipt, write_receipt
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


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        oracles, cbom_diff = run_verification_suite(
            args.target,
            profile_id=args.profile,
            before_cbom=args.before_cbom,
            adapter_module=args.adapter,
            exec_adapter=args.exec_adapter,
            tls_host=args.tls_host,
            tls_port=args.tls_port,
            strict_no_fallback=args.strict_no_fallback,
            run_acvp=args.acvp,
        )
    except (FileNotFoundError, KeyError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    verdicts = [res.verdict for res in oracles.values()]
    if any(v == "FAIL" for v in verdicts):
        overall = "FAIL"
    elif any(v == "BLOCKED" for v in verdicts) or not verdicts:
        overall = "BLOCKED"
    else:
        overall = "PASS"

    payload = {
        "profile_id": args.profile,
        "target": args.target,
        "overall_verdict": overall,
        "oracles": {k: v.to_dict() for k, v in sorted(oracles.items())},
        "cbom_diff": cbom_diff.to_dict() if cbom_diff is not None else None,
    }

    if args.receipt_json:
        receipt = build_receipt(
            args.target,
            profile_id=args.profile,
            oracles=oracles,
            cbom_diff=cbom_diff,
        )
        write_receipt(receipt, args.receipt_json, md_path=args.receipt_md)

    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"LatticeShift Verify ({args.profile}): {overall}")
        for name, res in sorted(oracles.items()):
            print(
                f"  {name}: {res.verdict} "
                f"(passed={res.summary['passed']}, failed={res.summary['failed']}, "
                f"blocked={res.summary['blocked']})"
            )
            for chk in res.checks:
                if chk.verdict != "PASS":
                    print(f"    [{chk.verdict}] {chk.code}: {chk.message}")
    return 0 if overall == "PASS" else 1


def _cmd_receipt(args: argparse.Namespace) -> int:
    if bool(args.verify) == bool(args.emit):
        print("Error: specify exactly one of --verify PATH or --emit TARGET", file=sys.stderr)
        return 2

    if args.verify:
        vr = verify_receipt(args.verify, root_dir=args.root)
        if args.json:
            print(json.dumps(vr.to_dict(), indent=2, sort_keys=True))
        else:
            status = "VALID" if vr.valid else "INVALID"
            print(
                f"LatticeShift Receipt Verify: {status} "
                f"(files_checked={vr.files_checked}, sha256={vr.receipt_sha256})"
            )
            for err in vr.errors:
                print(f"  * {err}")
        return vr.exit_code

    try:
        oracles, cbom_diff = run_verification_suite(
            args.emit,
            profile_id=args.profile,
            before_cbom=args.before_cbom,
            adapter_module=args.adapter,
            exec_adapter=args.exec_adapter,
            tls_host=args.tls_host,
            tls_port=args.tls_port,
            strict_no_fallback=args.strict_no_fallback,
            run_acvp=args.acvp,
        )
        receipt = build_receipt(
            args.emit,
            profile_id=args.profile,
            oracles=oracles,
            cbom_diff=cbom_diff,
        )
    except (FileNotFoundError, KeyError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    json_out = args.json_out or "LATTICESHIFT-RECEIPT.json"
    write_receipt(receipt, json_out, md_path=args.md_out)
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        print(
            f"Wrote receipt {json_out} (verdict={receipt['overall_verdict']}, "
            f"sha256={receipt['receipt_sha256']})"
        )
    return 0 if receipt["overall_verdict"] == "PASS" else 1


def _cmd_battery(args: argparse.Namespace) -> int:
    manifest = args.manifest or default_manifest_path()
    if manifest is None:
        print("Error: no bundled battery manifest found; pass --manifest PATH", file=sys.stderr)
        return 2
    try:
        results = run_battery(manifest)
    except (FileNotFoundError, KeyError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    json_path, md_path = write_results(results, args.out_dir)
    if args.json:
        print(json.dumps(results, indent=2, sort_keys=True))
    else:
        print(format_markdown(results))
        print(f"Wrote {json_path} and {md_path}")
    return 0 if results["passed"] else 1


def _cmd_mcp(args: argparse.Namespace) -> int:
    _ = args
    return serve_stdio()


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
    doctor_parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    doctor_parser.add_argument("--openssl", default=None, help="Explicit path to OpenSSL binary.")
    doctor_parser.set_defaults(func=_cmd_doctor)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a file or repository for classical/PQC crypto and emit JSON or CycloneDX CBOM.",
    )
    scan_parser.add_argument("target", help="Path to the repository or file to scan.")
    scan_parser.add_argument(
        "--format",
        choices=("cbom", "json", "text"),
        default="json",
        help="Output format (default: json).",
    )
    scan_parser.add_argument("--output", default=None, help="Optional output file path.")
    scan_parser.set_defaults(func=_cmd_scan)

    plan_parser = subparsers.add_parser(
        "plan",
        help="Compile a migration plan from a CycloneDX 1.6+ CBOM or target path.",
    )
    plan_parser.add_argument("--cbom", default=None, help="Path to CycloneDX 1.6+ CBOM JSON.")
    plan_parser.add_argument("--target", default=None, help="Path to scan directly.")
    plan_parser.add_argument(
        "--profile",
        default=DEFAULT_PROFILE_ID,
        help=f"Target compliance profile (default: {DEFAULT_PROFILE_ID}).",
    )
    plan_parser.add_argument("--output", default=None, help="Optional output file path.")
    plan_parser.set_defaults(func=_cmd_plan)

    verify_parser = subparsers.add_parser(
        "verify",
        help="Run deterministic verification oracles (C, D, plus optional A and B).",
    )
    verify_parser.add_argument("target", help="Path to target repository or file.")
    verify_parser.add_argument(
        "--profile",
        default=DEFAULT_PROFILE_ID,
        help=f"Target compliance profile (default: {DEFAULT_PROFILE_ID}).",
    )
    verify_parser.add_argument("--before-cbom", default=None, help="Baseline CBOM JSON for diff.")
    verify_parser.add_argument("--adapter", default=None, help="Python adapter path for A/B.")
    verify_parser.add_argument(
        "--exec-adapter",
        action="store_true",
        help="Explicitly opt in to executing dynamic adapter subprocesses.",
    )
    verify_parser.add_argument("--acvp", action="store_true", help="Run bundled NIST ACVP KATs.")
    verify_parser.add_argument("--tls-host", default=None, help="TLS endpoint host for Oracle B.")
    verify_parser.add_argument("--tls-port", type=int, default=None, help="TLS endpoint port.")
    verify_parser.add_argument(
        "--strict-no-fallback",
        action="store_true",
        default=None,
        help="Reject classical X25519 TLS fallback even on hybrid profiles.",
    )
    verify_parser.add_argument("--receipt-json", default=None, help="Write receipt JSON path.")
    verify_parser.add_argument("--receipt-md", default=None, help="Write receipt Markdown path.")
    verify_parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    verify_parser.set_defaults(func=_cmd_verify)

    receipt_parser = subparsers.add_parser(
        "receipt",
        help="Emit or verify tamper-evident LATTICESHIFT-RECEIPT.json artifacts.",
    )
    receipt_parser.add_argument(
        "--verify",
        default=None,
        help="Verify an existing LATTICESHIFT-RECEIPT.json file.",
    )
    receipt_parser.add_argument("--root", default=None, help="Override target root during verify.")
    receipt_parser.add_argument("--emit", default=None, help="Run oracles on TARGET and emit.")
    receipt_parser.add_argument("--profile", default=DEFAULT_PROFILE_ID)
    receipt_parser.add_argument("--before-cbom", default=None)
    receipt_parser.add_argument("--adapter", default=None)
    receipt_parser.add_argument("--exec-adapter", action="store_true")
    receipt_parser.add_argument("--acvp", action="store_true")
    receipt_parser.add_argument("--tls-host", default=None)
    receipt_parser.add_argument("--tls-port", type=int, default=None)
    receipt_parser.add_argument("--strict-no-fallback", action="store_true", default=None)
    receipt_parser.add_argument("--json-out", default=None)
    receipt_parser.add_argument("--md-out", default=None)
    receipt_parser.add_argument("--json", action="store_true")
    receipt_parser.set_defaults(func=_cmd_receipt)

    battery_parser = subparsers.add_parser(
        "battery",
        help="Run the offline synthetic failure-mode battery over before/after fixture pairs.",
    )
    battery_parser.add_argument(
        "--manifest",
        default=None,
        help="Battery manifest JSON (default: examples/battery/manifest.json in a checkout).",
    )
    battery_parser.add_argument(
        "--out-dir",
        default="battery-out",
        help="Directory for battery-results.json and battery-results.md (default: battery-out).",
    )
    battery_parser.add_argument("--json", action="store_true", help="Print results JSON.")
    battery_parser.set_defaults(func=_cmd_battery)

    mcp_parser = subparsers.add_parser(
        "mcp",
        help="Run the local stdio JSON-RPC 2.0 MCP server (4 deterministic tools).",
    )
    mcp_parser.set_defaults(func=_cmd_mcp)

    registry_parser = subparsers.add_parser(
        "registry",
        help="Inspect exact FIPS 203/204/205 and hybrid byte budgets and OIDs.",
    )
    registry_parser.add_argument("--algorithm", default=None)
    registry_parser.add_argument("--kind", choices=("kem", "signature", "hybrid_kem"), default=None)
    registry_parser.add_argument("--json", action="store_true")
    registry_parser.set_defaults(func=_cmd_registry)

    profiles_parser = subparsers.add_parser(
        "profiles",
        help="Inspect compliance profiles (cnsa-2.0, nist-hybrid-2027).",
    )
    profiles_parser.add_argument("--profile", default=None)
    profiles_parser.add_argument("--json", action="store_true")
    profiles_parser.set_defaults(func=_cmd_profiles)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

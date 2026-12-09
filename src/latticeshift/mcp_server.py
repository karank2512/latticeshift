"""Thin local stdio JSON-RPC 2.0 MCP server (zero third-party dependencies).

Exposes 4 deterministic tools to local coding agents (Claude Code, Codex, Cursor):
* `latticeshift_scan`: static crypto scan or CycloneDX 1.6 CBOM export
* `latticeshift_plan`: migration plan compilation under `cnsa-2.0` / `nist-hybrid-2027`
* `latticeshift_verify`: deterministic verification oracles (C and D by default;
  A and B when `exec_adapter=true` / `tls_host` is supplied)
* `latticeshift_receipt`: tamper-evident SHA-256 receipt emission and verification
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from latticeshift import __version__
from latticeshift.cbom import export_cbom
from latticeshift.oracles import OracleResult
from latticeshift.oracles.acvp import verify_acvp_ml_dsa, verify_acvp_ml_kem
from latticeshift.oracles.adapter import python_module_adapter
from latticeshift.oracles.negative import (
    verify_dsa_negative_boundaries,
    verify_kem_negative_boundaries,
)
from latticeshift.oracles.openssl_peer import verify_dsa_interop, verify_kem_interop
from latticeshift.oracles.policy_oracle import CBOMDiff, verify_policy
from latticeshift.oracles.size_oracle import verify_storage_and_wire_sizes
from latticeshift.oracles.tls_oracle import verify_tls_endpoint
from latticeshift.planner import compile_plan_from_cbom, compile_plan_from_path
from latticeshift.profiles import DEFAULT_PROFILE_ID, get_profile
from latticeshift.receipt import build_receipt, verify_receipt, write_receipt
from latticeshift.scanner import scan_path

MCP_PROTOCOL_VERSION = "2025-03-26"

TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "latticeshift_scan",
        "description": (
            "Statically scan a repository or file for classical/PQC crypto and "
            "redacted private keys, returning JSON findings or CycloneDX 1.6 CBOM."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Path to file or directory."},
                "format": {"type": "string", "enum": ["json", "cbom"], "default": "json"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "latticeshift_plan",
        "description": (
            "Compile a deterministic PQC migration plan with exact byte budgets "
            "and required verification oracles."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Path to scan directly."},
                "cbom_path": {"type": "string", "description": "Path to CycloneDX 1.6 CBOM JSON."},
                "profile": {
                    "type": "string",
                    "enum": ["cnsa-2.0", "nist-hybrid-2027"],
                    "default": DEFAULT_PROFILE_ID,
                },
            },
        },
    },
    {
        "name": "latticeshift_verify",
        "description": (
            "Run deterministic LatticeShift verification oracles (static Oracles C and D "
            "plus optional Oracle A/B when adapter_module or tls_host is provided)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Path to target repository or file."},
                "profile": {
                    "type": "string",
                    "enum": ["cnsa-2.0", "nist-hybrid-2027"],
                    "default": DEFAULT_PROFILE_ID,
                },
                "before_cbom": {"type": "string", "description": "Optional baseline CBOM JSON."},
                "adapter_module": {
                    "type": "string",
                    "description": "Optional Python adapter file/module for Oracles A and B.",
                },
                "exec_adapter": {
                    "type": "boolean",
                    "default": False,
                    "description": "Explicit opt-in to execute dynamic adapter code.",
                },
                "tls_host": {"type": "string", "description": "Optional TLS host for Oracle B."},
                "tls_port": {"type": "integer", "description": "Optional TLS port for Oracle B."},
                "strict_no_fallback": {"type": "boolean"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "latticeshift_receipt",
        "description": (
            "Emit or verify a tamper-evident SHA-256 LATTICESHIFT-RECEIPT.json "
            "stamped REQUIRES-CRYPTO-REVIEW."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["emit", "verify"], "default": "emit"},
                "target": {"type": "string", "description": "Target tree (for mode=emit)."},
                "profile": {
                    "type": "string",
                    "enum": ["cnsa-2.0", "nist-hybrid-2027"],
                    "default": DEFAULT_PROFILE_ID,
                },
                "before_cbom": {"type": "string"},
                "json_path": {"type": "string", "description": "Receipt JSON file path."},
                "md_path": {"type": "string", "description": "Optional receipt Markdown path."},
                "root_dir": {"type": "string", "description": "Optional root dir for mode=verify."},
            },
            "required": ["mode"],
        },
    },
)


def run_verification_suite(
    target: Path | str,
    *,
    profile_id: str = DEFAULT_PROFILE_ID,
    before_cbom: Path | str | None = None,
    adapter_module: Path | str | None = None,
    exec_adapter: bool = False,
    tls_host: str | None = None,
    tls_port: int | None = None,
    strict_no_fallback: bool | None = None,
    run_acvp: bool = False,
) -> tuple[dict[str, OracleResult], CBOMDiff | None]:
    """Run static Oracles C and D plus optional dynamic Oracles A and B."""
    profile = get_profile(profile_id)
    oracles: dict[str, OracleResult] = {}

    # Static Oracle C (wire, buffer, SQL DDL, ORM, cookie/JWT size budgets)
    oracles["oracle_c_size"] = verify_storage_and_wire_sizes(target, profile_id=profile.profile_id)

    # Static Oracle D (policy floor, draft-OID ban, handwritten lattice ban, CBOM diff)
    policy_res, _scan_res, cbom_diff = verify_policy(
        target,
        profile_id=profile.profile_id,
        before_cbom=before_cbom,
    )
    oracles["oracle_d_policy"] = policy_res

    # Optional dynamic Oracle A + B (adapter interop, ACVP KATs, negative boundaries)
    if adapter_module is not None:
        adapter = python_module_adapter(adapter_module, exec_adapter=exec_adapter)
        oracles["oracle_a_kem_interop"] = verify_kem_interop(adapter, profile.default_kem)
        oracles["oracle_a_dsa_interop"] = verify_dsa_interop(adapter, profile.default_signature)
        if run_acvp:
            oracles["oracle_a_acvp_ml_kem"] = verify_acvp_ml_kem(
                adapter,
                algorithm_filter=profile.default_kem,
            )
            oracles["oracle_a_acvp_ml_dsa"] = verify_acvp_ml_dsa(
                adapter,
                algorithm_filter=profile.default_signature,
            )
        oracles["oracle_b_kem_negative"] = verify_kem_negative_boundaries(
            adapter,
            profile.default_kem,
        )
        oracles["oracle_b_dsa_negative"] = verify_dsa_negative_boundaries(
            adapter,
            profile.default_signature,
        )

    # Optional Oracle B TLS endpoint probe
    if tls_host is not None and tls_port is not None:
        oracles["oracle_b_tls"] = verify_tls_endpoint(
            tls_host,
            tls_port,
            profile_id=profile.profile_id,
            strict_no_fallback=strict_no_fallback,
        )

    return oracles, cbom_diff


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "latticeshift_scan":
        target = str(arguments["target"])
        fmt = str(arguments.get("format", "json"))
        res = scan_path(target)
        return export_cbom(res) if fmt == "cbom" else res.to_dict()

    if name == "latticeshift_plan":
        profile = str(arguments.get("profile", DEFAULT_PROFILE_ID))
        cbom_path = arguments.get("cbom_path")
        target = arguments.get("target")
        if cbom_path:
            return compile_plan_from_cbom(str(cbom_path), profile_id=profile).to_dict()
        if target:
            return compile_plan_from_path(str(target), profile_id=profile).to_dict()
        raise ValueError("Specify either 'target' or 'cbom_path'.")

    if name == "latticeshift_verify":
        target = str(arguments["target"])
        profile = str(arguments.get("profile", DEFAULT_PROFILE_ID))
        oracles, cbom_diff = run_verification_suite(
            target,
            profile_id=profile,
            before_cbom=arguments.get("before_cbom"),
            adapter_module=arguments.get("adapter_module"),
            exec_adapter=bool(arguments.get("exec_adapter", False)),
            tls_host=arguments.get("tls_host"),
            tls_port=arguments.get("tls_port"),
            strict_no_fallback=arguments.get("strict_no_fallback"),
        )
        verdicts = [res.verdict for res in oracles.values()]
        if any(v == "FAIL" for v in verdicts):
            overall = "FAIL"
        elif any(v == "BLOCKED" for v in verdicts) or not verdicts:
            overall = "BLOCKED"
        else:
            overall = "PASS"
        return {
            "profile_id": profile,
            "target": target,
            "overall_verdict": overall,
            "oracles": {k: v.to_dict() for k, v in sorted(oracles.items())},
            "cbom_diff": cbom_diff.to_dict() if cbom_diff is not None else None,
        }

    if name == "latticeshift_receipt":
        mode = str(arguments.get("mode", "emit"))
        if mode == "verify":
            json_path = arguments.get("json_path")
            if not json_path:
                raise ValueError("'json_path' is required for mode='verify'.")
            vr = verify_receipt(str(json_path), root_dir=arguments.get("root_dir"))
            return vr.to_dict()

        target = arguments.get("target")
        if not target:
            raise ValueError("'target' is required for mode='emit'.")
        profile = str(arguments.get("profile", DEFAULT_PROFILE_ID))
        oracles, cbom_diff = run_verification_suite(
            str(target),
            profile_id=profile,
            before_cbom=arguments.get("before_cbom"),
        )
        receipt = build_receipt(
            str(target),
            profile_id=profile,
            oracles=oracles,
            cbom_diff=cbom_diff,
        )
        if arguments.get("json_path"):
            write_receipt(receipt, str(arguments["json_path"]), md_path=arguments.get("md_path"))
        return receipt

    raise KeyError(f"Unknown MCP tool: {name!r}")


def handle_jsonrpc_message(message: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
    req_id = message.get("id")
    method = message.get("method")
    params = message.get("params") or {}

    if not isinstance(method, str):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request: missing string method."},
        }

    # Notifications have no id and expect no response.
    if req_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "latticeshift", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": list(TOOL_DEFINITIONS)},
        }

    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params for tools/call."},
            }
        try:
            payload = _call_tool(tool_name, arguments)
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": str(exc)},
            }
        except Exception as exc:
            err_payload = {"error": str(exc)}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(err_payload, sort_keys=True)}],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [
                    {"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}
                ],
                "structuredContent": payload,
                "isError": False,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Run the newline-delimited JSON-RPC 2.0 MCP server loop over stdio."""
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout

    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
        else:
            if not isinstance(msg, dict):
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: expected JSON object."},
                }
            else:
                resp = handle_jsonrpc_message(msg)

        if resp is not None:
            out_stream.write(json.dumps(resp, separators=(",", ":"), sort_keys=True) + "\n")
            out_stream.flush()
    return 0

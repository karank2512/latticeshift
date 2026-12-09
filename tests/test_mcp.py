"""Unit tests for the pure-stdlib stdio JSON-RPC 2.0 MCP server (`latticeshift mcp`)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from latticeshift.mcp_server import handle_jsonrpc_message


def _run_mcp_session(messages: list[dict[str, object]]) -> list[dict[str, object]]:
    """Pipe newline-delimited JSON-RPC 2.0 requests into `latticeshift mcp` over stdin."""
    stdin_payload = "\n".join(json.dumps(m) for m in messages) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "latticeshift.cli", "mcp"],
        input=stdin_payload,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def test_mcp_stdio_initialize_tools_list_and_verify(tmp_path: Path) -> None:
    """Exit check (c): pipe initialize, tools/list, and tools/call into `latticeshift mcp`."""
    broken_dir = tmp_path / "broken_repo"
    broken_dir.mkdir()
    (broken_dir / "kem.py").write_text('KEM = "ML-KEM-512"\nOLD = "Kyber768"\n', encoding="utf-8")
    (broken_dir / "schema.sql").write_text(
        "CREATE TABLE users (public_key VARCHAR(512));\n",
        encoding="utf-8",
    )

    clean_dir = tmp_path / "clean_repo"
    clean_dir.mkdir()
    (clean_dir / "kem.py").write_text('KEM = "ML-KEM-1024"\nSIG = "ML-DSA-87"\n', encoding="utf-8")
    (clean_dir / "schema.sql").write_text(
        "CREATE TABLE users (public_key TEXT);\n",
        encoding="utf-8",
    )

    receipt_json = tmp_path / "LATTICESHIFT-RECEIPT.json"

    responses = _run_mcp_session(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "latticeshift_verify",
                    "arguments": {"target": str(broken_dir), "profile": "cnsa-2.0"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "latticeshift_verify",
                    "arguments": {"target": str(clean_dir), "profile": "cnsa-2.0"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "latticeshift_scan",
                    "arguments": {"target": str(broken_dir), "format": "cbom"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "latticeshift_plan",
                    "arguments": {"target": str(broken_dir), "profile": "cnsa-2.0"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "latticeshift_receipt",
                    "arguments": {
                        "mode": "emit",
                        "target": str(clean_dir),
                        "profile": "cnsa-2.0",
                        "json_path": str(receipt_json),
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "latticeshift_receipt",
                    "arguments": {"mode": "verify", "json_path": str(receipt_json)},
                },
            },
        ]
    )

    # Notification produces no response -> 8 responses for ids 1..8
    assert [r["id"] for r in responses] == [1, 2, 3, 4, 5, 6, 7, 8]

    # 1. initialize
    init_res = responses[0]["result"]
    assert isinstance(init_res, dict)
    assert init_res["serverInfo"]["name"] == "latticeshift"
    assert "tools" in init_res["capabilities"]

    # 2. tools/list exposes all 4 required deterministic tools
    tools_res = responses[1]["result"]
    assert isinstance(tools_res, dict)
    tool_names = [t["name"] for t in tools_res["tools"]]
    assert tool_names == [
        "latticeshift_scan",
        "latticeshift_plan",
        "latticeshift_verify",
        "latticeshift_receipt",
    ]

    # 3. latticeshift_verify on broken_dir -> FAIL with exact diagnostic codes
    verify_broken = responses[2]["result"]["structuredContent"]  # type: ignore[index]
    assert verify_broken["overall_verdict"] == "FAIL"
    policy_codes = {
        c["code"]
        for c in verify_broken["oracles"]["oracle_d_policy"]["checks"]
        if c["verdict"] == "FAIL"
    }
    size_codes = {
        c["code"]
        for c in verify_broken["oracles"]["oracle_c_size"]["checks"]
        if c["verdict"] == "FAIL"
    }
    assert "POLICY_PARAM_BELOW_CNSA_2_0" in policy_codes
    assert "DRAFT_IDENTIFIER_BANNED" in policy_codes
    assert "STORAGE_OVERFLOW_VARCHAR" in size_codes

    # 4. latticeshift_verify on clean_dir -> PASS
    verify_clean = responses[3]["result"]["structuredContent"]  # type: ignore[index]
    assert verify_clean["overall_verdict"] == "PASS"

    # 5. latticeshift_scan CBOM format
    cbom_out = responses[4]["result"]["structuredContent"]  # type: ignore[index]
    assert cbom_out["bomFormat"] == "CycloneDX"
    assert cbom_out["specVersion"] == "1.6"

    # 6. latticeshift_plan
    plan_out = responses[5]["result"]["structuredContent"]  # type: ignore[index]
    assert plan_out["profile_id"] == "cnsa-2.0"
    assert plan_out["summary"]["actionable_total"] >= 2

    # 7 & 8. latticeshift_receipt emit + verify
    emitted = responses[6]["result"]["structuredContent"]  # type: ignore[index]
    assert emitted["overall_verdict"] == "PASS"
    assert emitted["review_gate"] == "REQUIRES-CRYPTO-REVIEW"

    verified = responses[7]["result"]["structuredContent"]  # type: ignore[index]
    assert verified["valid"] is True


def test_mcp_error_handling() -> None:
    unknown_method = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 10, "method": "nope/method"})
    assert unknown_method is not None
    assert unknown_method["error"]["code"] == -32601

    unknown_tool = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "nonexistent_tool", "arguments": {}},
        }
    )
    assert unknown_tool is not None
    assert unknown_tool["error"]["code"] == -32601

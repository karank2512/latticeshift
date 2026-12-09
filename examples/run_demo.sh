#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

DEMO_DIR="$ROOT_DIR/examples/acme-auth-service"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/latticeshift_demo.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

START_TS="$(python3 -c 'import time; print(time.monotonic())')"

echo "=== 1. LatticeShift Doctor (read-only OpenSSL check) ==="
uv run latticeshift doctor --json > "$TMP_DIR/doctor.json"
python3 -c '
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["status"] == "ok", doc
assert doc["writes_host_state"] is False
ver = doc["openssl"]["version"]
print(f"Doctor OK: OpenSSL {ver} (ML-KEM-1024, ML-DSA-87, X25519MLKEM768 ready)")
' "$TMP_DIR/doctor.json"

echo ""
echo "=== 2. Baseline Scan and Verify on before/ (expect FAIL on Oracle C and D) ==="
uv run latticeshift scan "$DEMO_DIR/before" --format cbom --output "$TMP_DIR/before-cbom.json"
set +e
uv run latticeshift verify "$DEMO_DIR/before" --profile cnsa-2.0 --json > "$TMP_DIR/before-verify.json"
BEFORE_RC=$?
set -e
if [ "$BEFORE_RC" -eq 0 ]; then
  echo "ERROR: expected before/ to fail verification" >&2
  exit 1
fi
python3 -c '
import json, sys
res = json.load(open(sys.argv[1]))
assert res["overall_verdict"] == "FAIL"
d_codes = {c["code"] for c in res["oracles"]["oracle_d_policy"]["checks"] if c["verdict"] == "FAIL"}
c_codes = {c["code"] for c in res["oracles"]["oracle_c_size"]["checks"] if c["verdict"] == "FAIL"}
assert "CLASSICAL_ALGORITHM_FORBIDDEN" in d_codes
assert "STORAGE_OVERFLOW_VARCHAR" in c_codes
print("before/ rejected as expected:", sorted(d_codes | c_codes))
' "$TMP_DIR/before-verify.json"

echo ""
echo "=== 3. Verify after_broken/ (expect FAIL on Oracles A, B, and C) ==="
set +e
uv run latticeshift verify "$DEMO_DIR/after_broken" \
  --profile cnsa-2.0 \
  --before-cbom "$TMP_DIR/before-cbom.json" \
  --adapter "$DEMO_DIR/after_broken/adapter.py" \
  --exec-adapter \
  --acvp \
  --json > "$TMP_DIR/broken-verify.json"
BROKEN_RC=$?
set -e
if [ "$BROKEN_RC" -eq 0 ]; then
  echo "ERROR: expected after_broken/ to fail verification" >&2
  exit 1
fi
python3 -c '
import json, sys
res = json.load(open(sys.argv[1]))
assert res["overall_verdict"] == "FAIL"
all_fail_codes = {
    chk["code"]
    for oracle in res["oracles"].values()
    for chk in oracle["checks"]
    if chk["verdict"] == "FAIL"
}
for expected in (
    "INTEROP_SHARED_SECRET_MISMATCH",
    "ACVP_KAT_MISMATCH",
    "NEGATIVE_EXTENDED_SIG_ACCEPTED",
    "STORAGE_OVERFLOW_VARCHAR",
    "WIRE_OVERFLOW_HTTP_COOKIE",
):
    assert expected in all_fail_codes, f"Missing {expected} in {all_fail_codes}"
print("after_broken/ caught by Oracles A, B, and C:", sorted(all_fail_codes))
' "$TMP_DIR/broken-verify.json"

echo ""
echo "=== 4. Verify after_verified/ with Live Localhost CNSA 2.0 TLS Server (expect PASS) ==="
uv run python -c '
import sys
from latticeshift.cli import main
from latticeshift.oracles.tls_oracle import LocalTLSServer

target, before_cbom, receipt_json, receipt_md = sys.argv[1:5]
with LocalTLSServer(groups="SecP384r1MLKEM1024", tls13_only=True) as srv:
    rc = main([
        "verify",
        target,
        "--profile", "cnsa-2.0",
        "--before-cbom", before_cbom,
        "--adapter", f"{target}/adapter.py",
        "--exec-adapter",
        "--acvp",
        "--tls-host", srv.host,
        "--tls-port", str(srv.port),
        "--receipt-json", receipt_json,
        "--receipt-md", receipt_md,
    ])
    if rc != 0:
        raise SystemExit(rc)
' "$DEMO_DIR/after_verified" "$TMP_DIR/before-cbom.json" "$TMP_DIR/LATTICESHIFT-RECEIPT.json" "$TMP_DIR/LATTICESHIFT-RECEIPT.md"

echo ""
echo "=== 5. Verify Tamper-Evident Receipt (expect exit 0) ==="
uv run latticeshift receipt --verify "$TMP_DIR/LATTICESHIFT-RECEIPT.json"

python3 -c '
import operator, sys, time
elapsed = operator.sub(time.monotonic(), float(sys.argv[1]))
print(f"\nDemo completed offline in {elapsed:.2f}s (target < 15.00s).")
if elapsed >= 15.0:
    raise SystemExit(f"Demo exceeded 15s budget: {elapsed:.2f}s")
' "$START_TS"

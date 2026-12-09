# LatticeShift

Deterministic cryptographic verification oracles for post-quantum cryptography
(PQC) migrations.

* **License:** Apache-2.0
* **Runtime:** Python 3.12+ with zero third-party runtime dependencies (stdlib
  only + local OpenSSL 3.5+ / 4.0)
* **Execution model:** 100% local, deterministic, offline (no LLM API calls, no
  cloud services, no telemetry)

## Why LatticeShift

Migrating applications to NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), and
FIPS 205 (`SLH-DSA`) introduces failure modes that static crypto scanners and
self-referential unit tests miss:

* **Self-consistent wrong crypto:** Two copies of migrated code agree on the
  same broken KDF or encoding while failing interoperability with an independent
  implementation.
* **Missing negative boundary checks:** Verifiers that accept empty, truncated,
  or trailing-byte-extended signatures, or break ML-KEM implicit rejection.
* **The kilobyte cliff:** Larger PQC keys and signatures (`ML-KEM-1024` 1,568 B
  public keys; `ML-DSA-87` 2,592 B public keys and 4,627 B raw signatures)
  silently truncating in `VARCHAR` columns, fixed byte buffers, or 4 KB HTTP
  cookies.
* **Draft and downgraded compliance:** Shipping pre-FIPS `Kyber`/`Dilithium`
  draft identifiers, obsolete TLS codepoint `0x6399`, or undersized parameter
  sets under `cnsa-2.0`.

LatticeShift sits downstream of CBOM discovery tools and coding agents to gate
migrations behind deterministic, independent verification oracles.

## Current Milestone (Days 1 and 2)

* **Immutable FIPS 203 / 204 / 205 and hybrid registry (`latticeshift.registry`):**
  Exact raw, hex, base64, base64url, SPKI DER/PEM, and PKCS#8 DER/PEM byte
  budgets verified directly against NIST FIPS 203 (Table 3), FIPS 204
  (Table 2), FIPS 205 (Table 2), NIST CSOR OIDs, IANA TLS Supported Groups,
  RFC 10024, and local OpenSSL 4.0. Also tracks banned pre-FIPS draft names,
  OIDs, and obsolete TLS codepoints (`0x6399`, `0x639A`).
* **Compliance profiles (`latticeshift.profiles`):**
  * `cnsa-2.0` (flagship profile): enforces `ML-KEM-1024`, `ML-DSA-87`,
    `SecP384r1MLKEM1024` / `MLKEM1024`, `AES-256`, `SHA-384` / `SHA-512`, and
    prohibits classical-only algorithms and classical fallback.
  * `nist-hybrid-2027`: enforces `X25519MLKEM768` / `SecP384r1MLKEM1024`,
    `ML-KEM-768` / `ML-KEM-1024`, `ML-DSA-65` / `ML-DSA-87`, while permitting
    classical fallback during transition.
* **Local environment doctor (`latticeshift doctor`):** Verifies local OpenSSL
  >= 3.5 and PQC algorithm availability (`ML-KEM-1024`, `ML-DSA-87`,
  `X25519MLKEM768`, `SecP384r1MLKEM1024`) without writing any host state.
* **CycloneDX 1.6 CBOM ingest/export, static scanner, and migration planner:**
  * `latticeshift scan`: Python AST, Go, Nginx, Envoy, and OpenSSH static
    scanner with strict private-key redaction (SHA-256 fingerprint only; zero
    key bytes emitted), exporting deterministic CycloneDX 1.6 CBOM JSON.
  * `latticeshift plan`: imports CycloneDX 1.6+ CBOMs (from LatticeShift,
    cbomkit, or PQCensus) or scans a directory directly to emit
    `migration-plan.json` with target PQC algorithms, serialized byte budgets,
    and required verification oracles.

## Quickstart

```bash
# Check local OpenSSL PQC readiness (read-only, zero host state written)
uv run latticeshift doctor --json

# Scan a repository and export a deterministic CycloneDX 1.6 CBOM
uv run latticeshift scan path/to/repo --format cbom --output cbom.json

# Compile a CNSA 2.0 migration plan from a CycloneDX 1.6 CBOM
uv run latticeshift plan --cbom cbom.json --profile cnsa-2.0 --output migration-plan.json

# Inspect standardized PQC byte budgets and compliance profiles
uv run latticeshift registry --algorithm ML-DSA-87 --json
uv run latticeshift profiles --profile cnsa-2.0 --json

# Run unit tests
uv run pytest
```

## Planned Verification Oracles

1. **Oracle A (Cross-Peer Interop & NIST ACVP KATs):** Cross-verifies KEM and
   signature operations against independent local OpenSSL 3.5+/4.0 and NIST
   ACVP test vectors.
2. **Oracle B (Hybrid TLS & Negative Boundaries):** Verifies hybrid TLS
   negotiation, fallback policy, and malformed signature/ciphertext rejection.
3. **Oracle C (Storage & Wire Size Budgets):** Checks SQL DDL, ORM fields,
   fixed buffers, and HTTP cookie/JWT ceilings against exact PQC serialized
   sizes.
4. **Oracle D (Policy Gate & Tamper-Evident Receipts):** Enforces draft-OID
   bans, profile floors, before/after CycloneDX CBOM diffs, and SHA-256
   verification receipts.

## Security

See [SECURITY.md](SECURITY.md) for the security model, non-goals, and
vulnerability reporting process.

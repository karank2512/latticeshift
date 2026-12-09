# LatticeShift

**Deterministic Cryptographic Verification Oracles for Post-Quantum Migrations**

* **License:** Apache-2.0
* **Runtime:** Python 3.12+ (zero third-party runtime dependencies; stdlib only + local OpenSSL 3.5+/4.0)
* **Execution:** 100% local, deterministic, offline / air-gap ready (zero LLM API calls, zero telemetry)

## Why LatticeShift Exists (The Verification Gap)

Ahead of the January 1, 2027 NSA CNSA 2.0 acquisition gate, engineering teams
and coding agents migrating codebases to NIST FIPS 203 (`ML-KEM`), FIPS 204
(`ML-DSA`), and FIPS 205 (`SLH-DSA`) face a verified failure mode documented in
`PQCMigrate-Bench` (December 2026, 22 real-world migration tasks across 17
open-source repos: frontier coding agents passed only 50% to 55% end-to-end):
migrated code routinely passes local unit tests while shipping silently broken
cryptography. Examples include self-consistent wrong KDF/hash combiners that
fail against an independent peer, missing rejection of truncated or
trailing-byte-extended signatures, broken legacy fallback, and silent database
`VARCHAR` or 4 KB HTTP cookie truncation on kilobyte-scale PQC keys and
signatures (`ML-KEM-1024` 1,568 B public keys; `ML-DSA-87` 2,592 B public keys
and 4,627 B raw signatures).

LatticeShift does not replace discovery tools (`CBOMkit`, `PQCensus`) or coding
agents. It sits downstream as a deterministic verification engine that ingests
CycloneDX 1.6+ CBOMs or scans repositories directly, compiles a compliance plan
(`cnsa-2.0`, `nist-hybrid-2027`), and gates candidate migrations behind four
independent cryptographic oracles.

## 60-Second Offline Quickstart

Prerequisites: Python 3.12+, `uv`, and local OpenSSL >= 3.5 (with FIPS 203/204
and hybrid TLS group support).

```bash
# 1. Verify local OpenSSL PQC readiness (read-only, writes zero host state)
uv run latticeshift doctor --json

# 2. Scan a target repository and export a deterministic CycloneDX 1.6 CBOM
uv run latticeshift scan examples/acme-auth-service/before --format cbom --output before-cbom.json

# 3. Compile a CNSA 2.0 migration plan with exact byte budgets and required oracles
uv run latticeshift plan --cbom before-cbom.json --profile cnsa-2.0 --output migration-plan.json

# 4. Verify a migrated service and emit a tamper-evident receipt
uv run latticeshift verify examples/acme-auth-service/after_verified \
  --profile cnsa-2.0 \
  --before-cbom before-cbom.json \
  --adapter examples/acme-auth-service/after_verified/adapter.py \
  --exec-adapter --acvp \
  --receipt-json LATTICESHIFT-RECEIPT.json \
  --receipt-md LATTICESHIFT-RECEIPT.md

# 5. Re-verify the receipt SHA-256 chain (exits non-zero on any 1-byte tamper)
uv run latticeshift receipt --verify LATTICESHIFT-RECEIPT.json

# Or run the complete offline before -> after_broken -> after_verified demo (< 15s)
./examples/run_demo.sh
```

## The Four Deterministic Oracles

| Oracle | Purpose | Example Failure Codes Caught |
| :--- | :--- | :--- |
| **Oracle A (Cross-Peer Interop & NIST ACVP KATs)** | Bidirectional ML-KEM and ML-DSA interop against local OpenSSL 3.5+/4.0 plus bundled public-domain NIST ACVP FIPS 203/204 vectors. | `INTEROP_SHARED_SECRET_MISMATCH`, `KEY_LENGTH_MISMATCH`, `INTEROP_SIGNATURE_VERIFY_FAILED`, `ACVP_KAT_MISMATCH` |
| **Oracle B (Hybrid TLS, Fallback & Negative Boundaries)** | Local `openssl s_client` hybrid TLS 1.3 negotiation (`SecP384r1MLKEM1024`, `X25519MLKEM768`), fallback and TLS 1.2 downgrade probes, plus malformed signature and ML-KEM implicit-rejection battery. | `TLS_HYBRID_GROUP_NOT_NEGOTIATED`, `TLS_CLASSICAL_FALLBACK_ALLOWED`, `TLS_LEGACY_PROTOCOL_ACCEPTED`, `NEGATIVE_EXTENDED_SIG_ACCEPTED`, `NEGATIVE_KEM_IMPLICIT_REJECTION_BROKEN` |
| **Oracle C (Storage, Buffer & Wire Size Budgets)** | Static inspection of SQL DDL (`VARCHAR`/`VARBINARY`), SQLAlchemy/Django ORM fields, Go/C fixed `[N]byte` buffers, HTTP cookie/JWT 4 KB caps, plus runtime adapter payload checks. | `STORAGE_OVERFLOW_VARCHAR`, `STORAGE_OVERFLOW_ORM`, `BUFFER_OVERFLOW_FIXED_ARRAY`, `WIRE_OVERFLOW_HTTP_COOKIE` |
| **Oracle D (Policy Gate & Before/After CBOM Diff)** | Bans pre-FIPS draft names/OIDs (`Kyber`, `Dilithium`, `0x6399`), bans handwritten lattice math, enforces CNSA 2.0 floors, and computes deterministic CycloneDX 1.6 CBOM diffs. | `DRAFT_IDENTIFIER_BANNED`, `POLICY_PARAM_BELOW_CNSA_2_0`, `HANDWRITTEN_LATTICE_MATH_BANNED`, `CBOM_DIFF_NEW_VIOLATIONS` |

## Failure-Mode Battery (Offline, Synthetic)

One command runs every `before`/`after` fixture pair under `examples/battery/` through
all four oracles and compares what happened with what the manifest expects:

```bash
uv run latticeshift battery            # writes battery-out/battery-results.{json,md}
uv run latticeshift battery --json     # print the results document instead of the table
```

It is offline and deterministic: no network, no model calls, no new dependencies, and two
runs on the same machine produce byte-identical results files. It exits `0` only when
every case matches, `1` on any mismatch, and `2` on a bad manifest. For each fixture the
table lists the expected verdict, the actual verdict, and which oracle (A, B, C, D) fired;
the JSON also records per-oracle verdicts and the failure codes.

A case matches only when the actual verdict equals the expected verdict, the set of
oracles that fired equals the expected set, and the expected failure codes are present.
Cases that need a dynamic oracle (adapter interop or a live localhost TLS endpoint)
require OpenSSL >= 3.5; without it they report `BLOCKED` and the battery fails rather
than skipping silently. Static-only cases always run.

This is our own synthetic battery. It is not PQCMigrate-Bench, it does not reproduce or
report any of that benchmark's results, and it is not a measure of lift over any model
or tool. It only checks that LatticeShift's oracles keep flagging the failures seeded in
fixtures we wrote, and keep passing the controls. The failure categories follow the
error-analysis categories in [arXiv 2612.06106](https://arxiv.org/abs/2612.06106); the
fixtures themselves are ours.

| Category | Fixtures (`examples/battery/manifest.json`) | Oracle that fires |
| :--- | :--- | :--- |
| Shared secret combined with the wrong hash | `acme_after_broken`, `wrong_hash_both_sides`, `wrong_hash_decap_only` | A (interop, ACVP KAT), B (KEM baseline) |
| Classical fallback broken while updated peers still pass | `fallback_hybrid_only_broken` (control: `fallback_preserved_control`) | B (TLS fallback probe) |
| Size or length overflow of new keys and ciphertexts | `size_go_buffer`, `size_orm_field`, `size_cookie_jwt`, plus the VARCHAR and cookie cases in `acme_after_broken` (control: `size_fixed_control`) | C |
| Wire encoding mistakes | `wire_hex_public_key`, `wire_signature_length_prefix` | A (exact FIPS 203/204 lengths) |
| Unexpected classical-only downgrade | `downgrade_static_config`, `downgrade_live_classical_only`, `downgrade_live_tls12_allowed` | D (static policy), B (live TLS) |

Controls (`acme_after_verified`, `adapter_clean_control`, and the `*_control` cases) must
return `PASS` with no oracle firing.

### Not covered by the battery

* Any error-analysis category of that paper that is not listed in the table above.
* Wire-encoding mistakes that preserve exact lengths and still interoperate with the
  OpenSSL peer (for example malformed DER/ASN.1 wrapping inside an application
  container). Oracle A only sees raw key, ciphertext, and signature bytes.
* Classical-fallback or downgrade behavior outside TLS (SSH, custom handshakes) and
  anything not exposed on a TLS endpoint the harness can start or probe.
* Application logic errors that do not touch a size budget, an interop path, a TLS
  handshake, or a static policy rule.
* Adapters not written in Python, and languages or config formats the scanner does not
  parse.
* Side channels and FIPS 140-3 validation (see the Threat Model below).

## Using LatticeShift With Coding Agents (Stdio MCP)

LatticeShift includes a zero-dependency stdio JSON-RPC 2.0 MCP server exposing
four tools (`latticeshift_scan`, `latticeshift_plan`, `latticeshift_verify`,
`latticeshift_receipt`) so any local coding agent can iterate until all oracles
return `PASS` with zero paid API calls inside LatticeShift:

```bash
# Example stdio MCP registration for Claude Code or compatible MCP clients
claude mcp add latticeshift -- uv run --directory /path/to/latticeshift latticeshift mcp
```

## Comparison With Existing PQC Tools

The table below summarizes each project's stated scope directly from its own
published README or homepage (verified December 9, 2026). LatticeShift is
designed to complement discovery tools and coding-agent workflows rather than
replace them.

| Project | License / Distribution | Stated Scope (From Project Docs) |
| :--- | :--- | :--- |
| **[CBOMkit](https://github.com/cbomkit/cbomkit)** | Apache-2.0 (self-hosted Docker/Podman/Helm) | Scans source code without building it to generate CycloneDX CBOMs, provides a web UI and API for asset exploration, and supports OPA compliance checks. |
| **[PQCensus](https://github.com/XiantingWu/PQCensus)** | Apache-2.0 (local Python CLI, zero mandatory runtime deps) | Local static-analysis tool for evidence-grounded cryptographic inventory and post-quantum migration planning with no LLM/API key and no target-code execution. |
| **[DrCintas/quantum-safe](https://github.com/DrCintas/quantum-safe)** | MIT (Agent Skill `SKILL.md` + stdlib scanner) | Agent skill guiding codebases through inventory, prioritization, hybrid ML-KEM/ML-DSA/SLH-DSA migration, and verification workflows (tests, backward-compatibility checks, live TLS checks, and size-limit checks). |
| **[Factory-AI/migrate-post-quantum](https://github.com/Factory-AI/migrate-post-quantum)** | MIT (Agent Skill `SKILL.md`) | Multi-agent skill for read-only 5-area organizational audits (product, build, cloud infrastructure, corporate, vendors) and pull-request remediation workflows. |
| **[quantakrypto/pqc-tools](https://github.com/quantakrypto/pqc-tools)** | Apache-2.0 (TypeScript/Node, zero runtime deps) | Monorepo including `qScan` (14-language scanner with `--mandate cnsa-2.0`), a 16-tool MCP server, `qremediate` (whose docs note its verify gate checks finding removal rather than full semantic safety), `qprobe`, and `Sieve` (NDJSON conformance battery for ML-KEM/ML-DSA/SLH-DSA implementations with user-supplied NIST ACVP vector loading). |
| **[g1mn/pqproof](https://github.com/g1mn/pqproof)** | MIT (offline Python CLI) | Offline before/after migration verifier emitting a recomputable evidence hash with no AI model in the verdict, plus static matching of KpqC implementations against pinned KATs without executing target code. |
| **[pqshift.dev](https://pqshift.dev)** | Commercial GitHub App (free tier for 5 public / 1 private repo; paid per repo thereafter) | Hosted GitHub bot that scans Go, Python, Node, and Java TLS/SSH configs and opens pull requests adding `X25519MLKEM768` alongside CI hybrid handshake and classical fallback proof jobs. |
| **LatticeShift** (this repo) | Apache-2.0 (offline Python 3.12+ CLI + stdio MCP, zero third-party runtime deps) | Application-level deterministic verification engine combining: (A) bidirectional OpenSSL 3.5+/4.0 cross-peer KEM/DSA interop and bundled NIST ACVP FIPS 203/204 KATs, (B) hybrid TLS/fallback probes and adversarial malformed-signature and ML-KEM implicit-rejection tests, (C) static SQL/ORM/Go/C/cookie size-overflow and runtime payload checks, and (D) CNSA 2.0 policy gate, draft-OID/handwritten-lattice ban, before/after CycloneDX 1.6 CBOM diff, and SHA-256 verification receipts. |

## Example Verification Receipt

```markdown
# LatticeShift Verification Receipt (REQUIRES-CRYPTO-REVIEW)

* **Overall Verdict:** `PASS`
* **Profile:** `cnsa-2.0`
* **OpenSSL Reference Peer:** `4.0.3`
* **Auto-Merge Allowed:** `False` (human cryptographic review required)

| Oracle | Verdict | Passed | Failed | Blocked |
| :--- | :--- | ---: | ---: | ---: |
| `oracle_a_acvp_ml_dsa` | `PASS` | 2 | 0 | 0 |
| `oracle_a_acvp_ml_kem` | `PASS` | 1 | 0 | 0 |
| `oracle_a_dsa_interop` | `PASS` | 3 | 0 | 0 |
| `oracle_a_kem_interop` | `PASS` | 3 | 0 | 0 |
| `oracle_b_dsa_negative` | `PASS` | 7 | 0 | 0 |
| `oracle_b_kem_negative` | `PASS` | 4 | 0 | 0 |
| `oracle_b_tls` | `PASS` | 4 | 0 | 0 |
| `oracle_c_size` | `PASS` | 1 | 0 | 0 |
| `oracle_d_policy` | `PASS` | 5 | 0 | 0 |
```

## Threat Model and Non-Goals

See [THREAT_MODEL.md](THREAT_MODEL.md) and [SECURITY.md](SECURITY.md).
LatticeShift never auto-merges pull requests, does not implement custom lattice
math, and does not provide side-channel timing or FIPS 140-3 CMVP certification
guarantees.

# Threat Model and Security Boundaries

## Assets Protected

1. **Cryptographic correctness and interoperability:** Ensuring migrated
   application KEM, signature, and TLS configurations match NIST FIPS 203,
   FIPS 204, FIPS 205, and RFC 10024 and interoperate with an independent
   OpenSSL 3.5+/4.0 reference peer.
2. **Verification receipt integrity:** Ensuring `LATTICESHIFT-RECEIPT.json`
   faithfully binds verified source file SHA-256 digests, OpenSSL version,
   compliance profile, and oracle verdicts via a recomputable SHA-256 chain.
3. **Repository and key confidentiality:** Keeping private source code, schemas,
   and key material strictly local and never transmitting data over the network.

## Failure Modes and Mitigations in Scope

| ID | Failure Mode | Mitigation in LatticeShift |
| :--- | :--- | :--- |
| **F1** | Self-consistent broken cryptography (e.g. wrong KDF/hash combiner or DER wrapper that passes self-tests) | Oracle A cross-verifies bidirectional KEM and ML-DSA operations against local OpenSSL 3.5+/4.0 and bundled public-domain NIST ACVP KAT vectors. |
| **F2** | Missing negative validation or silent TLS downgrade (accepting empty/truncated/extended signatures, broken ML-KEM implicit rejection, or classical fallback under CNSA 2.0) | Oracle B executes mandatory malformed-signature, bit-flipped ciphertext implicit-rejection, hybrid TLS negotiation, fallback-policy, and TLS 1.2 downgrade probes. |
| **F3** | Silent storage, buffer, or wire truncation (kilobyte cliff for ML-KEM-1024 / ML-DSA-87) | Oracle C statically inspects SQL DDL, SQLAlchemy/Django ORM fields, Go/C fixed arrays, and HTTP cookie/JWT caps against exact FIPS serialized byte budgets, plus runtime adapter payload checks. |
| **F4** | Hallucinated or downgraded compliance (draft `Kyber`/`Dilithium` names/OIDs, obsolete `0x6399`, undersized `ML-KEM-512` under `cnsa-2.0`, handwritten lattice math) | Oracle D enforces finalized NIST OIDs, bans draft identifiers and handwritten NTT arithmetic, enforces profile floors, and computes deterministic before/after CycloneDX 1.6 CBOM diffs. |
| **F5** | Untrusted or buggy target repository code executed by dynamic adapters | Static modules (`scan`, `plan`, Oracle C, Oracle D) never execute target code. Dynamic adapters (Oracle A, Oracle B) require explicit `--exec-adapter` (`exec_adapter=True`) opt-in, run in isolated child processes with a strict allowlist environment (stripping `AWS_*`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `SSH_AUTH_SOCK`, etc.), and enforce wall-clock timeouts (10s default). For untrusted repositories, run dynamic verification inside an isolated `--network=none` container. |
| **F6** | Private key leakage into logs, CBOMs, receipts, or MCP output | Scanner short-circuits `.key`/`.pem` and `PRIVATE KEY` files before any other parser and records file path, line number, header algorithm, and SHA-256 fingerprint only; zero key bytes are stored or printed. |

## Explicit Non-Goals (Out of Scope)

LatticeShift does **not** perform or guarantee:

* Custom mathematical implementations of ML-KEM, ML-DSA, or SLH-DSA primitives.
* Side-channel timing, cache, power, or electromagnetic leakage analysis.
* Hardware fault-injection testing.
* FIPS 140-3 CMVP module certification or formal proof of implementation safety.
* Automatic pull request merging or production KMS/HSM key rotation.

Every generated receipt is stamped `REQUIRES-CRYPTO-REVIEW` with
`auto_merge_allowed: false` to support human cryptographic review rather than
replace it.

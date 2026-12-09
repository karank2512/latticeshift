# Security Policy

## Scope and Trust Model

LatticeShift is a local-first, offline, deterministic cryptographic verification
engine for post-quantum cryptography (PQC) migrations. It is designed to run
with zero third-party Python runtime dependencies and zero network calls at
runtime.

Key security properties:

1. **Read-only diagnostics:** `latticeshift doctor` inspects the local OpenSSL
   binary via read-only CLI queries and never writes files or modifies host
   state.
2. **No custom lattice arithmetic:** LatticeShift does not implement ML-KEM,
   ML-DSA, or SLH-DSA mathematical primitives. It relies on authoritative NIST
   FIPS 203, FIPS 204, and FIPS 205 specifications and delegates reference
   cryptographic execution to local OpenSSL 3.5+ / 4.0 and NIST ACVP vectors.
3. **No LLM API calls:** All verification verdicts are deterministic and
   reproducible offline without external API keys or telemetry.
4. **Private key protection:** Future static and dynamic modules record key
   metadata and SHA-256 fingerprints only, never emitting raw private key bytes
   to stdout, receipts, or logs.

## Explicit Non-Goals

LatticeShift does not provide:

* Side-channel timing, power, or fault-injection analysis.
* FIPS 140-3 CMVP module certification or formal mathematical proof of
  implementation security.
* Automatic merging of pull requests or automated key rotation in production
  KMS/HSM systems.

All verification receipts are evidence to support human cryptographic review,
not a substitute for it.

## Reporting a Vulnerability

If you discover a security vulnerability in LatticeShift (for example, an
incorrect FIPS parameter size, a missed banned draft OID, or an unsafe
subprocess invocation), please report it privately rather than opening a public
issue:

* Email: `kkapur5@wisc.edu`
* Include a minimal reproduction, affected version or commit SHA, and expected
  versus actual behavior.

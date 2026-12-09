# Contributing to LatticeShift

Thank you for your interest in contributing to LatticeShift. All contributions
are licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)).

## Core Engineering Invariants

1. **Zero third-party Python runtime dependencies:** Runtime code under
   `src/latticeshift/` must rely strictly on Python 3.12+ standard library
   modules and the local `openssl >= 3.5` binary.
2. **Deterministic, offline execution:** Never introduce external LLM API calls,
   telemetry, or runtime network dependencies.
3. **Spec-cited cryptographic constants:** Any change to `registry.py` or
   `profiles.py` must cite the authoritative NIST FIPS, NIST CSOR, IANA, or
   IETF RFC URL directly in a code comment and include exact unit tests.
4. **No secret material in git:** Never commit real `.key`, `.pem`, `.p12`, or
   credential files. Any test fixture for redaction must use clearly synthetic
   non-secret sentinel text.

## Local Development Setup

Prerequisites: Python 3.12+, `uv`, and OpenSSL >= 3.5 (4.0 recommended).

```bash
# Install dev dependencies (pytest, ruff) into the local .venv
uv sync

# Check local OpenSSL PQC readiness
uv run latticeshift doctor --json

# Run lint and full offline test suite
uv run ruff check .
uv run pytest

# Run the offline end-to-end demo (< 15s)
./examples/run_demo.sh
```

## Security Issues

Please report security findings privately as described in
[SECURITY.md](SECURITY.md) rather than opening a public issue.

"""Oracle B (Negative): Adversarial malformed-input battery for ML-DSA and ML-KEM.

Catches the exact validation failure modes observed in PQCMigrate-Bench:
* Accepting empty, truncated (len-1), extended (len+1), single-bit-flipped,
  wrong-context, or tampered-message ML-DSA signatures.
* Broken ML-KEM implicit rejection on bit-flipped ciphertexts (returning original
  shared secret, crashing/panicking, or returning non-deterministic output).
* Accepting truncated or extended ML-KEM ciphertexts as valid encapsulations.
"""

from __future__ import annotations

from latticeshift.oracles import OracleCheck, OracleResult, build_oracle_result
from latticeshift.oracles.adapter import (
    AdapterError,
    AdapterExecutionBlockedError,
    NDJSONAdapter,
)
from latticeshift.oracles.openssl_peer import (
    SUPPORTED_DSA_ALGORITHMS,
    SUPPORTED_KEM_ALGORITHMS,
    OpenSSLPeer,
)
from latticeshift.registry import ALGORITHMS

_DEFAULT_MSG = b"LatticeShift Oracle B adversarial negative-boundary message"
_DEFAULT_CTX_A = b"latticeshift-ctx-a"
_DEFAULT_CTX_B = b"latticeshift-ctx-b"


def _flip_bit(data: bytes, byte_index: int = 0, bit_mask: int = 0x01) -> bytes:
    buf = bytearray(data)
    buf[byte_index] ^= bit_mask
    return bytes(buf)


def verify_dsa_negative_boundaries(
    adapter: NDJSONAdapter,
    algorithm: str,
    *,
    peer: OpenSSLPeer | None = None,
    message: bytes = _DEFAULT_MSG,
    context: bytes = _DEFAULT_CTX_A,
    wrong_context: bytes = _DEFAULT_CTX_B,
) -> OracleResult:
    """Run mandatory adversarial malformed-signature checks against a SUT adapter."""
    if algorithm not in SUPPORTED_DSA_ALGORITHMS:
        raise ValueError(f"Unsupported ML-DSA algorithm: {algorithm!r}")

    ref = peer or OpenSSLPeer()
    pk, sk = ref.dsa_keygen(algorithm)
    valid_sig = ref.dsa_sign(algorithm, sk, message, context=context)
    checks: list[OracleCheck] = []

    # 1. Baseline sanity check: unmodified valid signature must be accepted
    try:
        baseline_ok = adapter.dsa_verify(algorithm, pk, message, valid_sig, context=context)
    except AdapterExecutionBlockedError as exc:
        checks.append(
            OracleCheck(
                name="dsa_baseline_valid_signature",
                verdict="BLOCKED",
                code=exc.code,
                message=str(exc),
                algorithm=algorithm,
            )
        )
        return build_oracle_result("oracle_b_dsa_negative", checks)
    except AdapterError as exc:
        checks.append(
            OracleCheck(
                name="dsa_baseline_valid_signature",
                verdict="FAIL",
                code=exc.code,
                message=f"Baseline valid signature check errored: {exc}",
                algorithm=algorithm,
            )
        )
        return build_oracle_result("oracle_b_dsa_negative", checks)

    if not baseline_ok:
        checks.append(
            OracleCheck(
                name="dsa_baseline_valid_signature",
                verdict="FAIL",
                code="NEGATIVE_BASELINE_VALID_SIG_REJECTED",
                message=(
                    f"SUT rejected a valid OpenSSL {algorithm} signature "
                    "before negative tests."
                ),
                algorithm=algorithm,
            )
        )
        return build_oracle_result("oracle_b_dsa_negative", checks)

    checks.append(
        OracleCheck(
            name="dsa_baseline_valid_signature",
            verdict="PASS",
            code="NEGATIVE_BASELINE_OK",
            message=f"SUT accepted baseline valid {algorithm} signature.",
            algorithm=algorithm,
        )
    )

    # 2. Mandatory adversarial negative-boundary cases (all MUST be rejected)
    negative_cases: list[tuple[str, str, bytes, bytes, bytes]] = [
        (
            "dsa_negative_empty_signature",
            "NEGATIVE_EMPTY_SIG_ACCEPTED",
            message,
            b"",
            context,
        ),
        (
            "dsa_negative_truncated_signature",
            "NEGATIVE_TRUNCATED_SIG_ACCEPTED",
            message,
            valid_sig[:-1],
            context,
        ),
        (
            "dsa_negative_extended_signature",
            "NEGATIVE_EXTENDED_SIG_ACCEPTED",
            message,
            valid_sig + b"\x00",
            context,
        ),
        (
            "dsa_negative_bitflip_signature",
            "NEGATIVE_BITFLIP_SIG_ACCEPTED",
            message,
            _flip_bit(valid_sig, byte_index=0, bit_mask=0x01),
            context,
        ),
        (
            "dsa_negative_wrong_context",
            "NEGATIVE_WRONG_CONTEXT_SIG_ACCEPTED",
            message,
            valid_sig,
            wrong_context,
        ),
        (
            "dsa_negative_tampered_message",
            "NEGATIVE_TAMPERED_MSG_SIG_ACCEPTED",
            message + b"!",
            valid_sig,
            context,
        ),
    ]

    for check_name, fail_code, case_msg, case_sig, case_ctx in negative_cases:
        try:
            accepted = adapter.dsa_verify(algorithm, pk, case_msg, case_sig, context=case_ctx)
        except AdapterError as exc:
            # Timeout or process crash (non-zero exit) is a failure; clean protocol-level
            # rejection (ADAPTER_OP_FAILED) is not an acceptance, though valid=False is preferred.
            if exc.code in ("ADAPTER_TIMEOUT", "ADAPTER_NONZERO_EXIT", "ADAPTER_LAUNCH_FAILED"):
                checks.append(
                    OracleCheck(
                        name=check_name,
                        verdict="FAIL",
                        code="NEGATIVE_VERIFIER_CRASHED",
                        message=f"SUT verifier crashed or timed out on {check_name}: {exc}",
                        algorithm=algorithm,
                    )
                )
            else:
                checks.append(
                    OracleCheck(
                        name=check_name,
                        verdict="PASS",
                        code="NEGATIVE_REJECTED",
                        message=f"SUT rejected malformed input for {check_name}.",
                        algorithm=algorithm,
                    )
                )
            continue

        if accepted:
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="FAIL",
                    code=fail_code,
                    message=f"SUT accepted malformed {algorithm} input ({check_name}).",
                    algorithm=algorithm,
                    details={"signature_bytes": len(case_sig)},
                )
            )
        else:
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="PASS",
                    code="NEGATIVE_REJECTED",
                    message=f"SUT properly rejected malformed {algorithm} input ({check_name}).",
                    algorithm=algorithm,
                )
            )

    return build_oracle_result("oracle_b_dsa_negative", checks)


def verify_kem_negative_boundaries(
    adapter: NDJSONAdapter,
    algorithm: str,
    *,
    peer: OpenSSLPeer | None = None,
) -> OracleResult:
    """Run FIPS 203 implicit-rejection and malformed-ciphertext tests against a SUT adapter."""
    if algorithm not in SUPPORTED_KEM_ALGORITHMS:
        raise ValueError(f"Unsupported ML-KEM algorithm: {algorithm!r}")
    spec = ALGORITHMS[algorithm]
    assert spec.shared_secret_bytes is not None

    ref = peer or OpenSSLPeer()
    ek, dk = ref.kem_keygen(algorithm)
    valid_ct, valid_ss = ref.kem_encap(algorithm, ek)
    checks: list[OracleCheck] = []

    # 1. Baseline sanity check: unmodified valid ciphertext must yield valid_ss
    try:
        baseline_ss = adapter.kem_decap(algorithm, dk, valid_ct)
    except AdapterExecutionBlockedError as exc:
        checks.append(
            OracleCheck(
                name="kem_baseline_valid_decap",
                verdict="BLOCKED",
                code=exc.code,
                message=str(exc),
                algorithm=algorithm,
            )
        )
        return build_oracle_result("oracle_b_kem_negative", checks)
    except AdapterError as exc:
        checks.append(
            OracleCheck(
                name="kem_baseline_valid_decap",
                verdict="FAIL",
                code=exc.code,
                message=f"Baseline valid decapsulation errored: {exc}",
                algorithm=algorithm,
            )
        )
        return build_oracle_result("oracle_b_kem_negative", checks)

    if baseline_ss != valid_ss:
        checks.append(
            OracleCheck(
                name="kem_baseline_valid_decap",
                verdict="FAIL",
                code="NEGATIVE_KEM_BASELINE_MISMATCH",
                message=f"SUT failed baseline {algorithm} decapsulation before negative tests.",
                algorithm=algorithm,
            )
        )
        return build_oracle_result("oracle_b_kem_negative", checks)

    checks.append(
        OracleCheck(
            name="kem_baseline_valid_decap",
            verdict="PASS",
            code="NEGATIVE_BASELINE_OK",
            message=f"SUT matched baseline {algorithm} shared secret.",
            algorithm=algorithm,
        )
    )

    # 2. Bit-flipped ciphertext: FIPS 203 implicit rejection must return a deterministic
    #    32-byte key that differs from valid_ss without crashing or raising an error.
    flipped_ct = _flip_bit(valid_ct, byte_index=0, bit_mask=0x01)
    try:
        rej_ss_1 = adapter.kem_decap(algorithm, dk, flipped_ct)
        rej_ss_2 = adapter.kem_decap(algorithm, dk, flipped_ct)
    except AdapterError as exc:
        checks.append(
            OracleCheck(
                name="kem_negative_bitflip_implicit_rejection",
                verdict="FAIL",
                code="NEGATIVE_KEM_DECAP_CRASHED",
                message=(
                    f"SUT {algorithm} decapsulation errored/crashed on bit-flipped ciphertext "
                    f"instead of performing FIPS 203 implicit rejection: {exc}"
                ),
                algorithm=algorithm,
            )
        )
    else:
        if len(rej_ss_1) != spec.shared_secret_bytes:
            checks.append(
                OracleCheck(
                    name="kem_negative_bitflip_implicit_rejection",
                    verdict="FAIL",
                    code="NEGATIVE_KEM_IMPLICIT_REJECTION_BAD_LEN",
                    message=(
                        f"SUT {algorithm} implicit rejection returned {len(rej_ss_1)} bytes "
                        f"(expected {spec.shared_secret_bytes})."
                    ),
                    algorithm=algorithm,
                )
            )
        elif rej_ss_1 == valid_ss:
            checks.append(
                OracleCheck(
                    name="kem_negative_bitflip_implicit_rejection",
                    verdict="FAIL",
                    code="NEGATIVE_KEM_IMPLICIT_REJECTION_BROKEN",
                    message=(
                        f"SUT {algorithm} decapsulation returned the original shared secret "
                        "for a bit-flipped ciphertext."
                    ),
                    algorithm=algorithm,
                )
            )
        elif rej_ss_1 != rej_ss_2:
            checks.append(
                OracleCheck(
                    name="kem_negative_bitflip_implicit_rejection",
                    verdict="FAIL",
                    code="NEGATIVE_KEM_IMPLICIT_REJECTION_NONDETERMINISTIC",
                    message=(
                        f"SUT {algorithm} implicit rejection returned different keys on repeated "
                        "decapsulation of the same tampered ciphertext."
                    ),
                    algorithm=algorithm,
                )
            )
        else:
            checks.append(
                OracleCheck(
                    name="kem_negative_bitflip_implicit_rejection",
                    verdict="PASS",
                    code="NEGATIVE_IMPLICIT_REJECTION_OK",
                    message=(
                        f"SUT {algorithm} performed deterministic 32-byte implicit rejection "
                        "on bit-flipped ciphertext."
                    ),
                    algorithm=algorithm,
                )
            )

    # 3. Truncated (len-1) and extended (len+1) ciphertexts must not return valid_ss
    #    and must not crash/hang the adapter process.
    malformed_cts: list[tuple[str, str, bytes]] = [
        ("kem_negative_truncated_ciphertext", "NEGATIVE_KEM_TRUNCATED_CT_ACCEPTED", valid_ct[:-1]),
        (
            "kem_negative_extended_ciphertext",
            "NEGATIVE_KEM_EXTENDED_CT_ACCEPTED",
            valid_ct + b"\x00",
        ),
    ]
    for check_name, fail_code, bad_ct in malformed_cts:
        try:
            got_ss = adapter.kem_decap(algorithm, dk, bad_ct)
        except AdapterError as exc:
            if exc.code in ("ADAPTER_TIMEOUT", "ADAPTER_NONZERO_EXIT", "ADAPTER_LAUNCH_FAILED"):
                checks.append(
                    OracleCheck(
                        name=check_name,
                        verdict="FAIL",
                        code="NEGATIVE_KEM_DECAP_CRASHED",
                        message=f"SUT crashed or timed out on {check_name}: {exc}",
                        algorithm=algorithm,
                    )
                )
            else:
                checks.append(
                    OracleCheck(
                        name=check_name,
                        verdict="PASS",
                        code="NEGATIVE_REJECTED",
                        message=f"SUT cleanly rejected wrong-length ciphertext ({check_name}).",
                        algorithm=algorithm,
                    )
                )
            continue

        if got_ss == valid_ss:
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="FAIL",
                    code=fail_code,
                    message=f"SUT accepted malformed {algorithm} ciphertext ({check_name}).",
                    algorithm=algorithm,
                    details={"ciphertext_bytes": len(bad_ct)},
                )
            )
        else:
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="PASS",
                    code="NEGATIVE_REJECTED",
                    message=f"SUT did not accept malformed {algorithm} ciphertext ({check_name}).",
                    algorithm=algorithm,
                )
            )

    return build_oracle_result("oracle_b_kem_negative", checks)

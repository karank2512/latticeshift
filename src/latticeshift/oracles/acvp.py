"""Oracle A: Official NIST ACVP FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) KAT verifier.

Loads official NIST ACVP JSON files (either bundled combined prompt+expected
fixtures under `vectors/nist_acvp/` or separate NIST `prompt.json` and
`expectedResults.json` files) and verifies any OpenSSLPeer or NDJSONAdapter
deterministically offline.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from latticeshift.oracles import OracleCheck, OracleResult, build_oracle_result
from latticeshift.oracles.adapter import AdapterError, AdapterExecutionBlockedError
from latticeshift.oracles.openssl_peer import OpenSSLPeerError


class KEMDecapTarget(Protocol):
    def kem_decap(self, algorithm: str, secret_key: bytes, ciphertext: bytes) -> bytes: ...


class DSAVerifyTarget(Protocol):
    def dsa_verify(
        self,
        algorithm: str,
        public_key: bytes,
        message: bytes,
        signature: bytes,
        context: bytes = b"",
    ) -> bool: ...


@dataclass(frozen=True, slots=True)
class MLKEMDecapVector:
    """Single NIST ACVP FIPS 203 ML-KEM decapsulation Known-Answer Test."""

    tg_id: int
    tc_id: int
    algorithm: str
    secret_key: bytes
    ciphertext: bytes
    expected_shared_secret: bytes


@dataclass(frozen=True, slots=True)
class MLDSASigVerVector:
    """Single NIST ACVP FIPS 204 ML-DSA external pure sigVer Known-Answer Test."""

    tg_id: int
    tc_id: int
    algorithm: str
    public_key: bytes
    message: bytes
    context: bytes
    signature: bytes
    expected_passed: bool


def default_vectors_dir() -> Path:
    """Return the bundled `vectors/nist_acvp` directory inside the repository."""
    return Path(__file__).resolve().parents[3] / "vectors" / "nist_acvp"


def _load_expected_map(expected_path: Path | str | None) -> dict[int, dict[str, Any]]:
    if expected_path is None:
        return {}
    raw = json.loads(Path(expected_path).read_text(encoding="utf-8"))
    mapping: dict[int, dict[str, Any]] = {}
    for group in raw.get("testGroups", []):
        for tc in group.get("tests", []):
            if "tcId" in tc:
                mapping[int(tc["tcId"])] = tc
    return mapping


def load_ml_kem_vectors(
    vector_path: Path | str | None = None,
    *,
    expected_path: Path | str | None = None,
    algorithm_filter: str | None = None,
) -> tuple[MLKEMDecapVector, ...]:
    """Load NIST ACVP ML-KEM-encapDecap decapsulation vectors."""
    path = (
        Path(vector_path)
        if vector_path is not None
        else default_vectors_dir() / "ml_kem_sample.json"
    )
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("algorithm") != "ML-KEM" or data.get("mode") != "encapDecap":
        raise ValueError(
            f"Expected ACVP ML-KEM encapDecap file; got algorithm={data.get('algorithm')!r}, "
            f"mode={data.get('mode')!r}."
        )
    exp_map = _load_expected_map(expected_path)

    vectors: list[MLKEMDecapVector] = []
    for group in data.get("testGroups", []):
        if group.get("function") != "decapsulation":
            continue
        param_set = str(group.get("parameterSet", ""))
        if algorithm_filter is not None and param_set != algorithm_filter:
            continue
        tg_id = int(group.get("tgId", 0))
        for tc in group.get("tests", []):
            tc_id = int(tc["tcId"])
            exp_tc = exp_map.get(tc_id, tc)
            if "k" not in exp_tc:
                raise ValueError(f"Missing expected shared secret 'k' for ML-KEM tcId={tc_id}.")
            vectors.append(
                MLKEMDecapVector(
                    tg_id=tg_id,
                    tc_id=tc_id,
                    algorithm=param_set,
                    secret_key=bytes.fromhex(tc["dk"]),
                    ciphertext=bytes.fromhex(tc["c"]),
                    expected_shared_secret=bytes.fromhex(exp_tc["k"]),
                )
            )
    return tuple(vectors)


def load_ml_dsa_vectors(
    vector_path: Path | str | None = None,
    *,
    expected_path: Path | str | None = None,
    algorithm_filter: str | None = None,
) -> tuple[MLDSASigVerVector, ...]:
    """Load NIST ACVP ML-DSA-sigVer external pure verification vectors."""
    path = (
        Path(vector_path)
        if vector_path is not None
        else default_vectors_dir() / "ml_dsa_sample.json"
    )
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("algorithm") != "ML-DSA" or data.get("mode") != "sigVer":
        raise ValueError(
            f"Expected ACVP ML-DSA sigVer file; got algorithm={data.get('algorithm')!r}, "
            f"mode={data.get('mode')!r}."
        )
    exp_map = _load_expected_map(expected_path)

    vectors: list[MLDSASigVerVector] = []
    for group in data.get("testGroups", []):
        if group.get("signatureInterface") != "external" or group.get("preHash") != "pure":
            continue
        param_set = str(group.get("parameterSet", ""))
        if algorithm_filter is not None and param_set != algorithm_filter:
            continue
        tg_id = int(group.get("tgId", 0))
        for tc in group.get("tests", []):
            tc_id = int(tc["tcId"])
            exp_tc = exp_map.get(tc_id, tc)
            if "testPassed" not in exp_tc:
                raise ValueError(f"Missing expected 'testPassed' for ML-DSA tcId={tc_id}.")
            vectors.append(
                MLDSASigVerVector(
                    tg_id=tg_id,
                    tc_id=tc_id,
                    algorithm=param_set,
                    public_key=bytes.fromhex(tc["pk"]),
                    message=bytes.fromhex(tc["message"]),
                    context=bytes.fromhex(tc.get("context", "")),
                    signature=bytes.fromhex(tc["signature"]),
                    expected_passed=bool(exp_tc["testPassed"]),
                )
            )
    return tuple(vectors)


def verify_acvp_ml_kem(
    target: KEMDecapTarget,
    *,
    vector_path: Path | str | None = None,
    expected_path: Path | str | None = None,
    algorithm_filter: str | None = None,
) -> OracleResult:
    """Run NIST ACVP FIPS 203 ML-KEM decapsulation KATs against target."""
    vectors = load_ml_kem_vectors(
        vector_path,
        expected_path=expected_path,
        algorithm_filter=algorithm_filter,
    )
    checks: list[OracleCheck] = []

    for vec in vectors:
        check_name = f"acvp_fips203_{vec.algorithm}_tc{vec.tc_id}"
        try:
            got = target.kem_decap(vec.algorithm, vec.secret_key, vec.ciphertext)
        except AdapterExecutionBlockedError as exc:
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="BLOCKED",
                    code=exc.code,
                    message=str(exc),
                    algorithm=vec.algorithm,
                )
            )
            break
        except (AdapterError, OpenSSLPeerError) as exc:
            code = exc.code if isinstance(exc, AdapterError) else "OPENSSL_PEER_ERROR"
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="FAIL",
                    code=code,
                    message=str(exc),
                    algorithm=vec.algorithm,
                )
            )
            continue

        if got == vec.expected_shared_secret:
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="PASS",
                    code="ACVP_KAT_PASS",
                    message=f"NIST ACVP {vec.algorithm} tcId={vec.tc_id} matched expected secret.",
                    algorithm=vec.algorithm,
                )
            )
        else:
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="FAIL",
                    code="ACVP_KAT_MISMATCH",
                    message=(
                        f"NIST ACVP {vec.algorithm} tcId={vec.tc_id} decapsulation shared secret "
                        "did not match expected vector."
                    ),
                    algorithm=vec.algorithm,
                    details={"tc_id": vec.tc_id, "tg_id": vec.tg_id},
                )
            )

    return build_oracle_result("oracle_a_acvp_ml_kem", checks)


def verify_acvp_ml_dsa(
    target: DSAVerifyTarget,
    *,
    vector_path: Path | str | None = None,
    expected_path: Path | str | None = None,
    algorithm_filter: str | None = None,
) -> OracleResult:
    """Run NIST ACVP FIPS 204 ML-DSA sigVer KATs against target."""
    vectors = load_ml_dsa_vectors(
        vector_path,
        expected_path=expected_path,
        algorithm_filter=algorithm_filter,
    )
    checks: list[OracleCheck] = []

    for vec in vectors:
        check_name = f"acvp_fips204_{vec.algorithm}_tc{vec.tc_id}"
        try:
            got = target.dsa_verify(
                vec.algorithm,
                vec.public_key,
                vec.message,
                vec.signature,
                context=vec.context,
            )
        except AdapterExecutionBlockedError as exc:
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="BLOCKED",
                    code=exc.code,
                    message=str(exc),
                    algorithm=vec.algorithm,
                )
            )
            break
        except (AdapterError, OpenSSLPeerError) as exc:
            code = exc.code if isinstance(exc, AdapterError) else "OPENSSL_PEER_ERROR"
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="FAIL",
                    code=code,
                    message=str(exc),
                    algorithm=vec.algorithm,
                )
            )
            continue

        if got is vec.expected_passed:
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="PASS",
                    code="ACVP_KAT_PASS",
                    message=(
                        f"NIST ACVP {vec.algorithm} tcId={vec.tc_id} returned "
                        f"valid={got} as expected."
                    ),
                    algorithm=vec.algorithm,
                )
            )
        else:
            checks.append(
                OracleCheck(
                    name=check_name,
                    verdict="FAIL",
                    code="ACVP_KAT_MISMATCH",
                    message=(
                        f"NIST ACVP {vec.algorithm} tcId={vec.tc_id} returned valid={got}; "
                        f"expected {vec.expected_passed}."
                    ),
                    algorithm=vec.algorithm,
                    details={
                        "tc_id": vec.tc_id,
                        "tg_id": vec.tg_id,
                        "expected": vec.expected_passed,
                        "got": got,
                    },
                )
            )

    return build_oracle_result("oracle_a_acvp_ml_dsa", checks)

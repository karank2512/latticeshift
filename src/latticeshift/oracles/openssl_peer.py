"""Oracle A: OpenSSL 3.5+/4.0 reference peer and cross-direction interop verifier.

Delegates all FIPS 203 (ML-KEM-512/768/1024) and FIPS 204 (ML-DSA-44/65/87)
reference cryptographic operations to the local system OpenSSL binary so that
application migrations are cross-verified against an independent implementation.
"""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from latticeshift.doctor import resolve_openssl
from latticeshift.oracles import OracleCheck, OracleResult, build_oracle_result
from latticeshift.oracles.adapter import (
    DEFAULT_TIMEOUT_SECONDS,
    AdapterError,
    AdapterExecutionBlockedError,
    NDJSONAdapter,
    scrub_environment,
)
from latticeshift.registry import ALGORITHMS, AlgorithmSpec

SUPPORTED_KEM_ALGORITHMS: frozenset[str] = frozenset(
    {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}
)
SUPPORTED_DSA_ALGORITHMS: frozenset[str] = frozenset(
    {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
)

DEFAULT_INTEROP_MESSAGE = b"LatticeShift Oracle A cross-peer interoperability test vector"


class OpenSSLPeerError(RuntimeError):
    """Raised when the local OpenSSL reference peer fails or is unavailable."""


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("Unexpected end of DER input.")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("Truncated DER length.")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        nbytes = first & 0x7F
        if nbytes == 0 or offset + nbytes > len(data):
            raise ValueError("Invalid DER length encoding.")
        length = int.from_bytes(data[offset : offset + nbytes], "big")
        offset += nbytes
    if offset + length > len(data):
        raise ValueError("Truncated DER value.")
    return tag, data[offset : offset + length], offset + length


def encode_oid_der(oid: str) -> bytes:
    """Encode a dotted ASN.1 OID string into DER TLV bytes."""
    parts = [int(p) for p in oid.split(".")]
    if len(parts) < 2:
        raise ValueError(f"Invalid OID: {oid!r}")
    out = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        if part == 0:
            out.append(0)
        else:
            chunks: list[int] = []
            while part:
                chunks.append(part & 0x7F)
                part >>= 7
            chunks.reverse()
            for chunk in chunks[:-1]:
                out.append(0x80 | chunk)
            out.append(chunks[-1])
    return _der_tlv(0x06, bytes(out))


def wrap_spki_der(algorithm: str, raw_public_key: bytes) -> bytes:
    """Wrap raw FIPS 203/204 public key bytes into SubjectPublicKeyInfo DER."""
    spec = _require_spec(algorithm)
    if spec.oid is None:
        raise ValueError(f"Algorithm {algorithm!r} does not have an ASN.1 OID.")
    alg_id = _der_tlv(0x30, encode_oid_der(spec.oid))
    bit_string = _der_tlv(0x03, b"\x00" + raw_public_key)
    return _der_tlv(0x30, alg_id + bit_string)


def unwrap_spki_der(algorithm: str, spki_der: bytes) -> bytes:
    """Extract raw public key bytes from SubjectPublicKeyInfo DER."""
    spec = _require_spec(algorithm)
    tag, seq, _ = _read_der_tlv(spki_der, 0)
    if tag != 0x30:
        raise ValueError("SPKI DER must start with SEQUENCE.")
    _, _, pos = _read_der_tlv(seq, 0)  # AlgorithmIdentifier
    bs_tag, bs_val, _ = _read_der_tlv(seq, pos)
    if bs_tag != 0x03 or not bs_val or bs_val[0] != 0x00:
        raise ValueError("Invalid SPKI subjectPublicKey BIT STRING.")
    raw = bs_val[1:]
    if len(raw) != spec.public_key_bytes:
        raise ValueError(
            f"Unexpected SPKI public key length for {algorithm}: "
            f"{len(raw)} (expected {spec.public_key_bytes})."
        )
    return raw


def wrap_pkcs8_expanded_der(algorithm: str, raw_secret_key: bytes) -> bytes:
    """Wrap raw expanded FIPS 203/204 secret key bytes into PKCS#8 DER."""
    spec = _require_spec(algorithm)
    if spec.oid is None:
        raise ValueError(f"Algorithm {algorithm!r} does not have an ASN.1 OID.")
    version = b"\x02\x01\x00"
    alg_id = _der_tlv(0x30, encode_oid_der(spec.oid))
    # IETF LAMPS expandedKey choice is an OCTET STRING inside PrivateKeyInfo.privateKey.
    inner_expanded = _der_tlv(0x04, raw_secret_key)
    priv_octet = _der_tlv(0x04, inner_expanded)
    return _der_tlv(0x30, version + alg_id + priv_octet)


def unwrap_pkcs8_der(algorithm: str, pkcs8_der: bytes) -> bytes:
    """Extract raw expanded secret key bytes from OpenSSL PKCS#8 DER."""
    spec = _require_spec(algorithm)
    if spec.secret_key_bytes is None:
        raise ValueError(f"Algorithm {algorithm!r} has no secret key size.")
    expected = spec.secret_key_bytes

    tag, seq, _ = _read_der_tlv(pkcs8_der, 0)
    if tag != 0x30:
        raise ValueError("PKCS#8 DER must start with SEQUENCE.")
    _, _, pos = _read_der_tlv(seq, 0)  # version
    _, _, pos = _read_der_tlv(seq, pos)  # AlgorithmIdentifier
    oct_tag, priv_oct, _ = _read_der_tlv(seq, pos)
    if oct_tag != 0x04:
        raise ValueError("PKCS#8 privateKey must be OCTET STRING.")

    if len(priv_oct) == expected:
        return priv_oct
    inner_tag, inner_val, _ = _read_der_tlv(priv_oct, 0)
    if inner_tag == 0x04 and len(inner_val) == expected:
        return inner_val
    if inner_tag == 0x30:
        # `both` choice: SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
        _, _, inner_pos = _read_der_tlv(inner_val, 0)
        exp_tag, expanded, _ = _read_der_tlv(inner_val, inner_pos)
        if exp_tag == 0x04 and len(expanded) == expected:
            return expanded
    raise ValueError(f"Could not extract {expected}-byte raw secret key for {algorithm}.")


def _require_spec(algorithm: str) -> AlgorithmSpec:
    if algorithm not in ALGORITHMS:
        raise ValueError(f"Unsupported algorithm: {algorithm!r}")
    return ALGORITHMS[algorithm]


class OpenSSLPeer:
    """Local OpenSSL 3.5+/4.0 cryptographic reference peer over subprocess."""

    def __init__(
        self,
        openssl_binary: str | None = None,
        *,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        info = resolve_openssl(openssl_binary)
        if info.binary is None or not info.meets_minimum:
            raise OpenSSLPeerError(
                f"OpenSSL >= 3.5.0 is required for Oracle A; detected {info.version_raw!r}."
            )
        self.binary = info.binary
        self.version = info.version_string or "unknown"
        self.timeout_seconds = timeout_seconds

    def _run(
        self,
        args: list[str],
        *,
        stdin_bytes: bytes | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        try:
            return subprocess.run(
                [self.binary, *args],
                input=stdin_bytes,
                capture_output=True,
                check=False,
                timeout=self.timeout_seconds,
                env=scrub_environment(),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise OpenSSLPeerError(f"OpenSSL invocation failed: {exc}") from exc

    def kem_keygen(self, algorithm: str) -> tuple[bytes, bytes]:
        if algorithm not in SUPPORTED_KEM_ALGORITHMS:
            raise ValueError(f"Unsupported ML-KEM algorithm: {algorithm!r}")
        gen = self._run(["genpkey", "-algorithm", algorithm, "-outform", "DER"])
        if gen.returncode != 0:
            raise OpenSSLPeerError(
                f"OpenSSL genpkey failed for {algorithm}: {gen.stderr.decode(errors='ignore')}"
            )
        pub = self._run(
            ["pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
            stdin_bytes=gen.stdout,
        )
        if pub.returncode != 0:
            raise OpenSSLPeerError(
                f"OpenSSL pubout failed for {algorithm}: {pub.stderr.decode(errors='ignore')}"
            )
        return unwrap_spki_der(algorithm, pub.stdout), unwrap_pkcs8_der(algorithm, gen.stdout)

    def kem_encap(self, algorithm: str, raw_public_key: bytes) -> tuple[bytes, bytes]:
        if algorithm not in SUPPORTED_KEM_ALGORITHMS:
            raise ValueError(f"Unsupported ML-KEM algorithm: {algorithm!r}")
        spki = wrap_spki_der(algorithm, raw_public_key)
        with tempfile.TemporaryDirectory(prefix="latticeshift_kem_") as td:
            tmp = Path(td)
            pk_file = tmp / "ek.der"
            ct_file = tmp / "ct.bin"
            ss_file = tmp / "ss.bin"
            pk_file.write_bytes(spki)
            res = self._run(
                [
                    "pkeyutl",
                    "-encap",
                    "-pubin",
                    "-keyform",
                    "DER",
                    "-inkey",
                    str(pk_file),
                    "-out",
                    str(ct_file),
                    "-secret",
                    str(ss_file),
                ]
            )
            if res.returncode != 0:
                raise OpenSSLPeerError(
                    f"OpenSSL encap failed for {algorithm}: {res.stderr.decode(errors='ignore')}"
                )
            return ct_file.read_bytes(), ss_file.read_bytes()

    def kem_decap(self, algorithm: str, raw_secret_key: bytes, ciphertext: bytes) -> bytes:
        if algorithm not in SUPPORTED_KEM_ALGORITHMS:
            raise ValueError(f"Unsupported ML-KEM algorithm: {algorithm!r}")
        pkcs8 = wrap_pkcs8_expanded_der(algorithm, raw_secret_key)
        with tempfile.TemporaryDirectory(prefix="latticeshift_kem_") as td:
            tmp = Path(td)
            sk_file = tmp / "dk.der"
            ct_file = tmp / "ct.bin"
            ss_file = tmp / "ss.bin"
            sk_file.write_bytes(pkcs8)
            ct_file.write_bytes(ciphertext)
            res = self._run(
                [
                    "pkeyutl",
                    "-decap",
                    "-keyform",
                    "DER",
                    "-inkey",
                    str(sk_file),
                    "-in",
                    str(ct_file),
                    "-out",
                    str(ss_file),
                ]
            )
            if res.returncode != 0:
                raise OpenSSLPeerError(
                    f"OpenSSL decap failed for {algorithm}: {res.stderr.decode(errors='ignore')}"
                )
            return ss_file.read_bytes()

    def dsa_keygen(self, algorithm: str) -> tuple[bytes, bytes]:
        if algorithm not in SUPPORTED_DSA_ALGORITHMS:
            raise ValueError(f"Unsupported ML-DSA algorithm: {algorithm!r}")
        gen = self._run(["genpkey", "-algorithm", algorithm, "-outform", "DER"])
        if gen.returncode != 0:
            raise OpenSSLPeerError(
                f"OpenSSL genpkey failed for {algorithm}: {gen.stderr.decode(errors='ignore')}"
            )
        pub = self._run(
            ["pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
            stdin_bytes=gen.stdout,
        )
        if pub.returncode != 0:
            raise OpenSSLPeerError(
                f"OpenSSL pubout failed for {algorithm}: {pub.stderr.decode(errors='ignore')}"
            )
        return unwrap_spki_der(algorithm, pub.stdout), unwrap_pkcs8_der(algorithm, gen.stdout)

    def dsa_sign(
        self,
        algorithm: str,
        raw_secret_key: bytes,
        message: bytes,
        context: bytes = b"",
    ) -> bytes:
        if algorithm not in SUPPORTED_DSA_ALGORITHMS:
            raise ValueError(f"Unsupported ML-DSA algorithm: {algorithm!r}")
        pkcs8 = wrap_pkcs8_expanded_der(algorithm, raw_secret_key)
        with tempfile.TemporaryDirectory(prefix="latticeshift_dsa_") as td:
            tmp = Path(td)
            sk_file = tmp / "sk.der"
            msg_file = tmp / "msg.bin"
            sig_file = tmp / "sig.bin"
            sk_file.write_bytes(pkcs8)
            msg_file.write_bytes(message)
            args = [
                "pkeyutl",
                "-sign",
                "-rawin",
                "-keyform",
                "DER",
                "-inkey",
                str(sk_file),
                "-in",
                str(msg_file),
                "-out",
                str(sig_file),
            ]
            if context:
                args.extend(["-pkeyopt", f"hexcontext-string:{context.hex()}"])
            res = self._run(args)
            if res.returncode != 0:
                raise OpenSSLPeerError(
                    f"OpenSSL sign failed for {algorithm}: {res.stderr.decode(errors='ignore')}"
                )
            return sig_file.read_bytes()

    def dsa_verify(
        self,
        algorithm: str,
        raw_public_key: bytes,
        message: bytes,
        signature: bytes,
        context: bytes = b"",
    ) -> bool:
        if algorithm not in SUPPORTED_DSA_ALGORITHMS:
            raise ValueError(f"Unsupported ML-DSA algorithm: {algorithm!r}")
        spki = wrap_spki_der(algorithm, raw_public_key)
        with tempfile.TemporaryDirectory(prefix="latticeshift_dsa_") as td:
            tmp = Path(td)
            pk_file = tmp / "pk.der"
            msg_file = tmp / "msg.bin"
            sig_file = tmp / "sig.bin"
            pk_file.write_bytes(spki)
            msg_file.write_bytes(message)
            sig_file.write_bytes(signature)
            args = [
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                str(pk_file),
                "-in",
                str(msg_file),
                "-sigfile",
                str(sig_file),
            ]
            if context:
                args.extend(["-pkeyopt", f"hexcontext-string:{context.hex()}"])
            res = self._run(args)
            return res.returncode == 0


def verify_kem_interop(
    adapter: NDJSONAdapter,
    algorithm: str,
    *,
    peer: OpenSSLPeer | None = None,
) -> OracleResult:
    """Run bidirectional ML-KEM interoperability checks between SUT adapter and OpenSSL."""
    spec = _require_spec(algorithm)
    if algorithm not in SUPPORTED_KEM_ALGORITHMS:
        raise ValueError(f"Unsupported ML-KEM algorithm: {algorithm!r}")

    ref = peer or OpenSSLPeer()
    checks: list[OracleCheck] = []

    # Direction 1: SUT keygen -> OpenSSL encap -> SUT decap
    try:
        sut_ek, sut_dk = adapter.kem_keygen(algorithm)
    except AdapterExecutionBlockedError as exc:
        checks.append(
            OracleCheck(
                name="kem_sut_keygen_openssl_encap_sut_decap",
                verdict="BLOCKED",
                code=exc.code,
                message=str(exc),
                algorithm=algorithm,
            )
        )
        return build_oracle_result("oracle_a_kem_interop", checks)
    except AdapterError as exc:
        checks.append(
            OracleCheck(
                name="kem_sut_keygen_openssl_encap_sut_decap",
                verdict="FAIL",
                code=exc.code,
                message=str(exc),
                algorithm=algorithm,
            )
        )
        return build_oracle_result("oracle_a_kem_interop", checks)

    if len(sut_ek) != spec.public_key_bytes or len(sut_dk) != spec.secret_key_bytes:
        checks.append(
            OracleCheck(
                name="kem_sut_key_lengths",
                verdict="FAIL",
                code="KEY_LENGTH_MISMATCH",
                message=(
                    f"{algorithm} key length mismatch: got ek={len(sut_ek)} B, dk={len(sut_dk)} B; "
                    f"expected ek={spec.public_key_bytes} B, dk={spec.secret_key_bytes} B."
                ),
                algorithm=algorithm,
                details={
                    "got_ek_bytes": len(sut_ek),
                    "got_dk_bytes": len(sut_dk),
                    "expected_ek_bytes": spec.public_key_bytes,
                    "expected_dk_bytes": spec.secret_key_bytes,
                },
            )
        )
        return build_oracle_result("oracle_a_kem_interop", checks)

    checks.append(
        OracleCheck(
            name="kem_sut_key_lengths",
            verdict="PASS",
            code="KEY_LENGTH_OK",
            message=f"{algorithm} SUT keypair matches FIPS 203 exact lengths.",
            algorithm=algorithm,
        )
    )

    try:
        ct_from_ossl, ss_from_ossl = ref.kem_encap(algorithm, sut_ek)
        ss_from_sut = adapter.kem_decap(algorithm, sut_dk, ct_from_ossl)
    except (AdapterError, OpenSSLPeerError) as exc:
        code = exc.code if isinstance(exc, AdapterError) else "OPENSSL_PEER_ERROR"
        checks.append(
            OracleCheck(
                name="kem_sut_keygen_openssl_encap_sut_decap",
                verdict="FAIL",
                code=code,
                message=str(exc),
                algorithm=algorithm,
            )
        )
    else:
        if len(ss_from_sut) != spec.shared_secret_bytes or ss_from_sut != ss_from_ossl:
            checks.append(
                OracleCheck(
                    name="kem_sut_keygen_openssl_encap_sut_decap",
                    verdict="FAIL",
                    code="INTEROP_SHARED_SECRET_MISMATCH",
                    message=(
                        f"SUT decapsulation shared secret did not match OpenSSL {ref.version} "
                        f"encapsulation secret for {algorithm}."
                    ),
                    algorithm=algorithm,
                    details={
                        "sut_ss_bytes": len(ss_from_sut),
                        "openssl_ss_bytes": len(ss_from_ossl),
                    },
                )
            )
        else:
            checks.append(
                OracleCheck(
                    name="kem_sut_keygen_openssl_encap_sut_decap",
                    verdict="PASS",
                    code="INTEROP_OK",
                    message=(
                        f"SUT keygen -> OpenSSL {ref.version} encap -> SUT decap matched "
                        "32-byte shared secret."
                    ),
                    algorithm=algorithm,
                )
            )

    # Direction 2: OpenSSL keygen -> SUT encap -> OpenSSL decap
    ossl_ek, ossl_dk = ref.kem_keygen(algorithm)
    try:
        ct_from_sut, ss_from_sut_encap = adapter.kem_encap(algorithm, ossl_ek)
    except AdapterError as exc:
        checks.append(
            OracleCheck(
                name="kem_openssl_keygen_sut_encap_openssl_decap",
                verdict="FAIL",
                code=exc.code,
                message=str(exc),
                algorithm=algorithm,
            )
        )
        return build_oracle_result("oracle_a_kem_interop", checks)

    if len(ct_from_sut) != spec.ciphertext_bytes:
        checks.append(
            OracleCheck(
                name="kem_openssl_keygen_sut_encap_openssl_decap",
                verdict="FAIL",
                code="CIPHERTEXT_LENGTH_MISMATCH",
                message=(
                    f"{algorithm} ciphertext length mismatch: got {len(ct_from_sut)} B; "
                    f"expected {spec.ciphertext_bytes} B."
                ),
                algorithm=algorithm,
            )
        )
        return build_oracle_result("oracle_a_kem_interop", checks)

    try:
        ss_from_ossl_decap = ref.kem_decap(algorithm, ossl_dk, ct_from_sut)
    except OpenSSLPeerError as exc:
        checks.append(
            OracleCheck(
                name="kem_openssl_keygen_sut_encap_openssl_decap",
                verdict="FAIL",
                code="OPENSSL_PEER_ERROR",
                message=str(exc),
                algorithm=algorithm,
            )
        )
    else:
        if (
            len(ss_from_sut_encap) != spec.shared_secret_bytes
            or ss_from_sut_encap != ss_from_ossl_decap
        ):
            checks.append(
                OracleCheck(
                    name="kem_openssl_keygen_sut_encap_openssl_decap",
                    verdict="FAIL",
                    code="INTEROP_SHARED_SECRET_MISMATCH",
                    message=(
                        f"SUT encapsulation shared secret did not match OpenSSL {ref.version} "
                        f"decapsulation secret for {algorithm}."
                    ),
                    algorithm=algorithm,
                    details={
                        "sut_ss_bytes": len(ss_from_sut_encap),
                        "openssl_ss_bytes": len(ss_from_ossl_decap),
                    },
                )
            )
        else:
            checks.append(
                OracleCheck(
                    name="kem_openssl_keygen_sut_encap_openssl_decap",
                    verdict="PASS",
                    code="INTEROP_OK",
                    message=(
                        f"OpenSSL {ref.version} keygen -> SUT encap -> OpenSSL decap matched "
                        "32-byte shared secret."
                    ),
                    algorithm=algorithm,
                )
            )

    return build_oracle_result("oracle_a_kem_interop", checks)


def verify_dsa_interop(
    adapter: NDJSONAdapter,
    algorithm: str,
    *,
    peer: OpenSSLPeer | None = None,
    message: bytes = DEFAULT_INTEROP_MESSAGE,
    context: bytes = b"",
) -> OracleResult:
    """Run bidirectional ML-DSA interoperability checks between SUT adapter and OpenSSL."""
    spec = _require_spec(algorithm)
    if algorithm not in SUPPORTED_DSA_ALGORITHMS:
        raise ValueError(f"Unsupported ML-DSA algorithm: {algorithm!r}")

    ref = peer or OpenSSLPeer()
    checks: list[OracleCheck] = []

    # Direction 1: SUT keygen -> SUT sign -> OpenSSL verify
    try:
        sut_pk, sut_sk = adapter.dsa_keygen(algorithm)
    except AdapterExecutionBlockedError as exc:
        checks.append(
            OracleCheck(
                name="dsa_sut_sign_openssl_verify",
                verdict="BLOCKED",
                code=exc.code,
                message=str(exc),
                algorithm=algorithm,
            )
        )
        return build_oracle_result("oracle_a_dsa_interop", checks)
    except AdapterError as exc:
        checks.append(
            OracleCheck(
                name="dsa_sut_sign_openssl_verify",
                verdict="FAIL",
                code=exc.code,
                message=str(exc),
                algorithm=algorithm,
            )
        )
        return build_oracle_result("oracle_a_dsa_interop", checks)

    if len(sut_pk) != spec.public_key_bytes or len(sut_sk) != spec.secret_key_bytes:
        checks.append(
            OracleCheck(
                name="dsa_sut_key_lengths",
                verdict="FAIL",
                code="KEY_LENGTH_MISMATCH",
                message=(
                    f"{algorithm} key length mismatch: got pk={len(sut_pk)} B, sk={len(sut_sk)} B; "
                    f"expected pk={spec.public_key_bytes} B, sk={spec.secret_key_bytes} B."
                ),
                algorithm=algorithm,
                details={
                    "got_pk_bytes": len(sut_pk),
                    "got_sk_bytes": len(sut_sk),
                    "expected_pk_bytes": spec.public_key_bytes,
                    "expected_sk_bytes": spec.secret_key_bytes,
                },
            )
        )
        return build_oracle_result("oracle_a_dsa_interop", checks)

    checks.append(
        OracleCheck(
            name="dsa_sut_key_lengths",
            verdict="PASS",
            code="KEY_LENGTH_OK",
            message=f"{algorithm} SUT keypair matches FIPS 204 exact lengths.",
            algorithm=algorithm,
        )
    )

    try:
        sut_sig = adapter.dsa_sign(algorithm, sut_sk, message, context=context)
    except AdapterError as exc:
        checks.append(
            OracleCheck(
                name="dsa_sut_sign_openssl_verify",
                verdict="FAIL",
                code=exc.code,
                message=str(exc),
                algorithm=algorithm,
            )
        )
    else:
        if len(sut_sig) != spec.signature_bytes:
            checks.append(
                OracleCheck(
                    name="dsa_sut_sign_openssl_verify",
                    verdict="FAIL",
                    code="SIGNATURE_LENGTH_MISMATCH",
                    message=(
                        f"{algorithm} signature length mismatch: got {len(sut_sig)} B; "
                        f"expected {spec.signature_bytes} B."
                    ),
                    algorithm=algorithm,
                )
            )
        elif ref.dsa_verify(algorithm, sut_pk, message, sut_sig, context=context):
            checks.append(
                OracleCheck(
                    name="dsa_sut_sign_openssl_verify",
                    verdict="PASS",
                    code="INTEROP_OK",
                    message=f"SUT {algorithm} signature verified by OpenSSL {ref.version}.",
                    algorithm=algorithm,
                )
            )
        else:
            checks.append(
                OracleCheck(
                    name="dsa_sut_sign_openssl_verify",
                    verdict="FAIL",
                    code="INTEROP_SIGNATURE_VERIFY_FAILED",
                    message=f"OpenSSL {ref.version} rejected SUT {algorithm} signature.",
                    algorithm=algorithm,
                )
            )

    # Direction 2: OpenSSL keygen -> OpenSSL sign -> SUT verify
    ossl_pk, ossl_sk = ref.dsa_keygen(algorithm)
    ossl_sig = ref.dsa_sign(algorithm, ossl_sk, message, context=context)
    try:
        sut_verified = adapter.dsa_verify(algorithm, ossl_pk, message, ossl_sig, context=context)
    except AdapterError as exc:
        checks.append(
            OracleCheck(
                name="dsa_openssl_sign_sut_verify",
                verdict="FAIL",
                code=exc.code,
                message=str(exc),
                algorithm=algorithm,
            )
        )
    else:
        if sut_verified:
            checks.append(
                OracleCheck(
                    name="dsa_openssl_sign_sut_verify",
                    verdict="PASS",
                    code="INTEROP_OK",
                    message=f"OpenSSL {ref.version} {algorithm} signature verified by SUT.",
                    algorithm=algorithm,
                )
            )
        else:
            checks.append(
                OracleCheck(
                    name="dsa_openssl_sign_sut_verify",
                    verdict="FAIL",
                    code="INTEROP_SIGNATURE_VERIFY_FAILED",
                    message=f"SUT rejected valid OpenSSL {ref.version} {algorithm} signature.",
                    algorithm=algorithm,
                )
            )

    return build_oracle_result("oracle_a_dsa_interop", checks)

"""Oracle B (TLS): Hybrid PQC TLS 1.3 handshake, fallback, and downgrade verifier.

Invokes local `openssl s_client` against a target TLS endpoint (or an ephemeral
localhost `openssl s_server` in offline tests) to verify:
1. Hybrid PQC group negotiation (`X25519MLKEM768` or `SecP384r1MLKEM1024`).
2. Classical `X25519` fallback behavior: allowed under `nist-hybrid-2027`,
   strictly rejected under `cnsa-2.0` or `strict_no_fallback=True`.
3. Rejection of deprecated TLS < 1.3 (`TLSv1.2`) and legacy RSA key exchange.
"""

from __future__ import annotations

import re
import socket
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType

from latticeshift.doctor import resolve_openssl
from latticeshift.oracles import OracleCheck, OracleResult, build_oracle_result
from latticeshift.oracles.adapter import scrub_environment
from latticeshift.profiles import DEFAULT_PROFILE_ID, get_profile

DEFAULT_TLS_TIMEOUT_SECONDS = 5.0

_NEGOTIATED_GROUP_RE = re.compile(r"Negotiated\s+TLS1\.3\s+group:\s*([A-Za-z0-9_-]+)")
_TEMP_KEY_RE = re.compile(r"(?:Peer|Server)\s+Temp\s+Key:\s*([A-Za-z0-9_-]+)")
_CIPHER_LINE_RE = re.compile(r"New,\s*([^,]+),\s*Cipher\s+is\s+([^\s]+)")
_PROTOCOL_RE = re.compile(r"^\s*Protocol\s*:\s*([^\s]+)", re.MULTILINE)
_CIPHER_SUMMARY_RE = re.compile(r"^\s*Cipher\s*:\s*([^\s]+)", re.MULTILINE)
_PEER_SIG_RE = re.compile(r"Peer\s+signature\s+type:\s*([^\s]+)")


@dataclass(frozen=True, slots=True)
class TLSProbeResult:
    """Parsed result from a single `openssl s_client` handshake probe."""

    succeeded: bool
    protocol: str | None
    cipher: str | None
    negotiated_group: str | None
    peer_sig_type: str | None
    returncode: int
    stderr: str


def _parse_s_client_output(returncode: int, stdout: str, stderr: str) -> TLSProbeResult:
    protocol: str | None = None
    cipher: str | None = None
    group: str | None = None
    peer_sig: str | None = None

    cipher_line = _CIPHER_LINE_RE.search(stdout)
    if cipher_line is not None:
        raw_proto = cipher_line.group(1).strip()
        raw_cipher = cipher_line.group(2).strip()
        if raw_proto and raw_proto != "(NONE)":
            protocol = raw_proto
        if raw_cipher and raw_cipher not in ("(NONE)", "0000"):
            cipher = raw_cipher

    if protocol is None:
        m_proto = _PROTOCOL_RE.search(stdout)
        if m_proto and m_proto.group(1) != "(NONE)":
            protocol = m_proto.group(1)

    if cipher is None:
        m_cipher = _CIPHER_SUMMARY_RE.search(stdout)
        if m_cipher and m_cipher.group(1) not in ("(NONE)", "0000"):
            cipher = m_cipher.group(1)

    m_group = _NEGOTIATED_GROUP_RE.search(stdout)
    if m_group is not None:
        group = m_group.group(1).strip()
    else:
        m_temp = _TEMP_KEY_RE.search(stdout)
        if m_temp is not None:
            group = m_temp.group(1).strip()

    m_sig = _PEER_SIG_RE.search(stdout)
    if m_sig is not None:
        peer_sig = m_sig.group(1).strip()

    succeeded = returncode == 0 and cipher is not None and protocol is not None
    return TLSProbeResult(
        succeeded=succeeded,
        protocol=protocol,
        cipher=cipher,
        negotiated_group=group,
        peer_sig_type=peer_sig,
        returncode=returncode,
        stderr=stderr.strip(),
    )


def probe_tls_endpoint(
    host: str,
    port: int,
    *,
    groups: str | None = None,
    tls_flag: str = "-tls1_3",
    cipher_list: str | None = None,
    openssl_binary: str | None = None,
    timeout_seconds: float = DEFAULT_TLS_TIMEOUT_SECONDS,
) -> TLSProbeResult:
    """Execute one read-only `openssl s_client` handshake probe."""
    info = resolve_openssl(openssl_binary)
    if info.binary is None or not info.meets_minimum:
        return TLSProbeResult(
            succeeded=False,
            protocol=None,
            cipher=None,
            negotiated_group=None,
            peer_sig_type=None,
            returncode=1,
            stderr=f"OpenSSL >= 3.5.0 required; detected {info.version_raw!r}.",
        )

    args = [
        info.binary,
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        host,
        tls_flag,
    ]
    if groups:
        args.extend(["-groups", groups])
    if cipher_list:
        args.extend(["-cipher", cipher_list])

    try:
        proc = subprocess.run(
            args,
            input="",
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout_seconds,
            env=scrub_environment(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return TLSProbeResult(
            succeeded=False,
            protocol=None,
            cipher=None,
            negotiated_group=None,
            peer_sig_type=None,
            returncode=1,
            stderr=str(exc),
        )

    return _parse_s_client_output(proc.returncode, proc.stdout, proc.stderr)


def verify_tls_endpoint(
    host: str,
    port: int,
    *,
    profile_id: str = DEFAULT_PROFILE_ID,
    strict_no_fallback: bool | None = None,
    hybrid_group: str | None = None,
    openssl_binary: str | None = None,
    timeout_seconds: float = DEFAULT_TLS_TIMEOUT_SECONDS,
) -> OracleResult:
    """Verify hybrid TLS 1.3 negotiation, classical fallback policy, and downgrade rejection."""
    profile = get_profile(profile_id)
    info = resolve_openssl(openssl_binary)
    if info.binary is None or not info.meets_minimum:
        return build_oracle_result(
            "oracle_b_tls",
            [
                OracleCheck(
                    name="tls_openssl_prerequisite",
                    verdict="BLOCKED",
                    code="OPENSSL_MIN_VERSION_UNMET",
                    message=(
                        f"OpenSSL >= 3.5.0 is required for Oracle B TLS checks; "
                        f"detected {info.version_raw!r}."
                    ),
                )
            ],
        )

    target_group = hybrid_group or profile.default_tls_group
    enforce_no_fallback = (
        (not profile.allow_classical_fallback)
        if strict_no_fallback is None
        else strict_no_fallback
    )
    checks: list[OracleCheck] = []

    # 1. Hybrid PQC group negotiation (TLS 1.3)
    hybrid_probe = probe_tls_endpoint(
        host,
        port,
        groups=target_group,
        tls_flag="-tls1_3",
        openssl_binary=info.binary,
        timeout_seconds=timeout_seconds,
    )
    negotiated_matches = (
        hybrid_probe.succeeded
        and hybrid_probe.negotiated_group is not None
        and hybrid_probe.negotiated_group.lower() == target_group.lower()
    )
    if negotiated_matches:
        checks.append(
            OracleCheck(
                name="tls_hybrid_group_negotiation",
                verdict="PASS",
                code="TLS_HYBRID_OK",
                message=(
                    f"Negotiated {hybrid_probe.protocol} with hybrid group "
                    f"{hybrid_probe.negotiated_group} ({hybrid_probe.cipher})."
                ),
                algorithm=target_group,
                details={
                    "protocol": hybrid_probe.protocol,
                    "cipher": hybrid_probe.cipher,
                    "group": hybrid_probe.negotiated_group,
                    "peer_sig_type": hybrid_probe.peer_sig_type,
                },
            )
        )
    else:
        checks.append(
            OracleCheck(
                name="tls_hybrid_group_negotiation",
                verdict="FAIL",
                code="TLS_HYBRID_GROUP_NOT_NEGOTIATED",
                message=(
                    f"Endpoint {host}:{port} failed to negotiate required hybrid group "
                    f"{target_group} under {profile.profile_id}."
                ),
                algorithm=target_group,
                details={
                    "negotiated_group": hybrid_probe.negotiated_group,
                    "protocol": hybrid_probe.protocol,
                    "cipher": hybrid_probe.cipher,
                },
            )
        )

    # 2. Classical X25519 fallback policy
    fallback_probe = probe_tls_endpoint(
        host,
        port,
        groups="X25519",
        tls_flag="-tls1_3",
        openssl_binary=info.binary,
        timeout_seconds=timeout_seconds,
    )
    if enforce_no_fallback:
        if fallback_probe.succeeded:
            checks.append(
                OracleCheck(
                    name="tls_classical_fallback_policy",
                    verdict="FAIL",
                    code="TLS_CLASSICAL_FALLBACK_ALLOWED",
                    message=(
                        f"Endpoint {host}:{port} accepted classical X25519-only handshake, "
                        f"violating strict no-fallback policy ({profile.profile_id})."
                    ),
                    algorithm="X25519",
                    details={
                        "cipher": fallback_probe.cipher,
                        "group": fallback_probe.negotiated_group,
                    },
                )
            )
        else:
            checks.append(
                OracleCheck(
                    name="tls_classical_fallback_policy",
                    verdict="PASS",
                    code="TLS_CLASSICAL_FALLBACK_REJECTED",
                    message=(
                        f"Endpoint {host}:{port} properly rejected classical X25519-only "
                        f"negotiation under strict {profile.profile_id}."
                    ),
                    algorithm="X25519",
                )
            )
    else:
        if fallback_probe.succeeded:
            checks.append(
                OracleCheck(
                    name="tls_classical_fallback_policy",
                    verdict="PASS",
                    code="TLS_CLASSICAL_FALLBACK_OK",
                    message=(
                        f"Endpoint {host}:{port} supports classical X25519 fallback "
                        f"during {profile.profile_id} transition."
                    ),
                    algorithm="X25519",
                    details={
                        "cipher": fallback_probe.cipher,
                        "group": fallback_probe.negotiated_group,
                    },
                )
            )
        else:
            checks.append(
                OracleCheck(
                    name="tls_classical_fallback_policy",
                    verdict="FAIL",
                    code="TLS_CLASSICAL_FALLBACK_BROKEN",
                    message=(
                        f"Endpoint {host}:{port} rejected classical X25519 fallback "
                        f"expected under {profile.profile_id}."
                    ),
                    algorithm="X25519",
                )
            )

    # 3. Legacy TLS < 1.3 downgrade rejection
    tls12_probe = probe_tls_endpoint(
        host,
        port,
        tls_flag="-tls1_2",
        openssl_binary=info.binary,
        timeout_seconds=timeout_seconds,
    )
    if tls12_probe.succeeded:
        checks.append(
            OracleCheck(
                name="tls_legacy_protocol_rejection",
                verdict="FAIL",
                code="TLS_LEGACY_PROTOCOL_ACCEPTED",
                message=(
                    f"Endpoint {host}:{port} accepted deprecated {tls12_probe.protocol} "
                    f"handshake ({tls12_probe.cipher}); TLS 1.3 minimum is required."
                ),
                algorithm="TLS-1.2",
                details={"protocol": tls12_probe.protocol, "cipher": tls12_probe.cipher},
            )
        )
    else:
        checks.append(
            OracleCheck(
                name="tls_legacy_protocol_rejection",
                verdict="PASS",
                code="TLS_LEGACY_PROTOCOL_REJECTED",
                message=f"Endpoint {host}:{port} rejected deprecated TLS 1.2 downgrade.",
                algorithm="TLS-1.2",
            )
        )

    # 4. Legacy RSA key exchange rejection
    rsa_kex_probe = probe_tls_endpoint(
        host,
        port,
        tls_flag="-tls1_2",
        cipher_list="kRSA",
        openssl_binary=info.binary,
        timeout_seconds=timeout_seconds,
    )
    if rsa_kex_probe.succeeded:
        checks.append(
            OracleCheck(
                name="tls_rsa_kex_rejection",
                verdict="FAIL",
                code="TLS_RSA_KEX_ACCEPTED",
                message=(
                    f"Endpoint {host}:{port} accepted legacy RSA key exchange "
                    f"({rsa_kex_probe.cipher})."
                ),
                algorithm="RSA",
                details={"cipher": rsa_kex_probe.cipher},
            )
        )
    else:
        checks.append(
            OracleCheck(
                name="tls_rsa_kex_rejection",
                verdict="PASS",
                code="TLS_RSA_KEX_REJECTED",
                message=f"Endpoint {host}:{port} rejected legacy RSA key exchange.",
                algorithm="RSA",
            )
        )

    return build_oracle_result("oracle_b_tls", checks)


class LocalTLSServer:
    """Ephemeral localhost `openssl s_server` for deterministic offline TLS tests.

    Always binds strictly to 127.0.0.1 on an OS-assigned free port and removes
    its temporary self-signed certificate directory on exit.
    """

    def __init__(
        self,
        *,
        groups: str = "X25519MLKEM768:X25519",
        tls13_only: bool = True,
        key_algorithm: str = "ML-DSA-87",
        openssl_binary: str | None = None,
    ) -> None:
        self.groups = groups
        self.tls13_only = tls13_only
        self.key_algorithm = key_algorithm
        info = resolve_openssl(openssl_binary)
        if info.binary is None or not info.meets_minimum:
            raise RuntimeError(f"OpenSSL >= 3.5.0 required; detected {info.version_raw!r}.")
        self.openssl_binary = info.binary
        self.host = "127.0.0.1"
        self.port: int = 0
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._proc: subprocess.Popen[str] | None = None

    def _allocate_port(self) -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((self.host, 0))
            return int(sock.getsockname()[1])

    def _generate_cert(self, tmp: Path) -> tuple[Path, Path]:
        cert = tmp / "server_cert.pem"
        key = tmp / "server_key.pem"
        if self.key_algorithm == "EC-P256":
            keygen_args = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
        elif self.key_algorithm == "RSA-2048":
            keygen_args = ["-newkey", "rsa:2048"]
        else:
            keygen_args = ["-newkey", self.key_algorithm]

        subprocess.run(
            [
                self.openssl_binary,
                "req",
                "-x509",
                *keygen_args,
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
            env=scrub_environment(),
        )
        return cert, key

    def __enter__(self) -> LocalTLSServer:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="latticeshift_tls_srv_")
        cert, key = self._generate_cert(Path(self._tmpdir.name))
        self.port = self._allocate_port()
        cmd = [
            self.openssl_binary,
            "s_server",
            "-accept",
            f"{self.host}:{self.port}",
            "-cert",
            str(cert),
            "-key",
            str(key),
            "-groups",
            self.groups,
            "-quiet",
        ]
        if self.tls13_only:
            cmd.append("-tls1_3")

        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=scrub_environment(),
        )

        # Wait until the localhost listener accepts TCP connections.
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                stderr = self._proc.stderr.read() if self._proc.stderr else ""
                raise RuntimeError(f"Local openssl s_server exited early: {stderr}")
            try:
                with socket.create_connection((self.host, self.port), timeout=0.1):
                    return self
            except OSError:
                time.sleep(0.05)
        raise TimeoutError(
            f"Timed out waiting for local openssl s_server on {self.host}:{self.port}"
        )

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=2)
            self._proc = None
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None

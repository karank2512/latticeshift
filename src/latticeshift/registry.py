"""Immutable FIPS 203, FIPS 204, FIPS 205, and RFC 10024 hybrid algorithm registry.

All raw byte sizes, OIDs, and TLS codepoints in this module were verified directly
against authoritative published specifications:

* FIPS 203 (ML-KEM, Table 3, p. 39):
  https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
* FIPS 204 (ML-DSA, Table 2, p. 18):
  https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf
* FIPS 205 (SLH-DSA, Table 2, p. 43; Figure 15 and Figure 16, p. 33):
  https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf
* NIST CSOR Algorithm Registration (finalized ML-KEM, ML-DSA, SLH-DSA OIDs):
  https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
* IANA TLS Supported Groups Registry:
  https://www.iana.org/assignments/tls-parameters/tls-parameters-8.csv
* RFC 10024 (Hybrid ML-KEM key exchange for TLS 1.3):
  https://www.rfc-editor.org/rfc/rfc10024.txt
* RFC 7468 (Textual Encodings of PKIX, PKCS, and CMS Structures / PEM):
  https://www.rfc-editor.org/rfc/rfc7468.txt
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

# All finalized NIST CSOR PQC OIDs under 2.16.840.1.101.3.4.{3,4}.X encode into
# exactly 9 DER value octets (tag 0x06, length 0x09, 9 value bytes = 11 bytes TLV).
_NIST_PQC_OID_DER_VALUE_LEN = 9

# Minimal JOSE header + payload baseline used for JWT size lower-bound budgets.
DEFAULT_JWT_HEADER_BYTES = 36
DEFAULT_JWT_PAYLOAD_BYTES = 64


def hex_size(raw_bytes: int) -> int:
    """Return the exact hexadecimal character length for raw_bytes."""
    if raw_bytes < 0:
        raise ValueError("raw_bytes must be non-negative")
    return raw_bytes * 2


def base64_size(raw_bytes: int) -> int:
    """Return the exact padded Base64 character length: 4 * ceil(n / 3)."""
    if raw_bytes < 0:
        raise ValueError("raw_bytes must be non-negative")
    return 4 * math.ceil(raw_bytes / 3)


def base64url_size(raw_bytes: int) -> int:
    """Return the exact unpadded Base64url length (RFC 4648 Section 5 / RFC 7515)."""
    if raw_bytes < 0:
        raise ValueError("raw_bytes must be non-negative")
    return (4 * raw_bytes + 2) // 3


def _der_length_octets(value_len: int) -> int:
    """Return the number of DER length octets needed to encode value_len."""
    if value_len < 0:
        raise ValueError("value_len must be non-negative")
    if value_len < 0x80:
        return 1
    if value_len < 0x100:
        return 2
    if value_len < 0x10000:
        return 3
    if value_len < 0x1000000:
        return 4
    return 5


def _der_tlv_size(value_len: int) -> int:
    """Return total DER Tag-Length-Value byte length for a value of value_len bytes."""
    return 1 + _der_length_octets(value_len) + value_len


def spki_der_size(
    raw_public_key_bytes: int,
    oid_der_value_len: int = _NIST_PQC_OID_DER_VALUE_LEN,
) -> int:
    """Return exact SubjectPublicKeyInfo (SPKI) DER byte length.

    Structure (RFC 5280 / IETF LAMPS ML-KEM, ML-DSA, SLH-DSA key encodings):
      SEQUENCE {
        AlgorithmIdentifier SEQUENCE { OBJECT IDENTIFIER (no parameters) },
        subjectPublicKey BIT STRING (0x00 unused-bits byte || raw_public_key)
      }
    Verified byte-for-byte against OpenSSL 4.0.3 `pkey -pubout -outform DER`.
    """
    if raw_public_key_bytes <= 0:
        raise ValueError("raw_public_key_bytes must be positive")
    alg_identifier_len = _der_tlv_size(_der_tlv_size(oid_der_value_len))
    subject_public_key_len = _der_tlv_size(raw_public_key_bytes + 1)
    return _der_tlv_size(alg_identifier_len + subject_public_key_len)


def pkcs8_der_size(
    raw_secret_key_bytes: int,
    seed_bytes: int = 0,
    oid_der_value_len: int = _NIST_PQC_OID_DER_VALUE_LEN,
) -> int:
    """Return exact PKCS#8 OneAsymmetricKey DER byte length.

    For ML-KEM (seed_bytes=64) and ML-DSA (seed_bytes=32), OpenSSL 3.5+/4.0 and
    IETF LAMPS emit the worst-case `both` encoding: SEQUENCE { seed, expandedKey }
    inside the privateKey OCTET STRING. For SLH-DSA (seed_bytes=0), the privateKey
    OCTET STRING directly wraps the raw 4n-byte secret key.
    Verified byte-for-byte against OpenSSL 4.0.3 `genpkey | pkey -outform DER`.
    """
    if raw_secret_key_bytes <= 0:
        raise ValueError("raw_secret_key_bytes must be positive")
    if seed_bytes < 0:
        raise ValueError("seed_bytes must be non-negative")
    version_len = 3  # INTEGER 0 -> 02 01 00
    alg_identifier_len = _der_tlv_size(_der_tlv_size(oid_der_value_len))
    if seed_bytes > 0:
        inner_key = _der_tlv_size(
            _der_tlv_size(seed_bytes) + _der_tlv_size(raw_secret_key_bytes)
        )
    else:
        inner_key = raw_secret_key_bytes
    private_key_octet_len = _der_tlv_size(inner_key)
    return _der_tlv_size(version_len + alg_identifier_len + private_key_octet_len)


def pem_size(der_bytes: int, label: str) -> int:
    """Return exact RFC 7468 PEM byte length (64-char Base64 lines, LF endings)."""
    if der_bytes <= 0:
        raise ValueError("der_bytes must be positive")
    b64_len = base64_size(der_bytes)
    line_count = math.ceil(b64_len / 64)
    header_len = len(f"-----BEGIN {label}-----\n")
    footer_len = len(f"-----END {label}-----\n")
    return header_len + b64_len + line_count + footer_len


def jwt_token_size(
    signature_bytes: int,
    header_bytes: int = DEFAULT_JWT_HEADER_BYTES,
    payload_bytes: int = DEFAULT_JWT_PAYLOAD_BYTES,
) -> int:
    """Return compact JWS/JWT character length for a given raw signature size."""
    if signature_bytes <= 0:
        raise ValueError("signature_bytes must be positive")
    if header_bytes < 0 or payload_bytes < 0:
        raise ValueError("header_bytes and payload_bytes must be non-negative")
    return (
        base64url_size(header_bytes)
        + 1
        + base64url_size(payload_bytes)
        + 1
        + base64url_size(signature_bytes)
    )


@dataclass(frozen=True, slots=True)
class EncodingBudget:
    """Serialized size budget across wire, database, and PEM encodings."""

    raw_bytes: int
    hex_chars: int
    base64_chars: int
    base64url_chars: int
    der_bytes: int | None = None
    pem_bytes: int | None = None

    def to_dict(self) -> dict[str, int | None]:
        return {
            "raw_bytes": self.raw_bytes,
            "hex_chars": self.hex_chars,
            "base64_chars": self.base64_chars,
            "base64url_chars": self.base64url_chars,
            "der_bytes": self.der_bytes,
            "pem_bytes": self.pem_bytes,
        }


@dataclass(frozen=True, slots=True)
class AlgorithmSpec:
    """Immutable specification for a standardized PQC or hybrid algorithm."""

    name: str
    family: str
    standard: str
    kind: str  # "kem", "signature", or "hybrid_kem"
    security_category: int
    openssl_name: str
    public_key_bytes: int
    secret_key_bytes: int | None = None
    ciphertext_bytes: int | None = None
    shared_secret_bytes: int | None = None
    signature_bytes: int | None = None
    oid: str | None = None
    oid_name: str | None = None
    tls_group_name: str | None = None
    tls_codepoint: int | None = None
    pkcs8_seed_bytes: int = 0
    spec_url: str = ""

    def public_key_budget(self) -> EncodingBudget:
        """Return serialized budgets for the public / encapsulation key."""
        der: int | None = None
        pem: int | None = None
        if self.oid is not None:
            der = spki_der_size(self.public_key_bytes)
            pem = pem_size(der, "PUBLIC KEY")
        return EncodingBudget(
            raw_bytes=self.public_key_bytes,
            hex_chars=hex_size(self.public_key_bytes),
            base64_chars=base64_size(self.public_key_bytes),
            base64url_chars=base64url_size(self.public_key_bytes),
            der_bytes=der,
            pem_bytes=pem,
        )

    def secret_key_budget(self) -> EncodingBudget | None:
        """Return serialized budgets for the secret / decapsulation key."""
        if self.secret_key_bytes is None:
            return None
        der: int | None = None
        pem: int | None = None
        if self.oid is not None:
            der = pkcs8_der_size(self.secret_key_bytes, seed_bytes=self.pkcs8_seed_bytes)
            pem = pem_size(der, "PRIVATE KEY")
        return EncodingBudget(
            raw_bytes=self.secret_key_bytes,
            hex_chars=hex_size(self.secret_key_bytes),
            base64_chars=base64_size(self.secret_key_bytes),
            base64url_chars=base64url_size(self.secret_key_bytes),
            der_bytes=der,
            pem_bytes=pem,
        )

    def ciphertext_budget(self) -> EncodingBudget | None:
        """Return serialized budgets for KEM ciphertext / hybrid server share."""
        if self.ciphertext_bytes is None:
            return None
        return EncodingBudget(
            raw_bytes=self.ciphertext_bytes,
            hex_chars=hex_size(self.ciphertext_bytes),
            base64_chars=base64_size(self.ciphertext_bytes),
            base64url_chars=base64url_size(self.ciphertext_bytes),
        )

    def signature_budget(self) -> EncodingBudget | None:
        """Return serialized budgets for a digital signature."""
        if self.signature_bytes is None:
            return None
        return EncodingBudget(
            raw_bytes=self.signature_bytes,
            hex_chars=hex_size(self.signature_bytes),
            base64_chars=base64_size(self.signature_bytes),
            base64url_chars=base64url_size(self.signature_bytes),
        )

    def jwt_budget(
        self,
        header_bytes: int = DEFAULT_JWT_HEADER_BYTES,
        payload_bytes: int = DEFAULT_JWT_PAYLOAD_BYTES,
    ) -> int | None:
        """Return compact JWT character size for signature algorithms."""
        if self.signature_bytes is None:
            return None
        return jwt_token_size(
            self.signature_bytes,
            header_bytes=header_bytes,
            payload_bytes=payload_bytes,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "family": self.family,
            "standard": self.standard,
            "kind": self.kind,
            "security_category": self.security_category,
            "openssl_name": self.openssl_name,
            "oid": self.oid,
            "oid_name": self.oid_name,
            "tls_group_name": self.tls_group_name,
            "tls_codepoint": (
                f"0x{self.tls_codepoint:04X}" if self.tls_codepoint is not None else None
            ),
            "public_key": self.public_key_budget().to_dict(),
            "secret_key": self.secret_key_budget().to_dict() if self.secret_key_bytes else None,
            "ciphertext": self.ciphertext_budget().to_dict() if self.ciphertext_bytes else None,
            "shared_secret_bytes": self.shared_secret_bytes,
            "signature": self.signature_budget().to_dict() if self.signature_bytes else None,
            "jwt_min_chars": self.jwt_budget(),
            "spec_url": self.spec_url,
        }


@dataclass(frozen=True, slots=True)
class BannedIdentifier:
    """Pre-FIPS draft identifier, draft OID, or obsolete TLS codepoint."""

    identifier: str
    category: str  # "draft_name", "draft_oid", or "obsolete_tls_codepoint"
    reason: str
    replacement: str


_FIPS_203_URL = "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf"
_FIPS_204_URL = "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf"
_FIPS_205_URL = "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf"
_RFC_10024_URL = "https://www.rfc-editor.org/rfc/rfc10024.txt"

_ALGORITHM_SPECS: tuple[AlgorithmSpec, ...] = (
    # FIPS 203 (ML-KEM): Table 3 (p. 39) sizes; NIST CSOR kems arc 2.16.840.1.101.3.4.4.*
    # IANA TLS Supported Groups: MLKEM512=0x0200, MLKEM768=0x0201, MLKEM1024=0x0202
    AlgorithmSpec(
        name="ML-KEM-512",
        family="ML-KEM",
        standard="FIPS 203",
        kind="kem",
        security_category=1,
        openssl_name="ML-KEM-512",
        public_key_bytes=800,
        secret_key_bytes=1632,
        ciphertext_bytes=768,
        shared_secret_bytes=32,
        oid="2.16.840.1.101.3.4.4.1",
        oid_name="id-alg-ml-kem-512",
        tls_group_name="MLKEM512",
        tls_codepoint=0x0200,
        pkcs8_seed_bytes=64,
        spec_url=_FIPS_203_URL,
    ),
    AlgorithmSpec(
        name="ML-KEM-768",
        family="ML-KEM",
        standard="FIPS 203",
        kind="kem",
        security_category=3,
        openssl_name="ML-KEM-768",
        public_key_bytes=1184,
        secret_key_bytes=2400,
        ciphertext_bytes=1088,
        shared_secret_bytes=32,
        oid="2.16.840.1.101.3.4.4.2",
        oid_name="id-alg-ml-kem-768",
        tls_group_name="MLKEM768",
        tls_codepoint=0x0201,
        pkcs8_seed_bytes=64,
        spec_url=_FIPS_203_URL,
    ),
    AlgorithmSpec(
        name="ML-KEM-1024",
        family="ML-KEM",
        standard="FIPS 203",
        kind="kem",
        security_category=5,
        openssl_name="ML-KEM-1024",
        public_key_bytes=1568,
        secret_key_bytes=3168,
        ciphertext_bytes=1568,
        shared_secret_bytes=32,
        oid="2.16.840.1.101.3.4.4.3",
        oid_name="id-alg-ml-kem-1024",
        tls_group_name="MLKEM1024",
        tls_codepoint=0x0202,
        pkcs8_seed_bytes=64,
        spec_url=_FIPS_203_URL,
    ),
    # FIPS 204 (ML-DSA): Table 2 (p. 18) sizes; NIST CSOR sigAlgs 2.16.840.1.101.3.4.3.{17..19}
    AlgorithmSpec(
        name="ML-DSA-44",
        family="ML-DSA",
        standard="FIPS 204",
        kind="signature",
        security_category=2,
        openssl_name="ML-DSA-44",
        public_key_bytes=1312,
        secret_key_bytes=2560,
        signature_bytes=2420,
        oid="2.16.840.1.101.3.4.3.17",
        oid_name="id-ml-dsa-44",
        pkcs8_seed_bytes=32,
        spec_url=_FIPS_204_URL,
    ),
    AlgorithmSpec(
        name="ML-DSA-65",
        family="ML-DSA",
        standard="FIPS 204",
        kind="signature",
        security_category=3,
        openssl_name="ML-DSA-65",
        public_key_bytes=1952,
        secret_key_bytes=4032,
        signature_bytes=3309,
        oid="2.16.840.1.101.3.4.3.18",
        oid_name="id-ml-dsa-65",
        pkcs8_seed_bytes=32,
        spec_url=_FIPS_204_URL,
    ),
    AlgorithmSpec(
        name="ML-DSA-87",
        family="ML-DSA",
        standard="FIPS 204",
        kind="signature",
        security_category=5,
        openssl_name="ML-DSA-87",
        public_key_bytes=2592,
        secret_key_bytes=4896,
        signature_bytes=4627,
        oid="2.16.840.1.101.3.4.3.19",
        oid_name="id-ml-dsa-87",
        pkcs8_seed_bytes=32,
        spec_url=_FIPS_204_URL,
    ),
    # FIPS 205 (SLH-DSA): Table 2 (p. 43) pk and sig sizes; Figure 15 (p. 33) sk = 4n bytes
    # NIST CSOR sigAlgs arc 2.16.840.1.101.3.4.3.{20..31}
    AlgorithmSpec(
        name="SLH-DSA-SHA2-128s",
        family="SLH-DSA",
        standard="FIPS 205",
        kind="signature",
        security_category=1,
        openssl_name="SLH-DSA-SHA2-128s",
        public_key_bytes=32,
        secret_key_bytes=64,
        signature_bytes=7856,
        oid="2.16.840.1.101.3.4.3.20",
        oid_name="id-slh-dsa-sha2-128s",
        spec_url=_FIPS_205_URL,
    ),
    AlgorithmSpec(
        name="SLH-DSA-SHA2-128f",
        family="SLH-DSA",
        standard="FIPS 205",
        kind="signature",
        security_category=1,
        openssl_name="SLH-DSA-SHA2-128f",
        public_key_bytes=32,
        secret_key_bytes=64,
        signature_bytes=17088,
        oid="2.16.840.1.101.3.4.3.21",
        oid_name="id-slh-dsa-sha2-128f",
        spec_url=_FIPS_205_URL,
    ),
    AlgorithmSpec(
        name="SLH-DSA-SHA2-192s",
        family="SLH-DSA",
        standard="FIPS 205",
        kind="signature",
        security_category=3,
        openssl_name="SLH-DSA-SHA2-192s",
        public_key_bytes=48,
        secret_key_bytes=96,
        signature_bytes=16224,
        oid="2.16.840.1.101.3.4.3.22",
        oid_name="id-slh-dsa-sha2-192s",
        spec_url=_FIPS_205_URL,
    ),
    AlgorithmSpec(
        name="SLH-DSA-SHA2-192f",
        family="SLH-DSA",
        standard="FIPS 205",
        kind="signature",
        security_category=3,
        openssl_name="SLH-DSA-SHA2-192f",
        public_key_bytes=48,
        secret_key_bytes=96,
        signature_bytes=35664,
        oid="2.16.840.1.101.3.4.3.23",
        oid_name="id-slh-dsa-sha2-192f",
        spec_url=_FIPS_205_URL,
    ),
    AlgorithmSpec(
        name="SLH-DSA-SHA2-256s",
        family="SLH-DSA",
        standard="FIPS 205",
        kind="signature",
        security_category=5,
        openssl_name="SLH-DSA-SHA2-256s",
        public_key_bytes=64,
        secret_key_bytes=128,
        signature_bytes=29792,
        oid="2.16.840.1.101.3.4.3.24",
        oid_name="id-slh-dsa-sha2-256s",
        spec_url=_FIPS_205_URL,
    ),
    AlgorithmSpec(
        name="SLH-DSA-SHA2-256f",
        family="SLH-DSA",
        standard="FIPS 205",
        kind="signature",
        security_category=5,
        openssl_name="SLH-DSA-SHA2-256f",
        public_key_bytes=64,
        secret_key_bytes=128,
        signature_bytes=49856,
        oid="2.16.840.1.101.3.4.3.25",
        oid_name="id-slh-dsa-sha2-256f",
        spec_url=_FIPS_205_URL,
    ),
    AlgorithmSpec(
        name="SLH-DSA-SHAKE-128s",
        family="SLH-DSA",
        standard="FIPS 205",
        kind="signature",
        security_category=1,
        openssl_name="SLH-DSA-SHAKE-128s",
        public_key_bytes=32,
        secret_key_bytes=64,
        signature_bytes=7856,
        oid="2.16.840.1.101.3.4.3.26",
        oid_name="id-slh-dsa-shake-128s",
        spec_url=_FIPS_205_URL,
    ),
    AlgorithmSpec(
        name="SLH-DSA-SHAKE-128f",
        family="SLH-DSA",
        standard="FIPS 205",
        kind="signature",
        security_category=1,
        openssl_name="SLH-DSA-SHAKE-128f",
        public_key_bytes=32,
        secret_key_bytes=64,
        signature_bytes=17088,
        oid="2.16.840.1.101.3.4.3.27",
        oid_name="id-slh-dsa-shake-128f",
        spec_url=_FIPS_205_URL,
    ),
    AlgorithmSpec(
        name="SLH-DSA-SHAKE-192s",
        family="SLH-DSA",
        standard="FIPS 205",
        kind="signature",
        security_category=3,
        openssl_name="SLH-DSA-SHAKE-192s",
        public_key_bytes=48,
        secret_key_bytes=96,
        signature_bytes=16224,
        oid="2.16.840.1.101.3.4.3.28",
        oid_name="id-slh-dsa-shake-192s",
        spec_url=_FIPS_205_URL,
    ),
    AlgorithmSpec(
        name="SLH-DSA-SHAKE-192f",
        family="SLH-DSA",
        standard="FIPS 205",
        kind="signature",
        security_category=3,
        openssl_name="SLH-DSA-SHAKE-192f",
        public_key_bytes=48,
        secret_key_bytes=96,
        signature_bytes=35664,
        oid="2.16.840.1.101.3.4.3.29",
        oid_name="id-slh-dsa-shake-192f",
        spec_url=_FIPS_205_URL,
    ),
    AlgorithmSpec(
        name="SLH-DSA-SHAKE-256s",
        family="SLH-DSA",
        standard="FIPS 205",
        kind="signature",
        security_category=5,
        openssl_name="SLH-DSA-SHAKE-256s",
        public_key_bytes=64,
        secret_key_bytes=128,
        signature_bytes=29792,
        oid="2.16.840.1.101.3.4.3.30",
        oid_name="id-slh-dsa-shake-256s",
        spec_url=_FIPS_205_URL,
    ),
    AlgorithmSpec(
        name="SLH-DSA-SHAKE-256f",
        family="SLH-DSA",
        standard="FIPS 205",
        kind="signature",
        security_category=5,
        openssl_name="SLH-DSA-SHAKE-256f",
        public_key_bytes=64,
        secret_key_bytes=128,
        signature_bytes=49856,
        oid="2.16.840.1.101.3.4.3.31",
        oid_name="id-slh-dsa-shake-256f",
        spec_url=_FIPS_205_URL,
    ),
    # RFC 10024 TLS 1.3 ML-KEM Hybrids; IANA TLS Supported Groups 4587..4589
    # X25519MLKEM768: client share = 1184 + 32 = 1216; server share = 1088 + 32 = 1120; ss = 64
    AlgorithmSpec(
        name="X25519MLKEM768",
        family="HYBRID-KEM",
        standard="RFC 10024",
        kind="hybrid_kem",
        security_category=3,
        openssl_name="X25519MLKEM768",
        public_key_bytes=1216,
        ciphertext_bytes=1120,
        shared_secret_bytes=64,
        tls_group_name="X25519MLKEM768",
        tls_codepoint=0x11EC,
        spec_url=_RFC_10024_URL,
    ),
    # SecP256r1MLKEM768: client share = 65 + 1184 = 1249; server share = 65 + 1088 = 1153; ss = 64
    AlgorithmSpec(
        name="SecP256r1MLKEM768",
        family="HYBRID-KEM",
        standard="RFC 10024",
        kind="hybrid_kem",
        security_category=3,
        openssl_name="SecP256r1MLKEM768",
        public_key_bytes=1249,
        ciphertext_bytes=1153,
        shared_secret_bytes=64,
        tls_group_name="SecP256r1MLKEM768",
        tls_codepoint=0x11EB,
        spec_url=_RFC_10024_URL,
    ),
    # SecP384r1MLKEM1024: client share = 97 + 1568 = 1665; server share = 97 + 1568 = 1665; ss = 80
    AlgorithmSpec(
        name="SecP384r1MLKEM1024",
        family="HYBRID-KEM",
        standard="RFC 10024",
        kind="hybrid_kem",
        security_category=5,
        openssl_name="SecP384r1MLKEM1024",
        public_key_bytes=1665,
        ciphertext_bytes=1665,
        shared_secret_bytes=80,
        tls_group_name="SecP384r1MLKEM1024",
        tls_codepoint=0x11ED,
        spec_url=_RFC_10024_URL,
    ),
)

ALGORITHMS: MappingProxyType[str, AlgorithmSpec] = MappingProxyType(
    {spec.name: spec for spec in _ALGORITHM_SPECS}
)


def _normalize_key(value: str) -> str:
    return value.strip().lower().replace("_", "").replace("-", "")


def _build_lookup_index() -> MappingProxyType[str, AlgorithmSpec]:
    index: dict[str, AlgorithmSpec] = {}
    for spec in _ALGORITHM_SPECS:
        keys = [spec.name, spec.openssl_name]
        if spec.oid is not None:
            keys.append(spec.oid)
        if spec.oid_name is not None:
            keys.append(spec.oid_name)
        if spec.tls_group_name is not None:
            keys.append(spec.tls_group_name)
        for key in keys:
            index[_normalize_key(key)] = spec
            index[key.strip().lower()] = spec
    return MappingProxyType(index)


_ALGORITHM_INDEX: MappingProxyType[str, AlgorithmSpec] = _build_lookup_index()


_BANNED_LIST: tuple[BannedIdentifier, ...] = (
    # Pre-FIPS 203 CRYSTALS-Kyber draft identifiers
    BannedIdentifier(
        identifier="Kyber512",
        category="draft_name",
        reason="Pre-FIPS 203 draft Kyber parameter set (incompatible wire format).",
        replacement="ML-KEM-512",
    ),
    BannedIdentifier(
        identifier="Kyber768",
        category="draft_name",
        reason="Pre-FIPS 203 draft Kyber parameter set (incompatible wire format).",
        replacement="ML-KEM-768",
    ),
    BannedIdentifier(
        identifier="Kyber1024",
        category="draft_name",
        reason="Pre-FIPS 203 draft Kyber parameter set (incompatible wire format).",
        replacement="ML-KEM-1024",
    ),
    BannedIdentifier(
        identifier="kyber512_r3",
        category="draft_name",
        reason="NIST Round 3 draft Kyber identifier superseded by FIPS 203.",
        replacement="ML-KEM-512",
    ),
    BannedIdentifier(
        identifier="kyber768_r3",
        category="draft_name",
        reason="NIST Round 3 draft Kyber identifier superseded by FIPS 203.",
        replacement="ML-KEM-768",
    ),
    BannedIdentifier(
        identifier="kyber1024_r3",
        category="draft_name",
        reason="NIST Round 3 draft Kyber identifier superseded by FIPS 203.",
        replacement="ML-KEM-1024",
    ),
    BannedIdentifier(
        identifier="X25519Kyber768Draft00",
        category="draft_name",
        reason="Obsolete pre-RFC 10024 TLS hybrid group (IANA 0x6399 marked OBSOLETE).",
        replacement="X25519MLKEM768",
    ),
    BannedIdentifier(
        identifier="SecP256r1Kyber768Draft00",
        category="draft_name",
        reason="Obsolete pre-RFC 10024 TLS hybrid group (IANA 0x639A marked OBSOLETE).",
        replacement="SecP256r1MLKEM768",
    ),
    # Pre-FIPS 204 CRYSTALS-Dilithium draft identifiers
    BannedIdentifier(
        identifier="Dilithium2",
        category="draft_name",
        reason="Pre-FIPS 204 draft Dilithium parameter set (incompatible domain separation).",
        replacement="ML-DSA-44",
    ),
    BannedIdentifier(
        identifier="Dilithium3",
        category="draft_name",
        reason="Pre-FIPS 204 draft Dilithium parameter set (incompatible domain separation).",
        replacement="ML-DSA-65",
    ),
    BannedIdentifier(
        identifier="Dilithium5",
        category="draft_name",
        reason="Pre-FIPS 204 draft Dilithium parameter set (incompatible domain separation).",
        replacement="ML-DSA-87",
    ),
    # Pre-FIPS 205 SPHINCS+ draft identifiers
    BannedIdentifier(
        identifier="SPHINCS+-SHA2-128s",
        category="draft_name",
        reason="Pre-FIPS 205 draft SPHINCS+ identifier superseded by SLH-DSA.",
        replacement="SLH-DSA-SHA2-128s",
    ),
    BannedIdentifier(
        identifier="SPHINCS+-SHA2-256f",
        category="draft_name",
        reason="Pre-FIPS 205 draft SPHINCS+ identifier superseded by SLH-DSA.",
        replacement="SLH-DSA-SHA2-256f",
    ),
    # Legacy pre-standardization draft OIDs (IBM / OQS Round 3 experimental arcs)
    BannedIdentifier(
        identifier="1.3.6.1.4.1.2.267.7.4.4",
        category="draft_oid",
        reason="Pre-FIPS 204 Round 3 Dilithium2 draft OID; use NIST CSOR OID.",
        replacement="2.16.840.1.101.3.4.3.17",
    ),
    BannedIdentifier(
        identifier="1.3.6.1.4.1.2.267.7.6.5",
        category="draft_oid",
        reason="Pre-FIPS 204 Round 3 Dilithium3 draft OID; use NIST CSOR OID.",
        replacement="2.16.840.1.101.3.4.3.18",
    ),
    BannedIdentifier(
        identifier="1.3.6.1.4.1.2.267.7.8.7",
        category="draft_oid",
        reason="Pre-FIPS 204 Round 3 Dilithium5 draft OID; use NIST CSOR OID.",
        replacement="2.16.840.1.101.3.4.3.19",
    ),
    BannedIdentifier(
        identifier="1.3.6.1.4.1.2.267.12.4.4",
        category="draft_oid",
        reason="Pre-FIPS 204 ipd ML-DSA-44 draft OID; use NIST CSOR OID.",
        replacement="2.16.840.1.101.3.4.3.17",
    ),
    BannedIdentifier(
        identifier="1.3.6.1.4.1.2.267.12.6.5",
        category="draft_oid",
        reason="Pre-FIPS 204 ipd ML-DSA-65 draft OID; use NIST CSOR OID.",
        replacement="2.16.840.1.101.3.4.3.18",
    ),
    BannedIdentifier(
        identifier="1.3.6.1.4.1.2.267.12.8.7",
        category="draft_oid",
        reason="Pre-FIPS 204 ipd ML-DSA-87 draft OID; use NIST CSOR OID.",
        replacement="2.16.840.1.101.3.4.3.19",
    ),
    BannedIdentifier(
        identifier="1.3.6.1.4.1.22554.5.6.1",
        category="draft_oid",
        reason="Pre-FIPS 203 draft Kyber512 OID; use NIST CSOR OID.",
        replacement="2.16.840.1.101.3.4.4.1",
    ),
    BannedIdentifier(
        identifier="1.3.6.1.4.1.22554.5.6.2",
        category="draft_oid",
        reason="Pre-FIPS 203 draft Kyber768 OID; use NIST CSOR OID.",
        replacement="2.16.840.1.101.3.4.4.2",
    ),
    BannedIdentifier(
        identifier="1.3.6.1.4.1.22554.5.6.3",
        category="draft_oid",
        reason="Pre-FIPS 203 draft Kyber1024 OID; use NIST CSOR OID.",
        replacement="2.16.840.1.101.3.4.4.3",
    ),
    # Obsolete IANA TLS Supported Group codepoints (RFC 10024)
    BannedIdentifier(
        identifier="0x6399",
        category="obsolete_tls_codepoint",
        reason="Obsolete TLS codepoint 25497 (X25519Kyber768Draft00); obsoleted by RFC 10024.",
        replacement="0x11EC (X25519MLKEM768)",
    ),
    BannedIdentifier(
        identifier="0x639A",
        category="obsolete_tls_codepoint",
        reason="Obsolete TLS codepoint 25498 (SecP256r1Kyber768Draft00); obsoleted by RFC 10024.",
        replacement="0x11EB (SecP256r1MLKEM768)",
    ),
)

BANNED_IDENTIFIERS: MappingProxyType[str, BannedIdentifier] = MappingProxyType(
    {item.identifier: item for item in _BANNED_LIST}
)

BANNED_TLS_CODEPOINTS: MappingProxyType[int, BannedIdentifier] = MappingProxyType(
    {
        0x6399: BANNED_IDENTIFIERS["0x6399"],
        0x639A: BANNED_IDENTIFIERS["0x639A"],
    }
)

_BANNED_INDEX: MappingProxyType[str, BannedIdentifier] = MappingProxyType(
    {
        key: item
        for item in _BANNED_LIST
        for key in (item.identifier.lower(), _normalize_key(item.identifier))
    }
)


def get_algorithm(name_or_oid: str) -> AlgorithmSpec | None:
    """Look up a standardized algorithm by canonical name, alias, TLS group, or OID."""
    cleaned = name_or_oid.strip()
    if not cleaned:
        return None
    spec = _ALGORITHM_INDEX.get(cleaned.lower())
    if spec is not None:
        return spec
    return _ALGORITHM_INDEX.get(_normalize_key(cleaned))


def list_algorithms(kind: str | None = None) -> tuple[AlgorithmSpec, ...]:
    """Return all registered algorithms, optionally filtered by kind."""
    if kind is None:
        return _ALGORITHM_SPECS
    return tuple(spec for spec in _ALGORITHM_SPECS if spec.kind == kind)


def is_banned_identifier(value: str) -> BannedIdentifier | None:
    """Return the BannedIdentifier match if value is a banned draft name, OID, or codepoint."""
    cleaned = value.strip()
    if not cleaned:
        return None
    direct = _BANNED_INDEX.get(cleaned.lower())
    if direct is not None:
        return direct
    normalized = _normalize_key(cleaned)
    direct_norm = _BANNED_INDEX.get(normalized)
    if direct_norm is not None:
        return direct_norm
    # Catch decimal string forms of obsolete TLS codepoints (25497, 25498).
    if cleaned.isdigit():
        return BANNED_TLS_CODEPOINTS.get(int(cleaned))
    if cleaned.lower().startswith("0x"):
        try:
            return BANNED_TLS_CODEPOINTS.get(int(cleaned, 16))
        except ValueError:
            return None
    return None


def is_banned_tls_codepoint(codepoint: int) -> BannedIdentifier | None:
    """Return the BannedIdentifier match if a numeric TLS codepoint is obsolete."""
    return BANNED_TLS_CODEPOINTS.get(codepoint)

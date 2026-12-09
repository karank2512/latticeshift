# Bundled NIST ACVP Sample Test Vectors

These small public-domain Known-Answer Test (KAT) fixtures are excerpted directly
from the official NIST ACVP-Server repository (`usnistgov/ACVP-Server`, commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`) to enable 100% offline deterministic
Oracle A verification.

## Provenance and Checksums

| File | Upstream NIST ACVP Path | Parameter Sets | SHA-256 |
| :--- | :--- | :--- | :--- |
| `ml_kem_sample.json` | `gen-val/json-files/ML-KEM-encapDecap-FIPS203/{prompt,expectedResults}.json` | `ML-KEM-512` (tcId 76), `ML-KEM-768` (tcId 86), `ML-KEM-1024` (tcId 96) | `a7d1d94904d78800db2f202a5466f88f7388e31ebe2ac1d7fbbd8925a0e20ef1` |
| `ml_dsa_sample.json` | `gen-val/json-files/ML-DSA-sigVer-FIPS204/{prompt,expectedResults}.json` | `ML-DSA-44` (tcId 1), `ML-DSA-65` (tcId 32), `ML-DSA-87` (tcIds 63, 61) | `4547cc4a7ec69a4bb788192f4e2e519da0238c0bae96a3f5308821a69f53a1f4` |

## Upstream URLs

* https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203
* https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204

All bundled vectors were cross-verified against local OpenSSL 4.0.3 before
pinning. NIST test vectors are works of the U.S. federal government and are in
the public domain.

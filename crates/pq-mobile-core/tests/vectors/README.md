# KAT vectors

Public, authoritative example key pairs used by `tests/kat.rs` to check our
seed → public-key derivation. These are published test vectors, not secrets.

| File | Bytes | Meaning | Source |
|------|------:|---------|--------|
| `ml-dsa-65.seed` | 32 | ML-DSA-65 private seed `ξ` (`0x00..0x1f`) | IETF LAMPS `lamps-wg/dilithium-certificates` example (`ML-DSA-65-seed.priv`) |
| `ml-dsa-65.pk`   | 1952 | ML-DSA-65 public key for that seed | same source (`ML-DSA-65.pub`, raw key = last 1952 bytes of the SPKI DER) |
| `ml-kem-768.seed` | 64 | ML-KEM-768 seed `d‖z` (`0x00..0x3f`) | `ml-kem` crate example (`ML-KEM-768-seed.priv`) |
| `ml-kem-768.ek`   | 1184 | ML-KEM-768 encapsulation key for that seed | same source (`ML-KEM-768.pub`, raw key = last 1184 bytes of the SPKI DER) |

Raw keys were extracted by base64-decoding the PEM and taking the trailing
`<key length>` bytes (the key sits at the end of the SPKI/PKCS#8 structure).

## `acvp/` — NIST ACVP vectors

Extracted (ML-DSA-65 / ML-KEM-768 only) from `usnistgov/ACVP-Server`
`gen-val/json-files/` `internalProjection.json`, as space-separated hex lines.

| File | Cases | Checks |
|------|------:|--------|
| `ml-dsa-65-keygen.txt` | 25 | `SEED PK` — seed → public key |
| `ml-kem-768-keygen.txt` | 25 | `SEED(d‖z) EK` — seed → encapsulation key |
| `ml-dsa-65-sigver.txt` | 15 | `FLAG PK MSG CTX SIG` — verify verdict (3 accept, 12 reject); `external`/`pure`/no-external-mu groups |

**Not wired (API shape):** ACVP `sigGen` and `encapDecap` provide the *expanded*
private key (and, for encaps, injected randomness `m`), whereas this crate's API
is seed-based and uses the blessed randomized encapsulation. Signature and
ciphertext *encodings* are instead exercised by the round-trip + determinism
tests in `schemes.rs`, and signature verification is pinned to NIST by the
sigVer vectors above.

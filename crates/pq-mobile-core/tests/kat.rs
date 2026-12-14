//! Known-Answer Tests against external, authoritative vectors.
//!
//! These check our wrapper's **key generation + public-key encoding** against
//! the published example key pairs from the IETF LAMPS working group
//! (`lamps-wg/dilithium-certificates`) for ML-DSA, and the matching `ml-kem`
//! crate example pair for ML-KEM. Each pair is a fixed seed and the public key
//! it must derive to, so passing proves our seed -> public-key path is
//! byte-for-byte correct against an outside source — not just self-consistent.
//!
//! Vectors live in `tests/vectors/` (see that folder's README for provenance).
//! Full ACVP sigGen / encapDecap message-level KATs need the NIST ACVP vector
//! download and are tracked separately in the roadmap.

#![cfg(any(feature = "mldsa", feature = "mlkem"))]

use pq_mobile_core::{CryptoRng, Error};

/// An RNG that replays a fixed byte string, for deterministic key generation
/// from a known seed. Panics (via slice bounds) if more bytes are requested
/// than the vector provides — which would mean the wrapper consumed randomness
/// in an unexpected way.
struct FixedRng<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> FixedRng<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl CryptoRng for FixedRng<'_> {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        let end = self.pos + dest.len();
        dest.copy_from_slice(&self.data[self.pos..end]);
        self.pos = end;
        Ok(())
    }
}

/// Decode a hex field from a vector line. `"-"` denotes an empty byte string.
#[allow(dead_code)]
fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

/// Iterate non-comment, non-empty lines of a vector file.
#[allow(dead_code)]
fn lines(data: &str) -> impl Iterator<Item = &str> {
    data.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

#[cfg(feature = "mldsa")]
#[test]
fn ml_dsa_65_keygen_kat() {
    use pq_mobile_core::{MlDsa65Scheme, SigScheme};

    let seed = include_bytes!("vectors/ml-dsa-65.seed");
    let expect_pk = include_bytes!("vectors/ml-dsa-65.pk");

    let (pk, sk) = MlDsa65Scheme::keypair(&mut FixedRng::new(seed)).unwrap();
    assert_eq!(&sk[..], &seed[..], "secret key must be the 32-byte seed");
    assert_eq!(
        &pk[..],
        &expect_pk[..],
        "ML-DSA-65 keyGen public key mismatch vs LAMPS vector"
    );
}

#[cfg(feature = "mlkem")]
#[test]
fn ml_kem_768_keygen_kat() {
    use pq_mobile_core::{KemScheme, MlKem768Scheme};

    let seed = include_bytes!("vectors/ml-kem-768.seed");
    let expect_ek = include_bytes!("vectors/ml-kem-768.ek");

    let (pk, sk) = MlKem768Scheme::keypair(&mut FixedRng::new(seed)).unwrap();
    assert_eq!(&sk[..], &seed[..], "secret key must be the 64-byte seed");
    assert_eq!(
        &pk[..],
        &expect_ek[..],
        "ML-KEM-768 keyGen encapsulation key mismatch vs example vector"
    );
}

// ---- NIST ACVP vectors (usnistgov/ACVP-Server) ----

#[cfg(feature = "mldsa")]
#[test]
fn ml_dsa_65_keygen_acvp() {
    use pq_mobile_core::{MlDsa65Scheme, SigScheme};

    let data = include_str!("vectors/acvp/ml-dsa-65-keygen.txt");
    let mut n = 0;
    for line in lines(data) {
        let mut it = line.split_whitespace();
        let seed = unhex(it.next().unwrap());
        let expect_pk = unhex(it.next().unwrap());
        let (pk, sk) = MlDsa65Scheme::keypair(&mut FixedRng::new(&seed)).unwrap();
        assert_eq!(sk, seed);
        assert_eq!(pk, expect_pk, "ACVP ML-DSA-65 keyGen pk mismatch");
        n += 1;
    }
    assert!(
        n >= 25,
        "expected the full ACVP ML-DSA-65 keyGen set, got {n}"
    );
}

#[cfg(feature = "mlkem")]
#[test]
fn ml_kem_768_keygen_acvp() {
    use pq_mobile_core::{KemScheme, MlKem768Scheme};

    let data = include_str!("vectors/acvp/ml-kem-768-keygen.txt");
    let mut n = 0;
    for line in lines(data) {
        let mut it = line.split_whitespace();
        let seed = unhex(it.next().unwrap()); // d || z
        let expect_ek = unhex(it.next().unwrap());
        let (ek, sk) = MlKem768Scheme::keypair(&mut FixedRng::new(&seed)).unwrap();
        assert_eq!(sk, seed);
        assert_eq!(ek, expect_ek, "ACVP ML-KEM-768 keyGen ek mismatch");
        n += 1;
    }
    assert!(
        n >= 25,
        "expected the full ACVP ML-KEM-768 keyGen set, got {n}"
    );
}

#[cfg(feature = "mldsa")]
#[test]
fn ml_dsa_65_sigver_acvp() {
    use pq_mobile_core::{MlDsa65Scheme, SigScheme};

    // Each line: FLAG PK MSG CTX SIG  (external / pure / no external-mu).
    let data = include_str!("vectors/acvp/ml-dsa-65-sigver.txt");
    let (mut pass, mut fail) = (0, 0);
    for line in lines(data) {
        let mut it = line.split_whitespace();
        let flag = it.next().unwrap();
        let pk = unhex(it.next().unwrap());
        let msg = unhex(it.next().unwrap());
        let ctx = unhex(it.next().unwrap());
        let sig = unhex(it.next().unwrap());

        let got = MlDsa65Scheme::verify(&pk, &msg, &ctx, &sig).is_ok();
        let expect = flag == "1";
        assert_eq!(got, expect, "ACVP ML-DSA-65 sigVer verdict mismatch");
        if expect {
            pass += 1;
        } else {
            fail += 1;
        }
    }
    assert!(
        pass > 0 && fail > 0,
        "want both accept and reject cases (pass={pass}, fail={fail})"
    );
}

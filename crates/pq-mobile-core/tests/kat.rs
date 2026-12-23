//! Known-Answer Tests against external, authoritative vectors.
//!
//! These check our wrapper's **key generation + public-key encoding** against
//! the published example key pairs from the IETF LAMPS working group
//! (`lamps-wg/dilithium-certificates`) for ML-DSA, and the matching `ml-kem`
//! crate example pair for ML-KEM. Each pair is a fixed seed and the public key
//! it must derive to, so passing proves our seed -> public-key path is
//! byte-for-byte correct against an outside source — not just self-consistent.
//!
//! On top of those, the NIST ACVP `keyGen` and `sigVer` vectors are replayed
//! for **every** parameter set of both schemes, not just category 3: 25 keyGen
//! cases each for ML-DSA-44/65/87 and ML-KEM-512/768/1024, and 15 sigVer cases
//! each for the three ML-DSA sets.
//!
//! Vectors live in `tests/vectors/` (see that folder's README for provenance).
//! Full ACVP sigGen / encapDecap message-level KATs need the expanded private
//! key the ACVP files carry, which this crate's seed-based API does not take,
//! and are tracked separately in the roadmap.

#![cfg(any(
    feature = "mldsa-44",
    feature = "mldsa-65",
    feature = "mldsa-87",
    feature = "mlkem-512",
    feature = "mlkem-768",
    feature = "mlkem-1024"
))]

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

#[cfg(feature = "mldsa-65")]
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

#[cfg(feature = "mlkem-768")]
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
//
// One generic helper per operation, instantiated for every parameter set. The
// point of a KAT is that it is the same check against an outside source, so
// running three copies of hand-written code would be three chances to make the
// check weaker for one set without noticing.

/// Replay an ACVP `keyGen` file through a signature scheme: `SEED PK` per line.
#[cfg(all(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
fn sig_keygen_acvp<S: pq_mobile_core::SigScheme>(data: &str) {
    let mut n = 0;
    for line in lines(data) {
        let mut it = line.split_whitespace();
        let seed = unhex(it.next().expect("seed field"));
        let expect_pk = unhex(it.next().expect("pk field"));
        let (pk, sk) = S::keypair(&mut FixedRng::new(&seed)).unwrap();
        assert_eq!(sk, seed, "{}: secret key must be the seed", S::NAME);
        assert_eq!(pk, expect_pk, "{} ACVP keyGen pk mismatch", S::NAME);
        n += 1;
    }
    assert!(
        n >= 25,
        "{}: expected the full ACVP keyGen set, got {n}",
        S::NAME
    );
}

/// Replay an ACVP `keyGen` file through a KEM: `SEED(d||z) EK` per line.
#[cfg(all(feature = "mlkem-512", feature = "mlkem-768", feature = "mlkem-1024"))]
fn kem_keygen_acvp<S: pq_mobile_core::KemScheme>(data: &str) {
    let mut n = 0;
    for line in lines(data) {
        let mut it = line.split_whitespace();
        let seed = unhex(it.next().expect("seed field")); // d || z
        let expect_ek = unhex(it.next().expect("ek field"));
        let (ek, sk) = S::keypair(&mut FixedRng::new(&seed)).unwrap();
        assert_eq!(sk, seed, "{}: secret key must be the seed", S::NAME);
        assert_eq!(ek, expect_ek, "{} ACVP keyGen ek mismatch", S::NAME);
        n += 1;
    }
    assert!(
        n >= 25,
        "{}: expected the full ACVP keyGen set, got {n}",
        S::NAME
    );
}

/// Replay an ACVP `sigVer` file: `FLAG PK MSG CTX SIG` per line. The verdict
/// must match NIST's for every case, and the file must contain both verdicts —
/// a file of nothing but rejects would pass a wrapper that never verifies
/// anything at all.
#[cfg(all(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
fn sig_sigver_acvp<S: pq_mobile_core::SigScheme>(data: &str) {
    let (mut pass, mut fail) = (0, 0);
    for line in lines(data) {
        let mut it = line.split_whitespace();
        let flag = it.next().expect("flag field");
        let pk = unhex(it.next().expect("pk field"));
        let msg = unhex(it.next().expect("msg field"));
        let ctx = unhex(it.next().expect("ctx field"));
        let sig = unhex(it.next().expect("sig field"));

        let got = S::verify(&pk, &msg, &ctx, &sig).is_ok();
        let expect = flag == "1";
        assert_eq!(got, expect, "{} ACVP sigVer verdict mismatch", S::NAME);
        if expect {
            pass += 1;
        } else {
            fail += 1;
        }
    }
    assert!(
        pass > 0 && fail > 0,
        "{}: want both accept and reject cases (pass={pass}, fail={fail})",
        S::NAME
    );
}

#[cfg(all(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
#[test]
fn ml_dsa_keygen_acvp_all_parameter_sets() {
    use pq_mobile_core::{MlDsa44Scheme, MlDsa65Scheme, MlDsa87Scheme};

    sig_keygen_acvp::<MlDsa44Scheme>(include_str!("vectors/acvp/ml-dsa-44-keygen.txt"));
    sig_keygen_acvp::<MlDsa65Scheme>(include_str!("vectors/acvp/ml-dsa-65-keygen.txt"));
    sig_keygen_acvp::<MlDsa87Scheme>(include_str!("vectors/acvp/ml-dsa-87-keygen.txt"));
}

/// `public_key` must agree with the same outside source as `keypair`: it is a
/// second route from seed to public key, and callers use it to restore keys.
#[cfg(all(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
#[test]
fn ml_dsa_public_key_from_seed_acvp_all_parameter_sets() {
    use pq_mobile_core::{MlDsa44Scheme, MlDsa65Scheme, MlDsa87Scheme};

    type PublicKey = fn(&[u8]) -> Result<Vec<u8>, Error>;
    let sets: [(&str, PublicKey, &str); 3] = [
        (
            "ML-DSA-44",
            MlDsa44Scheme::public_key,
            include_str!("vectors/acvp/ml-dsa-44-keygen.txt"),
        ),
        (
            "ML-DSA-65",
            MlDsa65Scheme::public_key,
            include_str!("vectors/acvp/ml-dsa-65-keygen.txt"),
        ),
        (
            "ML-DSA-87",
            MlDsa87Scheme::public_key,
            include_str!("vectors/acvp/ml-dsa-87-keygen.txt"),
        ),
    ];
    for (name, public_key, data) in sets {
        let mut n = 0;
        for line in lines(data) {
            let (seed, expect_pk) = line.split_once(' ').expect("SEED PK");
            assert_eq!(
                public_key(&unhex(seed)).unwrap(),
                unhex(expect_pk),
                "{name} ACVP keyGen vector {n}"
            );
            n += 1;
        }
        assert!(n >= 25, "{name}: expected the full keyGen set, got {n}");
    }
}

#[cfg(all(feature = "mlkem-512", feature = "mlkem-768", feature = "mlkem-1024"))]
#[test]
fn ml_kem_keygen_acvp_all_parameter_sets() {
    use pq_mobile_core::{MlKem1024Scheme, MlKem512Scheme, MlKem768Scheme};

    kem_keygen_acvp::<MlKem512Scheme>(include_str!("vectors/acvp/ml-kem-512-keygen.txt"));
    kem_keygen_acvp::<MlKem768Scheme>(include_str!("vectors/acvp/ml-kem-768-keygen.txt"));
    kem_keygen_acvp::<MlKem1024Scheme>(include_str!("vectors/acvp/ml-kem-1024-keygen.txt"));
}

#[cfg(all(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
#[test]
fn ml_dsa_sigver_acvp_all_parameter_sets() {
    use pq_mobile_core::{MlDsa44Scheme, MlDsa65Scheme, MlDsa87Scheme};

    sig_sigver_acvp::<MlDsa44Scheme>(include_str!("vectors/acvp/ml-dsa-44-sigver.txt"));
    sig_sigver_acvp::<MlDsa65Scheme>(include_str!("vectors/acvp/ml-dsa-65-sigver.txt"));
    sig_sigver_acvp::<MlDsa87Scheme>(include_str!("vectors/acvp/ml-dsa-87-sigver.txt"));
}

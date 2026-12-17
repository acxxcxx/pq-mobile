//! Parameter-set coverage for ML-DSA and ML-KEM.
//!
//! `schemes.rs` exercises the behaviour of the category-3 sets in depth. This
//! file is about the other thing adding parameter sets can get wrong: a
//! declared constant that does not match what the backend actually produces,
//! and parameter sets that silently accept each other's keys.
//!
//! Every length in `mldsa.rs` and `mlkem.rs` is a hand-written number checked
//! against the FIPS 203/204 tables. A hand-written number is exactly the kind
//! that rots, so each one is asserted here against real output rather than
//! trusted.

#![cfg(any(
    feature = "mldsa-44",
    feature = "mldsa-65",
    feature = "mldsa-87",
    feature = "mlkem-512",
    feature = "mlkem-768",
    feature = "mlkem-1024"
))]

use pq_mobile_core::{CryptoRng, Error};

/// xorshift64 test RNG — deterministic across runs. Not for production.
struct TestRng(u64);

impl CryptoRng for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        for b in dest.iter_mut() {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            *b = (x & 0xff) as u8;
        }
        Ok(())
    }
}

#[cfg(all(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
mod mldsa_sets {
    use super::TestRng;
    use pq_mobile_core::{Error, MlDsa44Scheme, MlDsa65Scheme, MlDsa87Scheme, SigScheme};

    /// Assert that a scheme's declared constants describe its real output, and
    /// that a signature it produces verifies.
    fn check<S: SigScheme>(seed: u64) {
        let mut rng = TestRng(seed);
        let (pk, sk) = S::keypair(&mut rng).expect("keypair");

        assert_eq!(
            pk.len(),
            S::PUBLIC_KEY_LEN,
            "{}: PUBLIC_KEY_LEN disagrees with the key the backend produced",
            S::NAME
        );
        assert_eq!(
            sk.len(),
            S::SECRET_KEY_LEN,
            "{}: SECRET_KEY_LEN disagrees with the seed produced",
            S::NAME
        );
        assert_eq!(sk.len(), 32, "{}: ML-DSA seeds are 32 bytes", S::NAME);

        let msg = b"parameter set round trip";
        let sig = S::sign(&mut rng, &sk, msg, &[]).expect("sign");
        assert_eq!(
            sig.len(),
            S::SIGNATURE_MAX_LEN,
            "{}: SIGNATURE_MAX_LEN disagrees with the signature produced",
            S::NAME
        );
        S::verify(&pk, msg, &[], &sig).expect("verify its own signature");

        // A different message must not verify under the same signature.
        assert!(matches!(
            S::verify(&pk, b"other message", &[], &sig),
            Err(Error::VerificationFailed)
        ));
    }

    #[test]
    fn every_parameter_set_round_trips_and_reports_true_lengths() {
        check::<MlDsa44Scheme>(0x4444_4444);
        check::<MlDsa65Scheme>(0x6565_6565);
        check::<MlDsa87Scheme>(0x8787_8787);
    }

    #[test]
    fn deterministic_signing_is_available_and_stable_for_every_set() {
        /// The deterministic signer is an inherent method per parameter set,
        /// not a trait method (deliberately: a caller must name it), so it is
        /// passed in as a function pointer.
        type DetSigner = fn(&[u8], &[u8], &[u8]) -> Result<Vec<u8>, Error>;

        fn stable<S: SigScheme>(seed: u64, det: DetSigner) {
            let mut rng = TestRng(seed);
            let (pk, sk) = S::keypair(&mut rng).expect("keypair");
            let msg = b"deterministic";
            let a = det(&sk, msg, &[]).expect("sign_deterministic");
            let b = det(&sk, msg, &[]).expect("sign_deterministic again");
            assert_eq!(
                a,
                b,
                "{}: deterministic signing is not reproducible",
                S::NAME
            );
            assert_eq!(a.len(), S::SIGNATURE_MAX_LEN);
            S::verify(&pk, msg, &[], &a).expect("deterministic signature verifies");
        }
        stable::<MlDsa44Scheme>(0x0044, MlDsa44Scheme::sign_deterministic);
        stable::<MlDsa65Scheme>(0x0065, MlDsa65Scheme::sign_deterministic);
        stable::<MlDsa87Scheme>(0x0087, MlDsa87Scheme::sign_deterministic);
    }

    /// The parameter sets must not accept each other's keys. Their public keys
    /// are all different lengths, so a mix-up is a length error rather than a
    /// silent wrong-security-level verification.
    #[test]
    fn parameter_sets_reject_each_others_public_keys() {
        let mut rng = TestRng(0xDEAD_BEEF);
        let (pk65, sk65) = MlDsa65Scheme::keypair(&mut rng).expect("keypair");
        let msg = b"cross parameter";
        let sig65 = MlDsa65Scheme::sign(&mut rng, &sk65, msg, &[]).expect("sign");

        for res in [
            MlDsa44Scheme::verify(&pk65, msg, &[], &sig65),
            MlDsa87Scheme::verify(&pk65, msg, &[], &sig65),
        ] {
            assert!(
                matches!(res, Err(Error::BadLength { .. })),
                "a category-3 key must not be accepted by another parameter set"
            );
        }
    }

    #[test]
    fn names_are_distinct_and_spelled_as_in_fips_204() {
        assert_eq!(MlDsa44Scheme::NAME, "ML-DSA-44");
        assert_eq!(MlDsa65Scheme::NAME, "ML-DSA-65");
        assert_eq!(MlDsa87Scheme::NAME, "ML-DSA-87");
    }

    /// Signature size is the whole reason a caller picks a non-default set, so
    /// the ordering is part of the contract, not an accident. Checked at
    /// compile time: getting it wrong should fail the build, not a test run.
    const _SIZES_ORDERED: () = {
        assert!(MlDsa44Scheme::SIGNATURE_MAX_LEN < MlDsa65Scheme::SIGNATURE_MAX_LEN);
        assert!(MlDsa65Scheme::SIGNATURE_MAX_LEN < MlDsa87Scheme::SIGNATURE_MAX_LEN);
        assert!(MlDsa44Scheme::PUBLIC_KEY_LEN < MlDsa65Scheme::PUBLIC_KEY_LEN);
        assert!(MlDsa65Scheme::PUBLIC_KEY_LEN < MlDsa87Scheme::PUBLIC_KEY_LEN);
    };
}

#[cfg(all(feature = "mlkem-512", feature = "mlkem-768", feature = "mlkem-1024"))]
mod mlkem_sets {
    use super::TestRng;
    use pq_mobile_core::{Error, KemScheme, MlKem1024Scheme, MlKem512Scheme, MlKem768Scheme};

    /// Assert that a scheme's declared constants describe its real output, and
    /// that encapsulation and decapsulation agree.
    fn check<S: KemScheme>(seed: u64) {
        let mut rng = TestRng(seed);
        let (pk, sk) = S::keypair(&mut rng).expect("keypair");

        assert_eq!(
            pk.len(),
            S::PUBLIC_KEY_LEN,
            "{}: PUBLIC_KEY_LEN disagrees with the key the backend produced",
            S::NAME
        );
        assert_eq!(sk.len(), S::SECRET_KEY_LEN, "{}: SECRET_KEY_LEN", S::NAME);
        assert_eq!(
            sk.len(),
            64,
            "{}: ML-KEM seeds are 64 bytes (d||z)",
            S::NAME
        );

        let (ct, ss_enc) = S::encapsulate(&mut rng, &pk).expect("encapsulate");
        assert_eq!(
            ct.len(),
            S::CIPHERTEXT_LEN,
            "{}: CIPHERTEXT_LEN disagrees with the ciphertext produced",
            S::NAME
        );
        assert_eq!(
            ss_enc.len(),
            S::SHARED_SECRET_LEN,
            "{}: SHARED_SECRET_LEN",
            S::NAME
        );
        assert_eq!(
            ss_enc.len(),
            32,
            "{}: every ML-KEM category outputs a 32-byte shared secret",
            S::NAME
        );

        let ss_dec = S::decapsulate(&sk, &ct).expect("decapsulate");
        assert_eq!(ss_enc, ss_dec, "{}: shared secrets disagree", S::NAME);
    }

    #[test]
    fn every_parameter_set_agrees_and_reports_true_lengths() {
        check::<MlKem512Scheme>(0x0512_0512);
        check::<MlKem768Scheme>(0x0768_0768);
        check::<MlKem1024Scheme>(0x1024_1024);
    }

    /// FIPS 203 implicit rejection: a tampered but correctly sized ciphertext
    /// yields a different shared secret rather than an error. Checked for every
    /// set, because getting this wrong in one of them would be invisible.
    #[test]
    fn implicit_rejection_holds_for_every_set() {
        fn tamper<S: KemScheme>(seed: u64) {
            let mut rng = TestRng(seed);
            let (pk, sk) = S::keypair(&mut rng).expect("keypair");
            let (mut ct, ss) = S::encapsulate(&mut rng, &pk).expect("encapsulate");
            ct[0] ^= 0x01;
            let ss_bad = S::decapsulate(&sk, &ct).expect("implicit rejection, not an error");
            assert_eq!(ss_bad.len(), S::SHARED_SECRET_LEN);
            assert_ne!(
                ss,
                ss_bad,
                "{}: a tampered ciphertext produced the same shared secret",
                S::NAME
            );
        }
        tamper::<MlKem512Scheme>(0x5121);
        tamper::<MlKem768Scheme>(0x7681);
        tamper::<MlKem1024Scheme>(0x10241);
    }

    #[test]
    fn parameter_sets_reject_each_others_public_keys() {
        let mut rng = TestRng(0xFEED_FACE);
        let (pk768, _sk) = MlKem768Scheme::keypair(&mut rng).expect("keypair");
        for res in [
            MlKem512Scheme::encapsulate(&mut rng, &pk768).map(|_| ()),
            MlKem1024Scheme::encapsulate(&mut rng, &pk768).map(|_| ()),
        ] {
            assert!(
                matches!(res, Err(Error::BadLength { .. })),
                "a category-3 encapsulation key must not be accepted by another set"
            );
        }
    }

    #[test]
    fn names_are_distinct_and_spelled_as_in_fips_203() {
        assert_eq!(MlKem512Scheme::NAME, "ML-KEM-512");
        assert_eq!(MlKem768Scheme::NAME, "ML-KEM-768");
        assert_eq!(MlKem1024Scheme::NAME, "ML-KEM-1024");
    }

    /// Same contract as the signature sizes, checked at compile time.
    const _SIZES_ORDERED: () = {
        assert!(MlKem512Scheme::CIPHERTEXT_LEN < MlKem768Scheme::CIPHERTEXT_LEN);
        assert!(MlKem768Scheme::CIPHERTEXT_LEN < MlKem1024Scheme::CIPHERTEXT_LEN);
        assert!(MlKem512Scheme::PUBLIC_KEY_LEN < MlKem768Scheme::PUBLIC_KEY_LEN);
        assert!(MlKem768Scheme::PUBLIC_KEY_LEN < MlKem1024Scheme::PUBLIC_KEY_LEN);
    };
}

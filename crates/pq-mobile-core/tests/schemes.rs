//! Functional tests for the wrapped schemes (real cryptography).
//!
//! These exercise the wrappers end-to-end: round-trip, signing mode (hedged by
//! default, deterministic on request), context binding, length contracts, and
//! rejection behaviour. Byte-for-byte NIST conformance is
//! covered by the upstream crates' ACVP KATs; here we check that our mapping
//! onto `SigScheme` / `KemScheme` is correct and stable.

#![cfg(any(feature = "mldsa", feature = "mlkem"))]

use pq_mobile_core::CryptoRng;

/// xorshift64 test RNG — deterministic across runs, adequate entropy spread for
/// functional tests. Not for production.
struct TestRng(u64);

impl CryptoRng for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest.iter_mut() {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            *b = (x & 0xff) as u8;
        }
    }
}

#[cfg(feature = "mldsa")]
mod mldsa {
    use super::TestRng;
    use pq_mobile_core::{Error, MlDsa65Scheme, SigScheme};

    #[test]
    fn roundtrip_and_lengths() {
        let mut rng = TestRng(0x1234_5678_9abc_def0);
        let (pk, sk) = MlDsa65Scheme::keypair(&mut rng).unwrap();
        assert_eq!(pk.len(), MlDsa65Scheme::PUBLIC_KEY_LEN);
        assert_eq!(sk.len(), MlDsa65Scheme::SECRET_KEY_LEN);

        let msg = b"armaxlab pq-mobile ml-dsa roundtrip";
        let sig = MlDsa65Scheme::sign(&mut rng, &sk, msg, &[]).unwrap();
        assert_eq!(sig.len(), MlDsa65Scheme::SIGNATURE_MAX_LEN);

        assert!(MlDsa65Scheme::verify(&pk, msg, &[], &sig).is_ok());
        assert_eq!(
            MlDsa65Scheme::verify(&pk, b"tampered message", &[], &sig),
            Err(Error::VerificationFailed)
        );
    }

    #[test]
    fn default_signing_is_hedged() {
        let mut rng = TestRng(42);
        let (pk, sk) = MlDsa65Scheme::keypair(&mut rng).unwrap();
        let msg = b"the default mode mixes in fresh randomness";
        let a = MlDsa65Scheme::sign(&mut rng, &sk, msg, &[]).unwrap();
        let b = MlDsa65Scheme::sign(&mut rng, &sk, msg, &[]).unwrap();
        assert_ne!(
            a, b,
            "SigScheme::sign must be hedged: two signatures over the same \
             message must differ"
        );
        // Hedging is invisible to a verifier: both must verify.
        assert!(MlDsa65Scheme::verify(&pk, msg, &[], &a).is_ok());
        assert!(MlDsa65Scheme::verify(&pk, msg, &[], &b).is_ok());
    }

    #[test]
    fn deterministic_signing_is_opt_in_and_reproducible() {
        let mut rng = TestRng(42);
        let (pk, sk) = MlDsa65Scheme::keypair(&mut rng).unwrap();
        let msg = b"reproducible bytes, on request only";
        let a = MlDsa65Scheme::sign_deterministic(&sk, msg, &[]).unwrap();
        let b = MlDsa65Scheme::sign_deterministic(&sk, msg, &[]).unwrap();
        assert_eq!(
            a, b,
            "sign_deterministic must reproduce the same bytes for a fixed \
             key+msg+ctx"
        );
        assert_eq!(a.len(), MlDsa65Scheme::SIGNATURE_MAX_LEN);
        assert!(MlDsa65Scheme::verify(&pk, msg, &[], &a).is_ok());
    }

    #[test]
    fn ctx_is_bound_and_length_checked() {
        let mut rng = TestRng(2024);
        let (pk, sk) = MlDsa65Scheme::keypair(&mut rng).unwrap();
        let msg = b"context separates domains";

        // A signature made under one ctx must not verify under another.
        let sig = MlDsa65Scheme::sign(&mut rng, &sk, msg, b"domain-a").unwrap();
        assert!(MlDsa65Scheme::verify(&pk, msg, b"domain-a", &sig).is_ok());
        assert_eq!(
            MlDsa65Scheme::verify(&pk, msg, b"domain-b", &sig),
            Err(Error::VerificationFailed)
        );

        // FIPS 204 caps ctx at 255 bytes; both modes must say so precisely.
        let too_long = [0u8; 256];
        assert_eq!(
            MlDsa65Scheme::sign(&mut rng, &sk, msg, &too_long),
            Err(Error::BadLength {
                expected: 255,
                got: 256
            })
        );
        assert_eq!(
            MlDsa65Scheme::sign_deterministic(&sk, msg, &too_long),
            Err(Error::BadLength {
                expected: 255,
                got: 256
            })
        );
    }

    #[test]
    fn verify_rejects_wrong_key() {
        let mut rng = TestRng(7);
        let (_pk1, sk1) = MlDsa65Scheme::keypair(&mut rng).unwrap();
        let (pk2, _sk2) = MlDsa65Scheme::keypair(&mut rng).unwrap();
        let msg = b"bound to the signing key";
        let sig = MlDsa65Scheme::sign(&mut rng, &sk1, msg, &[]).unwrap();
        assert_eq!(
            MlDsa65Scheme::verify(&pk2, msg, &[], &sig),
            Err(Error::VerificationFailed)
        );
    }

    #[test]
    fn verify_rejects_bad_lengths() {
        assert!(matches!(
            MlDsa65Scheme::verify(
                &[0u8; 10],
                b"x",
                &[],
                &[0u8; MlDsa65Scheme::SIGNATURE_MAX_LEN]
            ),
            Err(Error::BadLength { .. })
        ));
    }
}

#[cfg(feature = "mlkem")]
mod mlkem {
    use super::TestRng;
    use pq_mobile_core::{KemScheme, MlKem768Scheme};

    #[test]
    fn roundtrip_and_lengths() {
        let mut rng = TestRng(0x0fed_cba9_8765_4321);
        let (pk, sk) = MlKem768Scheme::keypair(&mut rng).unwrap();
        assert_eq!(pk.len(), MlKem768Scheme::PUBLIC_KEY_LEN);
        assert_eq!(sk.len(), MlKem768Scheme::SECRET_KEY_LEN);

        let (ct, ss_enc) = MlKem768Scheme::encapsulate(&mut rng, &pk).unwrap();
        assert_eq!(ct.len(), MlKem768Scheme::CIPHERTEXT_LEN);
        assert_eq!(ss_enc.len(), MlKem768Scheme::SHARED_SECRET_LEN);

        let ss_dec = MlKem768Scheme::decapsulate(&sk, &ct).unwrap();
        assert_eq!(
            ss_enc, ss_dec,
            "encapsulated and decapsulated secret must match"
        );
    }

    #[test]
    fn tampered_ciphertext_gives_different_secret() {
        // ML-KEM uses implicit rejection: a corrupted ciphertext does not error,
        // it yields a pseudo-random secret that will not match the sender's.
        let mut rng = TestRng(99);
        let (pk, sk) = MlKem768Scheme::keypair(&mut rng).unwrap();
        let (mut ct, ss_enc) = MlKem768Scheme::encapsulate(&mut rng, &pk).unwrap();
        ct[0] ^= 0x01;
        let ss_bad = MlKem768Scheme::decapsulate(&sk, &ct).unwrap();
        assert_ne!(ss_enc, ss_bad);
    }
}

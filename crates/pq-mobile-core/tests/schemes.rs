//! Functional tests for the wrapped schemes (real cryptography).
//!
//! These exercise the wrappers end-to-end: round-trip, signing mode (hedged by
//! default, deterministic on request), context binding, length contracts, and
//! rejection behaviour. Byte-for-byte NIST conformance is
//! covered by the upstream crates' ACVP KATs; here we check that our mapping
//! onto `SigScheme` / `KemScheme` is correct and stable.

#![cfg(any(
    feature = "mldsa-44",
    feature = "mldsa-65",
    feature = "mldsa-87",
    feature = "mlkem-512",
    feature = "mlkem-768",
    feature = "mlkem-1024"
))]

use pq_mobile_core::{CryptoRng, Error};

/// xorshift64 test RNG — deterministic across runs, adequate entropy spread for
/// functional tests. Not for production.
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

/// Test RNG that always fails (after touching `dest`, simulating a partial write).
struct FailingRng;

impl CryptoRng for FailingRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        dest.fill(0xAA);
        Err(Error::Rng)
    }
}

#[cfg(feature = "mldsa-65")]
mod mldsa {
    use super::{FailingRng, TestRng};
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
    fn public_key_rejects_a_seed_of_the_wrong_length() {
        for len in [0, 31, 33, 64] {
            assert_eq!(
                MlDsa65Scheme::public_key(&vec![0u8; len]),
                Err(Error::BadLength {
                    expected: 32,
                    got: len
                })
            );
        }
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

        // Maximum FIPS 204 context length (255 bytes) must succeed across all paths.
        let max_ctx = [0x42u8; 255];
        let sig_max = MlDsa65Scheme::sign(&mut rng, &sk, msg, &max_ctx).unwrap();
        assert!(MlDsa65Scheme::verify(&pk, msg, &max_ctx, &sig_max).is_ok());
        let sig_det_max = MlDsa65Scheme::sign_deterministic(&sk, msg, &max_ctx).unwrap();
        assert!(MlDsa65Scheme::verify(&pk, msg, &max_ctx, &sig_det_max).is_ok());

        // FIPS 204 caps ctx at 255 bytes; sign, deterministic sign, and verify
        // must all reject an over-long context with ContextTooLong.
        let too_long = [0u8; 256];
        assert_eq!(
            MlDsa65Scheme::sign(&mut rng, &sk, msg, &too_long),
            Err(Error::ContextTooLong { max: 255, got: 256 })
        );
        assert_eq!(
            MlDsa65Scheme::sign_deterministic(&sk, msg, &too_long),
            Err(Error::ContextTooLong { max: 255, got: 256 })
        );
        assert_eq!(
            MlDsa65Scheme::verify(&pk, msg, &too_long, &sig),
            Err(Error::ContextTooLong { max: 255, got: 256 })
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
        assert_eq!(
            MlDsa65Scheme::verify(
                &[0u8; 10],
                b"x",
                &[],
                &[0u8; MlDsa65Scheme::SIGNATURE_MAX_LEN]
            ),
            Err(Error::BadLength {
                expected: MlDsa65Scheme::PUBLIC_KEY_LEN,
                got: 10
            })
        );
        assert_eq!(
            MlDsa65Scheme::verify(&[0u8; MlDsa65Scheme::PUBLIC_KEY_LEN], b"x", &[], &[0u8; 10]),
            Err(Error::BadLength {
                expected: MlDsa65Scheme::SIGNATURE_MAX_LEN,
                got: 10
            })
        );
    }

    #[test]
    fn verify_rejects_malformed_signature() {
        let mut rng = TestRng(11);
        let (pk, _sk) = MlDsa65Scheme::keypair(&mut rng).unwrap();
        assert_eq!(
            MlDsa65Scheme::verify(&pk, b"x", &[], &[0xFFu8; MlDsa65Scheme::SIGNATURE_MAX_LEN]),
            Err(Error::MalformedSignature)
        );
    }

    #[test]
    fn rng_failure_propagates() {
        assert_eq!(MlDsa65Scheme::keypair(&mut FailingRng), Err(Error::Rng));

        let mut rng = TestRng(12);
        let (_pk, sk) = MlDsa65Scheme::keypair(&mut rng).unwrap();
        assert_eq!(
            MlDsa65Scheme::sign(&mut FailingRng, &sk, b"msg", &[]),
            Err(Error::Rng)
        );
    }
}

#[cfg(feature = "mlkem-768")]
mod mlkem {
    use super::{FailingRng, TestRng};
    use pq_mobile_core::{Error, KemScheme, MlKem768Scheme};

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

    #[test]
    fn encapsulate_rejects_bad_length_and_malformed_public_key() {
        let mut rng = TestRng(100);
        assert_eq!(
            MlKem768Scheme::encapsulate(&mut rng, &[0u8; 10]),
            Err(Error::BadLength {
                expected: MlKem768Scheme::PUBLIC_KEY_LEN,
                got: 10
            })
        );
        // All-0xFF 1184-byte key fails the FIPS 203 modulus check (coefficients >= q).
        assert_eq!(
            MlKem768Scheme::encapsulate(&mut rng, &[0xFFu8; MlKem768Scheme::PUBLIC_KEY_LEN]),
            Err(Error::InvalidPublicKey)
        );
    }

    #[test]
    fn decapsulate_rejects_bad_lengths() {
        assert_eq!(
            MlKem768Scheme::decapsulate(&[0u8; 10], &[0u8; MlKem768Scheme::CIPHERTEXT_LEN]),
            Err(Error::BadLength {
                expected: MlKem768Scheme::SECRET_KEY_LEN,
                got: 10
            })
        );
        assert_eq!(
            MlKem768Scheme::decapsulate(&[0u8; MlKem768Scheme::SECRET_KEY_LEN], &[0u8; 10]),
            Err(Error::BadLength {
                expected: MlKem768Scheme::CIPHERTEXT_LEN,
                got: 10
            })
        );
    }

    #[test]
    fn rng_failure_propagates() {
        assert_eq!(MlKem768Scheme::keypair(&mut FailingRng), Err(Error::Rng));

        let mut rng = TestRng(101);
        let (pk, _sk) = MlKem768Scheme::keypair(&mut rng).unwrap();
        assert_eq!(
            MlKem768Scheme::encapsulate(&mut FailingRng, &pk),
            Err(Error::Rng)
        );
    }
}

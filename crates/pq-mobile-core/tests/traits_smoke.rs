//! Trait-shape smoke test.
//!
//! This proves the `SigScheme` / `KemScheme` / `CryptoRng` traits are
//! *implementable and usable* end-to-end. The "scheme" here is a trivial
//! stand-in — **NOT cryptography** — and exists only to exercise the trait
//! surface until real schemes land in phase 1. Real correctness comes from the
//! NIST Known-Answer Tests in `kat.rs`.

use pq_mobile_core::{CryptoRng, Error, KemScheme, SigScheme};

/// Deterministic counter RNG — test-only, obviously not secure.
struct CounterRng(u8);
impl CryptoRng for CounterRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        for b in dest {
            *b = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

/// Trivial "signature" = the message itself. Shape test only.
struct EchoSig;
impl SigScheme for EchoSig {
    const NAME: &'static str = "ECHO-NOT-REAL";
    const PUBLIC_KEY_LEN: usize = 1;
    const SECRET_KEY_LEN: usize = 1;
    const SIGNATURE_MAX_LEN: usize = usize::MAX;

    fn keypair<R: CryptoRng>(rng: &mut R) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let mut k = [0u8; 1];
        rng.fill_bytes(&mut k)?;
        Ok((k.to_vec(), k.to_vec()))
    }

    fn sign<R: CryptoRng>(
        _rng: &mut R,
        _sk: &[u8],
        msg: &[u8],
        _ctx: &[u8],
    ) -> Result<Vec<u8>, Error> {
        Ok(msg.to_vec())
    }

    fn verify(_pk: &[u8], msg: &[u8], _ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        if sig == msg {
            Ok(())
        } else {
            Err(Error::VerificationFailed)
        }
    }
}

/// Trivial "KEM": shared secret = public key byte repeated. Shape test only.
struct EchoKem;
impl KemScheme for EchoKem {
    const NAME: &'static str = "ECHO-KEM-NOT-REAL";
    const PUBLIC_KEY_LEN: usize = 1;
    const SECRET_KEY_LEN: usize = 1;
    const CIPHERTEXT_LEN: usize = 1;
    const SHARED_SECRET_LEN: usize = 1;

    fn keypair<R: CryptoRng>(rng: &mut R) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let mut k = [0u8; 1];
        rng.fill_bytes(&mut k)?;
        Ok((k.to_vec(), k.to_vec()))
    }

    fn encapsulate<R: CryptoRng>(
        _rng: &mut R,
        public_key: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        Ok((public_key.to_vec(), public_key.to_vec()))
    }

    fn decapsulate(_sk: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(ciphertext.to_vec())
    }
}

#[test]
fn sig_trait_roundtrips() {
    let mut rng = CounterRng(0);
    let (pk, sk) = EchoSig::keypair(&mut rng).unwrap();
    let msg = b"hello pq";
    let sig = EchoSig::sign(&mut rng, &sk, msg, &[]).unwrap();
    assert!(EchoSig::verify(&pk, msg, &[], &sig).is_ok());
    assert_eq!(
        EchoSig::verify(&pk, b"tampered", &[], &sig),
        Err(Error::VerificationFailed)
    );
}

#[test]
fn kem_trait_roundtrips() {
    let mut rng = CounterRng(7);
    let (pk, sk) = EchoKem::keypair(&mut rng).unwrap();
    let (ct, ss_enc) = EchoKem::encapsulate(&mut rng, &pk).unwrap();
    let ss_dec = EchoKem::decapsulate(&sk, &ct).unwrap();
    assert_eq!(ss_enc, ss_dec);
}

#[test]
fn error_displays() {
    let e = Error::BadLength {
        expected: 32,
        got: 5,
    };
    assert_eq!(format!("{e}"), "bad length: expected 32 bytes, got 5");

    let ctx = Error::ContextTooLong { max: 255, got: 256 };
    assert_eq!(format!("{ctx}"), "context too long: max 255 bytes, got 256");
    assert_eq!(format!("{}", Error::SigningFailed), "signing failed");
    assert_eq!(format!("{}", Error::Rng), "randomness source failed");
}

#[cfg(feature = "std")]
#[test]
fn error_implements_std_error() {
    let err: &dyn std::error::Error = &Error::Rng;
    assert_eq!(err.to_string(), "randomness source failed");
}

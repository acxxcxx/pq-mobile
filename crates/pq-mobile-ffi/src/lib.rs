//! UniFFI surface for pq-mobile.
//!
//! One flat, byte-oriented API over [`pq_mobile_core`], from which UniFFI
//! auto-generates Kotlin (Android), Swift (iOS) and Python bindings. Randomness
//! comes from the OS CSPRNG (`getrandom`), so callers never pass an RNG.
//!
//! Keys and signatures are plain byte arrays; secret keys are the seed form
//! (32 B for ML-DSA-65, 64 B for ML-KEM-768).

#![forbid(unsafe_code)]

uniffi::setup_scaffolding!();

use pq_mobile_core::{
    CryptoRng, Error as CoreError, KemScheme, MlDsa65Scheme, MlKem768Scheme, SigScheme,
};
use zeroize::Zeroizing;

/// OS-backed CSPRNG bridged to the core's [`CryptoRng`].
struct OsRng;

impl CryptoRng for OsRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CoreError> {
        getrandom::fill(dest).map_err(|_| CoreError::Rng)
    }
}

/// Errors surfaced across the FFI boundary.
#[derive(Debug, uniffi::Error)]
pub enum PqError {
    /// An input had the wrong length for the scheme.
    BadLength,
    /// A context string exceeded the scheme's maximum length (255 bytes for FIPS 204).
    ContextTooLong,
    /// A key was malformed.
    InvalidKey,
    /// A signature was malformed.
    BadSignature,
    /// A ciphertext was malformed.
    BadCiphertext,
    /// Signing failed.
    SigningFailed,
    /// The OS randomness source failed.
    Rng,
    /// Any other core error.
    Other,
}

impl core::fmt::Display for PqError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            PqError::BadLength => "bad length",
            PqError::ContextTooLong => "context too long",
            PqError::InvalidKey => "invalid key",
            PqError::BadSignature => "malformed signature",
            PqError::BadCiphertext => "malformed ciphertext",
            PqError::SigningFailed => "signing failed",
            PqError::Rng => "randomness source failed",
            PqError::Other => "cryptographic operation failed",
        };
        f.write_str(s)
    }
}

impl std::error::Error for PqError {}

impl From<CoreError> for PqError {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::BadLength { .. } => PqError::BadLength,
            CoreError::ContextTooLong { .. } => PqError::ContextTooLong,
            CoreError::InvalidPublicKey | CoreError::InvalidSecretKey => PqError::InvalidKey,
            CoreError::MalformedSignature | CoreError::VerificationFailed => PqError::BadSignature,
            CoreError::MalformedCiphertext => PqError::BadCiphertext,
            CoreError::SigningFailed => PqError::SigningFailed,
            CoreError::Rng => PqError::Rng,
            _ => PqError::Other,
        }
    }
}

/// A public/secret key pair (secret key is the seed form).
#[derive(uniffi::Record)]
pub struct KeyPair {
    /// Public key bytes.
    pub public_key: Vec<u8>,
    /// Secret key bytes (seed).
    pub secret_key: Vec<u8>,
}

/// The output of a KEM encapsulation.
#[derive(uniffi::Record)]
pub struct Encapsulation {
    /// Ciphertext to send to the key holder.
    pub ciphertext: Vec<u8>,
    /// Shared secret the sender keeps.
    pub shared_secret: Vec<u8>,
}

// ---- ML-DSA-65 (FIPS 204) ----

/// Generate an ML-DSA-65 key pair using the OS CSPRNG.
#[uniffi::export]
pub fn mldsa65_keypair() -> Result<KeyPair, PqError> {
    let (public_key, secret_key) = MlDsa65Scheme::keypair(&mut OsRng)?;
    Ok(KeyPair {
        public_key,
        secret_key,
    })
}

/// Sign `msg` under context `ctx` (empty for none) with an ML-DSA-65 seed.
///
/// Uses the hedged variant (the FIPS 204 default): fresh OS randomness is
/// mixed in, so signing the same message twice gives different bytes. Both
/// verify. This is the one you want unless a protocol demands otherwise.
#[uniffi::export]
pub fn mldsa65_sign(secret_key: Vec<u8>, msg: Vec<u8>, ctx: Vec<u8>) -> Result<Vec<u8>, PqError> {
    let secret_key = Zeroizing::new(secret_key);
    Ok(MlDsa65Scheme::sign(&mut OsRng, &secret_key, &msg, &ctx)?)
}

/// Sign `msg` **deterministically** — same (key, msg, ctx) always gives the
/// same bytes.
///
/// Only for protocols that require reproducible signatures. Deterministic
/// lattice signing is the mode fault-injection attacks target, which matters
/// on a device an attacker can hold; prefer [`mldsa65_sign`].
#[uniffi::export]
pub fn mldsa65_sign_deterministic(
    secret_key: Vec<u8>,
    msg: Vec<u8>,
    ctx: Vec<u8>,
) -> Result<Vec<u8>, PqError> {
    let secret_key = Zeroizing::new(secret_key);
    Ok(MlDsa65Scheme::sign_deterministic(&secret_key, &msg, &ctx)?)
}

/// Verify an ML-DSA-65 signature. Returns `true` if valid, `false` if the
/// signature is well-formed but does not verify; errors only on malformed input.
#[uniffi::export]
pub fn mldsa65_verify(
    public_key: Vec<u8>,
    msg: Vec<u8>,
    ctx: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, PqError> {
    match MlDsa65Scheme::verify(&public_key, &msg, &ctx, &signature) {
        Ok(()) => Ok(true),
        Err(CoreError::VerificationFailed) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

// ---- ML-KEM-768 (FIPS 203) ----

/// Generate an ML-KEM-768 key pair using the OS CSPRNG.
#[uniffi::export]
pub fn mlkem768_keypair() -> Result<KeyPair, PqError> {
    let (public_key, secret_key) = MlKem768Scheme::keypair(&mut OsRng)?;
    Ok(KeyPair {
        public_key,
        secret_key,
    })
}

/// Encapsulate a shared secret to an ML-KEM-768 public key.
#[uniffi::export]
pub fn mlkem768_encapsulate(public_key: Vec<u8>) -> Result<Encapsulation, PqError> {
    let (ciphertext, shared_secret) = MlKem768Scheme::encapsulate(&mut OsRng, &public_key)?;
    Ok(Encapsulation {
        ciphertext,
        shared_secret,
    })
}

/// Decapsulate a shared secret with an ML-KEM-768 seed secret key.
#[uniffi::export]
pub fn mlkem768_decapsulate(secret_key: Vec<u8>, ciphertext: Vec<u8>) -> Result<Vec<u8>, PqError> {
    let secret_key = Zeroizing::new(secret_key);
    Ok(MlKem768Scheme::decapsulate(&secret_key, &ciphertext)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    // These exercise the exported functions as Rust, which covers the error
    // mapping, the OS randomness source and the byte-array shapes. They do NOT
    // cover the generated bindings or the JNI boundary: nothing here crosses
    // the FFI. See SECURITY.md for what that leaves unverified.

    #[test]
    fn mldsa_roundtrip_and_key_shapes() {
        let kp = mldsa65_keypair().unwrap();
        assert_eq!(kp.public_key.len(), 1952);
        assert_eq!(kp.secret_key.len(), 32, "secret key is the seed form");

        let msg = b"across the ffi surface".to_vec();
        let sig = mldsa65_sign(kp.secret_key.clone(), msg.clone(), vec![]).unwrap();
        assert_eq!(sig.len(), 3309);
        assert!(mldsa65_verify(kp.public_key, msg, vec![], sig).unwrap());
    }

    #[test]
    fn mldsa_default_is_hedged_and_deterministic_is_available() {
        let kp = mldsa65_keypair().unwrap();
        let msg = b"mode selection survives the ffi".to_vec();

        let a = mldsa65_sign(kp.secret_key.clone(), msg.clone(), vec![]).unwrap();
        let b = mldsa65_sign(kp.secret_key.clone(), msg.clone(), vec![]).unwrap();
        assert_ne!(a, b, "the default export must be the hedged mode");

        let c = mldsa65_sign_deterministic(kp.secret_key.clone(), msg.clone(), vec![]).unwrap();
        let d = mldsa65_sign_deterministic(kp.secret_key, msg.clone(), vec![]).unwrap();
        assert_eq!(c, d, "the deterministic export must reproduce its bytes");

        // Every mode verifies under the same public key.
        for sig in [a, b, c] {
            assert!(mldsa65_verify(kp.public_key.clone(), msg.clone(), vec![], sig).unwrap());
        }
    }

    #[test]
    fn verify_reports_a_bad_signature_as_false_not_an_error() {
        let kp = mldsa65_keypair().unwrap();
        let msg = b"signed".to_vec();
        let sig = mldsa65_sign(kp.secret_key, msg, vec![]).unwrap();

        // Well-formed but wrong message: `false`, not an exception. A caller
        // that only catches exceptions must not read this as success.
        let got = mldsa65_verify(kp.public_key, b"tampered".to_vec(), vec![], sig).unwrap();
        assert!(!got);
    }

    #[test]
    fn malformed_input_maps_to_a_typed_error() {
        let kp = mldsa65_keypair().unwrap();

        assert!(matches!(
            mldsa65_sign(vec![0u8; 7], b"m".to_vec(), vec![]),
            Err(PqError::BadLength)
        ));
        assert!(matches!(
            mldsa65_verify(vec![0u8; 7], b"m".to_vec(), vec![], vec![0u8; 3309]),
            Err(PqError::BadLength)
        ));
        // FIPS 204 caps the context string at 255 bytes on sign and verify alike.
        assert!(matches!(
            mldsa65_sign(kp.secret_key.clone(), b"m".to_vec(), vec![0u8; 256]),
            Err(PqError::ContextTooLong)
        ));
        assert!(matches!(
            mldsa65_sign_deterministic(kp.secret_key.clone(), b"m".to_vec(), vec![0u8; 256]),
            Err(PqError::ContextTooLong)
        ));
        let sig = mldsa65_sign(kp.secret_key, b"m".to_vec(), vec![]).unwrap();
        assert!(matches!(
            mldsa65_verify(kp.public_key.clone(), b"m".to_vec(), vec![0u8; 256], sig),
            Err(PqError::ContextTooLong)
        ));
        // Well-sized but structurally malformed signature -> BadSignature, not Ok(false).
        assert!(matches!(
            mldsa65_verify(kp.public_key, b"m".to_vec(), vec![], vec![0xFFu8; 3309]),
            Err(PqError::BadSignature)
        ));
        // ML-KEM-768 bad public key length and malformed public key (coefficients >= q).
        assert!(matches!(
            mlkem768_encapsulate(vec![0u8; 7]),
            Err(PqError::BadLength)
        ));
        assert!(matches!(
            mlkem768_encapsulate(vec![0xFFu8; 1184]),
            Err(PqError::InvalidKey)
        ));
        assert!(matches!(
            mlkem768_decapsulate(vec![0u8; 7], vec![0u8; 1088]),
            Err(PqError::BadLength)
        ));
    }

    #[test]
    fn core_error_mapping_and_display_cover_all_variants() {
        let cases = [
            (
                CoreError::BadLength {
                    expected: 32,
                    got: 7,
                },
                "bad length",
            ),
            (
                CoreError::ContextTooLong { max: 255, got: 256 },
                "context too long",
            ),
            (CoreError::InvalidPublicKey, "invalid key"),
            (CoreError::InvalidSecretKey, "invalid key"),
            (CoreError::MalformedSignature, "malformed signature"),
            (CoreError::VerificationFailed, "malformed signature"),
            (CoreError::MalformedCiphertext, "malformed ciphertext"),
            (CoreError::SigningFailed, "signing failed"),
            (CoreError::Rng, "randomness source failed"),
        ];
        for (core_err, expected_msg) in cases {
            let ffi_err = PqError::from(core_err);
            assert_eq!(ffi_err.to_string(), expected_msg);
        }
        assert_eq!(PqError::Other.to_string(), "cryptographic operation failed");
    }

    #[test]
    fn mlkem_encapsulation_agrees_on_the_shared_secret() {
        let kp = mlkem768_keypair().unwrap();
        assert_eq!(kp.public_key.len(), 1184);
        assert_eq!(kp.secret_key.len(), 64);

        let enc = mlkem768_encapsulate(kp.public_key).unwrap();
        assert_eq!(enc.ciphertext.len(), 1088);
        assert_eq!(enc.shared_secret.len(), 32);

        let dec = mlkem768_decapsulate(kp.secret_key, enc.ciphertext).unwrap();
        assert_eq!(dec, enc.shared_secret);
    }

    #[test]
    fn os_randomness_actually_varies() {
        // If `OsRng` silently returned zeros, every other test here would still
        // pass. Two key pairs must differ.
        let a = mldsa65_keypair().unwrap();
        let b = mldsa65_keypair().unwrap();
        assert_ne!(a.secret_key, b.secret_key);
        assert_ne!(a.public_key, b.public_key);
    }
}

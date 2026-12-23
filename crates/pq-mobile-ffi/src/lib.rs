//! UniFFI surface for pq-mobile.
//!
//! One flat, byte-oriented API over [`pq_mobile_core`], from which UniFFI
//! auto-generates Kotlin (Android), Swift (iOS) and Python bindings. Randomness
//! comes from the OS CSPRNG (`getrandom`), so callers never pass an RNG.
//!
//! Keys and signatures are plain byte arrays; secret keys are the seed form
//! (32 B for every ML-DSA parameter set, 64 B for every ML-KEM one).
//!
//! All three parameter sets of each scheme are exported, named after the set:
//! `mldsa44_*`, `mldsa65_*`, `mldsa87_*`, `mlkem512_*`, `mlkem768_*`,
//! `mlkem1024_*`. Reach for category 3 (`mldsa65_*`, `mlkem768_*`) unless you
//! have a reason not to.
//!
//! Each set sits behind its own Cargo feature, all on by default. Building with
//! only the sets an application calls drops both the code and the exported
//! functions for the rest; the bindings committed under `bindings/` describe
//! the default build, so a trimmed build needs its own regenerated bindings.

#![forbid(unsafe_code)]

uniffi::setup_scaffolding!();

#[cfg(any(
    feature = "mldsa-44",
    feature = "mldsa-65",
    feature = "mldsa-87",
    feature = "mlkem-512",
    feature = "mlkem-768",
    feature = "mlkem-1024"
))]
use pq_mobile_core::CryptoRng;
use pq_mobile_core::Error as CoreError;
#[cfg(any(feature = "mlkem-512", feature = "mlkem-768", feature = "mlkem-1024"))]
use pq_mobile_core::KemScheme;
#[cfg(feature = "mldsa-44")]
use pq_mobile_core::MlDsa44Scheme;
#[cfg(feature = "mldsa-65")]
use pq_mobile_core::MlDsa65Scheme;
#[cfg(feature = "mldsa-87")]
use pq_mobile_core::MlDsa87Scheme;
#[cfg(feature = "mlkem-1024")]
use pq_mobile_core::MlKem1024Scheme;
#[cfg(feature = "mlkem-512")]
use pq_mobile_core::MlKem512Scheme;
#[cfg(feature = "mlkem-768")]
use pq_mobile_core::MlKem768Scheme;
#[cfg(any(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
use pq_mobile_core::SigScheme;
#[cfg(any(
    feature = "mldsa-44",
    feature = "mldsa-65",
    feature = "mldsa-87",
    feature = "mlkem-512",
    feature = "mlkem-768",
    feature = "mlkem-1024"
))]
use zeroize::Zeroizing;

/// OS-backed CSPRNG bridged to the core's [`CryptoRng`].
///
/// Gated like the scheme exports: with no parameter set selected nothing calls
/// it, and the workspace builds with `-D warnings`.
#[cfg(any(
    feature = "mldsa-44",
    feature = "mldsa-65",
    feature = "mldsa-87",
    feature = "mlkem-512",
    feature = "mlkem-768",
    feature = "mlkem-1024"
))]
struct OsRng;

#[cfg(any(
    feature = "mldsa-44",
    feature = "mldsa-65",
    feature = "mldsa-87",
    feature = "mlkem-512",
    feature = "mlkem-768",
    feature = "mlkem-1024"
))]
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

// ---- ML-DSA (FIPS 204) ----

/// Export one ML-DSA parameter set as five flat functions.
///
/// Flat per-set functions rather than one function taking a parameter-set enum.
/// Two reasons. The names already shipped in `v0.1.0` (`mldsa65_*`) keep
/// working untouched, so no consumer has to be rewritten to gain the other
/// sets. And a parameter set chosen by an enum argument is a runtime value: a
/// caller could pass the wrong one and get a length error at run time, where
/// separate functions make the same mistake impossible to express.
///
/// Gated on the scheme rather than defined unconditionally: a build that asks
/// for no ML-DSA set invokes this macro nowhere, and an uninvoked macro is a
/// `unused_macros` error under the workspace's `-D warnings`.
#[cfg(any(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
macro_rules! export_ml_dsa {
    ($scheme:ty, $keypair:ident, $public_key:ident, $sign:ident, $det:ident, $verify:ident) => {
        /// Generate a key pair for this parameter set using the OS CSPRNG.
        ///
        /// The parameter set is the one named in this function's own name.
        #[uniffi::export]
        pub fn $keypair() -> Result<KeyPair, PqError> {
            let (public_key, secret_key) = <$scheme>::keypair(&mut OsRng)?;
            Ok(KeyPair {
                public_key,
                secret_key,
            })
        }

        /// Derive the public key that belongs to a 32-byte seed secret key of
        /// this parameter set.
        ///
        /// The same seed always gives the same public key, so a key pair can be
        /// restored from a backed-up seed. The seed must be uniformly random or
        /// come from a cryptographic KDF: any 32 bytes are accepted, and a
        /// guessable seed gives a working but worthless key, not an error.
        #[uniffi::export]
        pub fn $public_key(secret_key: Vec<u8>) -> Result<Vec<u8>, PqError> {
            let secret_key = Zeroizing::new(secret_key);
            Ok(<$scheme>::public_key(&secret_key)?)
        }

        /// Sign `msg` under context `ctx` (empty for none) with a seed secret
        /// key of this parameter set.
        ///
        /// Uses the hedged variant (the FIPS 204 default): fresh OS randomness
        /// is mixed in, so signing the same message twice gives different
        /// bytes. Both verify. This is the one you want unless a protocol
        /// demands otherwise.
        #[uniffi::export]
        pub fn $sign(secret_key: Vec<u8>, msg: Vec<u8>, ctx: Vec<u8>) -> Result<Vec<u8>, PqError> {
            let secret_key = Zeroizing::new(secret_key);
            Ok(<$scheme>::sign(&mut OsRng, &secret_key, &msg, &ctx)?)
        }

        /// Sign `msg` **deterministically** — same (key, msg, ctx) always gives
        /// the same bytes.
        ///
        /// Only for protocols that require reproducible signatures.
        /// Deterministic lattice signing is the mode fault-injection attacks
        /// target, which matters on a device an attacker can hold; prefer the
        /// hedged function of the same parameter set.
        #[uniffi::export]
        pub fn $det(secret_key: Vec<u8>, msg: Vec<u8>, ctx: Vec<u8>) -> Result<Vec<u8>, PqError> {
            let secret_key = Zeroizing::new(secret_key);
            Ok(<$scheme>::sign_deterministic(&secret_key, &msg, &ctx)?)
        }

        /// Verify a signature of this parameter set. Returns `true` if
        /// valid, `false` if the signature is well-formed but does not verify;
        /// errors only on malformed input.
        #[uniffi::export]
        pub fn $verify(
            public_key: Vec<u8>,
            msg: Vec<u8>,
            ctx: Vec<u8>,
            signature: Vec<u8>,
        ) -> Result<bool, PqError> {
            match <$scheme>::verify(&public_key, &msg, &ctx, &signature) {
                Ok(()) => Ok(true),
                Err(CoreError::VerificationFailed) => Ok(false),
                Err(e) => Err(e.into()),
            }
        }
    };
}

#[cfg(feature = "mldsa-44")]
export_ml_dsa!(
    MlDsa44Scheme,
    mldsa44_keypair,
    mldsa44_public_key,
    mldsa44_sign,
    mldsa44_sign_deterministic,
    mldsa44_verify
);
#[cfg(feature = "mldsa-65")]
export_ml_dsa!(
    MlDsa65Scheme,
    mldsa65_keypair,
    mldsa65_public_key,
    mldsa65_sign,
    mldsa65_sign_deterministic,
    mldsa65_verify
);
#[cfg(feature = "mldsa-87")]
export_ml_dsa!(
    MlDsa87Scheme,
    mldsa87_keypair,
    mldsa87_public_key,
    mldsa87_sign,
    mldsa87_sign_deterministic,
    mldsa87_verify
);

// ---- ML-KEM (FIPS 203) ----

/// Export one ML-KEM parameter set as three flat functions. Same reasoning as
/// [`export_ml_dsa`], including the cfg gate.
#[cfg(any(feature = "mlkem-512", feature = "mlkem-768", feature = "mlkem-1024"))]
macro_rules! export_ml_kem {
    ($scheme:ty, $keypair:ident, $encaps:ident, $decaps:ident) => {
        /// Generate a key pair for this parameter set using the OS CSPRNG.
        #[uniffi::export]
        pub fn $keypair() -> Result<KeyPair, PqError> {
            let (public_key, secret_key) = <$scheme>::keypair(&mut OsRng)?;
            Ok(KeyPair {
                public_key,
                secret_key,
            })
        }

        /// Encapsulate a shared secret to a public key of this parameter set.
        #[uniffi::export]
        pub fn $encaps(public_key: Vec<u8>) -> Result<Encapsulation, PqError> {
            let (ciphertext, shared_secret) = <$scheme>::encapsulate(&mut OsRng, &public_key)?;
            Ok(Encapsulation {
                ciphertext,
                shared_secret,
            })
        }

        /// Decapsulate a shared secret with a seed secret key of this
        /// parameter set.
        #[uniffi::export]
        pub fn $decaps(secret_key: Vec<u8>, ciphertext: Vec<u8>) -> Result<Vec<u8>, PqError> {
            let secret_key = Zeroizing::new(secret_key);
            Ok(<$scheme>::decapsulate(&secret_key, &ciphertext)?)
        }
    };
}

#[cfg(feature = "mlkem-512")]
export_ml_kem!(
    MlKem512Scheme,
    mlkem512_keypair,
    mlkem512_encapsulate,
    mlkem512_decapsulate
);
#[cfg(feature = "mlkem-768")]
export_ml_kem!(
    MlKem768Scheme,
    mlkem768_keypair,
    mlkem768_encapsulate,
    mlkem768_decapsulate
);
#[cfg(feature = "mlkem-1024")]
export_ml_kem!(
    MlKem1024Scheme,
    mlkem1024_keypair,
    mlkem1024_encapsulate,
    mlkem1024_decapsulate
);

#[cfg(all(
    test,
    feature = "mldsa-44",
    feature = "mldsa-65",
    feature = "mldsa-87",
    feature = "mlkem-512",
    feature = "mlkem-768",
    feature = "mlkem-1024"
))]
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

    /// Every exported parameter set must work end to end, and must report the
    /// lengths its documentation claims. The category-3 functions have deeper
    /// coverage above; this is the breadth check that none of the other four
    /// was wired to the wrong backend.
    #[test]
    fn every_exported_parameter_set_works_across_the_surface() {
        // (keypair, public key, sign, verify, expected pk len, expected sig len)
        type SigSet = (
            fn() -> Result<KeyPair, PqError>,
            fn(Vec<u8>) -> Result<Vec<u8>, PqError>,
            fn(Vec<u8>, Vec<u8>, Vec<u8>) -> Result<Vec<u8>, PqError>,
            fn(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) -> Result<bool, PqError>,
            usize,
            usize,
        );
        let sig_sets: [SigSet; 3] = [
            (
                mldsa44_keypair,
                mldsa44_public_key,
                mldsa44_sign,
                mldsa44_verify,
                1312,
                2420,
            ),
            (
                mldsa65_keypair,
                mldsa65_public_key,
                mldsa65_sign,
                mldsa65_verify,
                1952,
                3309,
            ),
            (
                mldsa87_keypair,
                mldsa87_public_key,
                mldsa87_sign,
                mldsa87_verify,
                2592,
                4627,
            ),
        ];
        for (keypair, public_key, sign, verify, pk_len, sig_len) in sig_sets {
            let kp = keypair().unwrap();
            assert_eq!(kp.public_key.len(), pk_len);
            assert_eq!(kp.secret_key.len(), 32, "every ML-DSA seed is 32 bytes");
            assert_eq!(
                public_key(kp.secret_key.clone()).unwrap(),
                kp.public_key,
                "the seed alone must give back the public key"
            );
            assert!(matches!(public_key(vec![0u8; 31]), Err(PqError::BadLength)));
            let msg = b"every parameter set".to_vec();
            let sig = sign(kp.secret_key.clone(), msg.clone(), vec![]).unwrap();
            assert_eq!(sig.len(), sig_len);
            assert!(verify(kp.public_key.clone(), msg, vec![], sig.clone()).unwrap());
            assert!(
                !verify(kp.public_key, b"other".to_vec(), vec![], sig).unwrap(),
                "a different message must not verify"
            );
        }

        type KemSet = (
            fn() -> Result<KeyPair, PqError>,
            fn(Vec<u8>) -> Result<Encapsulation, PqError>,
            fn(Vec<u8>, Vec<u8>) -> Result<Vec<u8>, PqError>,
            usize,
            usize,
        );
        let kem_sets: [KemSet; 3] = [
            (
                mlkem512_keypair,
                mlkem512_encapsulate,
                mlkem512_decapsulate,
                800,
                768,
            ),
            (
                mlkem768_keypair,
                mlkem768_encapsulate,
                mlkem768_decapsulate,
                1184,
                1088,
            ),
            (
                mlkem1024_keypair,
                mlkem1024_encapsulate,
                mlkem1024_decapsulate,
                1568,
                1568,
            ),
        ];
        for (keypair, encapsulate, decapsulate, pk_len, ct_len) in kem_sets {
            let kp = keypair().unwrap();
            assert_eq!(kp.public_key.len(), pk_len);
            assert_eq!(kp.secret_key.len(), 64, "every ML-KEM seed is 64 bytes");
            let enc = encapsulate(kp.public_key).unwrap();
            assert_eq!(enc.ciphertext.len(), ct_len);
            assert_eq!(enc.shared_secret.len(), 32, "shared secrets are 32 bytes");
            let ss = decapsulate(kp.secret_key, enc.ciphertext).unwrap();
            assert_eq!(ss, enc.shared_secret, "shared secrets disagree");
        }
    }

    /// A key from one parameter set must not be accepted by another. The sets
    /// differ in key length, so the mix-up surfaces as a typed length error
    /// instead of a silent wrong-security-level operation.
    #[test]
    fn parameter_sets_do_not_accept_each_others_keys() {
        let kp = mldsa65_keypair().unwrap();
        let msg = b"cross set".to_vec();
        let sig = mldsa65_sign(kp.secret_key, msg.clone(), vec![]).unwrap();
        for res in [
            mldsa44_verify(kp.public_key.clone(), msg.clone(), vec![], sig.clone()),
            mldsa87_verify(kp.public_key, msg, vec![], sig),
        ] {
            assert!(matches!(res, Err(PqError::BadLength)));
        }

        let kem = mlkem768_keypair().unwrap();
        for res in [
            mlkem512_encapsulate(kem.public_key.clone()).map(|_| ()),
            mlkem1024_encapsulate(kem.public_key).map(|_| ()),
        ] {
            assert!(matches!(res, Err(PqError::BadLength)));
        }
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

//! ML-KEM (FIPS 203) key encapsulation.
//!
//! Thin wrapper over the vetted [`ml-kem`](https://crates.io/crates/ml-kem)
//! crate (pure Rust, `no_std`), mapping it onto [`KemScheme`]. All three
//! FIPS 203 parameter sets are exposed:
//!
//! | Scheme | Category | Encapsulation key | Ciphertext |
//! |---|---|---:|---:|
//! | [`MlKem512Scheme`] | 1 | 800 B | 768 B |
//! | [`MlKem768Scheme`] | 3 | 1184 B | 1088 B |
//! | [`MlKem1024Scheme`] | 5 | 1568 B | 1568 B |
//!
//! ML-KEM-768 is the default to reach for, and the one the hybrid constructions
//! in wide deployment pair with X25519. Category 1 is for the tightest
//! bandwidth budgets, category 5 for callers whose policy demands it. Every
//! size above is asserted against the backend's own output in
//! `tests/schemes.rs`, so a wrong constant fails the suite rather than
//! reaching a caller.
//!
//! Shared behaviour, identical across the three:
//!
//! - **Secret key** is serialized as the 64-byte **seed** (`d || z`, the
//!   FIPS-preferred form); the decapsulation key is rebuilt from it on use.
//!   The seed is 64 bytes for every parameter set.
//! - **Shared secrets are always 32 bytes**, whatever the category: the
//!   security level changes the lattice, not the output of the KDF.
//! - **Encapsulation** goes through the crate's blessed `encapsulate_with_rng`
//!   (not the `hazmat` deterministic entry point), fed by a pre-drawn
//!   zeroizing `rand_core` adapter over this crate's [`CryptoRng`].
//!
//! [`CryptoRng`]: crate::CryptoRng
//!
//! The upstream crate carries NIST ACVP KATs; it has **not** been independently
//! audited.

use crate::{
    error::Error,
    kem::KemScheme,
    rng::{CryptoRng, FixedBufRng},
};
use alloc::vec::Vec;
use ml_kem::kem::{Ciphertext, Decapsulate, Encapsulate, Key, KeyExport};
#[cfg(feature = "mlkem-1024")]
use ml_kem::MlKem1024;
#[cfg(feature = "mlkem-512")]
use ml_kem::MlKem512;
#[cfg(feature = "mlkem-768")]
use ml_kem::MlKem768;
use ml_kem::{DecapsulationKey, EncapsulationKey};
use zeroize::{Zeroize, Zeroizing};

/// Define one ML-KEM parameter set as a [`KemScheme`].
///
/// A macro rather than one generic impl: the bound the backend's key types
/// require (`KemParams`) is not part of the crate's public API, so generic code
/// cannot name it. Monomorphising per concrete parameter set sidesteps that
/// entirely, and keeps each length written out where it can be reviewed
/// against the FIPS 203 table.
macro_rules! ml_kem_scheme {
    (
        $(#[$meta:meta])*
        $scheme:ident, $params:ty, $name:literal, $pk:literal, $ct:literal
    ) => {
        $(#[$meta])*
        pub struct $scheme;

        impl KemScheme for $scheme {
            const NAME: &'static str = $name;
            const PUBLIC_KEY_LEN: usize = $pk;
            const SECRET_KEY_LEN: usize = 64; // 64-byte seed (d || z), every set
            const CIPHERTEXT_LEN: usize = $ct;
            const SHARED_SECRET_LEN: usize = 32;

            fn keypair<R: CryptoRng>(rng: &mut R) -> Result<(Vec<u8>, Vec<u8>), Error> {
                let mut seed = Zeroizing::new([0u8; 64]);
                rng.fill_bytes(&mut *seed)?;
                let dk = DecapsulationKey::<$params>::from_seed((*seed).into());
                let pk = dk.encapsulation_key().to_bytes();
                // Our stack copy is wiped on drop; the returned `Vec` is the
                // caller's to clear.
                Ok((pk[..].to_vec(), seed.to_vec()))
            }

            fn encapsulate<R: CryptoRng>(
                rng: &mut R,
                public_key: &[u8],
            ) -> Result<(Vec<u8>, Vec<u8>), Error> {
                let key = Key::<EncapsulationKey<$params>>::try_from(public_key).map_err(|_| {
                    Error::BadLength {
                        expected: Self::PUBLIC_KEY_LEN,
                        got: public_key.len(),
                    }
                })?;
                let ek = EncapsulationKey::<$params>::new(&key)
                    .map_err(|_| Error::InvalidPublicKey)?;
                let mut kem_rng = FixedBufRng::<32>::from_rng(rng)?;
                let (ct, mut ss) = ek.encapsulate_with_rng(&mut kem_rng);
                let shared_secret = ss[..].to_vec();
                ss.zeroize();
                Ok((ct[..].to_vec(), shared_secret))
            }

            fn decapsulate(secret_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
                if secret_key.len() != Self::SECRET_KEY_LEN {
                    return Err(Error::BadLength {
                        expected: Self::SECRET_KEY_LEN,
                        got: secret_key.len(),
                    });
                }
                // Copy straight into the zeroizing buffer, never into a bare
                // array binding that would outlive the wipe.
                let mut seed = Zeroizing::new([0u8; 64]);
                seed.copy_from_slice(secret_key);
                let ct = Ciphertext::<$params>::try_from(ciphertext).map_err(|_| {
                    Error::BadLength {
                        expected: Self::CIPHERTEXT_LEN,
                        got: ciphertext.len(),
                    }
                })?;
                let dk = DecapsulationKey::<$params>::from_seed((*seed).into());
                let mut ss = dk.decapsulate(&ct);
                let shared_secret = ss[..].to_vec();
                ss.zeroize();
                Ok(shared_secret)
            }
        }
    };
}

#[cfg(feature = "mlkem-512")]
ml_kem_scheme!(
    /// ML-KEM-512 (FIPS 203, NIST security category 1).
    ///
    /// The smallest set: 800-byte encapsulation keys and 768-byte ciphertexts.
    /// Choose it when bandwidth is the binding constraint; [`MlKem768Scheme`]
    /// is the general default.
    MlKem512Scheme,
    MlKem512,
    "ML-KEM-512",
    800,
    768
);

#[cfg(feature = "mlkem-768")]
ml_kem_scheme!(
    /// ML-KEM-768 (FIPS 203, NIST security category 3).
    ///
    /// The default, and the parameter set the widely deployed hybrids pair
    /// with X25519.
    MlKem768Scheme,
    MlKem768,
    "ML-KEM-768",
    1184,
    1088
);

#[cfg(feature = "mlkem-1024")]
ml_kem_scheme!(
    /// ML-KEM-1024 (FIPS 203, NIST security category 5).
    ///
    /// The largest set: 1568-byte encapsulation keys and 1568-byte
    /// ciphertexts. Pick it when a policy requires category 5.
    MlKem1024Scheme,
    MlKem1024,
    "ML-KEM-1024",
    1568,
    1568
);

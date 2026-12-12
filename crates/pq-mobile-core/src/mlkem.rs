//! ML-KEM (FIPS 203) key encapsulation.
//!
//! Thin wrapper over the vetted [`ml-kem`](https://crates.io/crates/ml-kem)
//! crate (pure Rust, `no_std`), mapping it onto [`KemScheme`]. Only the
//! category-3 parameter set (ML-KEM-768) is exposed for now.
//!
//! - **Secret key** is serialized as the 64-byte **seed** (`d || z`, the
//!   FIPS-preferred form); the decapsulation key is rebuilt from it on use.
//! - **Encapsulation** goes through the crate's blessed `encapsulate_with_rng`
//!   (not the `hazmat` deterministic entry point), fed by the shared
//!   `rand_core` adapter over this crate's [`CryptoRng`].
//!
//! [`CryptoRng`]: crate::CryptoRng
//!
//! The upstream crate carries NIST ACVP KATs; it has **not** been independently
//! audited.

use crate::{
    error::Error,
    kem::KemScheme,
    rng::{CryptoRng, RngAdapter},
};
use alloc::vec::Vec;
use ml_kem::kem::{Ciphertext, Decapsulate, Encapsulate, Key, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use zeroize::Zeroize;

/// ML-KEM-768 (FIPS 203, NIST security category 3).
pub struct MlKem768Scheme;

impl KemScheme for MlKem768Scheme {
    const NAME: &'static str = "ML-KEM-768";
    const PUBLIC_KEY_LEN: usize = 1184;
    const SECRET_KEY_LEN: usize = 64; // 64-byte seed (d || z)
    const CIPHERTEXT_LEN: usize = 1088;
    const SHARED_SECRET_LEN: usize = 32;

    fn keypair<R: CryptoRng>(rng: &mut R) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let mut seed = [0u8; 64];
        rng.fill_bytes(&mut seed);
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed.into());
        let pk = dk.encapsulation_key().to_bytes();
        let secret = seed.to_vec();
        // Wipe our copy; the returned `Vec` is the caller's to clear.
        seed.zeroize();
        Ok((pk[..].to_vec(), secret))
    }

    fn encapsulate<R: CryptoRng>(
        rng: &mut R,
        public_key: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let key = Key::<EncapsulationKey<MlKem768>>::try_from(public_key).map_err(|_| {
            Error::BadLength {
                expected: Self::PUBLIC_KEY_LEN,
                got: public_key.len(),
            }
        })?;
        let ek = EncapsulationKey::<MlKem768>::new(&key).map_err(|_| Error::InvalidPublicKey)?;
        let (ct, ss) = ek.encapsulate_with_rng(&mut RngAdapter(rng));
        Ok((ct[..].to_vec(), ss[..].to_vec()))
    }

    fn decapsulate(secret_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut seed: [u8; 64] = secret_key.try_into().map_err(|_| Error::BadLength {
            expected: Self::SECRET_KEY_LEN,
            got: secret_key.len(),
        })?;
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed.into());
        seed.zeroize();
        let ct = Ciphertext::<MlKem768>::try_from(ciphertext).map_err(|_| Error::BadLength {
            expected: Self::CIPHERTEXT_LEN,
            got: ciphertext.len(),
        })?;
        let ss = dk.decapsulate(&ct);
        Ok(ss[..].to_vec())
    }
}

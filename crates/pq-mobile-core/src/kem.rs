//! Unified post-quantum key-encapsulation (KEM) trait.

use crate::{error::Error, rng::CryptoRng};
use alloc::vec::Vec;

/// A post-quantum key-encapsulation mechanism, e.g. ML-KEM (FIPS 203).
///
/// KEMs address the "harvest now, decrypt later" risk, which is more urgent
/// than the signature risk, so the core treats them as first-class alongside
/// [`crate::SigScheme`].
///
/// Implementations carry the same invariants as signatures: constant-time over
/// secret material and KAT-verified.
pub trait KemScheme {
    /// Human-readable scheme name, e.g. `"ML-KEM-768"`.
    const NAME: &'static str;
    /// Public (encapsulation) key length in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Secret (decapsulation) key length in bytes.
    const SECRET_KEY_LEN: usize;
    /// Ciphertext length in bytes.
    const CIPHERTEXT_LEN: usize;
    /// Shared-secret length in bytes.
    const SHARED_SECRET_LEN: usize;

    /// Generate a `(public_key, secret_key)` pair.
    fn keypair<R: CryptoRng>(rng: &mut R) -> Result<(Vec<u8>, Vec<u8>), Error>;

    /// Encapsulate to `public_key`, returning `(ciphertext, shared_secret)`.
    fn encapsulate<R: CryptoRng>(
        rng: &mut R,
        public_key: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Error>;

    /// Decapsulate `ciphertext` with `secret_key`, returning the shared secret.
    ///
    /// Follows the FIPS 203 implicit-rejection behaviour: a malformed-but-
    /// well-sized ciphertext yields a pseudo-random shared secret rather than
    /// an error, so only a true length/format fault returns `Err`.
    fn decapsulate(secret_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error>;
}

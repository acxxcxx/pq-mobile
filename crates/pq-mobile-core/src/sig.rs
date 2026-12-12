//! Unified post-quantum signature trait.

use crate::{error::Error, rng::CryptoRng};
use alloc::vec::Vec;

/// A post-quantum digital signature scheme.
///
/// Byte-oriented by design: keys and signatures are plain `Vec<u8>` so the FFI
/// layer (UniFFI) can expose every scheme through one shape without per-scheme
/// glue. Strongly-typed wrappers may be layered on top later.
///
/// A context string (`ctx`) may be passed to [`sign`](SigScheme::sign) and
/// [`verify`](SigScheme::verify); FIPS 204 bounds it to 255 bytes. Pass `&[]`
/// for the default (no context). Signing and verifying must use the same ctx.
///
/// Implementations MUST:
/// - be constant-time with respect to the secret key and signing randomness;
/// - make [`sign`](SigScheme::sign) the **hedged** mode where the standard
///   defines one, since that is the conservative default against fault
///   injection. A deterministic mode may be offered, but only as an inherent
///   method the caller has to name (e.g. `MlDsa65Scheme::sign_deterministic`),
///   never silently behind this trait;
/// - pass the scheme's NIST Known-Answer Tests byte-for-byte.
pub trait SigScheme {
    /// Human-readable scheme name, e.g. `"ML-DSA-65"`.
    const NAME: &'static str;
    /// Public key length in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Secret key length in bytes.
    const SECRET_KEY_LEN: usize;
    /// Maximum signature length in bytes. For fixed-size schemes this equals
    /// the exact length; variable-size schemes (e.g. Falcon) report the bound.
    const SIGNATURE_MAX_LEN: usize;

    /// Generate a `(public_key, secret_key)` pair.
    fn keypair<R: CryptoRng>(rng: &mut R) -> Result<(Vec<u8>, Vec<u8>), Error>;

    /// Sign `msg` with `secret_key` under context `ctx` (`&[]` for none),
    /// returning the signature bytes.
    fn sign<R: CryptoRng>(
        rng: &mut R,
        secret_key: &[u8],
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<Vec<u8>, Error>;

    /// Verify `sig` over `msg` under `public_key` and context `ctx` (`&[]` for
    /// none).
    ///
    /// Returns `Ok(())` only when the signature is valid; an invalid signature
    /// is [`Error::VerificationFailed`], never a silent `false`.
    fn verify(public_key: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error>;
}

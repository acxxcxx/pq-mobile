//! ML-DSA (FIPS 204) signatures.
//!
//! Thin wrapper over the vetted [`ml-dsa`](https://crates.io/crates/ml-dsa)
//! crate (pure Rust, `no_std`), mapping it onto [`SigScheme`]. Only the
//! category-3 parameter set (ML-DSA-65) is exposed for now.
//!
//! - **Secret key** is serialized as the 32-byte **seed** (the FIPS-preferred
//!   private-key form), from which the expanded key is deterministically
//!   derived on each use.
//! - **Signing** defaults to the **hedged** variant ([`SigScheme::sign`]),
//!   which is the FIPS 204 default: 32 bytes of fresh randomness are mixed
//!   into each signature. Hedging costs nothing in signature size and is the
//!   conservative choice on mobile, where deterministic lattice signing is the
//!   mode exposed to fault-injection attacks.
//! - The deterministic variant is still available, but only by naming it:
//!   [`MlDsa65Scheme::sign_deterministic`]. Reach for it when reproducible
//!   signatures are a protocol requirement (test vectors, or a consensus rule
//!   that compares signature bytes), and accept the fault-attack trade-off.
//!
//! Both variants produce signatures that verify against the same public key;
//! the choice is invisible to a verifier.
//!
//! The upstream crate is patched for CVE-2026-24850 and GHSA-h37v-hp6w-2pp8,
//! and carries NIST ACVP KATs; it has **not** been independently audited.

use crate::{
    error::Error,
    rng::{CryptoRng, FixedBufRng},
    sig::SigScheme,
};
use alloc::vec::Vec;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey, B32,
};
use zeroize::Zeroizing;

/// FIPS 204 bounds the context string to 255 bytes.
const MAX_CTX_LEN: usize = 255;

/// ML-DSA-65 (FIPS 204, NIST security category 3).
pub struct MlDsa65Scheme;

impl MlDsa65Scheme {
    /// Rebuild the signing key from its 32-byte seed.
    ///
    /// The stack copy of the seed is wiped before returning; the backend's own
    /// expanded key zeroizes itself on drop (`ml-dsa/zeroize`).
    fn key_from_seed(secret_key: &[u8]) -> Result<SigningKey<MlDsa65>, Error> {
        if secret_key.len() != Self::SECRET_KEY_LEN {
            return Err(Error::BadLength {
                expected: Self::SECRET_KEY_LEN,
                got: secret_key.len(),
            });
        }
        let mut seed_arr = Zeroizing::new(B32::default());
        seed_arr.copy_from_slice(secret_key);
        Ok(SigningKey::<MlDsa65>::from_seed(&seed_arr))
    }

    /// Reject an over-long context string before handing it to the backend,
    /// so the caller gets a precise error instead of an opaque one.
    fn check_ctx(ctx: &[u8]) -> Result<(), Error> {
        if ctx.len() > MAX_CTX_LEN {
            return Err(Error::ContextTooLong {
                max: MAX_CTX_LEN,
                got: ctx.len(),
            });
        }
        Ok(())
    }

    /// Sign `msg` **deterministically**: a given (key, message, ctx) always
    /// yields the same signature bytes.
    ///
    /// This is the optional deterministic variant of FIPS 204's signing
    /// algorithm, not the default. Prefer [`SigScheme::sign`], which hedges
    /// with fresh randomness; deterministic lattice signing is the mode that
    /// fault-injection attacks target, which matters on a phone an attacker
    /// can hold. Use this only where reproducible signature bytes are a
    /// protocol requirement.
    ///
    /// # Errors
    ///
    /// [`Error::ContextTooLong`] if `ctx` exceeds 255 bytes;
    /// [`Error::BadLength`] if `secret_key` is not 32 bytes;
    /// [`Error::SigningFailed`] if the backend's rejection sampling fails to
    /// produce a signature.
    pub fn sign_deterministic(secret_key: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
        Self::check_ctx(ctx)?;
        let sk = Self::key_from_seed(secret_key)?;
        let sig = sk
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .map_err(|_| Error::SigningFailed)?;
        Ok(sig.encode()[..].to_vec())
    }
}

impl SigScheme for MlDsa65Scheme {
    const NAME: &'static str = "ML-DSA-65";
    const PUBLIC_KEY_LEN: usize = 1952;
    const SECRET_KEY_LEN: usize = 32; // 32-byte seed
    const SIGNATURE_MAX_LEN: usize = 3309;

    fn keypair<R: CryptoRng>(rng: &mut R) -> Result<(Vec<u8>, Vec<u8>), Error> {
        // Draw straight into the backend's seed type: no intermediate array
        // copy that `Zeroizing` would not cover.
        let mut seed = Zeroizing::new(B32::default());
        rng.fill_bytes(&mut seed)?;
        let sk = SigningKey::<MlDsa65>::from_seed(&seed);
        let pk = sk.expanded_key().verifying_key().encode();
        // Our copy is wiped on drop; the returned `Vec` is the caller's to clear.
        Ok((pk[..].to_vec(), seed.to_vec()))
    }

    /// Sign with the **hedged** variant (the FIPS 204 default): 32 bytes drawn
    /// from `rng` are mixed in, so two signatures over the same message
    /// differ. Both verify. For reproducible bytes, call
    /// [`MlDsa65Scheme::sign_deterministic`] explicitly.
    fn sign<R: CryptoRng>(
        rng: &mut R,
        secret_key: &[u8],
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<Vec<u8>, Error> {
        Self::check_ctx(ctx)?;
        let sk = Self::key_from_seed(secret_key)?;
        let mut hedged_rng = FixedBufRng::<32>::from_rng(rng)?;
        let sig = sk
            .expanded_key()
            .sign_randomized(msg, ctx, &mut hedged_rng)
            .map_err(|_| Error::SigningFailed)?;
        Ok(sig.encode()[..].to_vec())
    }

    fn verify(public_key: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        Self::check_ctx(ctx)?;
        let enc_vk =
            EncodedVerifyingKey::<MlDsa65>::try_from(public_key).map_err(|_| Error::BadLength {
                expected: Self::PUBLIC_KEY_LEN,
                got: public_key.len(),
            })?;
        let vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);

        let enc_sig = EncodedSignature::<MlDsa65>::try_from(sig).map_err(|_| Error::BadLength {
            expected: Self::SIGNATURE_MAX_LEN,
            got: sig.len(),
        })?;
        let signature = Signature::<MlDsa65>::decode(&enc_sig).ok_or(Error::MalformedSignature)?;

        if vk.verify_with_context(msg, ctx, &signature) {
            Ok(())
        } else {
            Err(Error::VerificationFailed)
        }
    }
}

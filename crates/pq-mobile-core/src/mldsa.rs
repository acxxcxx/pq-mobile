//! ML-DSA (FIPS 204) signatures.
//!
//! Thin wrapper over the vetted [`ml-dsa`](https://crates.io/crates/ml-dsa)
//! crate (pure Rust, `no_std`), mapping it onto [`SigScheme`]. All three
//! FIPS 204 parameter sets are exposed:
//!
//! | Scheme | Category | Public key | Signature |
//! |---|---|---:|---:|
//! | [`MlDsa44Scheme`] | 2 | 1312 B | 2420 B |
//! | [`MlDsa65Scheme`] | 3 | 1952 B | 3309 B |
//! | [`MlDsa87Scheme`] | 5 | 2592 B | 4627 B |
//!
//! ML-DSA-65 is the one to reach for without a reason to do otherwise; it is
//! what FIPS 204 and the upstream crate both recommend. Category 2 exists for
//! devices where 1 KB of extra signature matters, category 5 for callers whose
//! policy demands it. Every size above is asserted against the backend's own
//! output in `tests/schemes.rs`, so a wrong constant fails the suite rather
//! than reaching a caller.
//!
//! Shared behaviour, identical across the three:
//!
//! - **Secret key** is serialized as the 32-byte **seed** (the FIPS-preferred
//!   private-key form), from which the expanded key is deterministically
//!   derived on each use. The seed is 32 bytes for every parameter set.
//! - **Signing** defaults to the **hedged** variant ([`SigScheme::sign`]),
//!   which is the FIPS 204 default: 32 bytes of fresh randomness are mixed
//!   into each signature. Hedging costs nothing in signature size and is the
//!   conservative choice on mobile, where deterministic lattice signing is the
//!   mode exposed to fault-injection attacks.
//! - The deterministic variant is still available, but only by naming it:
//!   `sign_deterministic`. Reach for it when reproducible signatures are a
//!   protocol requirement (test vectors, or a consensus rule that compares
//!   signature bytes), and accept the fault-attack trade-off.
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
#[cfg(feature = "mldsa-44")]
use ml_dsa::MlDsa44;
#[cfg(feature = "mldsa-65")]
use ml_dsa::MlDsa65;
#[cfg(feature = "mldsa-87")]
use ml_dsa::MlDsa87;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsaParams, Signature, SigningKey, VerifyingKey, B32,
};
use zeroize::Zeroizing;

/// FIPS 204 bounds the context string to 255 bytes.
const MAX_CTX_LEN: usize = 255;

/// Reject an over-long context string before handing it to the backend, so the
/// caller gets a precise error instead of an opaque one. Parameter-independent:
/// the 255-byte bound is a property of FIPS 204, not of a security category.
fn check_ctx(ctx: &[u8]) -> Result<(), Error> {
    if ctx.len() > MAX_CTX_LEN {
        return Err(Error::ContextTooLong {
            max: MAX_CTX_LEN,
            got: ctx.len(),
        });
    }
    Ok(())
}

/// Rebuild a signing key from its 32-byte seed.
///
/// The stack copy of the seed is wiped before returning; the backend's own
/// expanded key zeroizes itself on drop (`ml-dsa/zeroize`).
fn key_from_seed<P: MlDsaParams>(
    secret_key: &[u8],
    expected: usize,
) -> Result<SigningKey<P>, Error> {
    if secret_key.len() != expected {
        return Err(Error::BadLength {
            expected,
            got: secret_key.len(),
        });
    }
    let mut seed_arr = Zeroizing::new(B32::default());
    seed_arr.copy_from_slice(secret_key);
    Ok(SigningKey::<P>::from_seed(&seed_arr))
}

/// Generate a `(public_key, seed)` pair for parameter set `P`.
fn keypair_inner<P: MlDsaParams, R: CryptoRng>(rng: &mut R) -> Result<(Vec<u8>, Vec<u8>), Error> {
    // Draw straight into the backend's seed type: no intermediate array copy
    // that `Zeroizing` would not cover.
    let mut seed = Zeroizing::new(B32::default());
    rng.fill_bytes(&mut seed)?;
    let sk = SigningKey::<P>::from_seed(&seed);
    let pk = sk.expanded_key().verifying_key().encode();
    // Our copy is wiped on drop; the returned `Vec` is the caller's to clear.
    Ok((pk[..].to_vec(), seed.to_vec()))
}

/// Derive the public key belonging to a 32-byte seed for parameter set `P`.
fn public_key_inner<P: MlDsaParams>(secret_key: &[u8], sk_len: usize) -> Result<Vec<u8>, Error> {
    let sk = key_from_seed::<P>(secret_key, sk_len)?;
    Ok(sk.expanded_key().verifying_key().encode()[..].to_vec())
}

/// Hedged signing for parameter set `P`.
fn sign_inner<P: MlDsaParams, R: CryptoRng>(
    rng: &mut R,
    secret_key: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sk_len: usize,
) -> Result<Vec<u8>, Error> {
    check_ctx(ctx)?;
    let sk = key_from_seed::<P>(secret_key, sk_len)?;
    let mut hedged_rng = FixedBufRng::<32>::from_rng(rng)?;
    let sig = sk
        .expanded_key()
        .sign_randomized(msg, ctx, &mut hedged_rng)
        .map_err(|_| Error::SigningFailed)?;
    Ok(sig.encode()[..].to_vec())
}

/// Deterministic signing for parameter set `P`.
fn sign_deterministic_inner<P: MlDsaParams>(
    secret_key: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sk_len: usize,
) -> Result<Vec<u8>, Error> {
    check_ctx(ctx)?;
    let sk = key_from_seed::<P>(secret_key, sk_len)?;
    let sig = sk
        .expanded_key()
        .sign_deterministic(msg, ctx)
        .map_err(|_| Error::SigningFailed)?;
    Ok(sig.encode()[..].to_vec())
}

/// Verification for parameter set `P`.
fn verify_inner<P: MlDsaParams>(
    public_key: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
    pk_len: usize,
    sig_len: usize,
) -> Result<(), Error> {
    check_ctx(ctx)?;
    let enc_vk = EncodedVerifyingKey::<P>::try_from(public_key).map_err(|_| Error::BadLength {
        expected: pk_len,
        got: public_key.len(),
    })?;
    let vk = VerifyingKey::<P>::decode(&enc_vk);

    let enc_sig = EncodedSignature::<P>::try_from(sig).map_err(|_| Error::BadLength {
        expected: sig_len,
        got: sig.len(),
    })?;
    let signature = Signature::<P>::decode(&enc_sig).ok_or(Error::MalformedSignature)?;

    if vk.verify_with_context(msg, ctx, &signature) {
        Ok(())
    } else {
        Err(Error::VerificationFailed)
    }
}

/// Define one ML-DSA parameter set as a [`SigScheme`].
///
/// A macro rather than one blanket `impl<P: MlDsaParams> SigScheme for P`:
/// the trait's lengths are associated *constants*, and deriving them from the
/// backend's type-level parameters would be both unreadable and unchecked
/// against FIPS 204. Written out per set, each number is reviewable against
/// the standard's table and is asserted against real output in the tests.
macro_rules! ml_dsa_scheme {
    (
        $(#[$meta:meta])*
        $scheme:ident, $params:ty, $name:literal, $pk:literal, $sig:literal
    ) => {
        $(#[$meta])*
        pub struct $scheme;

        impl $scheme {
            /// Derive the public key that belongs to `secret_key`.
            ///
            /// This is FIPS 204's `ML-DSA.KeyGen_internal`: the same seed
            /// always gives the same public key, so a wallet can restore a key
            /// pair from a backed-up seed, or from one that a protocol derives
            /// by its own rule, instead of storing the public key next to it.
            ///
            /// The seed must be uniformly random or the output of a
            /// cryptographic hash or KDF over a secret of at least that
            /// strength. Any 32 bytes are accepted, so a guessable seed yields
            /// a working but worthless key rather than an error. To create a
            /// new key, use [`SigScheme::keypair`].
            ///
            /// # Errors
            ///
            /// [`Error::BadLength`] if `secret_key` is not 32 bytes.
            pub fn public_key(secret_key: &[u8]) -> Result<Vec<u8>, Error> {
                public_key_inner::<$params>(secret_key, <Self as SigScheme>::SECRET_KEY_LEN)
            }

            /// Sign `msg` **deterministically**: a given (key, message, ctx)
            /// always yields the same signature bytes.
            ///
            /// This is the optional deterministic variant of FIPS 204's
            /// signing algorithm, not the default. Prefer [`SigScheme::sign`],
            /// which hedges with fresh randomness; deterministic lattice
            /// signing is the mode that fault-injection attacks target, which
            /// matters on a phone an attacker can hold. Use this only where
            /// reproducible signature bytes are a protocol requirement.
            ///
            /// # Errors
            ///
            /// [`Error::ContextTooLong`] if `ctx` exceeds 255 bytes;
            /// [`Error::BadLength`] if `secret_key` is not 32 bytes;
            /// [`Error::SigningFailed`] if the backend's rejection sampling
            /// fails to produce a signature.
            pub fn sign_deterministic(
                secret_key: &[u8],
                msg: &[u8],
                ctx: &[u8],
            ) -> Result<Vec<u8>, Error> {
                sign_deterministic_inner::<$params>(
                    secret_key,
                    msg,
                    ctx,
                    <Self as SigScheme>::SECRET_KEY_LEN,
                )
            }
        }

        impl SigScheme for $scheme {
            const NAME: &'static str = $name;
            const PUBLIC_KEY_LEN: usize = $pk;
            const SECRET_KEY_LEN: usize = 32; // 32-byte seed, every parameter set
            const SIGNATURE_MAX_LEN: usize = $sig;

            fn keypair<R: CryptoRng>(rng: &mut R) -> Result<(Vec<u8>, Vec<u8>), Error> {
                keypair_inner::<$params, R>(rng)
            }

            /// Sign with the **hedged** variant (the FIPS 204 default): 32
            /// bytes drawn from `rng` are mixed in, so two signatures over the
            /// same message differ. Both verify. For reproducible bytes, call
            /// `sign_deterministic` explicitly.
            fn sign<R: CryptoRng>(
                rng: &mut R,
                secret_key: &[u8],
                msg: &[u8],
                ctx: &[u8],
            ) -> Result<Vec<u8>, Error> {
                sign_inner::<$params, R>(rng, secret_key, msg, ctx, Self::SECRET_KEY_LEN)
            }

            fn verify(
                public_key: &[u8],
                msg: &[u8],
                ctx: &[u8],
                sig: &[u8],
            ) -> Result<(), Error> {
                verify_inner::<$params>(
                    public_key,
                    msg,
                    ctx,
                    sig,
                    Self::PUBLIC_KEY_LEN,
                    Self::SIGNATURE_MAX_LEN,
                )
            }
        }
    };
}

#[cfg(feature = "mldsa-44")]
ml_dsa_scheme!(
    /// ML-DSA-44 (FIPS 204, NIST security category 2).
    ///
    /// The smallest set: 1312-byte public keys and 2420-byte signatures, about
    /// 900 bytes less per signature than category 3. Choose it only when that
    /// size difference is the constraint; [`MlDsa65Scheme`] is the default
    /// FIPS 204 recommends.
    MlDsa44Scheme,
    MlDsa44,
    "ML-DSA-44",
    1312,
    2420
);

#[cfg(feature = "mldsa-65")]
ml_dsa_scheme!(
    /// ML-DSA-65 (FIPS 204, NIST security category 3).
    ///
    /// The recommended parameter set, and the one to use without a specific
    /// reason to pick another.
    MlDsa65Scheme,
    MlDsa65,
    "ML-DSA-65",
    1952,
    3309
);

#[cfg(feature = "mldsa-87")]
ml_dsa_scheme!(
    /// ML-DSA-87 (FIPS 204, NIST security category 5).
    ///
    /// The largest set: 2592-byte public keys and 4627-byte signatures. Pick
    /// it when a policy requires category 5, not for a general margin — the
    /// cost is paid on every signature transmitted.
    MlDsa87Scheme,
    MlDsa87,
    "ML-DSA-87",
    2592,
    4627
);

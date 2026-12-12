//! Minimal cryptographic RNG abstraction.
//!
//! The core keeps `rand_core` out of its *public* API and defines a one-method
//! trait instead, so a caller on a constrained target can plug in whatever
//! entropy source the platform offers without adopting the wider ecosystem.
//!
//! The wrapped crates do insist on `rand_core` for their randomized entry
//! points (hedged ML-DSA signing, ML-KEM encapsulation). `RngAdapter` bridges
//! the two internally, so `rand_core` is a private implementation detail
//! pulled in only by the `mldsa` / `mlkem` features.

/// A cryptographically secure source of random bytes.
///
/// Implementors MUST provide output suitable for key generation and signing
/// randomness. A non-cryptographic PRNG must not implement this trait.
pub trait CryptoRng {
    /// Fill `dest` completely with random bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]);
}

impl<T: CryptoRng + ?Sized> CryptoRng for &mut T {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        (**self).fill_bytes(dest)
    }
}

#[cfg(any(feature = "mldsa", feature = "mlkem"))]
pub(crate) use adapter::RngAdapter;

#[cfg(any(feature = "mldsa", feature = "mlkem"))]
mod adapter {
    use super::CryptoRng;
    use core::convert::Infallible;

    /// Adapts a [`CryptoRng`] to `rand_core` 0.10 so the wrapped crates'
    /// blessed randomized APIs can be used without leaking `rand_core` into
    /// this crate's public surface.
    ///
    /// The error type is [`Infallible`]: [`CryptoRng::fill_bytes`] cannot fail
    /// by contract, so a failure here would be a broken implementor, not a
    /// recoverable condition.
    pub(crate) struct RngAdapter<'a, R: CryptoRng + ?Sized>(pub(crate) &'a mut R);

    impl<R: CryptoRng + ?Sized> rand_core::TryRng for RngAdapter<'_, R> {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            let mut b = [0u8; 4];
            self.0.fill_bytes(&mut b);
            Ok(u32::from_le_bytes(b))
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            let mut b = [0u8; 8];
            self.0.fill_bytes(&mut b);
            Ok(u64::from_le_bytes(b))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            self.0.fill_bytes(dst);
            Ok(())
        }
    }

    impl<R: CryptoRng + ?Sized> rand_core::TryCryptoRng for RngAdapter<'_, R> {}
}

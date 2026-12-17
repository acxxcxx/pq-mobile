//! Minimal cryptographic RNG abstraction.
//!
//! The core keeps `rand_core` out of its *public* API and defines a one-method
//! trait instead, so a caller on a constrained target can plug in whatever
//! entropy source the platform offers without adopting the wider ecosystem.
//!
//! The wrapped crates do insist on `rand_core` for their randomized entry
//! points (hedged ML-DSA signing, ML-KEM encapsulation). `FixedBufRng` bridges
//! the two internally by pre-drawing the exact fixed-size randomness required
//! by FIPS 203/204 through the fallible [`CryptoRng`] first — so entropy
//! failures surface cleanly as [`Error::Rng`] without panicking — and zeroizing
//! the temporary buffer on drop. `rand_core` stays a private implementation
//! detail pulled in only by the `mldsa` / `mlkem` features.

use crate::error::Error;

/// A cryptographically secure source of random bytes.
///
/// Implementors MUST provide output suitable for key generation and signing
/// randomness. A non-cryptographic PRNG must not implement this trait.
pub trait CryptoRng {
    /// Fill `dest` completely with random bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Rng`] if the underlying entropy source fails.
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error>;
}

impl<T: CryptoRng + ?Sized> CryptoRng for &mut T {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        (**self).fill_bytes(dest)
    }
}

#[cfg(any(
    any(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"),
    any(feature = "mlkem-512", feature = "mlkem-768", feature = "mlkem-1024")
))]
pub(crate) use adapter::FixedBufRng;

#[cfg(any(
    any(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"),
    any(feature = "mlkem-512", feature = "mlkem-768", feature = "mlkem-1024")
))]
mod adapter {
    use super::CryptoRng;
    use crate::error::Error;
    use core::convert::Infallible;
    use zeroize::Zeroize;

    /// Pre-drawn fixed-size randomness buffer adapted to `rand_core` 0.10.
    ///
    /// Drawing entropy up front through the fallible [`CryptoRng::fill_bytes`]
    /// lets both hedged ML-DSA-65 (32-byte `rnd`, FIPS 204) and ML-KEM-768
    /// encapsulation (32-byte `m`, FIPS 203) propagate [`Error::Rng`] cleanly
    /// while still calling the backend crates' blessed randomized entry points
    /// (which either require an infallible `rand_core::CryptoRng` or collapse
    /// RNG errors into an opaque backend error).
    ///
    /// Consumed bytes are wiped immediately and the full buffer is zeroized on
    /// drop, including when filling fails partway through.
    pub(crate) struct FixedBufRng<const N: usize> {
        buf: [u8; N],
        pos: usize,
    }

    impl<const N: usize> FixedBufRng<N> {
        /// Draw `N` bytes from `rng` into a zeroizing buffer.
        pub(crate) fn from_rng<R: CryptoRng + ?Sized>(rng: &mut R) -> Result<Self, Error> {
            let mut this = Self {
                buf: [0u8; N],
                pos: 0,
            };
            rng.fill_bytes(&mut this.buf)?;
            Ok(this)
        }

        fn take_bytes(&mut self, dst: &mut [u8]) {
            let end = self
                .pos
                .checked_add(dst.len())
                .expect("FixedBufRng offset overflow");
            assert!(
                end <= N,
                "FixedBufRng exhausted: requested {} bytes with only {} remaining",
                dst.len(),
                N - self.pos
            );
            dst.copy_from_slice(&self.buf[self.pos..end]);
            self.buf[self.pos..end].zeroize();
            self.pos = end;
        }
    }

    impl<const N: usize> Drop for FixedBufRng<N> {
        fn drop(&mut self) {
            self.buf.zeroize();
        }
    }

    impl<const N: usize> rand_core::TryRng for FixedBufRng<N> {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            let mut b = [0u8; 4];
            self.take_bytes(&mut b);
            let out = u32::from_le_bytes(b);
            b.zeroize();
            Ok(out)
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            let mut b = [0u8; 8];
            self.take_bytes(&mut b);
            let out = u64::from_le_bytes(b);
            b.zeroize();
            Ok(out)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            self.take_bytes(dst);
            Ok(())
        }
    }

    impl<const N: usize> rand_core::TryCryptoRng for FixedBufRng<N> {}
}

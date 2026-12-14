//! # pq-mobile-core
//!
//! Core post-quantum **signature** and **KEM** abstractions for mobile.
//!
//! It defines the unified traits, error type, and a minimal RNG abstraction,
//! and implements two schemes behind feature flags:
//!
//! - `mldsa` — **ML-DSA-65** (FIPS 204) via `MlDsa65Scheme`
//! - `mlkem` — **ML-KEM-768** (FIPS 203) via `MlKem768Scheme`
//!
//! With no features enabled the crate is the traits alone and pulls in no
//! dependencies. Further schemes (SLH-DSA, Falcon) arrive behind their own
//! flags, each gated on NIST Known-Answer Tests (KAT) before being considered
//! done.
//!
//! ## Invariants
//!
//! - **Constant-time** on all operations that touch secret material.
//! - **Signing mode is explicit**: [`SigScheme::sign`] is the hedged variant
//!   where the standard defines one — the conservative default against fault
//!   injection. A deterministic variant is offered only as a named method
//!   (`MlDsa65Scheme::sign_deterministic`), so a caller cannot get
//!   reproducible-but-fault-exposed signatures by accident. Schemes with a
//!   floating-point mode (e.g. Falcon) will expose no such mode at all.
//! - **No home-grown standardized primitives**: implementations follow
//!   FIPS 203/204/205. Self-written NTT / Keccak-NEON must pass the same KATs.
//! - `no_std` + `alloc`, so the core can run on constrained targets.

#![no_std]
// This crate handles secret key material; it contains no `unsafe` and the
// compiler now enforces that, so a reviewer does not have to grep for it.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(rust_2018_idioms)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod error;
pub mod kem;
pub mod rng;
pub mod sig;

#[cfg(feature = "mldsa")]
pub mod mldsa;
#[cfg(feature = "mlkem")]
pub mod mlkem;

pub use error::Error;
pub use kem::KemScheme;
pub use rng::CryptoRng;
pub use sig::SigScheme;

#[cfg(feature = "mldsa")]
pub use mldsa::MlDsa65Scheme;
#[cfg(feature = "mlkem")]
pub use mlkem::MlKem768Scheme;

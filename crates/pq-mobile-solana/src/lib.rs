//! Experimental ML-DSA-44 signer for Solana v2 transactions.
//!
//! Implements the wallet side of
//! [SIMD-0759](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0759-typed-transaction-signers.md):
//!
//! - [`MlDsa44Signer`]: 32-byte wallet seed to ML-DSA-44 key, address and bump,
//!   and signatures bound to that address.
//! - [`Message`]: the v2 message, parsed strictly and serialized back to the
//!   same bytes.
//! - [`Transaction`]: a message with its [`TypedSignature`]s, on the wire format.
//!
//! The cryptography is [`pq_mobile_core`]'s; this crate only adds Solana's
//! derivation rules and encodings, and lives apart from the core so the core
//! stays chain-agnostic.
//!
//! # Status
//!
//! **Test networks only.** The proposal is not active on mainnet and its feature
//! gate is still unassigned, so the format can change. Neither this crate nor
//! the ML-DSA implementation it uses has been independently audited.
//!
//! Not covered: transaction size limits (they depend on the cluster, compare
//! [`Transaction::serialized_len`] with the one you target), Ed25519 signing or
//! verification, and RPC.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

extern crate alloc;

mod address;
mod error;
mod message;
mod signer;
mod system;
mod transaction;

pub use address::{typed_signer_address, Address};
pub use error::Error;
pub use message::{AccountMeta, CompiledInstruction, Config, Header, Instruction, Message};
pub use signer::MlDsa44Signer;
pub use system::Transfer;
pub use transaction::{Transaction, TypedSignature};

/// Length of an ML-DSA-44 public key in bytes.
pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;
/// Length of an ML-DSA-44 signature in bytes.
pub const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
/// SIMD-0759 scheme identifier of Ed25519.
pub const SCHEME_ED25519: u8 = 0;
/// SIMD-0759 scheme identifier of ML-DSA-44.
pub const SCHEME_ML_DSA_44: u8 = 1;

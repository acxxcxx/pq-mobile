use crate::{
    address::typed_signer_address, message::Message, transaction::TypedSignature, Address, Error,
};
use alloc::vec::Vec;
use pq_mobile_core::{CryptoRng, MlDsa44Scheme, SigScheme};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const KEY_DERIVATION_DOMAIN: &[u8] = b"solana-ml-dsa-44-key-derive-v1";

/// An ML-DSA-44 key that signs v2 transactions for one address.
///
/// Holds the derived key seed in memory and wipes it on drop. It has no
/// `Debug`, so it cannot end up in a log by accident.
pub struct MlDsa44Signer {
    key_seed: Zeroizing<[u8; 32]>,
    public_key: Vec<u8>,
    address: Address,
    bump: u8,
}

impl MlDsa44Signer {
    /// Restore the signer that belongs to a 32-byte wallet seed.
    ///
    /// Follows SIMD-0759's key derivation, so the same seed gives the same
    /// address in every wallet that implements it. The seed is hashed under a
    /// domain string first and is **not** itself the ML-DSA seed: passing it to
    /// `MlDsa44Scheme` directly gives a different key.
    ///
    /// The seed must be secret and uniformly random, or come from a KDF. Any 32
    /// bytes are accepted. The caller's copy is the caller's to wipe.
    ///
    /// # Errors
    ///
    /// [`Error::AddressOnCurve`] in the case, of probability about 2^-256, that
    /// the key has no address.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, Error> {
        let mut key_seed = Zeroizing::new([0u8; 32]);
        Sha256::new()
            .chain_update(KEY_DERIVATION_DOMAIN)
            .chain_update(seed)
            .finalize_into((&mut *key_seed).into());
        let public_key = MlDsa44Scheme::public_key(&key_seed[..])?;
        let (address, bump) = typed_signer_address(&public_key)?;
        Ok(Self {
            key_seed,
            public_key,
            address,
            bump,
        })
    }

    /// The account address this key signs for.
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// The canonical bump of [`Self::address`].
    pub fn bump(&self) -> u8 {
        self.bump
    }

    /// The 1312-byte ML-DSA-44 public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Sign the bytes of a v2 message.
    ///
    /// The bytes are parsed first, and signing is refused unless they are
    /// exactly one valid v2 message that requires this address. A caller handed
    /// opaque bytes by a dApp therefore cannot be made to sign something else;
    /// what the message *does* is still for the caller to show its user, using
    /// [`Message::parse`].
    ///
    /// Signing is hedged with fresh randomness from `rng`.
    ///
    /// # Errors
    ///
    /// Any [`Message::parse`] error; [`Error::NotASigner`] if the message does
    /// not require this address; [`Error::Crypto`] if signing or `rng` fails.
    pub fn sign<R: CryptoRng>(&self, rng: &mut R, message: &[u8]) -> Result<TypedSignature, Error> {
        self.check(message)?;
        let signature = MlDsa44Scheme::sign(rng, &self.key_seed[..], message, &self.address)?;
        Ok(self.typed(signature))
    }

    /// Like [`Self::sign`], but the same message always gives the same bytes.
    ///
    /// For test vectors. Deterministic lattice signing is the mode that fault
    /// attacks target, so a wallet should use [`Self::sign`].
    ///
    /// # Errors
    ///
    /// As [`Self::sign`].
    pub fn sign_deterministic(&self, message: &[u8]) -> Result<TypedSignature, Error> {
        self.check(message)?;
        let signature =
            MlDsa44Scheme::sign_deterministic(&self.key_seed[..], message, &self.address)?;
        Ok(self.typed(signature))
    }

    fn check(&self, message: &[u8]) -> Result<(), Error> {
        if Message::parse(message)?.signers().contains(&self.address) {
            Ok(())
        } else {
            Err(Error::NotASigner)
        }
    }

    fn typed(&self, signature: Vec<u8>) -> TypedSignature {
        TypedSignature::MlDsa44 {
            bump: self.bump,
            public_key: self.public_key.clone(),
            signature,
        }
    }
}

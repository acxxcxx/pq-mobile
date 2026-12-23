use crate::{
    address::address_with_bump,
    message::{Message, Reader},
    Address, Error, ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN, SCHEME_ED25519,
    SCHEME_ML_DSA_44,
};
use alloc::{vec, vec::Vec};
use pq_mobile_core::{Error as CoreError, MlDsa44Scheme, SigScheme};

/// One signature of a v2 transaction, tagged with its scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypedSignature {
    /// A 64-byte Ed25519 signature. The signer's address is its public key.
    Ed25519([u8; 64]),
    /// An ML-DSA-44 signature with the key material that derives its address.
    MlDsa44 {
        /// The bump of the signer's address.
        bump: u8,
        /// The 1312-byte public key.
        public_key: Vec<u8>,
        /// The 2420-byte signature.
        signature: Vec<u8>,
    },
}

impl TypedSignature {
    /// Length on the wire, including the scheme byte.
    pub fn serialized_len(&self) -> usize {
        match self {
            Self::Ed25519(_) => 1 + 64,
            Self::MlDsa44 { .. } => 1 + 1 + ML_DSA_44_PUBLIC_KEY_LEN + ML_DSA_44_SIGNATURE_LEN,
        }
    }

    /// Verify an ML-DSA-44 signature the way a validator does: the key and bump
    /// must derive `address`, and the signature must cover `message` with that
    /// address as its context.
    ///
    /// # Errors
    ///
    /// [`Error::BadSignature`] if any of that does not hold.
    /// [`Error::UnknownScheme`] for an Ed25519 signature, which this crate
    /// cannot verify: that is not a statement about its validity.
    pub fn verify(&self, address: &Address, message: &[u8]) -> Result<(), Error> {
        let Self::MlDsa44 {
            bump,
            public_key,
            signature,
        } = self
        else {
            return Err(Error::UnknownScheme(SCHEME_ED25519));
        };
        match address_with_bump(public_key, *bump) {
            Ok(derived) if derived == *address => {}
            Ok(_) | Err(Error::AddressOnCurve) => return Err(Error::BadSignature),
            Err(e) => return Err(e),
        }
        MlDsa44Scheme::verify(public_key, message, address, signature).map_err(|e| match e {
            CoreError::VerificationFailed | CoreError::MalformedSignature => Error::BadSignature,
            CoreError::BadLength { .. } => Error::BadLength,
            other => Error::Crypto(other),
        })
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::Ed25519(signature) => {
                out.push(SCHEME_ED25519);
                out.extend_from_slice(signature);
            }
            Self::MlDsa44 {
                bump,
                public_key,
                signature,
            } => {
                if public_key.len() != ML_DSA_44_PUBLIC_KEY_LEN
                    || signature.len() != ML_DSA_44_SIGNATURE_LEN
                {
                    return Err(Error::BadLength);
                }
                out.extend_from_slice(&[SCHEME_ML_DSA_44, *bump]);
                out.extend_from_slice(public_key);
                out.extend_from_slice(signature);
            }
        }
        Ok(())
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        match r.u8()? {
            SCHEME_ED25519 => Ok(Self::Ed25519(r.array()?)),
            SCHEME_ML_DSA_44 => Ok(Self::MlDsa44 {
                bump: r.u8()?,
                public_key: r.take(ML_DSA_44_PUBLIC_KEY_LEN)?.to_vec(),
                signature: r.take(ML_DSA_44_SIGNATURE_LEN)?.to_vec(),
            }),
            other => Err(Error::UnknownScheme(other)),
        }
    }
}

/// A v2 message and one signature per required signer, in signer order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    /// The signed message.
    pub message: Message,
    /// `signatures[i]` belongs to `message.signers()[i]`.
    pub signatures: Vec<TypedSignature>,
}

/// Domain of the hash that identifies a transaction.
const ID_DOMAIN: &[u8] = b"solana-tx-message-v1";

impl Transaction {
    /// A transaction no one has signed yet, to hand to a wallet.
    ///
    /// Every slot holds an all-zero Ed25519 signature, which is how `@solana/kit`
    /// encodes a missing one. It never verifies.
    pub fn unsigned(message: Message) -> Self {
        let signatures = vec![TypedSignature::Ed25519([0; 64]); message.signers().len()];
        Self {
            message,
            signatures,
        }
    }

    /// The ID the network knows the transaction by, usually written in hex.
    ///
    /// It covers the message only, so it is known before signing, and signing
    /// again does not change it.
    ///
    /// # Errors
    ///
    /// Any [`Message::serialize`] error.
    pub fn id(&self) -> Result<[u8; 32], Error> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ID_DOMAIN);
        hasher.update(&self.message.serialize()?);
        Ok(hasher.finalize().into())
    }

    /// Length on the wire. Compare it with the size limit of the target cluster
    /// before sending.
    pub fn serialized_len(&self) -> usize {
        self.signatures
            .iter()
            .map(TypedSignature::serialized_len)
            .fold(self.message.serialized_len(), usize::saturating_add)
    }

    /// Encode the transaction for sending. Does not verify the signatures.
    ///
    /// # Errors
    ///
    /// Any [`Message::serialize`] error; [`Error::SignatureCount`] if a signer
    /// has no signature; [`Error::BadLength`] for malformed key material.
    pub fn serialize(&self) -> Result<Vec<u8>, Error> {
        let mut out = self.message.serialize()?;
        if self.signatures.len() != self.message.signers().len() {
            return Err(Error::SignatureCount);
        }
        for signature in &self.signatures {
            signature.write(&mut out)?;
        }
        Ok(out)
    }

    /// Decode a transaction. Checks the format, not the signatures.
    ///
    /// # Errors
    ///
    /// Any [`Message::parse`] error, [`Error::UnknownScheme`], or
    /// [`Error::TrailingBytes`].
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes);
        let message = Message::read(&mut r)?;
        let signatures = message
            .signers()
            .iter()
            .map(|_| TypedSignature::read(&mut r))
            .collect::<Result<_, _>>()?;
        r.finish()?;
        Ok(Self {
            message,
            signatures,
        })
    }
}

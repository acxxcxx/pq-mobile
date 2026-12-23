use crate::{Error, ML_DSA_44_PUBLIC_KEY_LEN, SCHEME_ML_DSA_44};
use curve25519_dalek::edwards::CompressedEdwardsY;
use sha2::{Digest, Sha256};

/// A 32-byte Solana account address.
pub type Address = [u8; 32];

/// The System Program's address is 32 zero bytes.
pub(crate) const SYSTEM_PROGRAM_ID: Address = [0; 32];

/// Derive the address of an ML-DSA-44 public key and its canonical bump.
///
/// The address is a program derived address of the System Program over the
/// scheme and the hash of the key. It is always off the Ed25519 curve, so no
/// Ed25519 key can sign for it too. The canonical bump is the largest that
/// works; using any other splits a user's funds over several addresses.
///
/// # Errors
///
/// [`Error::BadLength`] if `public_key` is not 1312 bytes;
/// [`Error::AddressOnCurve`] if no bump works, which has probability about
/// 2^-256.
pub fn typed_signer_address(public_key: &[u8]) -> Result<(Address, u8), Error> {
    let key_hash = hash_key(public_key)?;
    (0..=u8::MAX)
        .rev()
        .find_map(|bump| derive(&key_hash, bump).map(|address| (address, bump)))
        .ok_or(Error::AddressOnCurve)
}

/// The address for one specific bump, canonical or not.
///
/// Verification needs this because validators accept any working bump.
pub(crate) fn address_with_bump(public_key: &[u8], bump: u8) -> Result<Address, Error> {
    derive(&hash_key(public_key)?, bump).ok_or(Error::AddressOnCurve)
}

fn hash_key(public_key: &[u8]) -> Result<[u8; 32], Error> {
    if public_key.len() != ML_DSA_44_PUBLIC_KEY_LEN {
        return Err(Error::BadLength);
    }
    Ok(Sha256::digest(public_key).into())
}

fn derive(key_hash: &[u8; 32], bump: u8) -> Option<Address> {
    let address: Address = Sha256::new()
        .chain_update(b"typed-signer")
        .chain_update([SCHEME_ML_DSA_44])
        .chain_update(key_hash)
        .chain_update([bump])
        .chain_update(SYSTEM_PROGRAM_ID)
        .chain_update(b"ProgramDerivedAddress")
        .finalize()
        .into();
    CompressedEdwardsY(address)
        .decompress()
        .is_none()
        .then_some(address)
}

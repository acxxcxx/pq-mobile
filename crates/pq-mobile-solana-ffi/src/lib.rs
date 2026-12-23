//! UniFFI surface for [`pq_mobile_solana`]: what a wallet app needs to receive,
//! review, sign and send from an ML-DSA-44 account.
//!
//! A library of its own, so that apps using `pq-mobile-ffi` do not carry an
//! experimental format, and this one can change with SIMD-0759 without touching
//! theirs. **Test networks only**; see [`pq_mobile_solana`] for the status.
//!
//! Addresses and blockhashes are base58 strings, as users and RPC nodes write
//! them. The seed is the caller's: this side wipes its copy after each call.

#![forbid(unsafe_code)]

uniffi::setup_scaffolding!();

use pq_mobile_core::{CryptoRng, Error as CoreError};
use pq_mobile_solana::{Config, Error, Message, MlDsa44Signer, Transaction, Transfer};
use zeroize::Zeroizing;

struct OsRng;

impl CryptoRng for OsRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CoreError> {
        getrandom::fill(dest).map_err(|_| CoreError::Rng)
    }
}

/// Errors surfaced across the FFI boundary.
#[derive(Debug, PartialEq, Eq, uniffi::Error)]
pub enum SolanaError {
    /// The seed is not 32 bytes.
    BadSeed,
    /// A string is not the base58 form of 32 bytes.
    BadAddress,
    /// The bytes are not one valid v2 message or transaction.
    BadMessage {
        /// Which rule they break.
        reason: String,
    },
    /// The message does not need this account's signature.
    NotASigner,
    /// The message needs other signatures as well.
    MultipleSigners,
    /// The OS randomness source failed.
    Rng,
    /// Key derivation or signing failed.
    SigningFailed,
}

impl core::fmt::Display for SolanaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadSeed => f.write_str("the seed must be 32 bytes"),
            Self::BadAddress => f.write_str("not a base58 address"),
            Self::BadMessage { reason } => f.write_str(reason),
            Self::NotASigner => f.write_str("the message does not need this signature"),
            Self::MultipleSigners => f.write_str("the message needs other signatures as well"),
            Self::Rng => f.write_str("randomness source failed"),
            Self::SigningFailed => f.write_str("signing failed"),
        }
    }
}

impl std::error::Error for SolanaError {}

impl From<Error> for SolanaError {
    fn from(e: Error) -> Self {
        match e {
            Error::NotASigner => Self::NotASigner,
            Error::Crypto(CoreError::Rng) => Self::Rng,
            Error::Truncated
            | Error::TrailingBytes
            | Error::UnsupportedVersion(_)
            | Error::UnknownScheme(_)
            | Error::InvalidMessage(_) => Self::BadMessage {
                reason: e.to_string(),
            },
            _ => Self::SigningFailed,
        }
    }
}

/// The public side of an ML-DSA-44 account.
#[derive(uniffi::Record)]
pub struct Account {
    /// The address, in base58.
    pub address: String,
    /// The bump that puts the address off the Ed25519 curve.
    pub bump: u8,
    /// The 1312-byte public key.
    pub public_key: Vec<u8>,
}

/// What a v2 message does, decoded from the bytes that would be signed.
#[derive(Debug, PartialEq, Eq, uniffi::Record)]
pub struct MessageDetails {
    /// The account that pays the fee.
    pub fee_payer: String,
    /// Every account that must sign, the fee payer first.
    pub signers: Vec<String>,
    /// The recent blockhash that bounds the message's lifetime.
    pub blockhash: String,
    /// Priority fee in lamports, on top of the base fee.
    pub priority_fee: Option<u64>,
    /// The instructions, in execution order.
    pub instructions: Vec<InstructionDetails>,
}

/// One instruction of a message.
#[derive(Debug, PartialEq, Eq, uniffi::Record)]
pub struct InstructionDetails {
    /// The program called.
    pub program: String,
    /// The accounts passed to it.
    pub accounts: Vec<AccountUse>,
    /// The input passed to it.
    pub data: Vec<u8>,
    /// Set if the instruction is exactly a plain transfer. If not, the app must
    /// show the fields above, or refuse.
    pub transfer: Option<TransferDetails>,
}

/// An account as a message uses it.
#[derive(Debug, PartialEq, Eq, uniffi::Record)]
pub struct AccountUse {
    /// The account.
    pub address: String,
    /// Whether it signs.
    pub is_signer: bool,
    /// Whether the message may change it.
    pub is_writable: bool,
}

/// A plain transfer of lamports.
#[derive(Debug, PartialEq, Eq, uniffi::Record)]
pub struct TransferDetails {
    /// The account that pays.
    pub from: String,
    /// The account that receives.
    pub to: String,
    /// The amount.
    pub lamports: u64,
}

/// Derive the account that belongs to a 32-byte wallet seed.
#[uniffi::export]
pub fn derive_account(seed: Vec<u8>) -> Result<Account, SolanaError> {
    let signer = signer(seed)?;
    Ok(Account {
        address: base58(signer.address()),
        bump: signer.bump(),
        public_key: signer.public_key().to_vec(),
    })
}

/// Build the message of a plain transfer that `from` pays for.
///
/// Compute and loaded-data limits are fixed at 10,000 units and 64 KiB: enough
/// for a transfer to an ordinary account, not for a recipient holding more data
/// than that.
#[uniffi::export]
pub fn transfer_message(
    from: String,
    to: String,
    lamports: u64,
    blockhash: String,
) -> Result<Vec<u8>, SolanaError> {
    let from = unbase58(&from)?;
    let transfer = Transfer {
        from,
        to: unbase58(&to)?,
        lamports,
    };
    let config = Config {
        compute_unit_limit: Some(10_000),
        loaded_accounts_data_size_limit: Some(64 * 1024),
        ..Config::default()
    };
    let message = Message::compile(from, &[transfer.into()], unbase58(&blockhash)?, config)?;
    Ok(message.serialize()?)
}

/// Decode a message, to show the user what signing it would do.
///
/// Describe the same bytes that are then signed, not the inputs they were built
/// from: those can differ, and only the bytes count.
#[uniffi::export]
pub fn describe_message(message: Vec<u8>) -> Result<MessageDetails, SolanaError> {
    let message = Message::parse(&message)?;
    let instructions = message
        .decompile()?
        .into_iter()
        .map(|ix| InstructionDetails {
            transfer: Transfer::from_instruction(&ix).map(|t| TransferDetails {
                from: base58(&t.from),
                to: base58(&t.to),
                lamports: t.lamports,
            }),
            program: base58(&ix.program),
            accounts: ix
                .accounts
                .iter()
                .map(|a| AccountUse {
                    address: base58(&a.address),
                    is_signer: a.is_signer,
                    is_writable: a.is_writable,
                })
                .collect(),
            data: ix.data,
        })
        .collect();
    Ok(MessageDetails {
        fee_payer: base58(&message.addresses[0]),
        signers: message.signers().iter().map(base58).collect(),
        blockhash: base58(&message.lifetime),
        priority_fee: message.config.priority_fee,
        instructions,
    })
}

/// Wrap a message as a transaction no one has signed yet: what a dApp hands to a
/// wallet.
#[uniffi::export]
pub fn unsigned_transaction(message: Vec<u8>) -> Result<Vec<u8>, SolanaError> {
    Ok(Transaction::unsigned(Message::parse(&message)?).serialize()?)
}

/// The message of a transaction, signed or not: what a wallet describes and signs
/// when a dApp hands it one. Its signatures are not checked.
#[uniffi::export]
pub fn transaction_message(transaction: Vec<u8>) -> Result<Vec<u8>, SolanaError> {
    Ok(Transaction::parse(&transaction)?.message.serialize()?)
}

/// The 32-byte ID a message's transaction will have on the network. RPC nodes
/// write it in hex.
#[uniffi::export]
pub fn transaction_id(message: Vec<u8>) -> Result<Vec<u8>, SolanaError> {
    Ok(Transaction::unsigned(Message::parse(&message)?)
        .id()?
        .to_vec())
}

/// Sign a message that needs only this account's signature, and return the
/// complete transaction, ready to send.
///
/// Refuses bytes that are not a v2 message requiring this account. Signing is
/// hedged with OS randomness.
#[uniffi::export]
pub fn sign_transaction(seed: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, SolanaError> {
    let signature = signer(seed)?.sign(&mut OsRng, &message)?;
    let message = Message::parse(&message)?;
    if message.signers().len() != 1 {
        return Err(SolanaError::MultipleSigners);
    }
    Ok(Transaction {
        message,
        signatures: vec![signature],
    }
    .serialize()?)
}

fn signer(seed: Vec<u8>) -> Result<MlDsa44Signer, SolanaError> {
    let seed = Zeroizing::new(seed);
    let seed: &[u8; 32] = seed[..].try_into().map_err(|_| SolanaError::BadSeed)?;
    Ok(MlDsa44Signer::from_seed(seed)?)
}

fn base58(bytes: &[u8; 32]) -> String {
    bs58::encode(bytes).into_string()
}

fn unbase58(text: &str) -> Result<[u8; 32], SolanaError> {
    let mut out = [0; 32];
    match bs58::decode(text).onto(&mut out) {
        Ok(32) => Ok(out),
        _ => Err(SolanaError::BadAddress),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FROM: [u8; 32] = [7; 32];

    fn message(seed: [u8; 32]) -> Vec<u8> {
        let from = derive_account(seed.to_vec()).unwrap().address;
        transfer_message(from, base58(&[2; 32]), 5, base58(&[9; 32])).unwrap()
    }

    #[test]
    fn signed_transfer_verifies_and_describes_itself() {
        let account = derive_account(FROM.to_vec()).unwrap();
        let message = message(FROM);
        let details = describe_message(message.clone()).unwrap();
        assert_eq!(details.fee_payer, account.address);
        assert_eq!(details.signers, std::slice::from_ref(&account.address));
        assert_eq!(details.blockhash, base58(&[9; 32]));
        assert_eq!(details.priority_fee, None);
        assert_eq!(details.instructions.len(), 1);
        assert_eq!(
            details.instructions[0].transfer,
            Some(TransferDetails {
                from: account.address.clone(),
                to: base58(&[2; 32]),
                lamports: 5,
            })
        );

        let unsigned = unsigned_transaction(message.clone()).unwrap();
        assert_eq!(unsigned.len(), message.len() + 65);
        assert_eq!(transaction_message(unsigned.clone()).unwrap(), message);
        assert!(matches!(
            transaction_message(unsigned[1..].to_vec()),
            Err(SolanaError::BadMessage { .. })
        ));

        let tx = sign_transaction(FROM.to_vec(), message.clone()).unwrap();
        assert_eq!(transaction_message(tx.clone()).unwrap(), message);
        let tx = Transaction::parse(&tx).unwrap();
        assert_eq!(tx.message.serialize().unwrap(), message);
        assert_eq!(
            tx.id().unwrap()[..],
            transaction_id(message.clone()).unwrap()
        );
        let address = unbase58(&account.address).unwrap();
        tx.signatures[0].verify(&address, &message).unwrap();
    }

    #[test]
    fn refusals_are_typed() {
        assert_eq!(
            derive_account(vec![0; 31]).err(),
            Some(SolanaError::BadSeed)
        );
        let bad = |s: &str| transfer_message(s.into(), base58(&[2; 32]), 5, base58(&[9; 32]));
        // Empty, a character outside base58, 31 bytes and 33 bytes.
        for text in ["", "0", &"1".repeat(31), &"1".repeat(33)] {
            assert_eq!(bad(text), Err(SolanaError::BadAddress), "{text:?}");
        }
        assert_eq!(
            sign_transaction([8; 32].to_vec(), message(FROM)),
            Err(SolanaError::NotASigner)
        );
        assert!(matches!(
            sign_transaction(FROM.to_vec(), b"sign in to example.com".to_vec()),
            Err(SolanaError::BadMessage { .. })
        ));

        // The same message with a second required signer.
        let mut two = message(FROM);
        two[1] = 2;
        assert_eq!(
            sign_transaction(FROM.to_vec(), two),
            Err(SolanaError::MultipleSigners)
        );
    }
}

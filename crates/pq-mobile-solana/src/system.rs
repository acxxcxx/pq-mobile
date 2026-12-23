use crate::{address::SYSTEM_PROGRAM_ID, AccountMeta, Address, Instruction};
use alloc::vec;

/// The System Program's `Transfer` instruction index, little-endian.
const TRANSFER: [u8; 4] = 2u32.to_le_bytes();

/// A plain transfer of lamports between two accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transfer {
    /// The account that pays. It must sign.
    pub from: Address,
    /// The account that receives.
    pub to: Address,
    /// The amount.
    pub lamports: u64,
}

impl Transfer {
    /// Recognise an instruction that is exactly a System Program transfer.
    ///
    /// `None` means "not known to be one", so show the raw instruction instead.
    /// Extra accounts or data make it `None` even where the program would ignore
    /// them: a user who reads "transfer" should be missing nothing.
    pub fn from_instruction(ix: &Instruction) -> Option<Self> {
        let [from, to] = ix.accounts[..] else {
            return None;
        };
        let (index, lamports) = ix.data.split_first_chunk()?;
        let lamports = u64::from_le_bytes(lamports.try_into().ok()?);
        (ix.program == SYSTEM_PROGRAM_ID
            && *index == TRANSFER
            && from.is_signer
            && from.is_writable
            && to.is_writable)
            .then_some(Self {
                from: from.address,
                to: to.address,
                lamports,
            })
    }
}

impl From<Transfer> for Instruction {
    fn from(t: Transfer) -> Self {
        let account = |address, is_signer| AccountMeta {
            address,
            is_signer,
            is_writable: true,
        };
        let mut data = TRANSFER.to_vec();
        data.extend_from_slice(&t.lamports.to_le_bytes());
        Self {
            program: SYSTEM_PROGRAM_ID,
            accounts: vec![account(t.from, true), account(t.to, false)],
            data,
        }
    }
}

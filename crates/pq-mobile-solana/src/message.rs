use crate::{Address, Error};
use alloc::{collections::BTreeMap, vec::Vec};

/// Version byte of a v2 message.
const VERSION: u8 = 130;
const MAX_SIGNATURES: u8 = 12;
const MAX_ADDRESSES: usize = 64;
const MAX_INSTRUCTIONS: usize = 64;

const MASK_PRIORITY_FEE: u32 = 0b11;
const MASK_COMPUTE_UNIT_LIMIT: u32 = 1 << 2;
const MASK_LOADED_ACCOUNTS_DATA_SIZE_LIMIT: u32 = 1 << 3;
const MASK_HEAP_SIZE: u32 = 1 << 4;
const MASK_KNOWN: u32 = MASK_PRIORITY_FEE
    | MASK_COMPUTE_UNIT_LIMIT
    | MASK_LOADED_ACCOUNTS_DATA_SIZE_LIMIT
    | MASK_HEAP_SIZE;

/// How many of the message's addresses sign, and how many are read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Addresses that must sign. The first of them pays the fee.
    pub num_required_signatures: u8,
    /// Signers loaded read-only; the last of the signers.
    pub num_readonly_signed: u8,
    /// Non-signers loaded read-only; the last of all addresses.
    pub num_readonly_unsigned: u8,
}

/// Resource requests carried in the message itself.
///
/// An unset field is not "unlimited": the network takes its minimum, which is
/// zero for the compute unit and loaded data limits, and a transaction without
/// those two normally fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Config {
    /// Total priority fee in lamports.
    pub priority_fee: Option<u64>,
    /// Compute unit limit.
    pub compute_unit_limit: Option<u32>,
    /// Limit on loaded account data, in bytes.
    pub loaded_accounts_data_size_limit: Option<u32>,
    /// Heap size in bytes: a multiple of 1 KiB from 32 KiB to 256 KiB.
    pub heap_size: Option<u32>,
}

/// An account as an instruction uses it, before compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountMeta {
    /// The account.
    pub address: Address,
    /// Whether it must sign.
    pub is_signer: bool,
    /// Whether the instruction may change it.
    pub is_writable: bool,
}

/// An instruction before compilation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    /// The program to call.
    pub program: Address,
    /// The accounts passed to it, in order.
    pub accounts: Vec<AccountMeta>,
    /// Its input.
    pub data: Vec<u8>,
}

/// An instruction that refers to the message's addresses by index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledInstruction {
    /// Index of the program in [`Message::addresses`].
    pub program: u8,
    /// Indexes of the accounts in [`Message::addresses`].
    pub accounts: Vec<u8>,
    /// The program's input.
    pub data: Vec<u8>,
}

/// A v2 transaction message: what every signer signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Signer and read-only counts.
    pub header: Header,
    /// Resource requests.
    pub config: Config,
    /// A recent blockhash, which bounds how long the message stays valid.
    pub lifetime: [u8; 32],
    /// Every address used: writable signers, read-only signers, writable
    /// non-signers, read-only non-signers.
    pub addresses: Vec<Address>,
    /// The instructions, in execution order.
    pub instructions: Vec<CompiledInstruction>,
}

impl Message {
    /// Build a message from instructions, merging the accounts they name.
    ///
    /// An account is a signer, or writable, if any instruction needs it to be.
    /// Within each group addresses are sorted by their bytes. The format does
    /// not prescribe that order, so another SDK may produce different, equally
    /// valid bytes for the same instructions.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidMessage`] if the result breaks a limit of the format.
    pub fn compile(
        fee_payer: Address,
        instructions: &[Instruction],
        lifetime: [u8; 32],
        config: Config,
    ) -> Result<Self, Error> {
        // (is_signer, is_writable) per address, except the fee payer, which has
        // a fixed place and role.
        let mut roles: BTreeMap<Address, (bool, bool)> = BTreeMap::new();
        for ix in instructions {
            roles.entry(ix.program).or_default();
            for meta in &ix.accounts {
                let role = roles.entry(meta.address).or_default();
                role.0 |= meta.is_signer;
                role.1 |= meta.is_writable;
            }
        }
        roles.remove(&fee_payer);
        if roles.len() >= MAX_ADDRESSES {
            return Err(Error::InvalidMessage("more than 64 addresses"));
        }

        // At most 64 addresses, so none of the narrowing below can lose bits.
        let group = |signer, writable| {
            roles
                .iter()
                .filter(move |(_, role)| **role == (signer, writable))
                .map(|(address, _)| *address)
        };
        let mut addresses = Vec::with_capacity(roles.len() + 1);
        addresses.push(fee_payer);
        addresses.extend(group(true, true));
        addresses.extend(group(true, false));
        addresses.extend(group(false, true));
        addresses.extend(group(false, false));
        let header = Header {
            num_required_signatures: 1 + roles.values().filter(|r| r.0).count() as u8,
            num_readonly_signed: group(true, false).count() as u8,
            num_readonly_unsigned: group(false, false).count() as u8,
        };

        let index: BTreeMap<Address, u8> = (0u8..)
            .zip(&addresses)
            .map(|(i, address)| (*address, i))
            .collect();
        let instructions = instructions
            .iter()
            .map(|ix| CompiledInstruction {
                program: index[&ix.program],
                accounts: ix.accounts.iter().map(|m| index[&m.address]).collect(),
                data: ix.data.clone(),
            })
            .collect();

        let message = Self {
            header,
            config,
            lifetime,
            addresses,
            instructions,
        };
        message.validate()?;
        Ok(message)
    }

    /// The instructions with their accounts and roles resolved, to show a user
    /// what they are about to sign.
    ///
    /// Roles are the message-wide ones, because that is what the network grants:
    /// an account writable for one instruction is writable for all of them.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidMessage`] if a hand-built message breaks the format.
    pub fn decompile(&self) -> Result<Vec<Instruction>, Error> {
        self.validate()?;
        let signers = usize::from(self.header.num_required_signatures);
        let writable_signers = signers - usize::from(self.header.num_readonly_signed);
        let writable_end = self.addresses.len() - usize::from(self.header.num_readonly_unsigned);
        let meta = |i: &u8| {
            let i = usize::from(*i);
            let is_signer = i < signers;
            AccountMeta {
                address: self.addresses[i],
                is_signer,
                is_writable: i < if is_signer {
                    writable_signers
                } else {
                    writable_end
                },
            }
        };
        Ok(self
            .instructions
            .iter()
            .map(|ix| Instruction {
                program: self.addresses[usize::from(ix.program)],
                accounts: ix.accounts.iter().map(meta).collect(),
                data: ix.data.clone(),
            })
            .collect())
    }

    /// The addresses that must sign, fee payer first. Empty if the header of a
    /// hand-built message is inconsistent.
    pub fn signers(&self) -> &[Address] {
        self.addresses
            .get(..usize::from(self.header.num_required_signatures))
            .unwrap_or_default()
    }

    /// Length of [`Self::serialize`]'s output.
    pub fn serialized_len(&self) -> usize {
        let c = &self.config;
        let config = 8 * usize::from(c.priority_fee.is_some())
            + 4 * [
                c.compute_unit_limit,
                c.loaded_accounts_data_size_limit,
                c.heap_size,
            ]
            .iter()
            .flatten()
            .count();
        let instructions: usize = self
            .instructions
            .iter()
            .map(|ix| 4 + ix.accounts.len() + ix.data.len())
            .sum();
        1 + 3 + 4 + 32 + 2 + 32 * self.addresses.len() + config + instructions
    }

    /// Encode the message: the exact bytes that are signed.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidMessage`] if a hand-built message breaks the format.
    pub fn serialize(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let c = &self.config;
        let mut mask = 0;
        let mut values = Vec::new();
        if let Some(fee) = c.priority_fee {
            mask |= MASK_PRIORITY_FEE;
            values.extend_from_slice(&fee.to_le_bytes());
        }
        for (bit, value) in [
            (MASK_COMPUTE_UNIT_LIMIT, c.compute_unit_limit),
            (
                MASK_LOADED_ACCOUNTS_DATA_SIZE_LIMIT,
                c.loaded_accounts_data_size_limit,
            ),
            (MASK_HEAP_SIZE, c.heap_size),
        ] {
            if let Some(value) = value {
                mask |= bit;
                values.extend_from_slice(&value.to_le_bytes());
            }
        }

        // `validate` bounded every length narrowed below.
        let mut out = Vec::with_capacity(self.serialized_len());
        out.extend_from_slice(&[
            VERSION,
            self.header.num_required_signatures,
            self.header.num_readonly_signed,
            self.header.num_readonly_unsigned,
        ]);
        out.extend_from_slice(&u32::to_le_bytes(mask));
        out.extend_from_slice(&self.lifetime);
        out.push(self.instructions.len() as u8);
        out.push(self.addresses.len() as u8);
        out.extend(self.addresses.iter().flatten());
        out.extend_from_slice(&values);
        for ix in &self.instructions {
            out.extend_from_slice(&[ix.program, ix.accounts.len() as u8]);
            out.extend_from_slice(&(ix.data.len() as u16).to_le_bytes());
        }
        for ix in &self.instructions {
            out.extend_from_slice(&ix.accounts);
            out.extend_from_slice(&ix.data);
        }
        Ok(out)
    }

    /// Decode a message that fills `bytes` exactly.
    ///
    /// Anything the format does not define is an error, including configuration
    /// bits unknown to this version: a signer must not approve what it cannot
    /// read.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedVersion`], [`Error::Truncated`],
    /// [`Error::TrailingBytes`] or [`Error::InvalidMessage`].
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes);
        let message = Self::read(&mut r)?;
        r.finish()?;
        Ok(message)
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let version = r.u8()?;
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let header = Header {
            num_required_signatures: r.u8()?,
            num_readonly_signed: r.u8()?,
            num_readonly_unsigned: r.u8()?,
        };
        let mask = r.u32()?;
        if mask & !MASK_KNOWN != 0 {
            return Err(Error::InvalidMessage("unknown configuration bits"));
        }
        if !matches!(mask & MASK_PRIORITY_FEE, 0 | MASK_PRIORITY_FEE) {
            return Err(Error::InvalidMessage("half a priority fee"));
        }
        let lifetime = r.array()?;
        let num_instructions = r.u8()?;
        let num_addresses = r.u8()?;
        let addresses = (0..num_addresses)
            .map(|_| r.array())
            .collect::<Result<_, _>>()?;

        let priority_fee = if mask & MASK_PRIORITY_FEE != 0 {
            Some(u64::from_le_bytes(r.array()?))
        } else {
            None
        };
        let mut value = |bit| {
            if mask & bit != 0 {
                r.u32().map(Some)
            } else {
                Ok(None)
            }
        };
        let config = Config {
            priority_fee,
            compute_unit_limit: value(MASK_COMPUTE_UNIT_LIMIT)?,
            loaded_accounts_data_size_limit: value(MASK_LOADED_ACCOUNTS_DATA_SIZE_LIMIT)?,
            heap_size: value(MASK_HEAP_SIZE)?,
        };

        let headers = (0..num_instructions)
            .map(|_| Ok((r.u8()?, r.u8()?, u16::from_le_bytes(r.array()?))))
            .collect::<Result<Vec<_>, Error>>()?;
        let instructions = headers
            .into_iter()
            .map(|(program, num_accounts, num_data)| {
                Ok(CompiledInstruction {
                    program,
                    accounts: r.take(num_accounts.into())?.to_vec(),
                    data: r.take(num_data.into())?.to_vec(),
                })
            })
            .collect::<Result<_, Error>>()?;

        let message = Self {
            header,
            config,
            lifetime,
            addresses,
            instructions,
        };
        message.validate()?;
        Ok(message)
    }

    /// The format's rules, shared by encoding and decoding.
    fn validate(&self) -> Result<(), Error> {
        let fail = |why| Err(Error::InvalidMessage(why));
        let h = &self.header;
        let num_addresses = self.addresses.len();
        if h.num_required_signatures > MAX_SIGNATURES {
            return fail("more than 12 signatures");
        }
        if h.num_readonly_signed >= h.num_required_signatures {
            return fail("no writable fee payer");
        }
        if num_addresses > MAX_ADDRESSES {
            return fail("more than 64 addresses");
        }
        if num_addresses
            < usize::from(h.num_required_signatures) + usize::from(h.num_readonly_unsigned)
        {
            return fail("fewer addresses than the header counts");
        }
        let mut sorted: Vec<&Address> = self.addresses.iter().collect();
        sorted.sort_unstable();
        if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
            return fail("duplicate address");
        }
        if let Some(heap) = self.config.heap_size {
            if !(32 * 1024..=256 * 1024).contains(&heap) || heap % 1024 != 0 {
                return fail("heap size out of range");
            }
        }
        if self.instructions.len() > MAX_INSTRUCTIONS {
            return fail("more than 64 instructions");
        }
        for ix in &self.instructions {
            if ix.accounts.len() > usize::from(u8::MAX) {
                return fail("more than 255 accounts in an instruction");
            }
            if ix.data.len() > usize::from(u16::MAX) {
                return fail("instruction data over 65535 bytes");
            }
            if ix.program == 0 {
                return fail("fee payer called as a program");
            }
            if ix
                .accounts
                .iter()
                .chain([&ix.program])
                .any(|&i| usize::from(i) >= num_addresses)
            {
                return fail("account index out of range");
            }
        }
        Ok(())
    }
}

/// A cursor that fails instead of panicking at the end of its input.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(len).ok_or(Error::Truncated)?;
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (head, tail) = self.0.split_first_chunk().ok_or(Error::Truncated)?;
        self.0 = tail;
        Ok(*head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        self.array::<1>().map(|[b]| b)
    }

    fn u32(&mut self) -> Result<u32, Error> {
        self.array().map(u32::from_le_bytes)
    }

    pub(crate) fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingBytes)
        }
    }
}

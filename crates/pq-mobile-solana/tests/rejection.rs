//! What a signer must refuse, and what a verifier must not accept.

use pq_mobile_core::{CryptoRng, Error as CoreError, MlDsa44Scheme};
use pq_mobile_solana::{
    typed_signer_address, AccountMeta, CompiledInstruction, Config, Error, Header, Instruction,
    Message, MlDsa44Signer, Transaction, Transfer, TypedSignature,
};
use sha2::{Digest, Sha256};

/// Counts up, so two draws differ. Not for production.
struct CountingRng(u8);

impl CryptoRng for CountingRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CoreError> {
        for b in dest {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
        Ok(())
    }
}

struct FailingRng;

impl CryptoRng for FailingRng {
    fn fill_bytes(&mut self, _: &mut [u8]) -> Result<(), CoreError> {
        Err(CoreError::Rng)
    }
}

const SEED: [u8; 32] = [7; 32];

fn signer() -> MlDsa44Signer {
    MlDsa44Signer::from_seed(&SEED).unwrap()
}

/// One signer, one writable account, one program, every configuration field.
fn message(payer: [u8; 32]) -> Message {
    Message {
        header: Header {
            num_required_signatures: 1,
            num_readonly_signed: 0,
            num_readonly_unsigned: 1,
        },
        config: Config {
            priority_fee: Some(1),
            compute_unit_limit: Some(2),
            loaded_accounts_data_size_limit: Some(3),
            heap_size: Some(32 * 1024),
        },
        lifetime: [9; 32],
        addresses: vec![payer, [1; 32], [2; 32]],
        instructions: vec![CompiledInstruction {
            program: 2,
            accounts: vec![0, 1],
            data: vec![4, 5, 6],
        }],
    }
}

#[test]
fn default_signing_is_hedged_and_verifies() {
    let s = signer();
    let bytes = message(*s.address()).serialize().unwrap();
    let mut rng = CountingRng(0);
    let a = s.sign(&mut rng, &bytes).unwrap();
    let b = s.sign(&mut rng, &bytes).unwrap();
    assert_ne!(a, b);
    a.verify(s.address(), &bytes).unwrap();
    b.verify(s.address(), &bytes).unwrap();
    assert_eq!(
        s.sign(&mut FailingRng, &bytes),
        Err(Error::Crypto(CoreError::Rng))
    );
}

#[test]
fn refuses_to_sign_anything_but_a_v2_message_that_needs_this_signer() {
    let s = signer();
    let good = message(*s.address()).serialize().unwrap();

    assert_eq!(s.sign_deterministic(b""), Err(Error::Truncated));
    assert_eq!(
        s.sign_deterministic(b"please sign in"),
        Err(Error::UnsupportedVersion(b'p'))
    );
    let mut v1 = good.clone();
    v1[0] = 129;
    assert_eq!(
        s.sign_deterministic(&v1),
        Err(Error::UnsupportedVersion(129))
    );
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(s.sign_deterministic(&trailing), Err(Error::TrailingBytes));

    let other = message([3; 32]).serialize().unwrap();
    assert_eq!(s.sign_deterministic(&other), Err(Error::NotASigner));
    // Present in the message, but not as a signer.
    let mut bystander = message([3; 32]);
    bystander.addresses[1] = *s.address();
    let bystander = bystander.serialize().unwrap();
    assert_eq!(s.sign_deterministic(&bystander), Err(Error::NotASigner));
}

#[test]
fn every_truncation_is_an_error() {
    let s = signer();
    let m = message(*s.address());
    let bytes = m.serialize().unwrap();
    for end in 0..bytes.len() {
        assert_eq!(Message::parse(&bytes[..end]), Err(Error::Truncated));
    }
    let tx = Transaction {
        signatures: vec![s.sign_deterministic(&bytes).unwrap()],
        message: m,
    };
    let wire = tx.serialize().unwrap();
    for end in 0..wire.len() {
        assert_eq!(Transaction::parse(&wire[..end]), Err(Error::Truncated));
    }
}

/// Every single-byte change either fails to parse or is preserved exactly. A
/// parser that quietly normalised a message would show the user one thing and
/// sign another.
#[test]
fn no_byte_of_a_message_is_silently_dropped() {
    let bytes = message(*signer().address()).serialize().unwrap();
    for i in 0..bytes.len() {
        for value in 0..=u8::MAX {
            let mut mutated = bytes.clone();
            mutated[i] = value;
            if let Ok(m) = Message::parse(&mutated) {
                assert_eq!(m.serialize().unwrap(), mutated, "byte {i} = {value}");
            }
        }
    }
}

#[test]
fn format_rules_hold_for_built_and_parsed_messages() {
    type Break = fn(&mut Message);
    let cases: [(&str, Break); 13] = [
        ("more than 12 signatures", |m| {
            m.header.num_required_signatures = 13
        }),
        ("no writable fee payer", |m| {
            m.header.num_readonly_signed = 1
        }),
        ("no writable fee payer", |m| {
            m.header.num_required_signatures = 0
        }),
        ("more than 64 addresses", |m| {
            m.addresses = (0..65).map(|i| [i; 32]).collect()
        }),
        ("fewer addresses than the header counts", |m| {
            m.header.num_readonly_unsigned = 3
        }),
        ("duplicate address", |m| m.addresses[2] = m.addresses[0]),
        ("heap size out of range", |m| {
            m.config.heap_size = Some(31 * 1024)
        }),
        ("heap size out of range", |m| {
            m.config.heap_size = Some(32 * 1024 + 1)
        }),
        ("heap size out of range", |m| {
            m.config.heap_size = Some(257 * 1024)
        }),
        ("more than 64 instructions", |m| {
            m.instructions = vec![m.instructions[0].clone(); 65]
        }),
        ("fee payer called as a program", |m| {
            m.instructions[0].program = 0
        }),
        ("account index out of range", |m| {
            m.instructions[0].program = 3
        }),
        ("account index out of range", |m| {
            m.instructions[0].accounts[1] = 3
        }),
    ];
    for (why, f) in cases {
        let mut m = message([3; 32]);
        f(&mut m);
        assert_eq!(m.serialize(), Err(Error::InvalidMessage(why)));
    }

    // Lengths the wire format could only encode by truncating them.
    let mut m = message([3; 32]);
    m.instructions[0].accounts = vec![0; 256];
    assert!(m.serialize().is_err());
    let mut m = message([3; 32]);
    m.instructions[0].data = vec![0; 65_536];
    assert!(m.serialize().is_err());

    // Rules that only exist on the wire. The mask is bytes 4..8.
    let bytes = message([3; 32]).serialize().unwrap();
    for (at, value, why) in [
        (4, bytes[4] & !1, "half a priority fee"),
        (4, bytes[4] | 1 << 5, "unknown configuration bits"),
        (7, 1 << 7, "unknown configuration bits"),
        (2, 1, "no writable fee payer"),
    ] {
        let mut broken = bytes.clone();
        broken[at] = value;
        assert_eq!(Message::parse(&broken), Err(Error::InvalidMessage(why)));
    }
}

#[test]
fn verification_binds_message_address_bump_key_and_signature() {
    let s = signer();
    let bytes = message(*s.address()).serialize().unwrap();
    let good = s.sign_deterministic(&bytes).unwrap();
    good.verify(s.address(), &bytes).unwrap();

    assert_eq!(good.verify(&[1; 32], &bytes), Err(Error::BadSignature));
    let mut other = bytes.clone();
    *other.last_mut().unwrap() ^= 1;
    assert_eq!(good.verify(s.address(), &other), Err(Error::BadSignature));

    let TypedSignature::MlDsa44 {
        bump,
        public_key,
        signature,
    } = good
    else {
        panic!("wrong scheme")
    };
    let make = |bump, public_key: &[u8], signature: &[u8]| TypedSignature::MlDsa44 {
        bump,
        public_key: public_key.to_vec(),
        signature: signature.to_vec(),
    };
    for wrong in (0..=u8::MAX).filter(|b| *b != bump) {
        assert_eq!(
            make(wrong, &public_key, &signature).verify(s.address(), &bytes),
            Err(Error::BadSignature),
            "bump {wrong}"
        );
    }
    let mut key = public_key.clone();
    key[0] ^= 1;
    assert_eq!(
        make(bump, &key, &signature).verify(s.address(), &bytes),
        Err(Error::BadSignature)
    );
    let mut sig = signature.clone();
    sig[0] ^= 1;
    assert_eq!(
        make(bump, &public_key, &sig).verify(s.address(), &bytes),
        Err(Error::BadSignature)
    );
    assert_eq!(
        make(bump, &public_key[1..], &signature).verify(s.address(), &bytes),
        Err(Error::BadLength)
    );
    assert_eq!(
        make(bump, &public_key, &signature[1..]).verify(s.address(), &bytes),
        Err(Error::BadLength)
    );
    // Not verifiable here, and it must not read as valid.
    assert!(TypedSignature::Ed25519([0; 64])
        .verify(s.address(), &bytes)
        .is_err());
}

/// Validators accept any bump that gives an off-curve address, each being a
/// separate address of the same key. A signature for one is void for another.
#[test]
fn a_non_canonical_bump_is_a_separate_valid_address() {
    let s = signer();
    let key_seed = Sha256::new()
        .chain_update(b"solana-ml-dsa-44-key-derive-v1")
        .chain_update(SEED)
        .finalize();
    let (bump, address) = (0..s.bump())
        .rev()
        .find_map(|bump| {
            let address: [u8; 32] = Sha256::new()
                .chain_update(b"typed-signer\x01")
                .chain_update(Sha256::digest(s.public_key()))
                .chain_update([bump])
                .chain_update([0; 32])
                .chain_update(b"ProgramDerivedAddress")
                .finalize()
                .into();
            let bytes = message(address).serialize().unwrap();
            let typed = TypedSignature::MlDsa44 {
                bump,
                public_key: s.public_key().to_vec(),
                signature: MlDsa44Scheme::sign_deterministic(&key_seed, &bytes, &address).unwrap(),
            };
            typed
                .verify(&address, &bytes)
                .is_ok()
                .then_some((bump, address))
        })
        .expect("another bump works");
    assert_ne!(address, *s.address());

    let bytes = message(address).serialize().unwrap();
    let wrong_context = TypedSignature::MlDsa44 {
        bump,
        public_key: s.public_key().to_vec(),
        signature: MlDsa44Scheme::sign_deterministic(&key_seed, &bytes, s.address()).unwrap(),
    };
    assert_eq!(
        wrong_context.verify(&address, &bytes),
        Err(Error::BadSignature)
    );
}

#[test]
fn transactions_need_exactly_one_known_signature_per_signer() {
    let s = signer();
    let m = message(*s.address());
    let bytes = m.serialize().unwrap();
    let signature = s.sign_deterministic(&bytes).unwrap();
    for count in [0, 2] {
        let tx = Transaction {
            message: m.clone(),
            signatures: vec![signature.clone(); count],
        };
        assert_eq!(tx.serialize(), Err(Error::SignatureCount));
    }
    let wire = Transaction {
        message: m,
        signatures: vec![signature],
    }
    .serialize()
    .unwrap();
    let mut unknown = wire.clone();
    unknown[bytes.len()] = 2;
    assert_eq!(Transaction::parse(&unknown), Err(Error::UnknownScheme(2)));
    let mut trailing = wire;
    trailing.push(0);
    assert_eq!(Transaction::parse(&trailing), Err(Error::TrailingBytes));
}

#[test]
fn compile_merges_roles_and_orders_groups() {
    let meta = |b: u8, is_signer, is_writable| AccountMeta {
        address: [b; 32],
        is_signer,
        is_writable,
    };
    let ix = |program, accounts| Instruction {
        program: [program; 32],
        accounts,
        data: vec![],
    };
    let m = Message::compile(
        [50; 32],
        &[
            ix(9, vec![meta(1, false, false), meta(2, true, false)]),
            // 1 becomes writable, 2 stays a read-only signer, the payer stays first
            // although it is named as an ordinary account.
            ix(
                9,
                vec![
                    meta(1, false, true),
                    meta(3, true, true),
                    meta(50, false, false),
                ],
            ),
        ],
        [0; 32],
        Config::default(),
    )
    .unwrap();
    assert_eq!(
        m.addresses,
        [[50; 32], [3; 32], [2; 32], [1; 32], [9; 32]],
        "payer, writable signer, read-only signer, writable, read-only"
    );
    assert_eq!(
        m.header,
        Header {
            num_required_signatures: 3,
            num_readonly_signed: 1,
            num_readonly_unsigned: 1
        }
    );
    assert_eq!(m.instructions[1].accounts, [3, 1, 0]);
    // Account 1 is read-only in the first instruction as written, but the
    // network grants message-wide roles, so that is what a user is shown.
    assert_eq!(
        m.decompile().unwrap()[0].accounts,
        [meta(1, false, true), meta(2, true, false)]
    );
    assert_eq!(Message::parse(&m.serialize().unwrap()), Ok(m));

    let too_many = (1..=64).map(|i| meta(i, false, false)).collect();
    assert!(Message::compile([0; 32], &[ix(1, too_many)], [0; 32], Config::default()).is_err());
    let calls_payer = ix(50, vec![]);
    assert!(Message::compile([50; 32], &[calls_payer], [0; 32], Config::default()).is_err());
}

#[test]
fn address_needs_a_full_length_key() {
    assert_eq!(typed_signer_address(&[0; 1311]), Err(Error::BadLength));
}

/// Anything that is not exactly a transfer must not be shown as one.
#[test]
fn only_an_exact_transfer_is_recognised() {
    let transfer = Transfer {
        from: [1; 32],
        to: [2; 32],
        lamports: 5,
    };
    let good = Instruction::from(transfer);
    assert_eq!(Transfer::from_instruction(&good), Some(transfer));

    let cases: [fn(&mut Instruction); 10] = [
        |ix| ix.program = [1; 32],
        |ix| ix.data[0] = 3,
        |ix| ix.data[3] = 1,
        |ix| ix.data.push(0),
        |ix| ix.data.truncate(11),
        |ix| ix.data.clear(),
        |ix| ix.accounts.truncate(1),
        |ix| ix.accounts.push(ix.accounts[1]),
        |ix| ix.accounts[0].is_signer = false,
        |ix| ix.accounts[1].is_writable = false,
    ];
    for (i, change) in cases.iter().enumerate() {
        let mut ix = good.clone();
        change(&mut ix);
        assert_eq!(Transfer::from_instruction(&ix), None, "case {i}");
    }
}

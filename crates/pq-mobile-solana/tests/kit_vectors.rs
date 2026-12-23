//! Byte-for-byte agreement with `@solana/kit`. See `vectors/README.md`.

use pq_mobile_solana::{
    typed_signer_address, Config, Message, MlDsa44Signer, Transaction, Transfer, TypedSignature,
};
use sha2::{Digest, Sha256};

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn rows(data: &str) -> Vec<Vec<&str>> {
    data.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split_whitespace().collect())
        .collect()
}

fn address_rows() -> Vec<Vec<&'static str>> {
    rows(include_str!("vectors/typed-signer-addresses.txt"))
}

fn signer(index: usize) -> MlDsa44Signer {
    let seed = unhex(address_rows()[index][0]).try_into().unwrap();
    MlDsa44Signer::from_seed(&seed).unwrap()
}

struct Reference {
    name: &'static str,
    signers: Vec<MlDsa44Signer>,
    message: Vec<u8>,
    wire: Vec<u8>,
}

fn transactions() -> Vec<Reference> {
    rows(include_str!("vectors/transactions-v2.txt"))
        .into_iter()
        .map(|r| Reference {
            name: r[0],
            signers: r[1]
                .split(',')
                .map(|i| signer(i.parse().unwrap()))
                .collect(),
            message: unhex(r[2]),
            wire: unhex(r[3]),
        })
        .collect()
}

#[test]
fn seeds_derive_the_same_key_address_and_bump() {
    let rows = address_rows();
    assert_eq!(rows.len(), 32);
    for (i, row) in rows.iter().enumerate() {
        let s = signer(i);
        assert_eq!(
            Sha256::digest(s.public_key())[..],
            unhex(row[2]),
            "public key of seed {i}"
        );
        assert_eq!(s.bump().to_string(), row[3], "bump of seed {i}");
        assert_eq!(s.address()[..], unhex(row[4]), "address of seed {i}");
        assert_eq!(
            typed_signer_address(s.public_key()),
            Ok((*s.address(), s.bump()))
        );
    }
}

#[test]
fn transactions_parse_and_serialize_to_the_same_bytes() {
    let txs = transactions();
    assert_eq!(txs.len(), 5);
    for Reference {
        name,
        message,
        wire,
        ..
    } in txs
    {
        let tx = Transaction::parse(&wire).unwrap();
        assert_eq!(tx.serialize().unwrap(), wire, "{name}");
        assert_eq!(tx.serialized_len(), wire.len(), "{name}");
        assert_eq!(Message::parse(&message).unwrap(), tx.message, "{name}");
        assert_eq!(tx.message.serialize().unwrap(), message, "{name}");
        assert_eq!(tx.message.serialized_len(), message.len(), "{name}");
    }
}

/// Signing the reference message must rebuild the reference transaction. This
/// covers the context string, the signer order and the typed encoding at once.
#[test]
fn signing_reproduces_the_reference_transactions() {
    for Reference {
        name,
        signers,
        message,
        wire,
    } in transactions()
    {
        let mut tx = Transaction::parse(&wire).unwrap();
        for s in &signers {
            let at = tx
                .message
                .signers()
                .iter()
                .position(|a| a == s.address())
                .unwrap();
            let ours = s.sign_deterministic(&message).unwrap();
            assert_eq!(ours, tx.signatures[at], "{name}: signature {at}");
            ours.verify(s.address(), &message).unwrap();
            tx.signatures[at] = ours;
        }
        let ed25519 = tx
            .signatures
            .iter()
            .filter(|s| matches!(s, TypedSignature::Ed25519(_)))
            .count();
        assert_eq!(signers.len() + ed25519, tx.signatures.len(), "{name}");
        assert_eq!(tx.serialize().unwrap(), wire, "{name}");
    }
}

#[test]
fn ids_and_unsigned_transactions_match() {
    let expected = rows(include_str!("vectors/transaction-ids-v2.txt"));
    let transactions = transactions();
    assert_eq!(expected.len(), transactions.len());
    for (row, reference) in expected.iter().zip(transactions) {
        assert_eq!(row[0], reference.name);
        let signed = Transaction::parse(&reference.wire).unwrap();
        assert_eq!(signed.id().unwrap()[..], unhex(row[1]), "{}", row[0]);
        let unsigned = Transaction::unsigned(signed.message);
        assert_eq!(unsigned.serialize().unwrap(), unhex(row[2]), "{}", row[0]);
        assert_eq!(unsigned.id().unwrap()[..], unhex(row[1]), "{}", row[0]);
    }
}

/// Compiling from instructions, not just re-encoding a parsed message.
#[test]
fn compiling_a_transfer_gives_the_reference_message() {
    let Reference {
        name,
        signers,
        message: expected,
        ..
    } = transactions().remove(0);
    assert_eq!(name, "transfer");
    let reference = Message::parse(&expected).unwrap();
    let payer = *signers[0].address();
    let destination = reference.addresses[1];

    let transfer = Transfer {
        from: payer,
        to: destination,
        lamports: 1_000_000,
    };
    let message = Message::compile(
        payer,
        &[transfer.into()],
        reference.lifetime,
        Config {
            compute_unit_limit: Some(10_000),
            loaded_accounts_data_size_limit: Some(65_536),
            ..Config::default()
        },
    )
    .unwrap();
    assert_eq!(message.serialize().unwrap(), expected);
    assert_eq!(
        Transfer::from_instruction(&reference.decompile().unwrap()[0]),
        Some(transfer)
    );
}

/// Decompiling loses nothing a signer should see: compiling the result again
/// gives back every reference message, up to the order of the addresses.
#[test]
fn decompiled_instructions_describe_the_whole_message() {
    for Reference { name, message, .. } in transactions() {
        let original = Message::parse(&message).unwrap();
        let shown = original.decompile().unwrap();
        let again = Message::compile(
            original.addresses[0],
            &shown,
            original.lifetime,
            original.config,
        )
        .unwrap();
        assert_eq!(again.header, original.header, "{name}");
        assert_eq!(again.decompile().unwrap(), shown, "{name}");
        let sorted = |m: &Message| {
            let mut addresses = m.addresses.clone();
            addresses.sort_unstable();
            addresses
        };
        assert_eq!(sorted(&again), sorted(&original), "{name}");
    }
}

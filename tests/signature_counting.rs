//! One key counts once toward a threshold, however its signature is encoded.

use keri_cesr::crypto::digest::{Digest, DigestAlgorithm};
use keri_cesr::crypto::signature::IndexedSignature;
use keri_cesr::crypto::signer::{SignaturePlacement, Signer};
use keri_cesr::crypto::verifier::KeyTransferability;
use keri_cesr::indexer::IndexerCode;
use keri_kel::{Escrow, Kevery, Origin, Processed};
use keri_protocol::attachment::SignedMessageBuilder;
use keri_protocol::event::KeyEvent;
use keri_protocol::event::inception::InceptionBuilder;
use keri_protocol::event::receipt::ReceiptBuilder;
use keri_protocol::event::rotation::RotationBuilder;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::{IdentifierPrefix, PrefixDerivation};
use keri_protocol::stream::Message;
use keri_protocol::threshold::SigningThreshold;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const STAMP: &str = "2021-01-01T00:00:00.000000+00:00";

fn signer(seed: u8, transferability: KeyTransferability) -> TestResult<Signer> {
    Ok(Signer::from_seed(&[seed; 32], transferability)?)
}

fn digest(signer: &Signer) -> TestResult<Digest> {
    Ok(Digest::derive(
        DigestAlgorithm::Blake3_256,
        &signer.verifier().qb64_bytes()?,
    ))
}

fn prefix(signer: &Signer) -> TestResult<IdentifierPrefix> {
    Ok(IdentifierPrefix::from_qb64(&signer.verifier().qb64()?)?)
}

/// One signature at `index`, in every encoding that still verifies at that index.
fn encodings(signer: &Signer, raw: &[u8], index: u32) -> TestResult<Vec<IndexedSignature>> {
    let signature = signer.sign_indexed(raw, SignaturePlacement::both_lists(index))?;
    Ok(vec![
        signer.sign_indexed(raw, SignaturePlacement::current_list(index))?,
        IndexedSignature::from_raw(IndexerCode::ED25519_BIG, index, Some(index), signature.raw())?,
        signer.sign_indexed(raw, SignaturePlacement::both_lists_with_prior(index, index + 1))?,
        signature,
    ])
}

fn message(
    event: &KeyEvent,
    signatures: Vec<IndexedSignature>,
    witness_signatures: Vec<IndexedSignature>,
) -> TestResult<Message> {
    let mut builder = SignedMessageBuilder::new(event.serialized()).controller_signatures(signatures);
    if !witness_signatures.is_empty() {
        builder = builder.witness_signatures(witness_signatures);
    }
    Ok(Message::from_bytes(builder.build()?.as_bytes())?)
}

fn witnesses() -> TestResult<Vec<Signer>> {
    (0..4)
        .map(|index| signer(10 + index, KeyTransferability::NonTransferable))
        .collect()
}

fn witnessed_inception(controller: &Signer, witnesses: &[Signer]) -> TestResult<KeyEvent> {
    Ok(InceptionBuilder::new(vec![controller.verifier().clone()])
        .next_key_digests(vec![digest(&signer(2, KeyTransferability::Transferable)?)?])
        .witnesses(witnesses.iter().map(prefix).collect::<TestResult<_>>()?)
        .witness_threshold(3)
        .prefix_derivation(PrefixDerivation::Blake3_256)
        .build()?)
}

#[test]
fn one_witness_does_not_meet_a_threshold_of_three() -> TestResult {
    let now = Timestamp::parse(STAMP)?;
    let controller = signer(1, KeyTransferability::Transferable)?;
    let witnesses = witnesses()?;
    let inception = witnessed_inception(&controller, &witnesses)?;
    let signature = controller.sign_indexed(inception.raw(), SignaturePlacement::both_lists(0))?;
    let first = witnesses.first().ok_or("no witness")?;
    let offered = message(&inception, vec![signature], encodings(first, inception.raw(), 0)?)?;

    let mut kevery = Kevery::new();
    assert_eq!(
        kevery.process(&offered, &now)?,
        Processed::Escrowed(Escrow::PartiallyWitnessed)
    );
    assert_eq!(kevery.process_escrows(&now)?, 0);
    assert!(kevery.kever(inception.identifier())?.is_none());
    Ok(())
}

#[test]
fn one_witness_receipt_does_not_fully_witness_an_owned_event() -> TestResult {
    let now = Timestamp::parse(STAMP)?;
    let controller = signer(1, KeyTransferability::Transferable)?;
    let witnesses = witnesses()?;
    let inception = witnessed_inception(&controller, &witnesses)?;
    let signature = controller.sign_indexed(inception.raw(), SignaturePlacement::both_lists(0))?;
    let first = witnesses.first().ok_or("no witness")?;
    let receipt = ReceiptBuilder::new(inception.identifier().clone(), 0, inception.said()).build()?;
    let receipt = SignedMessageBuilder::new(receipt.serialized())
        .witness_signatures(encodings(first, inception.raw(), 0)?)
        .build()?;

    let mut kevery = Kevery::new().owning([inception.identifier().clone()]);
    assert_eq!(
        kevery.process_from(&message(&inception, vec![signature], Vec::new())?, Origin::Local, &now)?,
        Processed::Accepted
    );
    kevery.process(&Message::from_bytes(receipt.as_bytes())?, &now)?;
    kevery.process_escrows(&now)?;
    let logged = kevery.logged(inception.identifier(), 0)?.ok_or("no inception")?;
    assert_eq!(logged.witness_signatures().len(), 1);
    assert!(!kevery.fully_witnessed(inception.identifier(), 0)?);
    Ok(())
}

#[test]
fn one_key_does_not_meet_a_threshold_of_two() -> TestResult {
    let now = Timestamp::parse(STAMP)?;
    let keys: Vec<Signer> = (1..=3)
        .map(|seed| signer(seed, KeyTransferability::Transferable))
        .collect::<TestResult<_>>()?;
    let next: Vec<Signer> = (5..=7)
        .map(|seed| signer(seed, KeyTransferability::Transferable))
        .collect::<TestResult<_>>()?;
    let inception = InceptionBuilder::new(keys.iter().map(|key| key.verifier().clone()).collect())
        .signing_threshold(SigningThreshold::from_sith("2")?)
        .next_key_digests(next.iter().map(digest).collect::<TestResult<_>>()?)
        .next_threshold(SigningThreshold::from_sith("2")?)
        .prefix_derivation(PrefixDerivation::Blake3_256)
        .build()?;
    let first = keys.first().ok_or("no key")?;

    // One of three keys, in every encoding, does not incept.
    let mut kevery = Kevery::new();
    let alone = message(&inception, encodings(first, inception.raw(), 0)?, Vec::new())?;
    assert_eq!(
        kevery.process(&alone, &now)?,
        Processed::Escrowed(Escrow::PartiallySigned)
    );
    assert_eq!(kevery.process_escrows(&now)?, 0);

    let second = keys.get(1).ok_or("no key")?;
    let signed = vec![
        first.sign_indexed(inception.raw(), SignaturePlacement::both_lists(0))?,
        second.sign_indexed(inception.raw(), SignaturePlacement::both_lists(1))?,
    ];
    let mut kevery = Kevery::new();
    assert_eq!(
        kevery.process(&message(&inception, signed, Vec::new())?, &now)?,
        Processed::Accepted
    );

    // One of the three committed keys, in every encoding, does not rotate.
    let holder = next.first().ok_or("no next key")?;
    let rotation = RotationBuilder::new(
        inception.identifier().clone(),
        inception.said(),
        1,
        vec![holder.verifier().clone()],
    )
    .signing_threshold(SigningThreshold::from_sith("1")?)
    .next_key_digests(vec![digest(&signer(8, KeyTransferability::Transferable)?)?])
    .next_threshold(SigningThreshold::from_sith("1")?)
    .build()?;
    let alone = message(&rotation, encodings(holder, rotation.raw(), 0)?, Vec::new())?;
    assert_eq!(
        kevery.process(&alone, &now)?,
        Processed::Escrowed(Escrow::PartiallySigned)
    );
    assert_eq!(kevery.process_escrows(&now)?, 0);
    let kever = kevery.kever(inception.identifier())?.ok_or("no log")?;
    assert_eq!(kever.sequence_number(), 0);
    Ok(())
}

#[test]
fn a_rotation_from_elsewhere_cannot_cut_an_owned_witness() -> TestResult {
    let now = Timestamp::parse(STAMP)?;
    let controller = signer(1, KeyTransferability::Transferable)?;
    let next = signer(2, KeyTransferability::Transferable)?;
    let witness = prefix(&signer(10, KeyTransferability::NonTransferable)?)?;
    let inception = InceptionBuilder::new(vec![controller.verifier().clone()])
        .next_key_digests(vec![digest(&next)?])
        .witnesses(vec![witness.clone()])
        .witness_threshold(1)
        .prefix_derivation(PrefixDerivation::Blake3_256)
        .build()?;
    let rotation = RotationBuilder::new(
        inception.identifier().clone(),
        inception.said(),
        1,
        vec![next.verifier().clone()],
    )
    .next_key_digests(vec![digest(&signer(3, KeyTransferability::Transferable)?)?])
    .witnesses(vec![witness.clone()])
    .witness_cuts(vec![witness.clone()])
    .witness_threshold(0)
    .build()?;
    let incepting = message(
        &inception,
        vec![controller.sign_indexed(inception.raw(), SignaturePlacement::both_lists(0))?],
        Vec::new(),
    )?;
    let rotating = message(
        &rotation,
        vec![next.sign_indexed(rotation.raw(), SignaturePlacement::both_lists(0))?],
        Vec::new(),
    )?;

    let mut kevery = Kevery::new().owning([witness]);
    assert_eq!(
        kevery.process_from(&incepting, Origin::Local, &now)?,
        Processed::Accepted
    );
    assert_eq!(kevery.process(&rotating, &now)?, Processed::Escrowed(Escrow::Misfit));
    assert_eq!(
        kevery.process_from(&rotating, Origin::Local, &now)?,
        Processed::Accepted
    );
    Ok(())
}

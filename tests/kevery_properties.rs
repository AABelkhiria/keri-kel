//! Property coverage for log processing: what arrives in any order ends in the same place.

use keri_cesr::crypto::digest::{Digest, DigestAlgorithm};
use keri_cesr::crypto::signer::{SignaturePlacement, Signer};
use keri_cesr::crypto::verifier::KeyTransferability;
use keri_kel::{Kevery, Origin, Processed};
use keri_protocol::attachment::SignedMessageBuilder;
use keri_protocol::event::inception::InceptionBuilder;
use keri_protocol::event::receipt::ReceiptBuilder;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::{IdentifierPrefix, PrefixDerivation};
use keri_protocol::stream::Message;
use proptest::{prelude::*, test_runner::TestCaseError};

const STAMP: &str = "2021-01-01T00:00:00.000000+00:00";
const WITNESSES: usize = 4;

fn fail<T, E: core::fmt::Display>(result: Result<T, E>) -> Result<T, TestCaseError> {
    result.map_err(|error| TestCaseError::fail(error.to_string()))
}

fn signer(seed: u8, transferability: KeyTransferability) -> Result<Signer, TestCaseError> {
    fail(Signer::from_seed(&[seed; 32], transferability))
}

/// A witnessed inception carrying no witness signature, and one receipt per witness.
fn messages(threshold: u32) -> Result<(IdentifierPrefix, Message, Vec<Message>), TestCaseError> {
    let controller = signer(1, KeyTransferability::Transferable)?;
    let next = signer(2, KeyTransferability::Transferable)?;
    let witnesses: Vec<Signer> = (0..WITNESSES)
        .map(|index| {
            signer(
                10 + u8::try_from(index).unwrap_or(0),
                KeyTransferability::NonTransferable,
            )
        })
        .collect::<Result<_, _>>()?;
    let prefixes: Vec<IdentifierPrefix> = witnesses
        .iter()
        .map(|witness| fail(witness.verifier().qb64()).and_then(|text| fail(IdentifierPrefix::from_qb64(&text))))
        .collect::<Result<_, _>>()?;
    let inception = fail(
        InceptionBuilder::new(vec![controller.verifier().clone()])
            .next_key_digests(vec![Digest::derive(
                DigestAlgorithm::Blake3_256,
                &fail(next.verifier().qb64_bytes())?,
            )])
            .witnesses(prefixes)
            .witness_threshold(threshold)
            .prefix_derivation(PrefixDerivation::Blake3_256)
            .build(),
    )?;
    let signature = fail(controller.sign_indexed(inception.raw(), SignaturePlacement::both_lists(0)))?;
    let event = fail(
        SignedMessageBuilder::new(inception.serialized())
            .controller_signatures(vec![signature])
            .build(),
    )?;
    let receipt = fail(ReceiptBuilder::new(inception.identifier().clone(), 0, inception.said()).build())?;
    let mut receipts = Vec::new();
    for (index, witness) in witnesses.iter().enumerate() {
        let placement = SignaturePlacement::both_lists(u32::try_from(index).unwrap_or(0));
        let signature = fail(witness.sign_indexed(inception.raw(), placement))?;
        let bytes = fail(
            SignedMessageBuilder::new(receipt.serialized())
                .witness_signatures(vec![signature])
                .build(),
        )?;
        receipts.push(fail(Message::from_bytes(bytes.as_bytes()))?);
    }
    Ok((
        inception.identifier().clone(),
        fail(Message::from_bytes(event.as_bytes()))?,
        receipts,
    ))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Whether the receipts arrive before the event, after it, or interleaved, once escrows are
    /// processed the event is accepted exactly when enough witnesses receipted it, and it holds
    /// every receipted witness signature.
    #[test]
    fn arrival_order_does_not_change_the_outcome(
        threshold in 1_u32..=4,
        receipted in prop::collection::btree_set(0_usize..WITNESSES, 0..=WITNESSES),
        event_position in 0_usize..=WITNESSES,
    ) {
        let now = fail(Timestamp::parse(STAMP))?;
        let (identifier, event, receipts) = messages(threshold)?;
        let chosen: Vec<&Message> = receipts
            .iter()
            .enumerate()
            .filter(|(index, _)| receipted.contains(index))
            .map(|(_, receipt)| receipt)
            .collect();
        let position = event_position.min(chosen.len());
        let mut kevery = Kevery::new();
        for (index, receipt) in chosen.iter().enumerate() {
            if index == position {
                fail(kevery.process(&event, &now))?;
                fail(kevery.process_escrows(&now))?;
            }
            fail(kevery.process(receipt, &now))?;
            fail(kevery.process_escrows(&now))?;
        }
        if position == chosen.len() {
            fail(kevery.process(&event, &now))?;
            fail(kevery.process_escrows(&now))?;
        }

        let enough = u32::try_from(receipted.len()).unwrap_or(u32::MAX) >= threshold;
        prop_assert_eq!(fail(kevery.kever(&identifier))?.is_some(), enough);
        if enough {
            let logged = fail(kevery.logged(&identifier, 0))?.ok_or_else(|| TestCaseError::fail("no logged inception"))?;
            prop_assert_eq!(logged.witness_signatures().len(), receipted.len());
            prop_assert_eq!(fail(kevery.escrowed_event_count())?, 0);
        } else {
            prop_assert_eq!(fail(kevery.escrowed_event_count())?, 1);
        }
    }

    /// Offering an accepted event again, any number of times, never changes what is held.
    #[test]
    fn duplicates_are_idempotent(repeats in 1_usize..5) {
        let now = fail(Timestamp::parse(STAMP))?;
        let (identifier, event, receipts) = messages(1)?;
        let mut kevery = Kevery::new();
        for receipt in &receipts {
            fail(kevery.process(receipt, &now))?;
        }
        fail(kevery.process(&event, &now))?;
        fail(kevery.process_escrows(&now))?;
        let before = fail(kevery.logged(&identifier, 0))?;
        prop_assert!(before.is_some());
        for _ in 0..repeats {
            prop_assert_eq!(fail(kevery.process(&event, &now))?, Processed::Duplicate);
        }
        prop_assert_eq!(fail(kevery.logged(&identifier, 0))?, before);
    }
    /// An owned inception is accepted at once, and with the same receipts ends holding what a
    /// strict log holds once it accepts the event; short of the threshold only the owned log holds
    /// it, not yet fully witnessed.
    #[test]
    fn an_owned_event_ends_where_a_strict_one_does(
        threshold in 1_u32..=4,
        receipted in prop::collection::btree_set(0_usize..WITNESSES, 0..=WITNESSES),
    ) {
        let now = fail(Timestamp::parse(STAMP))?;
        let (identifier, event, receipts) = messages(threshold)?;
        let mut strict = Kevery::new();
        let mut owning = Kevery::new().owning([identifier.clone()]);
        fail(strict.process(&event, &now))?;
        prop_assert_eq!(fail(owning.process_from(&event, Origin::Local, &now))?, Processed::Accepted);
        for (_, receipt) in receipts.iter().enumerate().filter(|(index, _)| receipted.contains(index)) {
            fail(strict.process(receipt, &now))?;
            fail(strict.process_escrows(&now))?;
            prop_assert_eq!(fail(owning.process(receipt, &now))?, Processed::Receipted);
            fail(owning.process_escrows(&now))?;
        }

        let enough = u32::try_from(receipted.len()).unwrap_or(u32::MAX) >= threshold;
        prop_assert_eq!(fail(owning.fully_witnessed(&identifier, 0))?, enough);
        prop_assert_eq!(fail(strict.fully_witnessed(&identifier, 0))?, enough);
        prop_assert_eq!(fail(owning.escrowed_event_count())?, 0);
        let held = fail(owning.logged(&identifier, 0))?.ok_or_else(|| TestCaseError::fail("no owned inception"))?;
        prop_assert_eq!(held.witness_signatures().len(), receipted.len());
        if enough {
            prop_assert_eq!(fail(owning.kever(&identifier))?, fail(strict.kever(&identifier))?);
            let accepted = fail(strict.logged(&identifier, 0))?.ok_or_else(|| TestCaseError::fail("no strict inception"))?;
            let sorted = |signatures: &[keri_cesr::crypto::signature::IndexedSignature]| {
                let mut indices: Vec<u32> = signatures.iter().map(keri_cesr::crypto::signature::IndexedSignature::index).collect();
                indices.sort_unstable();
                indices
            };
            prop_assert_eq!(held.signatures(), accepted.signatures());
            prop_assert_eq!(sorted(held.witness_signatures()), sorted(accepted.witness_signatures()));
        } else {
            prop_assert!(fail(strict.kever(&identifier))?.is_none());
        }
    }

    /// With nothing owned, where a message came from changes nothing.
    #[test]
    fn origin_does_not_matter_when_nothing_is_owned(
        threshold in 1_u32..=4,
        receipted in prop::collection::btree_set(0_usize..WITNESSES, 0..=WITNESSES),
        event_position in 0_usize..=WITNESSES,
    ) {
        let now = fail(Timestamp::parse(STAMP))?;
        let (identifier, event, receipts) = messages(threshold)?;
        let mut stream: Vec<&Message> = receipts
            .iter()
            .enumerate()
            .filter(|(index, _)| receipted.contains(index))
            .map(|(_, receipt)| receipt)
            .collect();
        stream.insert(event_position.min(stream.len()), &event);
        let mut remote = Kevery::new();
        let mut local = Kevery::new();
        for message in stream {
            prop_assert_eq!(
                fail(local.process_from(message, Origin::Local, &now))?,
                fail(remote.process(message, &now))?
            );
            prop_assert_eq!(fail(local.process_escrows(&now))?, fail(remote.process_escrows(&now))?);
        }
        prop_assert_eq!(fail(local.kever(&identifier))?, fail(remote.kever(&identifier))?);
        prop_assert_eq!(fail(local.logged(&identifier, 0))?, fail(remote.logged(&identifier, 0))?);
        prop_assert_eq!(fail(local.escrowed_event_count())?, fail(remote.escrowed_event_count())?);
        prop_assert_eq!(fail(local.waiting_receipt_count())?, fail(remote.waiting_receipt_count())?);
    }
}

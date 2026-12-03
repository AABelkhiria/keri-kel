//! Ingesting a whole stream ends where offering its messages one by one does.

mod support;

use std::error::Error;

use keri_cesr::crypto::digest::{Digest, DigestAlgorithm};
use keri_cesr::crypto::signer::{SignaturePlacement, Signer};
use keri_cesr::crypto::verifier::KeyTransferability;
use keri_kel::{Escrow, EscrowStore, IngestError, KelError, Kevery, KeyEventFields, Origin, Processed};
use keri_protocol::attachment::SignedMessageBuilder;
use keri_protocol::event::KeyEvent;
use keri_protocol::event::exchange::ExchangeBuilder;
use keri_protocol::event::inception::InceptionBuilder;
use keri_protocol::event::interaction::InteractionBuilder;
use keri_protocol::event::receipt::ReceiptBuilder;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::{IdentifierPrefix, PrefixDerivation};
use keri_protocol::stream::{Message, StreamError};
use proptest::{prelude::*, test_runner::TestCaseError};
use serde::Deserialize;
use support::{REFERENCE_SHA, Scenario, decode_hex, held, kevery_for, replay};

const STAMP: &str = "2021-01-01T00:00:00.000000+00:00";
const WITNESSES: usize = 4;
const REASONS: [Escrow; 7] = [
    Escrow::OutOfOrder,
    Escrow::PartiallySigned,
    Escrow::PartiallyWitnessed,
    Escrow::PartiallyDelegated,
    Escrow::LikelyDuplicitous,
    Escrow::Misfit,
    Escrow::Delegable,
];

/// Messages, each as its bytes.
type Messages = Vec<Vec<u8>>;

#[derive(Debug, Deserialize)]
struct Fixture {
    reference_sha: String,
    now: String,
    scenarios: Vec<Scenario>,
}

fn fixtures() -> Result<Vec<Fixture>, Box<dyn Error>> {
    [
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/kevery-keripy/v1.json")),
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/out-of-order-keripy/v1.json"
        )),
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/delegation-keripy/v1.json"
        )),
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/recovery-keripy/v1.json")),
    ]
    .into_iter()
    .map(|json| {
        let fixture: Fixture = serde_json::from_str(json)?;
        assert_eq!(fixture.reference_sha, REFERENCE_SHA);
        Ok(fixture)
    })
    .collect()
}

/// A scenario's messages, in order, without its approvals and clock steps.
fn scenario_messages(scenario: &Scenario) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    scenario
        .steps
        .iter()
        .filter(|step| step.approve.is_none() && step.advance_seconds.is_none())
        .map(|step| decode_hex(&step.raw_hex))
        .collect()
}

fn identifiers(scenario: &Scenario) -> Vec<String> {
    let mut identifiers: Vec<String> = scenario
        .steps
        .iter()
        .flat_map(|step| step.after.states.iter().map(|state| state.identifier.clone()))
        .collect();
    identifiers.sort();
    identifiers.dedup();
    identifiers
}

/// What offering each message, then one escrow pass, gives: accepted on offer, and refused.
fn one_by_one(
    kevery: &mut Kevery,
    messages: &[Vec<u8>],
    origin: Origin,
    now: &Timestamp,
) -> Result<(usize, usize), Box<dyn Error>> {
    let (mut accepted, mut refused) = (0, 0);
    for bytes in messages {
        match kevery.process_from(&Message::from_bytes(bytes)?, origin, now) {
            Ok(Processed::Accepted) => accepted += 1,
            Ok(_) => {}
            Err(error @ KelError::Store { .. }) => return Err(error.into()),
            Err(_) => refused += 1,
        }
    }
    kevery.process_escrows(now)?;
    kevery.process_escrow_delegables(now)?;
    Ok((accepted, refused))
}

fn assert_same(left: &Kevery, right: &Kevery, identifiers: &[String], context: &str) -> Result<(), Box<dyn Error>> {
    for identifier in identifiers {
        assert_eq!(
            held(left, identifier)?,
            held(right, identifier)?,
            "{context}: {identifier}"
        );
    }
    assert_eq!(left.escrowed_event_count()?, right.escrowed_event_count()?, "{context}");
    for reason in REASONS {
        assert_eq!(
            left.store().escrowed_for(reason)?,
            right.store().escrowed_for(reason)?,
            "{context}: {reason:?}"
        );
    }
    assert_eq!(
        left.waiting_receipt_count()?,
        right.waiting_receipt_count()?,
        "{context}"
    );
    assert_eq!(left.escrowed_reply_count()?, right.escrowed_reply_count()?, "{context}");
    assert_eq!(left.escrowed_query_count()?, right.escrowed_query_count()?, "{context}");
    Ok(())
}

/// Every message of every scenario, concatenated into one stream, ends where offering them one by
/// one with a single escrow pass after them ends.
#[test]
fn a_stream_ends_where_its_messages_offered_one_by_one_end() -> Result<(), Box<dyn Error>> {
    let mut scenarios = 0;
    for fixture in fixtures()? {
        let now = Timestamp::parse(&fixture.now)?;
        for scenario in &fixture.scenarios {
            scenarios += 1;
            let messages = scenario_messages(scenario)?;
            let mut ingesting = kevery_for(scenario)?;
            let mut offering = kevery_for(scenario)?;
            let ingested = ingesting.ingest(&messages.concat(), Origin::Remote, &now)?;
            let (accepted, refused) = one_by_one(&mut offering, &messages, Origin::Remote, &now)?;
            assert_eq!(ingested.messages(), messages.len(), "{}", scenario.name);
            assert_eq!(ingested.accepted(), accepted, "{}", scenario.name);
            assert_eq!(ingested.refused().len(), refused, "{}", scenario.name);
            assert!(ingested.unhandled().is_empty(), "{}", scenario.name);
            assert_same(&ingesting, &offering, &identifiers(scenario), &scenario.name)?;
        }
    }
    assert!(scenarios > 10);
    Ok(())
}

/// The scenarios replay as they do elsewhere, so the streams above are made of what keripy saw.
#[test]
fn the_scenarios_ingested_replay_as_keripy_did() -> Result<(), Box<dyn Error>> {
    for fixture in fixtures()? {
        let now = Timestamp::parse(&fixture.now)?;
        assert!(replay(&fixture.scenarios, &now, |kevery| kevery)? > 0);
    }
    Ok(())
}

fn out_of_order(name: &str) -> Result<(Timestamp, Messages), Box<dyn Error>> {
    let fixtures = fixtures()?;
    let fixture = fixtures.get(1).ok_or("no out-of-order fixture")?;
    let scenario = fixture
        .scenarios
        .iter()
        .find(|scenario| scenario.name == name)
        .ok_or("no such scenario")?;
    Ok((Timestamp::parse(&fixture.now)?, scenario_messages(scenario)?))
}

/// A log of three events in order: inception, then two interactions.
fn log_in_order() -> Result<(Timestamp, IdentifierPrefix, Messages), Box<dyn Error>> {
    let (now, messages) = out_of_order("gap_in_a_known_log")?;
    let [inception, second, first] = <[Vec<u8>; 3]>::try_from(messages).map_err(|_| "not three messages")?;
    let identifier = KeyEventFields::read(Message::from_bytes(&inception)?.event())?
        .identifier()
        .clone();
    Ok((now, identifier, vec![inception, first, second]))
}

fn sequence_number(kevery: &Kevery, identifier: &IdentifierPrefix) -> Result<Option<u128>, Box<dyn Error>> {
    Ok(kevery.kever(identifier)?.map(|kever| kever.sequence_number()))
}

/// A stream that does not parse is refused whole, and nothing in it is processed.
#[test]
fn a_stream_that_does_not_parse_changes_nothing() -> Result<(), Box<dyn Error>> {
    let (now, identifier, messages) = log_in_order()?;
    let [inception, first, second] = <[Vec<u8>; 3]>::try_from(messages).map_err(|_| "not three messages")?;
    let body = Message::from_bytes(&second)?.event().raw().len();
    assert!(second.len() > body + 8, "the last message carries attachments");
    let head = [first.as_slice(), &second].concat();
    let cut_in_body = head.get(..first.len() + body / 2).ok_or("short")?;
    let cut_in_attachments = head
        .get(..first.len() + body + (second.len() - body) / 2)
        .ok_or("short")?;

    let mut kevery = Kevery::new();
    kevery.ingest(&inception, Origin::Remote, &now)?;
    let before = held(&kevery, &identifier.qb64()?)?;
    for stream in [&b"garbage"[..], b"{\"v\":", cut_in_body, cut_in_attachments] {
        let result = kevery.ingest(stream, Origin::Remote, &now);
        assert!(matches!(result, Err(IngestError::Stream { .. })), "got {result:?}");
        assert_eq!(held(&kevery, &identifier.qb64()?)?, before);
        assert_eq!(kevery.escrowed_event_count()?, 0);
        assert_eq!(kevery.waiting_receipt_count()?, 0);
    }
    Ok(())
}

/// A stream cut exactly between two messages parses: the messages before the cut are processed,
/// and the caller learns what is missing only from the log.
#[test]
fn a_stream_cut_between_messages_is_ingested_short() -> Result<(), Box<dyn Error>> {
    let (now, identifier, messages) = log_in_order()?;
    let mut whole = Kevery::new();
    let ingested = whole.ingest(&messages.concat(), Origin::Remote, &now)?;
    assert_eq!(ingested.accepted(), 3);
    assert_eq!(sequence_number(&whole, &identifier)?, Some(2));

    let mut cut = Kevery::new();
    let ingested = cut.ingest(&messages.get(..2).ok_or("short")?.concat(), Origin::Remote, &now)?;
    assert_eq!(ingested.messages(), 2);
    assert_eq!(ingested.accepted(), 2);
    assert!(ingested.refused().is_empty());
    assert_eq!(sequence_number(&cut, &identifier)?, Some(1));
    Ok(())
}

#[test]
fn an_empty_stream_is_refused() -> Result<(), Box<dyn Error>> {
    let now = Timestamp::parse(STAMP)?;
    let mut kevery = Kevery::new();
    let result = kevery.ingest(b"", Origin::Remote, &now);
    assert!(
        matches!(
            result,
            Err(IngestError::Stream {
                source: StreamError::EmptyInput
            })
        ),
        "got {result:?}"
    );
    let error = result.err().ok_or("accepted")?;
    assert!(error.source().is_some());
    assert_eq!(error.to_string(), "stream could not be parsed");
    Ok(())
}

/// Out-of-order events are escrowed and released by the final escrow pass.
#[test]
fn the_final_pass_releases_what_the_stream_completes() -> Result<(), Box<dyn Error>> {
    let (now, messages) = out_of_order("log_in_reverse")?;
    let mut kevery = Kevery::new();
    let ingested = kevery.ingest(&messages.concat(), Origin::Remote, &now)?;
    assert_eq!(ingested.count(Processed::Escrowed(Escrow::OutOfOrder)), 3);
    assert_eq!(ingested.escrowed(), 3);
    assert_eq!(ingested.accepted(), 1);
    assert_eq!(ingested.released(), 3);
    assert_eq!(kevery.escrowed_event_count()?, 0);
    Ok(())
}

fn fail<T, E: core::fmt::Display>(result: Result<T, E>) -> Result<T, TestCaseError> {
    result.map_err(|error| TestCaseError::fail(error.to_string()))
}

fn built<T>(result: Result<T, TestCaseError>) -> Result<T, Box<dyn Error>> {
    result.map_err(|error| error.to_string().into())
}

fn signer(seed: u8, transferability: KeyTransferability) -> Result<Signer, TestCaseError> {
    fail(Signer::from_seed(&[seed; 32], transferability))
}

fn signed(event: &KeyEvent, signer: &Signer) -> Result<Vec<u8>, TestCaseError> {
    let signature = fail(signer.sign_indexed(event.raw(), SignaturePlacement::both_lists(0)))?;
    let bytes = fail(
        SignedMessageBuilder::new(event.serialized())
            .controller_signatures(vec![signature])
            .build(),
    )?;
    Ok(bytes.as_bytes().to_vec())
}

fn witness_prefixes() -> Result<(Vec<Signer>, Vec<IdentifierPrefix>), TestCaseError> {
    let witnesses: Vec<Signer> = (0..WITNESSES)
        .map(|index| {
            signer(
                10 + u8::try_from(index).unwrap_or(0),
                KeyTransferability::NonTransferable,
            )
        })
        .collect::<Result<_, _>>()?;
    let prefixes = witnesses
        .iter()
        .map(|witness| fail(witness.verifier().qb64()).and_then(|text| fail(IdentifierPrefix::from_qb64(&text))))
        .collect::<Result<_, _>>()?;
    Ok((witnesses, prefixes))
}

/// An inception by `controller` with `witnesses` and `threshold`.
fn inception(controller: &Signer, witnesses: Vec<IdentifierPrefix>, threshold: u32) -> Result<KeyEvent, TestCaseError> {
    let next = signer(2, KeyTransferability::Transferable)?;
    fail(
        InceptionBuilder::new(vec![controller.verifier().clone()])
            .next_key_digests(vec![Digest::derive(
                DigestAlgorithm::Blake3_256,
                &fail(next.verifier().qb64_bytes())?,
            )])
            .witnesses(witnesses)
            .witness_threshold(threshold)
            .prefix_derivation(PrefixDerivation::Blake3_256)
            .build(),
    )
}

/// A witnessed inception carrying no witness signature, and one receipt per witness.
fn witnessed(threshold: u32) -> Result<(IdentifierPrefix, Vec<u8>, Messages), TestCaseError> {
    let controller = signer(1, KeyTransferability::Transferable)?;
    let (witnesses, prefixes) = witness_prefixes()?;
    let inception = inception(&controller, prefixes, threshold)?;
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
        receipts.push(bytes.as_bytes().to_vec());
    }
    Ok((
        inception.identifier().clone(),
        signed(&inception, &controller)?,
        receipts,
    ))
}

/// An unwitnessed inception, then an interaction signed by the wrong key and again by the right one.
fn badly_signed() -> Result<(IdentifierPrefix, Messages), TestCaseError> {
    let controller = signer(1, KeyTransferability::Transferable)?;
    let stranger = signer(3, KeyTransferability::Transferable)?;
    let inception = inception(&controller, Vec::new(), 0)?;
    let identifier = inception.identifier().clone();
    let interaction = fail(InteractionBuilder::new(identifier.clone(), inception.said(), 1).build())?;
    let messages = vec![
        signed(&inception, &controller)?,
        signed(&interaction, &stranger)?,
        signed(&interaction, &controller)?,
    ];
    Ok((identifier, messages))
}

/// A message refused outright is reported with why, and the messages after it are processed.
#[test]
fn a_refused_message_is_reported_and_the_rest_processed() -> Result<(), Box<dyn Error>> {
    let now = Timestamp::parse(STAMP)?;
    let (identifier, messages) = built(badly_signed())?;
    let mut kevery = Kevery::new();
    let ingested = kevery.ingest(&messages.concat(), Origin::Remote, &now)?;
    assert_eq!(ingested.messages(), 3);
    assert_eq!(ingested.accepted(), 2);
    let [refused] = ingested.refused() else {
        return Err(format!("refused {:?}", ingested.refused()).into());
    };
    assert_eq!(refused.index(), 1);
    assert!(matches!(refused.error(), KelError::NoVerifiedSignatures), "{refused:?}");
    let first = Message::from_bytes(messages.get(1).ok_or("short")?)?;
    assert_eq!(refused.said(), first.event().said());
    assert_eq!(sequence_number(&kevery, &identifier)?, Some(1));
    Ok(())
}

/// A message of a kind this crate does not process is handed back, neither refused nor counted
/// as an outcome.
#[test]
fn an_exchange_message_is_handed_back() -> Result<(), Box<dyn Error>> {
    let now = Timestamp::parse(STAMP)?;
    let (identifier, messages) = built(badly_signed())?;
    let exchange = ExchangeBuilder::new("/ipex/apply", identifier.clone(), identifier.clone(), now.clone()).build()?;
    let first = messages.first().ok_or("short")?;
    let stream = [first.as_slice(), exchange.raw()].concat();
    let mut kevery = Kevery::new();
    let ingested = kevery.ingest(&stream, Origin::Remote, &now)?;
    assert_eq!(ingested.messages(), 2);
    assert_eq!(ingested.accepted(), 1);
    assert!(ingested.refused().is_empty());
    let [unhandled] = ingested.unhandled() else {
        return Err("not one unhandled message".into());
    };
    assert_eq!(unhandled.event().raw(), exchange.raw());
    assert_eq!(ingested.into_unhandled().len(), 1);
    Ok(())
}

/// Origin is passed on: an owned identifier's event is accepted from a local stream and kept
/// aside as a misfit from elsewhere.
#[test]
fn origin_is_passed_on() -> Result<(), Box<dyn Error>> {
    let now = Timestamp::parse(STAMP)?;
    let (identifier, event, _) = built(witnessed(1))?;
    let mut local = Kevery::new().owning([identifier.clone()]);
    let ingested = local.ingest(&event, Origin::Local, &now)?;
    assert_eq!(ingested.accepted(), 1);
    let mut remote = Kevery::new().owning([identifier.clone()]);
    let ingested = remote.ingest(&event, Origin::Remote, &now)?;
    assert_eq!(ingested.count(Processed::Escrowed(Escrow::Misfit)), 1);
    assert!(remote.kever(&identifier)?.is_none());
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Whether the receipts come before the event, after it or around it, ingesting the stream
    /// ends where offering its messages one by one, then one escrow pass, ends.
    #[test]
    fn ingesting_matches_offering_in_any_arrival_order(
        threshold in 1_u32..=4,
        receipted in prop::collection::btree_set(0_usize..WITNESSES, 0..=WITNESSES),
        event_position in 0_usize..=WITNESSES,
    ) {
        let now = fail(Timestamp::parse(STAMP))?;
        let (identifier, event, receipts) = witnessed(threshold)?;
        let mut messages: Vec<Vec<u8>> = receipts
            .into_iter()
            .enumerate()
            .filter(|(index, _)| receipted.contains(index))
            .map(|(_, receipt)| receipt)
            .collect();
        messages.insert(event_position.min(messages.len()), event);
        let mut ingesting = Kevery::new();
        let mut offering = Kevery::new();
        let ingested = fail(ingesting.ingest(&messages.concat(), Origin::Remote, &now))?;
        let (accepted, refused) = fail(one_by_one(&mut offering, &messages, Origin::Remote, &now))?;
        prop_assert_eq!(ingested.messages(), messages.len());
        prop_assert_eq!(ingested.accepted(), accepted);
        prop_assert_eq!(ingested.refused().len(), refused);
        prop_assert_eq!(
            ingested.accepted() + ingested.receipted() + ingested.escrowed(),
            messages.len()
        );
        prop_assert_eq!(fail(ingesting.kever(&identifier))?, fail(offering.kever(&identifier))?);
        prop_assert_eq!(fail(ingesting.logged(&identifier, 0))?, fail(offering.logged(&identifier, 0))?);
        prop_assert_eq!(fail(ingesting.escrowed_event_count())?, fail(offering.escrowed_event_count())?);
        prop_assert_eq!(fail(ingesting.waiting_receipt_count())?, fail(offering.waiting_receipt_count())?);
        let enough = u32::try_from(receipted.len()).unwrap_or(u32::MAX) >= threshold;
        prop_assert_eq!(fail(ingesting.kever(&identifier))?.is_some(), enough);
    }
}

/// A message whose kind is unknown to the protocol, such as a TEL registry rotation, is handed back.
#[test]
fn a_message_of_an_unknown_kind_is_handed_back() -> Result<(), Box<dyn Error>> {
    let now = Timestamp::parse(STAMP)?;
    let body = r#"{"v":"KERI10JSON000000_","t":"vrt","d":"EIflL4H4134zYoRM6ls6Q086RLC_BhfNFh5uk-WxvhsL"}"#;
    let message = body.replace("000000", &format!("{:06x}", body.len()));
    let mut kevery = Kevery::new();
    let ingested = kevery.ingest(message.as_bytes(), Origin::Remote, &now)?;
    assert!(ingested.refused().is_empty(), "{:?}", ingested.refused());
    assert_eq!(ingested.unhandled().len(), 1);
    Ok(())
}

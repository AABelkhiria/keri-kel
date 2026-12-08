//! A reply kept carries the signatures that established it, and no others, so it can be passed on.

use std::error::Error;

use keri_cesr::crypto::signature::IndexedSignature;
use keri_cesr::crypto::signer::{SignaturePlacement, Signer};
use keri_cesr::crypto::verifier::KeyTransferability;
use keri_cesr::sequence::SequenceNumber;
use keri_kel::codec::Record;
use keri_kel::{Escrow, Kevery, LocationRecord, Processed, ReplyProof};
use keri_protocol::attachment::{AttachmentFraming, ReceiptCouple, SignatureSeal, SignedMessageBuilder};
use keri_protocol::event::inception::InceptionBuilder;
use keri_protocol::event::reply::ReplyMessage;
use keri_protocol::event::reply::route::{EndRole, LocationScheme, ReplyRoute, Role, RouteAction, Scheme};
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::{IdentifierPrefix, PrefixDerivation};
use keri_protocol::said::Said;
use keri_protocol::stream::Message;
use keri_protocol::threshold::SigningThreshold;
use serde_json::Value;

type Failure = Box<dyn Error>;

const STAMP: &str = "2021-01-01T00:00:00.000000+00:00";

fn signer(seed: u8, transferability: KeyTransferability) -> Result<Signer, Failure> {
    Ok(Signer::from_seed(&[seed; 32], transferability)?)
}

/// An identifier with two keys, either of which signs for it, and its inception.
struct Pair {
    keys: [Signer; 2],
    identifier: IdentifierPrefix,
    said: Said,
    inception: Message,
}

fn pair() -> Result<Pair, Failure> {
    let keys = [
        signer(1, KeyTransferability::Transferable)?,
        signer(2, KeyTransferability::Transferable)?,
    ];
    let event = InceptionBuilder::new(keys.iter().map(|key| key.verifier().clone()).collect())
        .signing_threshold(SigningThreshold::from_sith("1")?)
        .prefix_derivation(PrefixDerivation::Blake3_256)
        .build()?;
    let signature = keys[0].sign_indexed(event.raw(), SignaturePlacement::both_lists(0))?;
    let signed = SignedMessageBuilder::new(event.serialized())
        .controller_signatures(vec![signature])
        .build()?;
    Ok(Pair {
        identifier: event.identifier().clone(),
        said: event.said(),
        inception: Message::from_bytes(signed.as_bytes())?,
        keys,
    })
}

fn location(endpoint: &IdentifierPrefix) -> Result<ReplyMessage, Failure> {
    let location = LocationScheme::new(endpoint.clone(), Scheme::Http, "http://a.example/")?;
    Ok(ReplyRoute::LocationScheme(location).to_reply(Timestamp::parse(STAMP)?)?)
}

/// `reply` signed for `pair` by its first key, once more by the same key, and by a stranger's key
/// in the second key's place.
fn oversigned(pair: &Pair, reply: &ReplyMessage) -> Result<Message, Failure> {
    let stranger = signer(9, KeyTransferability::Transferable)?;
    let good = pair.keys[0].sign_indexed(reply.raw(), SignaturePlacement::both_lists(0))?;
    let signed = SignedMessageBuilder::new(reply.serialized())
        .controller_signatures(vec![
            good.clone(),
            stranger.sign_indexed(reply.raw(), SignaturePlacement::both_lists(1))?,
            good,
        ])
        .seal(SignatureSeal::Event {
            identifier: pair.identifier.clone(),
            sequence_number: SequenceNumber::new(0),
            said: pair.said,
        })
        .build()?;
    Ok(Message::from_bytes(signed.as_bytes())?)
}

fn kept(kevery: &Kevery, endpoint: &IdentifierPrefix) -> Result<LocationRecord, Failure> {
    Ok(kevery.location(endpoint, Scheme::Http)?.ok_or("no location")?)
}

#[test]
fn only_the_signatures_that_verify_are_kept_each_once() -> Result<(), Failure> {
    let pair = pair()?;
    let now = Timestamp::parse(STAMP)?;
    let reply = location(&pair.identifier)?;
    let mut kevery = Kevery::new();
    kevery.process(&pair.inception, &now)?;
    assert_eq!(
        kevery.process(&oversigned(&pair, &reply)?, &now)?,
        Processed::LocationAccepted
    );

    let record = kept(&kevery, &pair.identifier)?;
    let Some(ReplyProof::Group(group)) = record.kept().proof() else {
        return Err("no group kept".into());
    };
    assert_eq!((group.signer(), group.sequence_number()), (&pair.identifier, 0));
    assert_eq!(group.said(), pair.said);
    let good = pair.keys[0].sign_indexed(reply.raw(), SignaturePlacement::both_lists(0))?;
    let kept: Vec<String> = group
        .signatures()
        .iter()
        .map(IndexedSignature::qb64)
        .collect::<Result<_, _>>()?;
    assert_eq!(kept, [good.qb64()?]);
    Ok(())
}

#[test]
fn a_kept_reply_passed_on_is_kept_the_same_by_whoever_takes_it() -> Result<(), Failure> {
    let pair = pair()?;
    let now = Timestamp::parse(STAMP)?;
    let reply = location(&pair.identifier)?;
    let mut first = Kevery::new();
    first.process(&pair.inception, &now)?;
    first.process(&oversigned(&pair, &reply)?, &now)?;
    let record = kept(&first, &pair.identifier)?;
    let passed_on = record
        .kept()
        .signed(AttachmentFraming::Pipelined)?
        .ok_or("nothing to pass on")?;

    let mut second = Kevery::new();
    second.process(&pair.inception, &now)?;
    assert_eq!(
        second.process(&Message::from_bytes(&passed_on)?, &now)?,
        Processed::LocationAccepted
    );
    assert_eq!(kept(&second, &pair.identifier)?, record);
    assert_eq!(
        kept(&second, &pair.identifier)?
            .kept()
            .signed(AttachmentFraming::Pipelined)?,
        Some(passed_on)
    );
    Ok(())
}

#[test]
fn a_reply_that_waited_for_its_signer_is_kept_with_its_signatures() -> Result<(), Failure> {
    let pair = pair()?;
    let now = Timestamp::parse(STAMP)?;
    let reply = location(&pair.identifier)?;
    let mut kevery = Kevery::new();
    assert_eq!(
        kevery.process(&oversigned(&pair, &reply)?, &now)?,
        Processed::Escrowed(Escrow::UnverifiedReply)
    );
    assert_eq!(kevery.location(&pair.identifier, Scheme::Http)?, None);
    kevery.process(&pair.inception, &now)?;
    kevery.process_escrows(&now)?;

    let record = kept(&kevery, &pair.identifier)?;
    let Some(ReplyProof::Group(group)) = record.kept().proof() else {
        return Err("no group kept".into());
    };
    assert_eq!(group.signatures().len(), 1);
    assert!(record.kept().signed(AttachmentFraming::Plain)?.is_some());
    Ok(())
}

#[test]
fn a_key_that_speaks_for_itself_is_kept_with_its_one_signature() -> Result<(), Failure> {
    let witness = signer(30, KeyTransferability::NonTransferable)?;
    let other = signer(31, KeyTransferability::NonTransferable)?;
    let endpoint = IdentifierPrefix::from_qb64(&witness.verifier().qb64()?)?;
    let now = Timestamp::parse(STAMP)?;
    let reply = location(&endpoint)?;
    let couple = |key: &Signer| -> Result<ReceiptCouple, Failure> {
        Ok(ReceiptCouple::new(
            key.verifier().clone(),
            key.sign_unindexed(reply.raw())?,
        )?)
    };
    let signed = SignedMessageBuilder::new(reply.serialized())
        .receipt_couples(vec![couple(&other)?, couple(&witness)?])
        .build()?;
    let mut kevery = Kevery::new();
    kevery.process(&Message::from_bytes(signed.as_bytes())?, &now)?;

    let record = kept(&kevery, &endpoint)?;
    assert_eq!(
        record.kept().proof(),
        Some(&ReplyProof::Couple(Box::new(couple(&witness)?)))
    );
    let passed_on = Message::from_bytes(
        &record
            .kept()
            .signed(AttachmentFraming::Pipelined)?
            .ok_or("nothing to pass on")?,
    )?;
    assert_eq!(passed_on.attachments().receipt_couples(), [couple(&witness)?]);
    Ok(())
}

#[test]
fn an_end_role_is_kept_with_its_controllers_signatures() -> Result<(), Failure> {
    let pair = pair()?;
    let agent = signer(40, KeyTransferability::NonTransferable)?;
    let agent = IdentifierPrefix::from_qb64(&agent.verifier().qb64()?)?;
    let now = Timestamp::parse(STAMP)?;
    let reply = ReplyRoute::EndRole {
        action: RouteAction::Add,
        end_role: EndRole::new(pair.identifier.clone(), Role::Agent, agent.clone()),
    }
    .to_reply(now.clone())?;
    let mut kevery = Kevery::new();
    kevery.process(&pair.inception, &now)?;
    assert_eq!(
        kevery.process(&oversigned(&pair, &reply)?, &now)?,
        Processed::EndRoleAccepted
    );
    let record = kevery
        .end_role(&pair.identifier, Role::Agent, &agent)?
        .ok_or("no end role")?;
    let passed_on = record
        .kept()
        .signed(AttachmentFraming::Pipelined)?
        .ok_or("nothing to pass on")?;

    let mut second = Kevery::new();
    second.process(&pair.inception, &now)?;
    assert_eq!(
        second.process(&Message::from_bytes(&passed_on)?, &now)?,
        Processed::EndRoleAccepted
    );
    Ok(())
}

#[test]
fn a_record_written_before_signatures_were_kept_reads_without_them() -> Result<(), Failure> {
    let pair = pair()?;
    let now = Timestamp::parse(STAMP)?;
    let mut kevery = Kevery::new();
    kevery.process(&pair.inception, &now)?;
    kevery.process(&oversigned(&pair, &location(&pair.identifier)?)?, &now)?;
    let record = kept(&kevery, &pair.identifier)?;

    let mut fields: Value = serde_json::from_slice(&record.to_bytes()?)?;
    let removed = fields
        .get_mut("kept")
        .and_then(Value::as_object_mut)
        .and_then(|kept| kept.remove("proof"));
    assert!(removed.is_some_and(|proof| !proof.is_null()));
    let earlier = LocationRecord::from_bytes(&serde_json::to_vec(&fields)?)?;
    assert_eq!(earlier.url(), record.url());
    assert_eq!(earlier.kept().proof(), None);
    assert_eq!(earlier.kept().signed(AttachmentFraming::Plain)?, None);
    assert_eq!(earlier.kept().signed_at(), Some(0));
    Ok(())
}

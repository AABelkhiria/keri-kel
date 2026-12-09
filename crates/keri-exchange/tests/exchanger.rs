//! What the exchanger does with messages keripy's scenarios do not offer.

mod support;

use keri_exchange::{Cue, ExchangeError, ExchangeEscrowStore, Exchanger, Processed};
use keri_kel::Kevery;
use keri_protocol::attachment::AttachmentFraming;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::stream::Message;
use support::{Failure, Scenario, at, exchanger, scenario, taken};

const SIGNATURE: usize = 88;

/// Logs holding the scenario's inception.
fn logs(scenario: &Scenario) -> Result<Kevery, Failure> {
    let mut logs: Kevery = Kevery::new();
    logs.process(&scenario.step("inception")?, &at(0)?)?;
    Ok(logs)
}

fn text(scenario: &Scenario, name: &str) -> Result<String, Failure> {
    let step = scenario.steps.iter().find(|step| step.name == name).ok_or("no step")?;
    Ok(step.message.clone())
}

/// The message with one character of its last signature changed.
fn forged(message: &str) -> Result<Message, Failure> {
    let position = message.len().checked_sub(40).ok_or("a short message")?;
    let (head, tail) = message.split_at(position);
    let (old, rest) = tail.split_at(1);
    let new = if old == "A" { "B" } else { "A" };
    Ok(Message::from_bytes(format!("{head}{new}{rest}").as_bytes())?)
}

fn said(message: &Message) -> String {
    message.event().said().unwrap_or_default().to_owned()
}

#[test]
fn an_unsigned_message_is_refused_and_not_held() -> Result<(), Failure> {
    let scenario = scenario("single_signer")?;
    let logs = logs(&scenario)?;
    let (mut exchanger, _) = exchanger()?;
    let signed = scenario.step("message")?;
    let bare = Message::from_bytes(signed.event().raw())?;
    assert!(matches!(
        exchanger.process(&logs, &bare, &at(0)?),
        Err(ExchangeError::Unsigned)
    ));
    assert_eq!(exchanger.store().escrowed_exchanges()?.len(), 0);
    assert_eq!(exchanger.take_cues().len(), 0);
    Ok(())
}

#[test]
fn a_message_that_is_not_its_said_is_refused() -> Result<(), Failure> {
    let scenario = scenario("single_signer")?;
    let logs = logs(&scenario)?;
    let (mut exchanger, handled) = exchanger()?;
    let changed = text(&scenario, "message")?.replace("hello", "jello");
    let outcome = Message::from_bytes(changed.as_bytes())
        .map_err(Failure::from)
        .and_then(|message| Ok(exchanger.process(&logs, &message, &at(0)?)?));
    assert!(outcome.is_err());
    assert_eq!(taken(&handled).len(), 0);
    assert_eq!(exchanger.store().exchanges().count(), 0);
    Ok(())
}

#[test]
fn a_signature_for_a_key_the_sender_lacks_is_not_counted() -> Result<(), Failure> {
    let scenario = scenario("single_signer")?;
    let logs = logs(&scenario)?;
    let (mut exchanger, _) = exchanger()?;
    let message = text(&scenario, "message")?;
    let start = message.len().checked_sub(SIGNATURE).ok_or("a short message")?;
    let (head, signature) = message.split_at(start);
    let beyond = format!("{head}AF{}", signature.get(2..).ok_or("a short signature")?);
    let outcome = exchanger.process(&logs, &Message::from_bytes(beyond.as_bytes())?, &at(0)?)?;
    assert_eq!(outcome, Processed::Escrowed);
    Ok(())
}

#[test]
fn one_key_signing_twice_counts_once() -> Result<(), Failure> {
    let scenario = scenario("signatures_arrive_apart")?;
    let logs = logs(&scenario)?;
    let (mut exchanger, _) = exchanger()?;
    let message = text(&scenario, "first_signature")?;
    let start = message.len().checked_sub(SIGNATURE).ok_or("a short message")?;
    let (head, signature) = message.split_at(start);
    let head = head.strip_suffix("-AAB").ok_or("no signature count")?;
    let changed = forged(&message)?;
    let twice = format!("{head}-AAC{signature}{signature}");
    for offered in [Message::from_bytes(twice.as_bytes())?, changed] {
        assert_eq!(exchanger.process(&logs, &offered, &at(0)?)?, Processed::Escrowed);
    }
    assert_eq!(exchanger.process_escrows(&logs, &at(1)?)?, 0);
    assert_eq!(exchanger.store().exchanges().count(), 0);
    Ok(())
}

#[test]
fn the_escrow_lifetime_is_counted_between_instants() -> Result<(), Failure> {
    let scenario = scenario("signatures_arrive_apart")?;
    let logs = logs(&scenario)?;
    let (mut exchanger, _) = exchanger()?;
    exchanger.process(&logs, &scenario.step("first_signature")?, &at(0)?)?;
    let ten = Timestamp::parse("2021-01-01T02:00:10.000000+02:00")?;
    assert_eq!(exchanger.expire_escrows(&ten)?, 0);
    let more = Timestamp::parse("2021-01-01T02:00:10.000001+02:00")?;
    assert_eq!(exchanger.expire_escrows(&more)?, 1);
    assert_eq!(exchanger.store().escrowed_exchanges()?.len(), 0);
    Ok(())
}

#[test]
fn a_kept_message_keeps_its_signatures_when_a_forged_offer_runs_out() -> Result<(), Failure> {
    let scenario = scenario("single_signer")?;
    let logs = logs(&scenario)?;
    let (mut exchanger, handled) = exchanger()?;
    let message = scenario.step("message")?;
    let said = said(&message);
    assert_eq!(exchanger.process(&logs, &message, &at(0)?)?, Processed::Saved);
    let before = exchanger.serialize_message(&logs, &said, AttachmentFraming::Plain)?;
    let forged = forged(&text(&scenario, "message")?)?;
    assert_eq!(exchanger.process(&logs, &forged, &at(1)?)?, Processed::Escrowed);
    assert_eq!(exchanger.process_escrows(&logs, &at(5)?)?, 0);
    assert_eq!(exchanger.process_escrows(&logs, &at(12)?)?, 0);
    assert_eq!(exchanger.store().escrowed_exchanges()?.len(), 0);
    assert_eq!(
        exchanger.serialize_message(&logs, &said, AttachmentFraming::Plain)?,
        before
    );
    assert_eq!(taken(&handled), vec![said]);
    Ok(())
}

#[test]
fn a_kept_message_is_read_back_only_while_its_signatures_verify() -> Result<(), Failure> {
    let scenario = scenario("single_signer")?;
    let logs = logs(&scenario)?;
    let (mut exchanger, _) = exchanger()?;
    let message = scenario.step("message")?;
    let said = said(&message);
    exchanger.process(&logs, &message, &at(0)?)?;
    let kept = exchanger.clone_message(&logs, &said)?.ok_or("not kept")?;
    assert_eq!(kept.message().raw(), message.event().raw());
    assert_eq!(kept.groups().len(), 1);
    let empty: Kevery = Kevery::new();
    assert!(matches!(
        exchanger.clone_message(&empty, &said),
        Err(ExchangeError::Unverified)
    ));
    assert!(exchanger.clone_message(&logs, "EUnknown")?.is_none());
    assert!(
        exchanger
            .serialize_message(&logs, "EUnknown", AttachmentFraming::Plain)?
            .is_none()
    );
    assert!(!exchanger.complete("EUnknown")?);
    Ok(())
}

#[test]
fn a_pipelined_message_reads_back_with_its_attachments() -> Result<(), Failure> {
    let scenario = scenario("embedded_messages")?;
    let logs = logs(&scenario)?;
    let (mut exchanger, _) = exchanger()?;
    let message = scenario.step("carrying")?;
    let said = said(&message);
    exchanger.process(&logs, &message, &at(0)?)?;
    let pipelined = exchanger
        .serialize_message(&logs, &said, AttachmentFraming::Pipelined)?
        .ok_or("not kept")?;
    let read = Message::from_bytes(&pipelined)?;
    assert_eq!(read.event().raw(), message.event().raw());
    assert_eq!(
        read.attachments().transferable_signature_groups(),
        message.attachments().transferable_signature_groups()
    );
    assert_eq!(
        read.attachments().pathed_material(),
        message.attachments().pathed_material()
    );
    let mut again: Exchanger = Exchanger::new();
    assert_eq!(again.process(&logs, &read, &at(0)?)?, Processed::Saved);
    assert_eq!(
        again.take_cues(),
        vec![Cue::Saved { said: said.clone() }, Cue::NotFound { said }]
    );
    Ok(())
}

#[test]
fn the_lowest_key_that_signed_leads() -> Result<(), Failure> {
    let scenario = scenario("signatures_arrive_apart")?;
    let logs = logs(&scenario)?;
    let (mut exchanger, _) = exchanger()?;
    let first = scenario.step("first_signature")?;
    let said = said(&first);
    let sender = first
        .attachments()
        .transferable_signature_groups()
        .first()
        .ok_or("no signatures")?
        .identifier()
        .clone();
    let keys = logs.kever(&sender)?.ok_or("no log")?.keys().to_vec();
    let [lower, higher] = keys.as_slice() else {
        return Err("two keys expected".into());
    };
    assert!(!exchanger.lead(&said, &keys, lower)?);
    exchanger.process(&logs, &first, &at(0)?)?;
    exchanger.process(&logs, &scenario.step("second_signature")?, &at(0)?)?;
    assert!(!exchanger.lead(&said, &keys, lower)?);
    assert_eq!(exchanger.process_escrows(&logs, &at(1)?)?, 1);
    assert!(exchanger.lead(&said, &keys, lower)?);
    assert!(!exchanger.lead(&said, &keys, higher)?);
    Ok(())
}

#[test]
fn a_route_takes_one_handler() -> Result<(), Failure> {
    struct Nothing;
    impl keri_exchange::Route for Nothing {
        fn handle(
            &mut self,
            _: &keri_protocol::event::exchange::ExchangeMessage,
            _: &[keri_protocol::stream::PathedMaterial],
        ) {
        }
    }
    let (mut exchanger, _) = exchanger()?;
    assert!(matches!(
        exchanger.route("/known", Nothing),
        Err(ExchangeError::RouteTaken { route }) if route == "/known"
    ));
    exchanger.route("/other", Nothing)?;
    Ok(())
}

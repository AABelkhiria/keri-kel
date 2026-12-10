//! Registry events offered in any order, and with bytes changed, are held only as anchored.

use std::collections::BTreeMap;
use std::error::Error;

use keri_kel::Kevery;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::IdentifierPrefix;
use keri_protocol::stream::Message;
use keri_tel::{MemoryStore, TelStore, Tever};
use proptest::prelude::*;
use serde_json::Value;

type Failure = Box<dyn Error>;

const FIXTURE: &str = include_str!("../fixtures/tever-keripy/v1.json");

/// The first scenario's key events and registry events, as offered.
fn recorded() -> Result<(Vec<String>, Vec<String>, Timestamp), Failure> {
    let fixture: Value = serde_json::from_str(FIXTURE)?;
    let scenario = fixture.pointer("/scenarios/0").ok_or("no scenario")?;
    let (mut events, mut offers) = (Vec::new(), Vec::new());
    let listed = |label: &str| scenario.get(label).and_then(Value::as_array);
    for step in listed("steps").into_iter().chain(listed("further")).flatten() {
        let message = step.get("message").and_then(Value::as_str).ok_or("no message")?;
        match step.get("kind").and_then(Value::as_str) {
            Some("event") => events.push(message.to_owned()),
            _ if !offers.iter().any(|offer| offer == message) => offers.push(message.to_owned()),
            _ => {}
        }
    }
    let now = Timestamp::parse(fixture.get("now").and_then(Value::as_str).ok_or("no time")?)?;
    Ok((events, offers, now))
}

#[derive(Clone, Copy, Debug)]
enum Step {
    /// The issuer's log takes its next event.
    Log,
    /// The registry event at this index is offered.
    Offer(usize),
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    let step = prop_oneof![Just(Step::Log), (0_usize..16).prop_map(Step::Offer)];
    proptest::collection::vec(step, 0..48)
}

/// What the store holds, by identifier and sequence number.
fn held(store: &MemoryStore) -> Result<BTreeMap<(String, u128), Vec<u8>>, Failure> {
    let mut held = BTreeMap::new();
    let keys: Vec<(String, u128)> = store.events().map(|(name, number)| (name.to_owned(), number)).collect();
    for (identifier, number) in keys {
        let event = store
            .tel_event(&identifier, number)?
            .ok_or("an event listed is not held")?;
        held.insert((identifier, number), event.event().raw().to_vec());
    }
    Ok(held)
}

fn run(steps: &[Step]) -> Result<(), Failure> {
    let (events, offers, now) = recorded()?;
    let mut events = events.iter();
    let mut logs: Kevery = Kevery::new();
    let mut store = MemoryStore::new();
    let mut registry: Option<Tever> = None;
    let mut before = held(&store)?;
    for step in steps {
        match *step {
            Step::Log => {
                if let Some(event) = events.next() {
                    logs.process(&Message::from_bytes(event.as_bytes())?, &now)?;
                }
            }
            Step::Offer(index) => {
                let offer = offers.get(index % offers.len()).ok_or("no offer")?;
                let message = Message::from_bytes(offer.as_bytes())?;
                let accepted = if let Some(registry) = &mut registry {
                    registry.update(&mut store, &logs, &message).is_ok()
                } else {
                    registry = Tever::incept(&mut store, &logs, &message).ok();
                    registry.is_some()
                };
                if accepted {
                    // What is accepted is anchored where it says, in the issuer's log as it stands.
                    let registry = registry.as_ref().ok_or("accepted without a registry")?;
                    let couple = message.attachments().seal_source_couples().first().ok_or("no couple")?;
                    let issuer: &IdentifierPrefix = registry.issuer();
                    let anchoring = logs.logged(issuer, couple.sequence_number().value())?;
                    let anchoring = anchoring.ok_or("accepted before its anchor")?;
                    assert_eq!(anchoring.event().said(), Some(couple.said().qb64()?.as_str()));
                }
            }
        }
        // What is held stays as it is.
        let after = held(&store)?;
        for (key, raw) in &before {
            assert_eq!(after.get(key), Some(raw), "an event held changed");
        }
        // A revocation is held only after its issuance.
        for (identifier, number) in after.keys() {
            assert!(*number == 0 || after.contains_key(&(identifier.clone(), number - 1)));
        }
        before = after;
    }
    Ok(())
}

/// The event's bytes with one of them changed.
fn changed(offer: &str, position: usize, byte: u8) -> Option<Vec<u8>> {
    let mut bytes = offer.as_bytes().to_vec();
    let body = bytes.iter().rposition(|held| *held == b'}')?;
    let slot = bytes.get_mut(position % (body + 1))?;
    if *slot == byte {
        return None;
    }
    *slot = byte;
    Some(bytes)
}

fn tamper(index: usize, position: usize, byte: u8) -> Result<(), Failure> {
    let (events, offers, now) = recorded()?;
    let mut logs: Kevery = Kevery::new();
    for event in &events {
        logs.process(&Message::from_bytes(event.as_bytes())?, &now)?;
    }
    let mut store = MemoryStore::new();
    let offer = offers.get(index % offers.len()).ok_or("no offer")?;
    let Some(Ok(message)) = changed(offer, position, byte).map(|bytes| Message::from_bytes(&bytes)) else {
        return Ok(());
    };
    assert!(Tever::incept(&mut MemoryStore::new(), &logs, &message).is_err());
    let incepted = offers.iter().find_map(|offer| {
        let inception = Message::from_bytes(offer.as_bytes()).ok()?;
        Tever::incept(&mut store, &logs, &inception).ok()
    });
    let mut registry = incepted.ok_or("no inception")?;
    assert!(registry.update(&mut store, &logs, &message).is_err());
    Ok(())
}

proptest! {
    #[test]
    fn events_are_held_only_as_anchored_and_never_change(steps in steps()) {
        prop_assert!(run(&steps).is_ok(), "{:?}", run(&steps).err().map(|error| error.to_string()));
    }

    #[test]
    fn an_event_with_a_byte_changed_is_refused(index in 0_usize..16, position in 0_usize..512, byte in any::<u8>()) {
        let outcome = tamper(index, position, byte);
        prop_assert!(outcome.is_ok(), "{:?}", outcome.err().map(|error| error.to_string()));
    }
}

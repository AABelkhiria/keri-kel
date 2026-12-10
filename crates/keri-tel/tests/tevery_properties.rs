//! Events offered in any order, with sweeps anywhere between, end where events offered in order
//! end.

mod support;

use std::collections::BTreeMap;

use keri_kel::Kevery;
use keri_protocol::stream::Message;
use keri_tel::{MemoryStore, TelEscrowStore, TelStore, Tevery, Waiting};
use proptest::prelude::*;
use support::{Failure, Scenario, fixture, now};

#[derive(Clone, Copy, Debug)]
enum Step {
    /// The issuer's log takes its next event.
    Log,
    /// The registry or credential event at this index is offered.
    Offer(usize),
    /// The escrows are swept.
    Sweep,
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    let step = prop_oneof![Just(Step::Log), (0_usize..16).prop_map(Step::Offer), Just(Step::Sweep)];
    proptest::collection::vec(step, 0..40)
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

/// The scenario's registry and credential events, each once, as offered.
fn offers(scenario: &Scenario) -> Result<Vec<Message>, Failure> {
    let mut texts: Vec<&str> = Vec::new();
    for step in scenario.steps.iter().filter(|step| step.kind == "tel") {
        if !texts.contains(&step.message.as_str()) {
            texts.push(&step.message);
        }
    }
    let read = texts.iter().map(|text| Message::from_bytes(text.as_bytes()));
    Ok(read.collect::<Result<_, _>>()?)
}

fn run(name: &str, steps: &[Step]) -> Result<(), Failure> {
    let scenario = fixture()?.scenario(name)?;
    let now = now()?;
    let offers = offers(&scenario)?;
    let events: Vec<_> = scenario.steps.iter().filter(|step| step.kind == "event").collect();
    let mut events = events.into_iter();
    let mut logs: Kevery = Kevery::new();
    let mut tevery = Tevery::new();
    let mut before = held(tevery.store())?;
    for step in steps {
        match *step {
            Step::Log => {
                if let Some(event) = events.next() {
                    logs.process(&event.message()?, &now)?;
                }
            }
            Step::Offer(index) => {
                let offer = offers.get(index % offers.len()).ok_or("no offer")?;
                let _ = tevery.process(&logs, offer, &now);
            }
            Step::Sweep => tevery.process_escrows(&logs, &now)?,
        }
        // What is held stays as it is, and no event is held before the one it follows.
        let after = held(tevery.store())?;
        for (key, raw) in &before {
            assert_eq!(after.get(key), Some(raw), "an event held changed");
        }
        for (identifier, number) in after.keys() {
            assert!(*number == 0 || after.contains_key(&(identifier.clone(), number - 1)));
        }
        // An event held does not wait.
        for (said, _) in tevery.store().escrowed_tel_events()? {
            let accepted = after
                .values()
                .any(|raw| raw.windows(said.len()).any(|part| part == said.as_bytes()));
            let waits = tevery.store().escrowed_tel_event(&said)?.map(|event| event.waiting());
            assert!(
                !accepted || waits == Some(Waiting::OutOfOrder),
                "{said} is held and waits"
            );
        }
        before = after;
    }
    // With the whole log, everything offered and the escrows swept, all orders end alike.
    for event in events {
        logs.process(&event.message()?, &now)?;
    }
    for offer in &offers {
        let _ = tevery.process(&logs, offer, &now);
    }
    for _ in 0..offers.len() {
        tevery.process_escrows(&logs, &now)?;
    }
    let mut ordered = Tevery::new();
    for offer in &offers {
        let _ = ordered.process(&logs, offer, &now);
    }
    for _ in 0..offers.len() {
        ordered.process_escrows(&logs, &now)?;
    }
    assert_eq!(held(tevery.store())?, held(ordered.store())?);
    assert!(tevery.registries().eq(ordered.registries()));
    assert_eq!(tevery.escrowed_event_count()?, ordered.escrowed_event_count()?);
    Ok(())
}

proptest! {
    #[test]
    fn a_credentials_events_end_alike_in_any_order(steps in steps()) {
        let outcome = run("anchorless", &steps);
        prop_assert!(outcome.is_ok(), "{:?}", outcome.err().map(|error| error.to_string()));
    }

    #[test]
    fn a_backed_registrys_events_end_alike_in_any_order(steps in steps()) {
        let outcome = run("backed_registry", &steps);
        prop_assert!(outcome.is_ok(), "{:?}", outcome.err().map(|error| error.to_string()));
    }
}

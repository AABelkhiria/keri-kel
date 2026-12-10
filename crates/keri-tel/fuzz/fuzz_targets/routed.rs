#![no_main]
#![forbid(unsafe_code)]

use keri_kel::Kevery;
use keri_protocol::event::query::QueryMessage;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::stream::{Message, parse_stream};
use keri_tel::{TelStore, Tevery};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

const FIXTURE: &str = include_str!("../../fixtures/tevery-keripy/v1.json");

/// The messages of one recorded scenario: key events, then everything else.
fn recorded(choice: usize) -> (Vec<String>, Vec<String>) {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap_or_default();
    let (mut events, mut offers) = (Vec::new(), Vec::new());
    let scenarios = fixture.get("scenarios").and_then(Value::as_array);
    let scenario = scenarios.and_then(|scenarios| scenarios.get(choice % scenarios.len().max(1)));
    let listed = |label: &str| {
        scenario
            .and_then(|scenario| scenario.get(label))
            .and_then(Value::as_array)
    };
    for step in listed("steps").into_iter().chain(listed("further")).flatten() {
        let Some(message) = step.get("message").and_then(Value::as_str) else {
            continue;
        };
        match step.get("kind").and_then(Value::as_str) {
            Some("event") => events.push(message.to_owned()),
            _ if !message.is_empty() => offers.push(message.to_owned()),
            _ => {}
        }
    }
    (events, offers)
}

fuzz_target!(|data: &[u8]| {
    // Recorded events and queries, reordered and overwritten, with sweeps between: nothing
    // panics, a changed event is never held, and the registries are restored from the store.
    let Ok(now) = Timestamp::parse("2021-01-01T00:00:05.000000+00:00") else {
        return;
    };
    let Some((&choice, data)) = data.split_first() else {
        return;
    };
    let (events, offers) = recorded(usize::from(choice));
    let mut logs: Kevery = Kevery::new();
    for event in &events {
        if let Ok(message) = Message::from_bytes(event.as_bytes()) {
            let _ = logs.process(&message, &now);
        }
    }
    let mut tevery = Tevery::new();
    let mut changed = Vec::new();
    let offer = |tevery: &mut Tevery, message: &Message| {
        if let Ok(query) = QueryMessage::from_serialized(message.event().clone()) {
            let _ = tevery.answer(&query, &now);
        } else {
            let _ = tevery.process(&logs, message, &now);
        }
    };
    for change in data.chunks_exact(4) {
        let &[pick, high, low, byte] = change else { continue };
        let Some(base) = offers.get(usize::from(pick) % offers.len().max(1)) else {
            continue;
        };
        let mut bytes = base.clone().into_bytes();
        let body = bytes.iter().rposition(|byte| *byte == b'}').unwrap_or_default();
        let position = usize::from(u16::from_be_bytes([high, low])) % body.max(1);
        if byte % 4 != 0 {
            if let Some(slot) = bytes.get_mut(position) {
                *slot = byte;
            }
        }
        if let Ok(message) = Message::from_bytes(&bytes) {
            if bytes != base.as_bytes() {
                changed.push(message.event().raw().to_vec());
            }
            offer(&mut tevery, &message);
        }
        if byte % 8 == 1 {
            assert!(tevery.process_escrows(&logs, &now).is_ok());
        }
    }
    for message in parse_stream(data).unwrap_or_default() {
        offer(&mut tevery, &message);
    }
    assert!(tevery.process_escrows(&logs, &now).is_ok());
    let kept: Vec<(String, u128)> = tevery
        .store()
        .events()
        .map(|(name, number)| (name.to_owned(), number))
        .collect();
    for (identifier, number) in kept {
        let Ok(Some(event)) = tevery.store().tel_event(&identifier, number) else {
            panic!("a kept event is not read back");
        };
        assert!(
            !changed.iter().any(|raw| raw == event.event().raw()),
            "a changed event was kept"
        );
        assert!(event.message().is_ok_and(|bytes| Message::from_bytes(&bytes).is_ok()));
    }
    let restored = Tevery::with_store(tevery.store().clone());
    assert!(restored.is_ok_and(|restored| restored.registries().eq(tevery.registries())));
    assert!(tevery.expire_escrows(&now).is_ok());
});

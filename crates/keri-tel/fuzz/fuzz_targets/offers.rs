#![no_main]
#![forbid(unsafe_code)]

use keri_kel::Kevery;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::stream::{Message, parse_stream};
use keri_tel::{MemoryStore, TelStore, Tever};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

const FIXTURE: &str = include_str!("../../fixtures/tever-keripy/v1.json");

/// The messages of one recorded scenario: key events, then registry events.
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
            _ => offers.push(message.to_owned()),
        }
    }
    (events, offers)
}

fuzz_target!(|data: &[u8]| {
    // Recorded events with bytes overwritten, and any stream: nothing panics, a changed event
    // is never kept, and the registry is restored from its state.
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
    let mut changed = Vec::new();
    let mut offered = Vec::new();
    for base in &offers {
        let mut bytes = base.clone().into_bytes();
        let body = bytes.iter().rposition(|byte| *byte == b'}').unwrap_or_default();
        for change in data.chunks_exact(3) {
            let &[high, low, byte] = change else { continue };
            let position = usize::from(u16::from_be_bytes([high, low])) % body.max(1);
            if let Some(slot) = bytes.get_mut(position) {
                *slot = byte;
            }
        }
        if bytes != base.as_bytes() {
            if let Ok(message) = Message::from_bytes(&bytes) {
                changed.push(message.event().raw().to_vec());
                offered.push(message);
            }
        }
        offered.extend(Message::from_bytes(base.as_bytes()).ok());
    }
    offered.extend(parse_stream(data).unwrap_or_default());
    let mut store = MemoryStore::new();
    let mut registry: Option<Tever> = None;
    for message in &offered {
        match &mut registry {
            Some(registry) => {
                let _ = registry.update(&mut store, &logs, message);
            }
            None => registry = Tever::incept(&mut store, &logs, message).ok(),
        }
    }
    let kept: Vec<(String, u128)> = store.events().map(|(name, number)| (name.to_owned(), number)).collect();
    for (identifier, number) in kept {
        let Ok(Some(event)) = store.tel_event(&identifier, number) else {
            panic!("a kept event is not read back");
        };
        assert!(
            !changed.iter().any(|raw| raw == event.event().raw()),
            "a changed event was kept"
        );
    }
    if let Some(registry) = registry {
        let Ok(state) = registry.state(&now) else {
            panic!("a registry's state is not told");
        };
        assert!(Tever::from_state(&store, &state).is_ok_and(|restored| restored == registry));
    }
});

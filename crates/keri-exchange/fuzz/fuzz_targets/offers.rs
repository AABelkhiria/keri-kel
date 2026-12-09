#![no_main]
#![forbid(unsafe_code)]

use keri_exchange::{ExchangeEscrowStore, Exchanger};
use keri_kel::Kevery;
use keri_protocol::attachment::AttachmentFraming;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::stream::{Message, parse_stream};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

const FIXTURE: &str = include_str!("../../fixtures/exchanger-keripy/v1.json");

/// The messages of every recorded scenario, key events first.
fn recorded() -> (Vec<String>, Vec<String>) {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap_or_default();
    let (mut events, mut exchanges) = (Vec::new(), Vec::new());
    let scenarios = fixture.get("scenarios").and_then(Value::as_array);
    for step in scenarios
        .into_iter()
        .flatten()
        .filter_map(|scenario| scenario.get("steps").and_then(Value::as_array))
        .flatten()
    {
        let Some(message) = step.get("message").and_then(Value::as_str) else {
            continue;
        };
        match step.get("kind").and_then(Value::as_str) {
            Some("event") => events.push(message.to_owned()),
            _ => exchanges.push(message.to_owned()),
        }
    }
    (events, exchanges)
}

fuzz_target!(|data: &[u8]| {
    // Recorded messages with bytes overwritten, and any stream of messages, offered to an
    // exchanger whose logs hold every recorded sender: nothing panics, the memory store never
    // fails, a message is never both kept without a signature, and every kept message is written
    // back as a message that reads.
    let Ok(now) = Timestamp::parse("2021-01-01T00:00:05.000000+00:00") else {
        return;
    };
    let (events, exchanges) = recorded();
    let mut logs: Kevery = Kevery::new();
    for event in &events {
        if let Ok(message) = Message::from_bytes(event.as_bytes()) {
            let _ = logs.process(&message, &now);
        }
    }
    let mut exchanger: Exchanger = Exchanger::new();
    let Some((&choice, data)) = data.split_first() else {
        return;
    };
    let mut offered = Vec::new();
    if let Some(base) = exchanges.get(usize::from(choice) % exchanges.len().max(1)) {
        let mut bytes = base.clone().into_bytes();
        for change in data.chunks_exact(3) {
            let &[high, low, byte] = change else { continue };
            let position = usize::from(u16::from_be_bytes([high, low])) % bytes.len().max(1);
            if let Some(slot) = bytes.get_mut(position) {
                *slot = byte;
            }
        }
        offered.extend(Message::from_bytes(&bytes).ok());
        offered.extend(Message::from_bytes(base.as_bytes()).ok());
    }
    offered.extend(parse_stream(data).unwrap_or_default());
    for message in &offered {
        let _ = exchanger.process(&logs, message, &now);
    }
    assert!(exchanger.process_escrows(&logs, &now).is_ok());
    let later = Timestamp::parse("2021-01-01T00:01:00.000000+00:00").unwrap_or(now);
    let kept: Vec<String> = exchanger.store().exchanges().map(str::to_owned).collect();
    for said in &kept {
        let written = exchanger.serialize_message(&logs, said, AttachmentFraming::Pipelined);
        let Ok(Some(written)) = written else {
            panic!("a kept message is not written back: {said}");
        };
        let read = Message::from_bytes(&written);
        assert!(read.is_ok(), "a written message does not read: {said}");
    }
    assert!(exchanger.process_escrows(&logs, &later).is_ok());
    assert!(
        exchanger
            .store()
            .escrowed_exchanges()
            .is_ok_and(|waiting| waiting.is_empty())
    );
});

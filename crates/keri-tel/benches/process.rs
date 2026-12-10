//! How long accepting a registry's inception and a credential's issuance and revocation takes,
//! directly and through a `Tevery` that is offered them out of order.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use keri_kel::Kevery;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::stream::Message;
use keri_tel::{MemoryStore, Tever, Tevery};
use serde_json::Value;

const FIXTURE: &str = include_str!("../fixtures/tever-keripy/v1.json");
const ROUTED: &str = include_str!("../fixtures/tevery-keripy/v1.json");

/// The first scenario's key events and the registry events keripy accepted, in order.
fn messages() -> Option<(Vec<Message>, Vec<Message>, Timestamp)> {
    let fixture: Value = serde_json::from_str(FIXTURE).ok()?;
    let steps = fixture.get("scenarios")?.get(0)?.get("steps")?.as_array()?;
    let (mut events, mut offered) = (Vec::new(), Vec::new());
    for step in steps {
        let message = Message::from_bytes(step.get("message")?.as_str()?.as_bytes()).ok()?;
        match step.get("outcome").and_then(Value::as_str) {
            None => events.push(message),
            Some("Accepted") => offered.push(message),
            Some(_) => {}
        }
    }
    let now = Timestamp::parse(fixture.get("now")?.as_str()?).ok()?;
    Some((events, offered, now))
}

fn process(criterion: &mut Criterion) {
    let Some((events, offered, now)) = messages() else {
        return;
    };
    let mut logs: Kevery = Kevery::new();
    if events.iter().any(|event| logs.process(event, &now).is_err()) {
        return;
    }
    let Some((inception, later)) = offered.split_first() else {
        return;
    };
    criterion.bench_function("accept a registry, an issuance and a revocation", |bencher| {
        bencher.iter(|| {
            let mut store = MemoryStore::new();
            let Ok(mut registry) = Tever::incept(&mut store, &logs, black_box(inception)) else {
                return false;
            };
            later
                .iter()
                .all(|event| registry.update(&mut store, &logs, black_box(event)).is_ok())
        });
    });
}

/// The second fixture's first scenario: its key events and its registry and credential events,
/// offered before what they follow.
fn out_of_order() -> Option<(Vec<Message>, Vec<Message>, Timestamp)> {
    let fixture: Value = serde_json::from_str(ROUTED).ok()?;
    let steps = fixture.get("scenarios")?.get(0)?.get("steps")?.as_array()?;
    let (mut events, mut offered) = (Vec::new(), Vec::new());
    for step in steps {
        let kind = step.get("kind")?.as_str()?;
        if kind == "escrows" {
            continue;
        }
        let message = Message::from_bytes(step.get("message")?.as_str()?.as_bytes()).ok()?;
        if kind == "event" {
            events.push(message);
        } else {
            offered.push(message);
        }
    }
    let now = Timestamp::parse(fixture.get("now")?.as_str()?).ok()?;
    Some((events, offered, now))
}

fn route(criterion: &mut Criterion) {
    let Some((events, offered, now)) = out_of_order() else {
        return;
    };
    let mut logs: Kevery = Kevery::new();
    if events.iter().any(|event| logs.process(event, &now).is_err()) {
        return;
    }
    criterion.bench_function(
        "route two registries' events offered out of order and sweep",
        |bencher| {
            bencher.iter(|| {
                let mut tevery = Tevery::new();
                for event in &offered {
                    let _ = black_box(tevery.process(&logs, black_box(event), &now));
                }
                tevery.process_escrows(&logs, &now).is_ok() && tevery.process_escrows(&logs, &now).is_ok()
            });
        },
    );
}

criterion_group!(benches, process, route);
criterion_main!(benches);

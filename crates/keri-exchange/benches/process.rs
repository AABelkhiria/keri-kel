//! How long keeping one signed exchange message takes.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use keri_exchange::Exchanger;
use keri_kel::Kevery;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::stream::Message;
use serde_json::Value;

const FIXTURE: &str = include_str!("../fixtures/exchanger-keripy/v1.json");

/// The first scenario's inception and first exchange message.
fn messages() -> Option<(Message, Message, Timestamp)> {
    let fixture: Value = serde_json::from_str(FIXTURE).ok()?;
    let steps = fixture.get("scenarios")?.get(0)?.get("steps")?;
    let read = |index: usize| Message::from_bytes(steps.get(index)?.get("message")?.as_str()?.as_bytes()).ok();
    let now = Timestamp::parse(fixture.get("start")?.as_str()?).ok()?;
    Some((read(0)?, read(1)?, now))
}

fn process(criterion: &mut Criterion) {
    let Some((inception, exchange, now)) = messages() else {
        return;
    };
    let mut logs: Kevery = Kevery::new();
    if logs.process(&inception, &now).is_err() {
        return;
    }
    criterion.bench_function("process a signed exchange message", |bencher| {
        bencher.iter(|| {
            let mut exchanger: Exchanger = Exchanger::new();
            black_box(exchanger.process(&logs, black_box(&exchange), &now).is_ok())
        });
    });
}

criterion_group!(benches, process);
criterion_main!(benches);

#![no_main]
#![forbid(unsafe_code)]

use keri_cesr::sequence::SequenceNumber;
use keri_kel::{Escrow, EscrowLifetimes, EscrowStore, KelError, Kevery, KeyEventFields, Origin};
use keri_protocol::attachment::SealSourceCouple;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::stream::parse_stream;
use libfuzzer_sys::fuzz_target;

/// The memory store never fails, so a store error is a bug.
fn held<T>(result: Result<T, KelError>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("the memory store failed: {error}"),
    }
}

fuzz_target!(|data: &[u8]| {
    // Any stream of events and receipts, in any order, from either origin, with some identifiers
    // owned: nothing panics, every accepted log can write its state, every accepted delegated
    // inception holds the delegating event that approved it unless something is owned, nothing is
    // a misfit when nothing is owned, and once the escrows have settled another pass changes
    // nothing. Ingested whole with nothing owned, the stream ends where its messages offered one by
    // one, then one escrow pass, end.
    let Some((&choice, data)) = data.split_first() else {
        return;
    };
    let Ok(now) = Timestamp::parse("2021-01-01T00:00:00.000000+00:00") else {
        return;
    };
    let Ok(messages) = parse_stream(data) else {
        return;
    };
    // The low bits choose what is owned: nothing, every identifier, or every first witness.
    let mut kevery = Kevery::new();
    for message in &messages {
        let Ok(event) = KeyEventFields::read(message.event()) else {
            continue;
        };
        match choice & 3 {
            1 => kevery.own(event.identifier().clone()),
            2 => {
                if let Some(witness) = event.witnesses().first() {
                    kevery.own(witness.clone());
                }
            }
            _ => {}
        }
    }
    let owning = !kevery.owned().is_empty();
    for (index, message) in messages.iter().enumerate() {
        // The higher bits choose which messages are offered as local.
        let origin = if (choice >> 2) >> (index % 6) & 1 == 1 {
            Origin::Local
        } else {
            Origin::Remote
        };
        if let Err(KelError::Store { .. }) = kevery.process_from(message, origin, &now) {
            panic!("the memory store failed");
        }
        held(kevery.process_escrows(&now));
        held(kevery.process_escrow_delegables(&now));
    }
    if !owning {
        for reason in [Escrow::Misfit, Escrow::Delegable] {
            let entries = kevery.store().escrowed_for(reason);
            assert!(
                entries.is_ok_and(|entries| entries.is_empty()),
                "a misfit or an event waiting for approval with nothing owned"
            );
        }
    }
    // Every event waiting for approval is approved with each event of its delegator's log.
    let waiting = kevery.store().escrowed_for(Escrow::Delegable).unwrap_or_default();
    for (_, _, escrowed) in waiting {
        let Ok(event) = KeyEventFields::read(escrowed.event()) else {
            continue;
        };
        let Some(delegator) = event.delegator() else {
            continue;
        };
        for sequence_number in 0..4 {
            let Some(anchoring) = held(kevery.logged(delegator, sequence_number)) else {
                continue;
            };
            if let Ok(anchoring) = KeyEventFields::read(anchoring.event()) {
                let source = SealSourceCouple::new(SequenceNumber::new(sequence_number), anchoring.said());
                held(kevery.approve_delegation(event.identifier(), event.sequence_number(), &event.said(), source));
                held(kevery.process_escrow_delegables(&now));
            }
        }
    }
    // Nothing is older than its lifetime: the clock never moved.
    assert_eq!(held(kevery.expire_escrows_after(&now, &EscrowLifetimes::keripy())), 0);
    // An event freed late in a pass is retried in the next one, so let the escrows settle.
    for _ in 0..=messages.len() {
        let before = held(kevery.escrowed_event_count());
        let accepted = held(kevery.process_escrows(&now)) + held(kevery.process_escrow_delegables(&now));
        if accepted == 0 && held(kevery.escrowed_event_count()) == before {
            break;
        }
    }
    let escrowed = held(kevery.escrowed_event_count());
    let waiting = held(kevery.waiting_receipt_count());
    assert_eq!(
        held(kevery.process_escrows(&now)),
        0,
        "a pass over settled escrows accepted something"
    );
    assert_eq!(held(kevery.escrowed_event_count()), escrowed);
    assert!(held(kevery.waiting_receipt_count()) <= waiting);
    for message in &messages {
        if let Ok(event) = KeyEventFields::read(message.event()) {
            if let Some(kever) = held(kevery.kever(event.identifier())) {
                assert!(kever.state().is_ok(), "an accepted log could not write its state");
                if kever.delegator().is_some() && !owning {
                    let inception = held(kevery.logged(event.identifier(), 0));
                    assert!(
                        inception.is_some_and(|logged| logged.delegation().is_some()),
                        "a delegated inception was accepted without its delegating event"
                    );
                }
            }
        }
    }
    let mut ingesting = Kevery::new();
    let ingested = match ingesting.ingest(data, Origin::Remote, &now) {
        Ok(ingested) => ingested,
        Err(error) => panic!("a stream that parses was not ingested: {error}"),
    };
    let mut offering = Kevery::new();
    for message in &messages {
        if let Err(KelError::Store { .. }) = offering.process_from(message, Origin::Remote, &now) {
            panic!("the memory store failed");
        }
    }
    held(offering.process_escrows(&now));
    held(offering.process_escrow_delegables(&now));
    assert_eq!(ingested.messages(), messages.len());
    assert_eq!(
        held(ingesting.escrowed_event_count()),
        held(offering.escrowed_event_count())
    );
    assert_eq!(
        held(ingesting.waiting_receipt_count()),
        held(offering.waiting_receipt_count())
    );
    for message in &messages {
        if let Ok(event) = KeyEventFields::read(message.event()) {
            assert_eq!(
                held(ingesting.kever(event.identifier())),
                held(offering.kever(event.identifier())),
                "ingesting and offering one by one hold different key states"
            );
        }
    }
});

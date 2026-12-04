//! Microbenchmarks for log processing.
//!
//! An agent offers every event of the identifiers it controls to its `Kevery`, and a watcher every
//! event it fetches. The measured log is one identifier's inception followed by alternating
//! interactions and rotations, each signed by one key, processed into an empty store: once as a
//! log received from elsewhere, and once as an owned, witnessed log offered locally before any
//! witness has receipted it. The received log is also ingested as one stream.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use keri_cesr::crypto::digest::{Digest, DigestAlgorithm};
use keri_cesr::crypto::signer::{SignaturePlacement, Signer};
use keri_cesr::crypto::verifier::KeyTransferability;
use keri_kel::{Kevery, Origin};
use keri_protocol::attachment::SignedMessageBuilder;
use keri_protocol::event::KeyEvent;
use keri_protocol::event::inception::InceptionBuilder;
use keri_protocol::event::interaction::InteractionBuilder;
use keri_protocol::event::rotation::RotationBuilder;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::{IdentifierPrefix, PrefixDerivation};
use keri_protocol::stream::Message;

const STAMP: &str = "2021-01-01T00:00:00.000000+00:00";
const EVENTS: u8 = 32;

fn signed(event: &KeyEvent, signer: &Signer) -> Option<Vec<u8>> {
    let signature = signer
        .sign_indexed(event.raw(), SignaturePlacement::both_lists(0))
        .ok()?;
    let bytes = SignedMessageBuilder::new(event.serialized())
        .controller_signatures(vec![signature])
        .build()
        .ok()?;
    Some(bytes.as_bytes().to_vec())
}

fn commitment(signer: &Signer) -> Option<Digest> {
    Some(Digest::derive(
        DigestAlgorithm::Blake3_256,
        &signer.verifier().qb64_bytes().ok()?,
    ))
}

/// One inception with `witnesses`, all of them required, and `EVENTS` more events, alternating
/// interaction and rotation.
fn log(witnesses: &[IdentifierPrefix]) -> Option<(IdentifierPrefix, Vec<Vec<u8>>)> {
    let signers: Vec<Signer> = (0..=EVENTS)
        .map(|seed| Signer::from_seed(&[seed.wrapping_add(1); 32], KeyTransferability::Transferable).ok())
        .collect::<Option<_>>()?;
    let mut keys = signers.iter();
    let mut current = keys.next()?;
    let mut next = keys.next()?;
    let threshold = u32::try_from(witnesses.len()).ok()?;
    let inception = InceptionBuilder::new(vec![current.verifier().clone()])
        .next_key_digests(vec![commitment(next)?])
        .witnesses(witnesses.to_vec())
        .witness_threshold(threshold)
        .prefix_derivation(PrefixDerivation::Blake3_256)
        .build()
        .ok()?;
    let identifier = inception.identifier().clone();
    let mut prior = inception.said();
    let mut messages = vec![signed(&inception, current)?];
    for sequence_number in 1..=u128::from(EVENTS) {
        let event = if sequence_number.is_multiple_of(2) {
            let after = keys.next()?;
            let event = RotationBuilder::new(
                identifier.clone(),
                prior,
                sequence_number,
                vec![next.verifier().clone()],
            )
            .next_key_digests(vec![commitment(after)?])
            .witnesses(witnesses.to_vec())
            .witness_threshold(threshold)
            .build()
            .ok()?;
            current = next;
            next = after;
            event
        } else {
            InteractionBuilder::new(identifier.clone(), prior, sequence_number)
                .build()
                .ok()?
        };
        messages.push(signed(&event, current)?);
        prior = event.said();
    }
    Some((identifier, messages))
}

fn witnesses() -> Option<Vec<IdentifierPrefix>> {
    (0..3_u8)
        .map(|index| {
            let witness = Signer::from_seed(&[200 + index; 32], KeyTransferability::NonTransferable).ok()?;
            IdentifierPrefix::from_qb64(&witness.verifier().qb64().ok()?).ok()
        })
        .collect()
}

fn parsed(messages: &[Vec<u8>]) -> Option<Vec<Message>> {
    messages.iter().map(|bytes| Message::from_bytes(bytes).ok()).collect()
}

fn benchmark_kevery(criterion: &mut Criterion) {
    let (Some((_, log_bytes)), Some(witnesses), Ok(stamp)) = (log(&[]), witnesses(), Timestamp::parse(STAMP)) else {
        return;
    };
    let (Some(received), Some((owned, offered))) = (parsed(&log_bytes), log(&witnesses)) else {
        return;
    };
    let Some(offered) = parsed(&offered) else {
        return;
    };
    let stream = log_bytes.concat();
    let mut group = criterion.benchmark_group("kevery");
    group.bench_function("process/received_log_of_33_events", |bencher| {
        bencher.iter(|| {
            let mut kevery = Kevery::new();
            for message in &received {
                kevery.process(black_box(message), &stamp).ok()?;
            }
            Some(kevery)
        });
    });
    group.bench_function("ingest/received_log_of_33_events", |bencher| {
        bencher.iter(|| {
            let mut kevery = Kevery::new();
            kevery.ingest(black_box(&stream), Origin::Remote, &stamp).ok()?;
            Some(kevery)
        });
    });
    group.bench_function("process/owned_unwitnessed_log_of_33_events", |bencher| {
        bencher.iter(|| {
            let mut kevery = Kevery::new().owning([owned.clone()]);
            for message in &offered {
                kevery.process_from(black_box(message), Origin::Local, &stamp).ok()?;
            }
            Some(kevery)
        });
    });
    group.finish();
}

criterion_group!(benches, benchmark_kevery);
criterion_main!(benches);

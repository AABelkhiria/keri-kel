//! How long the pinned keripy reference keeps what waits in each escrow, replayed through the
//! port. See `fixtures/expiry-keripy/README.md`.

mod support;

use std::collections::BTreeMap;

use keri_kel::{EscrowLifetimes, Kevery, Processed};
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::stream::Message;
use proptest::{prelude::*, test_runner::TestCaseError};
use serde::Deserialize;

use support::{REFERENCE_SHA, Scenario, decode_hex, replay};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const FIXTURE: &str = include_str!("../fixtures/expiry-keripy/v1.json");

#[derive(Debug, Deserialize)]
struct Fixture {
    schema_version: u8,
    reference_sha: String,
    reference_version: String,
    now: String,
    lifetimes_seconds: BTreeMap<String, u64>,
    scenarios: Vec<Scenario>,
}

fn fixture() -> TestResult<Fixture> {
    Ok(serde_json::from_str(FIXTURE)?)
}

#[test]
fn fixture_metadata_matches_the_pinned_keripy_reference() -> TestResult {
    let fixture = fixture()?;
    assert_eq!(fixture.schema_version, 1);
    assert_eq!(fixture.reference_sha, REFERENCE_SHA);
    assert_eq!(fixture.reference_version, "1.3.6");
    Ok(())
}

#[test]
fn the_default_lifetimes_are_keripys() -> TestResult {
    let fixture = fixture()?;
    let lifetimes = EscrowLifetimes::default();
    let ours = BTreeMap::from([
        ("out_of_order", lifetimes.out_of_order),
        ("partially_signed", lifetimes.partially_signed),
        ("partially_witnessed", lifetimes.partially_witnessed),
        ("partially_delegated", lifetimes.partially_delegated),
        ("likely_duplicitous", lifetimes.likely_duplicitous),
        ("delegable", lifetimes.delegable),
        ("receipts", lifetimes.receipts),
        ("queries", lifetimes.queries),
    ]);
    assert_eq!(ours.len(), fixture.lifetimes_seconds.len());
    for (name, seconds) in &fixture.lifetimes_seconds {
        assert_eq!(ours.get(name.as_str()), Some(&Some(*seconds)), "{name}");
    }
    assert_eq!(lifetimes.misfit, None);
    Ok(())
}

#[test]
fn every_escrow_keeps_its_entries_as_long_as_keripy_does() -> TestResult {
    let fixture = fixture()?;
    let now = Timestamp::parse(&fixture.now)?;
    assert_eq!(fixture.scenarios.len(), 10);
    assert_eq!(replay(&fixture.scenarios, &now, |kevery| kevery)?, 34);
    Ok(())
}

/// A lifetime of `None` keeps an entry, and the count returned is what was dropped.
#[test]
fn a_lifetime_can_be_lifted() -> TestResult {
    let fixture = fixture()?;
    let now = Timestamp::parse(&fixture.now)?;
    let later = Timestamp::parse("2022-01-01T00:00:00.000000+00:00")?;
    let scenario = fixture
        .scenarios
        .iter()
        .find(|scenario| scenario.name == "out_of_order")
        .ok_or("no out_of_order scenario")?;
    let step = scenario.steps.first().ok_or("no step")?;
    let message = Message::from_bytes(&decode_hex(&step.raw_hex)?)?;

    let mut kevery = Kevery::new();
    assert!(matches!(kevery.process(&message, &now)?, Processed::Escrowed(_)));
    let mut kept = EscrowLifetimes::keripy();
    kept.out_of_order = None;
    assert_eq!(kevery.expire_escrows_after(&later, &kept)?, 0);
    assert_eq!(kevery.escrowed_event_count()?, 1);
    assert_eq!(kevery.expire_escrows_after(&later, &EscrowLifetimes::keripy())?, 1);
    assert_eq!(kevery.escrowed_event_count()?, 0);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// An entry is dropped exactly when it has waited longer than its escrow's lifetime.
    #[test]
    fn an_entry_outlives_its_lifetime_by_no_second(age in 0_u64..86_400, lifetime in 0_u64..86_400) {
        let fixture = fixture().map_err(|error| TestCaseError::fail(error.to_string()))?;
        let dropped = (|| -> TestResult<usize> {
            let now = Timestamp::parse(&fixture.now)?;
            let later = Timestamp::parse(&format!(
                "2021-01-01T{:02}:{:02}:{:02}.000000+00:00",
                age / 3600,
                age % 3600 / 60,
                age % 60
            ))?;
            let step = fixture
                .scenarios
                .first()
                .and_then(|scenario| scenario.steps.first())
                .ok_or("no step")?;
            let mut kevery = Kevery::new();
            kevery.process(&Message::from_bytes(&decode_hex(&step.raw_hex)?)?, &now)?;
            let mut lifetimes = EscrowLifetimes::keripy();
            lifetimes.out_of_order = Some(lifetime);
            Ok(kevery.expire_escrows_after(&later, &lifetimes)?)
        })()
        .map_err(|error| TestCaseError::fail(error.to_string()))?;
        prop_assert_eq!(dropped, usize::from(age > lifetime));
    }
}

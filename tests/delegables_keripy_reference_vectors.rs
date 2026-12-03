//! Delegations a local delegator approves, processed by the pinned keripy reference, replayed
//! through the port. See `fixtures/delegables-keripy/README.md`.

mod support;

use keri_cesr::sequence::SequenceNumber;
use keri_kel::{Escrow, EscrowStore, EscrowedEvent, Kevery, Origin, Processed, Record};
use keri_protocol::attachment::SealSourceCouple;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::IdentifierPrefix;
use keri_protocol::said::Said;
use keri_protocol::stream::Message;
use proptest::{prelude::*, test_runner::TestCaseError};
use serde::Deserialize;

use support::{REFERENCE_SHA, Scenario, decode_hex, kevery_for, replay};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const FIXTURE: &str = include_str!("../fixtures/delegables-keripy/v1.json");

#[derive(Debug, Deserialize)]
struct Fixture {
    schema_version: u8,
    reference_sha: String,
    reference_version: String,
    now: String,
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
fn every_scenario_holds_what_keripy_holds() -> TestResult {
    let fixture = fixture()?;
    let now = Timestamp::parse(&fixture.now)?;
    assert_eq!(fixture.scenarios.len(), 7);
    assert_eq!(replay(&fixture.scenarios, &now, |kevery| kevery)?, 35);
    Ok(())
}

#[test]
fn the_scenarios_cover_approval_and_its_absence() -> TestResult {
    let fixture = fixture()?;
    let steps = || fixture.scenarios.iter().flat_map(|scenario| &scenario.steps);
    assert!(steps().any(|step| step.rust_outcome == "Escrowed:Delegable"));
    assert!(steps().any(|step| step.approve.is_some() && step.after.escrowed_events == 1));
    assert!(steps().any(|step| step.advance_seconds.is_some() && step.after.delegables.is_empty()));
    Ok(())
}

/// An event waiting for approval is not retried by the ordinary escrow pass, however often it
/// runs, and an approval for an event that is not held changes nothing.
#[test]
fn an_unapproved_event_only_waits() -> TestResult {
    let fixture = fixture()?;
    let now = Timestamp::parse(&fixture.now)?;
    let scenario = fixture
        .scenarios
        .iter()
        .find(|scenario| scenario.name == "approved_delegation")
        .ok_or("no approved_delegation scenario")?;
    let mut kevery: Kevery = kevery_for(scenario)?;
    for step in scenario.steps.iter().take(3) {
        let message = Message::from_bytes(&decode_hex(&step.raw_hex)?)?;
        kevery.process_from(&message, Origin::Local, &now)?;
    }
    for _ in 0..3 {
        assert_eq!(kevery.process_escrows(&now)?, 0);
        assert_eq!(kevery.process_escrow_delegables(&now)?, 0);
    }
    let waiting = kevery.store().escrowed_for(Escrow::Delegable)?;
    assert_eq!(waiting.len(), 1);
    assert!(waiting.iter().all(|(_, _, escrowed)| escrowed.approval().is_none()));

    // An approval is kept with the waiting event, and survives being stored.
    let anchor = scenario
        .steps
        .get(3)
        .and_then(|step| step.approve.as_ref())
        .ok_or("no approval")?;
    let source = SealSourceCouple::new(
        SequenceNumber::new(anchor.source.sequence_number),
        Said::from_qb64(&anchor.source.said)?,
    );
    let delegate = IdentifierPrefix::from_qb64(&anchor.identifier)?;
    let said = Said::from_qb64(&anchor.said)?;
    assert!(!kevery.approve_delegation(&delegate, 0, &Said::from_qb64(&anchor.source.said)?, source)?);
    assert!(kevery.approve_delegation(&delegate, 0, &said, source)?);
    for (_, _, escrowed) in kevery.store().escrowed_for(Escrow::Delegable)? {
        assert_eq!(escrowed.approval(), Some(&source));
        assert_eq!(EscrowedEvent::from_bytes(&escrowed.to_bytes()?)?, escrowed);
    }

    // From elsewhere the same event is a misfit and does not displace the local offer.
    let delegated = scenario.steps.get(1).ok_or("no delegated inception")?;
    let message = Message::from_bytes(&decode_hex(&delegated.raw_hex)?)?;
    assert_eq!(kevery.process(&message, &now)?, Processed::Escrowed(Escrow::Misfit));
    assert_eq!(kevery.store().escrowed_for(Escrow::Delegable)?.len(), 1);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// In whatever order the delegate's inception, the delegator's anchoring event and the
    /// approval come, the inception is accepted exactly when the approval found it waiting.
    #[test]
    fn approval_decides_whatever_the_order(order in Just(vec![1_usize, 2, 3]).prop_shuffle()) {
        let fixture = fixture().map_err(|error| TestCaseError::fail(error.to_string()))?;
        let outcome = (|| -> TestResult<(bool, bool)> {
            let now = Timestamp::parse(&fixture.now)?;
            let scenario = fixture.scenarios.first().ok_or("no scenario")?;
            let mut kevery = kevery_for(scenario)?;
            let delegator = scenario.steps.first().ok_or("no delegator inception")?;
            kevery.process_from(&Message::from_bytes(&decode_hex(&delegator.raw_hex)?)?, Origin::Local, &now)?;
            let mut found = false;
            for position in &order {
                let step = scenario.steps.get(*position).ok_or("no step")?;
                if let Some(approval) = &step.approve {
                    found = kevery.approve_delegation(
                        &IdentifierPrefix::from_qb64(&approval.identifier)?,
                        approval.sequence_number,
                        &Said::from_qb64(&approval.said)?,
                        SealSourceCouple::new(
                            SequenceNumber::new(approval.source.sequence_number),
                            Said::from_qb64(&approval.source.said)?,
                        ),
                    )?;
                } else {
                    kevery.process_from(&Message::from_bytes(&decode_hex(&step.raw_hex)?)?, Origin::Local, &now)?;
                }
                for _ in 0..3 {
                    kevery.process_escrows(&now)?;
                    kevery.process_escrow_delegables(&now)?;
                }
            }
            let delegate = scenario.steps.get(3).and_then(|step| step.approve.as_ref()).ok_or("no approval")?;
            let accepted = kevery.kever(&IdentifierPrefix::from_qb64(&delegate.identifier)?)?.is_some();
            Ok((found, accepted))
        })()
        .map_err(|error| TestCaseError::fail(error.to_string()))?;
        prop_assert_eq!(outcome.0, outcome.1);
        let offered = order.iter().position(|step| *step == 1);
        let approved = order.iter().position(|step| *step == 3);
        prop_assert_eq!(outcome.1, offered < approved);
    }
}

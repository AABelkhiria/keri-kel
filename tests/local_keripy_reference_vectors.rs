//! Events of identifiers the process controls, processed by the pinned keripy reference, replayed
//! through the port.
//!
//! Each scenario gives keripy's `Kevery` prefixes of its own and offers it events marked local or
//! not, processing escrows after each, and records the outcome of every message and everything
//! keripy held afterwards. The port must reach the same outcomes and hold the same. See
//! `fixtures/local-keripy/README.md`.

mod support;

use std::error::Error;

use keri_kel::{Escrow, EscrowStore, Origin};
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::IdentifierPrefix;
use serde::Deserialize;
use support::{REFERENCE_SHA, Scenario, kevery_for, offer, replay};

#[derive(Debug, Deserialize)]
struct Fixture {
    schema_version: u8,
    upstream: String,
    reference_sha: String,
    reference_version: String,
    generated_on: String,
    sources: Vec<String>,
    now: String,
    scenarios: Vec<Scenario>,
}

fn fixture() -> Result<Fixture, Box<dyn Error>> {
    Ok(serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/local-keripy/v1.json"
    )))?)
}

#[test]
fn fixture_metadata_matches_the_pinned_keripy_reference() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    assert_eq!(fixture.schema_version, 1);
    assert_eq!(fixture.upstream, "https://github.com/WebOfTrust/keripy.git");
    assert_eq!(fixture.reference_sha, REFERENCE_SHA);
    assert_eq!(fixture.reference_version, "1.3.6");
    assert_ne!(fixture.generated_on, "");
    assert_eq!(
        fixture.sources,
        [
            "src/keri/core/eventing.py",
            "src/keri/app/habbing.py",
            "src/keri/db/basing.py"
        ]
    );
    Timestamp::parse(&fixture.now)?;
    Ok(())
}

#[test]
fn every_scenario_holds_what_keripy_holds() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let now = Timestamp::parse(&fixture.now)?;
    assert_eq!(fixture.scenarios.len(), 8);
    assert!(fixture.scenarios.iter().all(|scenario| !scenario.owned.is_empty()));
    assert_eq!(replay(&fixture.scenarios, &now, |kevery| kevery)?, 28);
    Ok(())
}

/// The fixture exercises both origins, every escrow a local offer can still meet, and the misfit.
#[test]
fn the_scenarios_cover_both_origins_and_the_misfit() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let steps = || fixture.scenarios.iter().flat_map(|scenario| &scenario.steps);
    let local = steps().filter(|step| step.origin.as_deref() == Some("local")).count();
    assert_eq!(local, 15);
    for outcome in [
        "Accepted",
        "Duplicate",
        "Receipted",
        "Escrowed:Misfit",
        "Escrowed:PartiallySigned",
        "Escrowed:PartiallyWitnessed",
    ] {
        assert!(steps().any(|step| step.rust_outcome == outcome), "{outcome}");
    }
    // keripy accepted events it did not hold fully witnessed, and later did.
    let witnessed = |flag| {
        steps()
            .flat_map(|step| &step.after.states)
            .flat_map(|state| &state.events)
            .any(|event| event.fully_witnessed == Some(flag))
    };
    assert!(witnessed(false) && witnessed(true));
    Ok(())
}

/// A misfit waits under its own reason, remembers it came from elsewhere, and no escrow pass
/// accepts it.
#[test]
fn a_misfit_is_never_released() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let now = Timestamp::parse(&fixture.now)?;
    let scenario = fixture
        .scenarios
        .iter()
        .find(|scenario| scenario.name == "an_event_witnessed_here")
        .ok_or("no such scenario")?;
    let mut kevery = kevery_for(scenario)?;
    let step = scenario.steps.first().ok_or("no step")?;
    offer(&mut kevery, step, &now)?.map_err(|error| format!("{error}"))?;
    for _ in 0..3 {
        assert_eq!(kevery.process_escrows(&now)?, 0);
    }
    let misfits = kevery.store().escrowed_for(Escrow::Misfit)?;
    let [(identifier, _, misfit)] = misfits.as_slice() else {
        return Err("expected one misfit".into());
    };
    assert_eq!(misfit.origin(), Origin::Remote);
    assert!(!kevery.fully_witnessed(&IdentifierPrefix::from_qb64(identifier)?, 0)?);
    assert!(kevery.kever(&IdentifierPrefix::from_qb64(identifier)?)?.is_none());
    Ok(())
}

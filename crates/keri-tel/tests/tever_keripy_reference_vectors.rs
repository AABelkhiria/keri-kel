//! Replays keripy's registry scenarios through the port and compares what both hold.

use std::collections::BTreeMap;
use std::error::Error;

use keri_kel::Kevery;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::stream::Message;
use keri_tel::{MemoryStore, TelError, TelStore, Tever};
use serde::Deserialize;
use serde_json::Value;

type Failure = Box<dyn Error>;

/// Steps keripy and the port answer differently: scenario, step, keripy's outcome, the port's.
/// The credential events of a registry with backers are not supported.
const DIFFERENT: &[(&str, &str, &str, &str)] = &[("backed_registry", "backed_issuance", "Accepted", "ValidationError")];

/// Events keripy was not offered, and what the port makes of each after the scenario's steps.
const FURTHER: &[(&str, &str, &str)] = &[
    ("backerless_registry", "issuance_anchored_among_other_seals", "accepted"),
    ("backerless_registry", "revocation_of_what_was_not_issued", "not issued"),
    ("refused", "another_issuance_of_the_credential", "issued"),
    ("refused", "second_revocation", "sequence"),
];

#[derive(Deserialize)]
struct Fixture {
    reference_sha: String,
    now: String,
    scenarios: Vec<Scenario>,
}

#[derive(Deserialize)]
struct Scenario {
    name: String,
    steps: Vec<Step>,
    further: Vec<Further>,
}

#[derive(Deserialize)]
struct Further {
    name: String,
    message: String,
}

#[derive(Deserialize)]
struct Step {
    name: String,
    kind: String,
    message: String,
    outcome: Option<String>,
    registries: BTreeMap<String, Value>,
    credentials: BTreeMap<String, Value>,
    logged: BTreeMap<String, Vec<String>>,
}

/// keripy's name for what became of an event.
fn outcome<T>(offered: &Result<T, TelError>) -> &'static str {
    match offered {
        Ok(_) => "Accepted",
        Err(TelError::MissingAnchor) => "MissingAnchorError",
        Err(TelError::MissingBackerSignatures { .. }) => "MissingWitnessSignatureError",
        Err(_) => "ValidationError",
    }
}

/// The SAIDs of the events held for `identifier`, in order.
fn held(store: &MemoryStore, identifier: &str) -> Result<Vec<String>, Failure> {
    let mut saids = Vec::new();
    for number in 0.. {
        let Some(event) = store.tel_event(identifier, number)? else {
            break;
        };
        saids.push(event.event().said().unwrap_or_default().to_owned());
    }
    Ok(saids)
}

#[test]
fn the_port_holds_what_keripy_holds_after_every_step() -> Result<(), Failure> {
    let fixture: Fixture = serde_json::from_str(include_str!("../fixtures/tever-keripy/v1.json"))?;
    assert_eq!(fixture.reference_sha, "4ce4cc79e06653f77342be1bf604086b89b1f090");
    let now = Timestamp::parse(&fixture.now)?;
    let (mut differed, mut offered) = (0, 0);
    for scenario in &fixture.scenarios {
        let name = scenario.name.as_str();
        let mut logs: Kevery = Kevery::new();
        let mut store = MemoryStore::new();
        let mut tever: Option<Tever> = None;
        for step in &scenario.steps {
            let label = format!("{name}/{}", step.name);
            let message = Message::from_bytes(step.message.as_bytes())?;
            if step.kind == "event" {
                logs.process(&message, &now)?;
                continue;
            }
            let ours = if let Some(tever) = &mut tever {
                outcome(&tever.update(&mut store, &logs, &message))
            } else {
                let incepted = Tever::incept(&mut store, &logs, &message);
                let ours = outcome(&incepted);
                tever = incepted.ok();
                ours
            };
            let theirs = step.outcome.as_deref().unwrap_or_default();
            let different = DIFFERENT
                .iter()
                .find(|(scenario, step_name, ..)| (*scenario, *step_name) == (name, step.name.as_str()));
            if let Some((_, _, expected_theirs, expected_ours)) = different {
                assert_eq!((theirs, ours), (*expected_theirs, *expected_ours), "{label}");
                differed += 1;
                continue;
            }
            assert_eq!(ours, theirs, "{label}: outcome");
            let state = match &tever {
                Some(tever) => Some(serde_json::to_value(tever.state(&now)?)?),
                None => None,
            };
            assert_eq!(state.as_ref(), step.registries.get("registry"), "{label}: registry");
            for (credential, theirs) in &step.credentials {
                let ours = match &tever {
                    Some(tever) => tever.credential_state(&store, credential)?,
                    None => None,
                };
                assert_eq!(
                    &serde_json::to_value(&ours)?,
                    theirs,
                    "{label}: credential {credential}"
                );
                let number = match &tever {
                    Some(tever) => tever.credential_sequence_number(&store, credential)?,
                    None => None,
                };
                let saids = step.logged.get(credential).map_or(0, Vec::len);
                assert_eq!(
                    number.map(|number| number + 1),
                    u128::try_from(saids).ok().filter(|held| *held > 0)
                );
            }
            for (identifier, saids) in &step.logged {
                assert_eq!(&held(&store, identifier)?, saids, "{label}: events of {identifier}");
            }
            if let (Some(tever), Some(state)) = (&tever, state) {
                let restored = Tever::from_state(&store, &serde_json::from_value(state)?)?;
                assert_eq!(&restored, tever, "{label}: restored from its state");
            }
        }
        for further in &scenario.further {
            let message = Message::from_bytes(further.message.as_bytes())?;
            let tever = tever.as_mut().ok_or("no registry")?;
            let ours = match tever.update(&mut store, &logs, &message) {
                Ok(_) => "accepted",
                Err(TelError::NotIssued) => "not issued",
                Err(TelError::Issued) => "issued",
                Err(TelError::Sequence { .. }) => "sequence",
                Err(_) => "refused",
            };
            let expected = FURTHER
                .iter()
                .find(|(scenario, step, _)| (*scenario, *step) == (name, further.name.as_str()));
            assert_eq!(
                Some(ours),
                expected.map(|(_, _, ours)| *ours),
                "{name}/{}",
                further.name
            );
            offered += 1;
        }
    }
    assert_eq!(offered, FURTHER.len());
    assert_eq!(differed, DIFFERENT.len());
    Ok(())
}

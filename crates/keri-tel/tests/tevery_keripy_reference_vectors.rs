//! Replays keripy's scenarios of many registries through the port and compares what both hold.

mod support;

use keri_kel::Kevery;
use keri_protocol::event::query::QueryMessage;
use keri_tel::{Answer, Processed, TelError, TelEscrowStore, TelStore, Tevery, Waiting};
use serde_json::Value;
use support::{Failure, Step, fixture};

/// Steps after which the port holds something else than keripy: the rotation offered before the
/// one it follows is accepted with the signatures offered with it.
const DIFFERENT: &[(&str, &str)] = &[("backed_registry", "sweep_with_the_registry_rotated_twice")];

/// Queries keripy fails on that the port answers: a registry's state with a credential's, which
/// is `true` here when the credential was issued.
const ANSWERED: &[(&str, bool)] = &[
    ("state_of_a_registry_and_a_credential", true),
    ("state_of_a_credential_not_issued", false),
];

/// Compares the port's answer to a query with what keripy cued, and returns whether the step is
/// one keripy fails on.
fn answers(tevery: &Tevery, step: &Step, label: &str) -> Result<bool, Failure> {
    let now = support::now()?;
    let query = QueryMessage::from_serialized(step.message()?.event().clone())?;
    let answer = tevery.answer(&query, &now);
    let cue = step.cues.first();
    let field = |name: &str| cue.and_then(|cue| cue.get(name));
    let failing = ANSWERED.iter().find(|(name, _)| *name == step.name);
    match answer {
        Err(TelError::Query) => assert_eq!(step.outcome.as_deref(), Some("ValidationError"), "{label}"),
        Err(error) => return Err(error.into()),
        Ok(None) => assert!(
            step.cues.is_empty() && step.outcome.as_deref() == Some("Accepted"),
            "{label}"
        ),
        Ok(Some(Answer::Replay { asked, events })) => {
            let mut messages = Vec::new();
            for event in &events {
                messages.push(Value::String(String::from_utf8(event.message()?)?));
            }
            assert_eq!(field("kin"), Some(&Value::from("replay")), "{label}");
            assert_eq!(field("msgs"), Some(&Value::Array(messages)), "{label}: events");
            assert_eq!(field("src"), asked.map(Value::String).as_ref(), "{label}: asked");
        }
        Ok(Some(Answer::State { registry, credential })) => {
            assert_eq!(field("route"), Some(&Value::from("/tsn/registry")), "{label}");
            assert_eq!(field("data"), Some(&serde_json::to_value(&registry)?), "{label}: state");
            match failing {
                Some((_, issued)) => {
                    assert_eq!(step.outcome.as_deref(), Some("TypeError"), "{label}");
                    assert_eq!(credential.is_some(), *issued, "{label}: credential");
                }
                None => assert!(credential.is_none() && step.cues.len() == 1, "{label}"),
            }
        }
        Ok(Some(_)) => return Err("another answer".into()),
    }
    Ok(failing.is_some())
}

/// keripy's name for what became of an event.
fn outcome(processed: &Result<Processed, TelError>) -> &'static str {
    match processed {
        Ok(Processed::Accepted(_)) => "Accepted",
        Ok(Processed::Escrowed(Waiting::OutOfOrder)) => "OutOfOrderError",
        Ok(Processed::Escrowed(Waiting::Anchor)) => "MissingAnchorError",
        Ok(Processed::Escrowed(Waiting::BackerSignatures)) => "MissingWitnessSignatureError",
        Ok(Processed::Duplicate) | Err(TelError::Held | TelError::Issued | TelError::Revoked) => {
            "LikelyDuplicitousError"
        }
        Err(_) => "ValidationError",
    }
}

/// The SAIDs of the events that wait for `waiting`, in order.
fn waiting(tevery: &Tevery, waiting: Waiting) -> Result<Vec<String>, Failure> {
    let escrowed = tevery.store().escrowed_tel_events()?;
    let of = escrowed.into_iter().filter(|(_, event)| event.waiting() == waiting);
    let mut saids: Vec<String> = of.map(|(said, _)| said).collect();
    saids.sort();
    Ok(saids)
}

/// keripy's escrow without the events it holds accepted, which it leaves there until a sweep.
fn unaccepted(saids: &[String], step: &Step) -> Vec<String> {
    let accepted = |said: &String| step.logged.values().any(|log| log.contains(said));
    saids.iter().filter(|said| !accepted(said)).cloned().collect()
}

#[test]
fn the_port_holds_what_keripy_holds_after_every_step() -> Result<(), Failure> {
    let fixture = fixture()?;
    assert_eq!(fixture.reference_sha, "4ce4cc79e06653f77342be1bf604086b89b1f090");
    let now = support::now()?;
    let (mut differed, mut asked) = (0, 0);
    for scenario in &fixture.scenarios {
        let name = scenario.name.as_str();
        let mut logs: Kevery = Kevery::new();
        let mut tevery = Tevery::new();
        for step in &scenario.steps {
            let label = format!("{name}/{}", step.name);
            match step.kind.as_str() {
                "event" => {
                    logs.process(&step.message()?, &now)?;
                }
                "tel" => {
                    let processed = tevery.process(&logs, &step.message()?, &now);
                    assert_eq!(Some(outcome(&processed)), step.outcome.as_deref(), "{label}: outcome");
                }
                "escrows" => tevery.process_escrows(&logs, &now)?,
                "query" => asked += usize::from(answers(&tevery, step, &label)?),
                other => return Err(format!("{label}: unknown kind {other}").into()),
            }
            if DIFFERENT.contains(&(name, step.name.as_str())) {
                differed += 1;
                let rotated = tevery.registries().map(keri_tel::Tever::sequence_number);
                assert_eq!(rotated.collect::<Vec<_>>(), [3], "{label}");
                assert_eq!(tevery.escrowed_event_count()?, 0, "{label}");
                continue;
            }
            let mut registries = std::collections::BTreeMap::new();
            for tever in tevery.registries() {
                registries.insert(tever.registry().to_owned(), serde_json::to_value(tever.state(&now)?)?);
            }
            assert_eq!(registries, step.registries, "{label}: registries");
            for (credential, theirs) in &step.credentials {
                let ours: Value = serde_json::to_value(tevery.credential_state(credential)?)?;
                assert_eq!(&ours, theirs, "{label}: credential {credential}");
            }
            for (identifier, saids) in &step.logged {
                let mut held = Vec::new();
                while let Some(event) = tevery.store().tel_event(identifier, held.len().try_into()?)? {
                    held.push(event.event().said().unwrap_or_default().to_owned());
                }
                assert_eq!(&held, saids, "{label}: events of {identifier}");
            }
            let expected = unaccepted(&step.out_of_order, step);
            assert_eq!(
                waiting(&tevery, Waiting::OutOfOrder)?,
                expected,
                "{label}: out of order"
            );
            let expected = unaccepted(&step.anchorless, step);
            assert_eq!(waiting(&tevery, Waiting::Anchor)?, expected, "{label}: anchorless");
            let expected = unaccepted(&step.unsigned, step);
            assert_eq!(
                waiting(&tevery, Waiting::BackerSignatures)?,
                expected,
                "{label}: unsigned"
            );
            let restored = Tevery::with_store(tevery.store().clone())?;
            assert!(restored.registries().eq(tevery.registries()), "{label}: restored");
        }
    }
    assert_eq!(differed, DIFFERENT.len());
    assert_eq!(asked, ANSWERED.len());
    Ok(())
}

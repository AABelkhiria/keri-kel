//! Replays keripy's exchange scenarios through the port and compares what both hold.

mod support;

use std::collections::BTreeMap;

use keri_cesr::texter::ByteText;
use keri_exchange::{ExchangeEscrowStore, ExchangeStore};
use keri_kel::Kevery;
use keri_protocol::attachment::AttachmentFraming;
use keri_protocol::stream::EssrPayload;
use serde_json::Value;
use support::{Failure, cue, exchanger, fixture, taken};

/// Steps after which the port holds something else than keripy: what keripy saved still waits.
///
/// keripy keeps the signatures of a message it dropped from the escrow and counts them when the
/// message is offered again; the port drops them with the message.
const DIFFERENT: &[(&str, &str)] = &[("escrow_runs_out", "only_the_second_is_held")];

#[test]
fn the_port_holds_what_keripy_holds_after_every_step() -> Result<(), Failure> {
    let fixture = fixture()?;
    assert_eq!(fixture.reference_sha, "4ce4cc79e06653f77342be1bf604086b89b1f090");
    for scenario in &fixture.scenarios {
        let name = scenario.name.as_str();
        let mut logs: Kevery = Kevery::new();
        let (mut exchanger, handled) = exchanger()?;
        let mut different = false;
        for step in &scenario.steps {
            let label = format!("{name}/{}", step.name);
            let now = step.now()?;
            match step.kind.as_str() {
                "event" => {
                    logs.process(&step.message()?, &now)?;
                }
                "exchange" => {
                    let _ = exchanger.process(&logs, &step.message()?, &now);
                }
                "escrows" => {
                    exchanger.process_escrows(&logs, &now)?;
                }
                other => return Err(format!("{label}: unknown kind {other}").into()),
            }
            let saved: Vec<String> = exchanger.store().exchanges().map(str::to_owned).collect();
            let escrowed: Vec<String> = exchanger
                .store()
                .escrowed_exchanges()?
                .into_iter()
                .map(|(said, _)| said)
                .collect();
            let mut payloads = BTreeMap::new();
            for said in &saved {
                let kept = exchanger.store().exchange(said)?.ok_or("kept")?;
                payloads.insert(said.clone(), encoded(kept.payloads())?);
            }
            for (said, waiting) in exchanger.store().escrowed_exchanges()? {
                payloads.insert(said, encoded(waiting.payloads())?);
            }
            payloads.retain(|_, held| !held.is_empty());
            let cues: Vec<Value> = exchanger.take_cues().iter().map(cue).collect();
            let handled = taken(&handled);
            if DIFFERENT.contains(&(name, step.name.as_str())) {
                different = true;
                assert_eq!(escrowed, step.saved, "{label}: waiting");
                assert!(saved.is_empty() && cues.is_empty() && handled.is_empty(), "{label}");
                continue;
            }
            assert_eq!(saved, step.saved, "{label}: saved");
            assert_eq!(escrowed, step.escrowed, "{label}: escrowed");
            assert_eq!(cues, step.cues, "{label}: cues");
            assert_eq!(handled, step.handled, "{label}: handled");
            assert_eq!(payloads, step.payloads, "{label}: payloads");
        }
        if different {
            continue;
        }
        for (said, serialized) in &scenario.serialized {
            let ours = exchanger
                .serialize_message(&logs, said, AttachmentFraming::Plain)?
                .ok_or_else(|| format!("{name}: {said} is not kept"))?;
            // keripy cannot serialize a message it kept by a non-transferable sender's signature.
            if let Some(serialized) = serialized {
                assert_eq!(&String::from_utf8(ours)?, serialized, "{name}: {said}");
            }
            assert!(exchanger.complete(said)?);
        }
        for (prior, said) in &scenario.responses {
            assert_eq!(exchanger.store().response(prior)?.as_ref(), Some(said), "{name}");
        }
    }
    Ok(())
}

fn encoded(payloads: &[EssrPayload]) -> Result<Vec<String>, Failure> {
    let mut texts = Vec::with_capacity(payloads.len());
    for payload in payloads {
        texts.push(ByteText::new(payload.raw())?.qb64()?);
    }
    Ok(texts)
}

#[test]
fn every_difference_names_a_step() -> Result<(), Failure> {
    let fixture = fixture()?;
    for (scenario, step) in DIFFERENT {
        let found = fixture
            .scenarios
            .iter()
            .any(|candidate| candidate.name == *scenario && candidate.steps.iter().any(|held| held.name == *step));
        assert!(found, "{scenario}/{step}");
    }
    Ok(())
}

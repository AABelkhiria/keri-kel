//! The keripy exchange fixture, and an exchanger set up as keripy's was.

#![expect(dead_code, reason = "each test uses part of the support")]

use std::collections::BTreeMap;
use std::error::Error;
use std::sync::{Arc, Mutex};

use keri_exchange::{Cue, Exchanger, Route};
use keri_protocol::event::exchange::ExchangeMessage;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::stream::{Message, PathedMaterial};
use serde::Deserialize;
use serde_json::{Value, json};

pub(crate) type Failure = Box<dyn Error>;

const FIXTURE: &str = include_str!("../../fixtures/exchanger-keripy/v1.json");

#[derive(Debug, Deserialize)]
pub(crate) struct Fixture {
    pub(crate) reference_sha: String,
    pub(crate) scenarios: Vec<Scenario>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Scenario {
    pub(crate) name: String,
    pub(crate) steps: Vec<Step>,
    pub(crate) serialized: BTreeMap<String, Option<String>>,
    pub(crate) responses: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Step {
    pub(crate) name: String,
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) message: String,
    pub(crate) now: String,
    pub(crate) saved: Vec<String>,
    pub(crate) escrowed: Vec<String>,
    pub(crate) cues: Vec<Value>,
    pub(crate) handled: Vec<String>,
    pub(crate) payloads: BTreeMap<String, Vec<String>>,
}

impl Step {
    pub(crate) fn message(&self) -> Result<Message, Failure> {
        Ok(Message::from_bytes(self.message.as_bytes())?)
    }

    pub(crate) fn now(&self) -> Result<Timestamp, Failure> {
        Ok(Timestamp::parse(&self.now)?)
    }
}

impl Scenario {
    pub(crate) fn step(&self, name: &str) -> Result<Message, Failure> {
        self.steps
            .iter()
            .find(|step| step.name == name)
            .ok_or_else(|| format!("no step {name}"))?
            .message()
    }
}

pub(crate) fn fixture() -> Result<Fixture, Failure> {
    Ok(serde_json::from_str(FIXTURE)?)
}

pub(crate) fn scenario(name: &str) -> Result<Scenario, Failure> {
    fixture()?
        .scenarios
        .into_iter()
        .find(|scenario| scenario.name == name)
        .ok_or_else(|| format!("no scenario {name}").into())
}

/// The time `seconds` after the fixture's start.
pub(crate) fn at(seconds: u64) -> Result<Timestamp, Failure> {
    Ok(Timestamp::parse(&format!(
        "2021-01-01T00:{:02}:{:02}.000000+00:00",
        seconds / 60,
        seconds % 60
    ))?)
}

/// What the handlers were given.
pub(crate) type Handled = Arc<Mutex<Vec<String>>>;

struct Handler {
    accepts: bool,
    handled: Handled,
}

impl Route for Handler {
    fn verify(&self, _: &ExchangeMessage, _: &[PathedMaterial]) -> bool {
        self.accepts
    }

    fn handle(&mut self, message: &ExchangeMessage, _: &[PathedMaterial]) {
        if let Ok(mut handled) = self.handled.lock() {
            handled.push(message.said().to_string());
        }
    }
}

/// An exchanger with the two handlers keripy was given, and what they are handed.
pub(crate) fn exchanger() -> Result<(Exchanger, Handled), Failure> {
    let handled = Handled::default();
    let mut exchanger = Exchanger::new();
    for (route, accepts) in [("/known", true), ("/refused", false)] {
        exchanger.route(
            route,
            Handler {
                accepts,
                handled: Arc::clone(&handled),
            },
        )?;
    }
    Ok((exchanger, handled))
}

pub(crate) fn taken(handled: &Handled) -> Vec<String> {
    handled
        .lock()
        .map(|mut handled| std::mem::take(&mut *handled))
        .unwrap_or_default()
}

/// A cue as keripy writes it.
pub(crate) fn cue(cue: &Cue) -> Value {
    match cue {
        Cue::Saved { said } => json!({"kin": "saved", "said": said}),
        Cue::NotFound { said } => json!({"kin": "notFound", "said": said}),
        Cue::Query {
            signer,
            sequence_number,
        } => json!({"kin": "query", "q": {"r": "logs", "pre": signer, "sn": format!("{sequence_number:x}")}}),
    }
}

//! The recorded scenarios of many registries.
#![allow(dead_code, reason = "each test file uses its own part")]

use std::collections::BTreeMap;
use std::error::Error;

use keri_kel::Kevery;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::stream::Message;
use serde::Deserialize;
use serde_json::Value;

pub(crate) type Failure = Box<dyn Error>;

#[derive(Deserialize)]
pub(crate) struct Fixture {
    pub(crate) reference_sha: String,
    pub(crate) now: String,
    pub(crate) scenarios: Vec<Scenario>,
}

#[derive(Deserialize)]
pub(crate) struct Scenario {
    pub(crate) name: String,
    pub(crate) steps: Vec<Step>,
    pub(crate) further: Vec<Further>,
}

#[derive(Deserialize)]
pub(crate) struct Further {
    pub(crate) name: String,
    pub(crate) message: String,
}

#[derive(Deserialize)]
pub(crate) struct Step {
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) message: String,
    pub(crate) outcome: Option<String>,
    pub(crate) registries: BTreeMap<String, Value>,
    pub(crate) credentials: BTreeMap<String, Value>,
    pub(crate) logged: BTreeMap<String, Vec<String>>,
    pub(crate) out_of_order: Vec<String>,
    pub(crate) anchorless: Vec<String>,
    pub(crate) unsigned: Vec<String>,
    #[serde(default)]
    pub(crate) cues: Vec<Value>,
}

impl Step {
    pub(crate) fn message(&self) -> Result<Message, Failure> {
        Ok(Message::from_bytes(self.message.as_bytes())?)
    }
}

pub(crate) fn fixture() -> Result<Fixture, Failure> {
    Ok(serde_json::from_str(include_str!(
        "../../fixtures/tevery-keripy/v1.json"
    ))?)
}

pub(crate) fn now() -> Result<Timestamp, Failure> {
    Ok(Timestamp::parse(&fixture()?.now)?)
}

impl Fixture {
    pub(crate) fn scenario(self, name: &str) -> Result<Scenario, Failure> {
        let found = self.scenarios.into_iter().find(|scenario| scenario.name == name);
        Ok(found.ok_or("no such scenario")?)
    }
}

impl Scenario {
    /// A step's message.
    pub(crate) fn step(&self, name: &str) -> Result<Message, Failure> {
        let step = self.steps.iter().find(|step| step.name == name);
        step.ok_or("no such step")?.message()
    }

    /// An event the reference was not offered.
    pub(crate) fn further(&self, name: &str) -> Result<Message, Failure> {
        let further = self.further.iter().find(|further| further.name == name);
        Ok(Message::from_bytes(further.ok_or("no such event")?.message.as_bytes())?)
    }

    /// The issuer's log with every key event of the scenario.
    pub(crate) fn logs(&self) -> Result<Kevery, Failure> {
        let now = now()?;
        let mut logs: Kevery = Kevery::new();
        for step in self.steps.iter().filter(|step| step.kind == "event") {
            logs.process(&step.message()?, &now)?;
        }
        Ok(logs)
    }
}

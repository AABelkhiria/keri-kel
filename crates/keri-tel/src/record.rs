//! What a store holds for a registry or credential event, and the states told of them.

use keri_cesr::counter::{Counter, CounterCode};
use keri_cesr::crypto::signature::IndexedSignature;
use keri_protocol::attachment::{AttachmentFraming, SealSourceCouple};
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::IdentifierPrefix;
use keri_protocol::serialization::SerializedEvent;
use serde::{Deserialize, Serialize};

use crate::error::TelError;

/// An accepted event with the issuer's event that anchors it and, for a registry with backers,
/// their signatures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoggedTelEvent {
    pub(crate) event: SerializedEvent,
    pub(crate) anchor: SealSourceCouple,
    pub(crate) backer_signatures: Vec<IndexedSignature>,
    pub(crate) backers: Vec<IdentifierPrefix>,
}

impl LoggedTelEvent {
    /// Builds an event, as a store reads it back.
    #[must_use]
    pub const fn new(
        event: SerializedEvent,
        anchor: SealSourceCouple,
        backer_signatures: Vec<IndexedSignature>,
        backers: Vec<IdentifierPrefix>,
    ) -> Self {
        Self {
            event,
            anchor,
            backer_signatures,
            backers,
        }
    }

    /// Returns the event as it was received.
    #[must_use]
    pub const fn event(&self) -> &SerializedEvent {
        &self.event
    }

    /// Returns the sequence number and SAID of the issuer's event that anchors this one.
    #[must_use]
    pub const fn anchor(&self) -> &SealSourceCouple {
        &self.anchor
    }

    /// Returns the backers' signatures that verified.
    #[must_use]
    pub fn backer_signatures(&self) -> &[IndexedSignature] {
        &self.backer_signatures
    }

    /// Returns the registry's backers as of a registry event; empty for a credential event.
    #[must_use]
    pub fn backers(&self) -> &[IdentifierPrefix] {
        &self.backers
    }

    /// Returns the event followed by its attachments, as keripy's `cloneTvt` writes them.
    ///
    /// # Errors
    ///
    /// Returns [`TelError::Encoding`] for an attachment that cannot be written.
    pub fn message(&self) -> Result<Vec<u8>, TelError> {
        let counter = |code, count: usize| {
            let count = u32::try_from(count).map_err(TelError::encoding)?;
            let counter = Counter::new(code, count).map_err(TelError::encoding)?;
            counter.qb64_bytes().map_err(TelError::encoding)
        };
        let mut attachments = Vec::new();
        if !self.backer_signatures.is_empty() {
            let count = self.backer_signatures.len();
            attachments.extend(counter(CounterCode::WITNESS_INDEXED_SIGNATURES, count)?);
            for signature in &self.backer_signatures {
                attachments.extend(signature.qb64_bytes().map_err(TelError::encoding)?);
            }
        }
        let couple = self.anchor.attachment(AttachmentFraming::Plain);
        attachments.extend(couple.map_err(TelError::encoding)?);
        let mut message = self.event.raw().to_vec();
        message.extend(counter(CounterCode::ATTACHED_MATERIAL_QUADLETS, attachments.len() / 4)?);
        message.extend(attachments);
        Ok(message)
    }
}

/// What an event waits for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Waiting {
    /// The event before it.
    OutOfOrder,
    /// The issuer's event that anchors it.
    Anchor,
    /// More of the backers' signatures.
    BackerSignatures,
}

/// An event that waits, with what was offered with it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowedTelEvent {
    pub(crate) event: SerializedEvent,
    pub(crate) anchor: SealSourceCouple,
    pub(crate) backer_signatures: Vec<IndexedSignature>,
    pub(crate) waiting: Waiting,
    pub(crate) since: Timestamp,
}

impl EscrowedTelEvent {
    /// Builds a waiting event, as a store reads it back.
    #[must_use]
    pub const fn new(
        event: SerializedEvent,
        anchor: SealSourceCouple,
        backer_signatures: Vec<IndexedSignature>,
        waiting: Waiting,
        since: Timestamp,
    ) -> Self {
        Self {
            event,
            anchor,
            backer_signatures,
            waiting,
            since,
        }
    }

    /// Returns the event as it was received.
    #[must_use]
    pub const fn event(&self) -> &SerializedEvent {
        &self.event
    }

    /// Returns the sequence number and SAID of the issuer's event said to anchor this one.
    #[must_use]
    pub const fn anchor(&self) -> &SealSourceCouple {
        &self.anchor
    }

    /// Returns the backers' signatures offered with it, not all of which need verify.
    #[must_use]
    pub fn backer_signatures(&self) -> &[IndexedSignature] {
        &self.backer_signatures
    }

    /// Returns what it waits for.
    #[must_use]
    pub const fn waiting(&self) -> Waiting {
        self.waiting
    }

    /// Returns when it first waited.
    #[must_use]
    pub const fn since(&self) -> &Timestamp {
        &self.since
    }
}

/// A registry's state, with keripy's `RegStateRecord` labels.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RegistryState {
    /// The protocol version, major then minor.
    #[serde(rename = "vn")]
    pub version: [u8; 2],
    /// The registry.
    #[serde(rename = "i")]
    pub registry: String,
    /// The sequence number of the registry's latest event, hex.
    #[serde(rename = "s")]
    pub sequence_number: String,
    /// The SAID of the registry's latest event.
    #[serde(rename = "d")]
    pub said: String,
    /// The issuer.
    #[serde(rename = "ii")]
    pub issuer: String,
    /// When the state was told.
    #[serde(rename = "dt")]
    pub at: String,
    /// The kind of the registry's latest event.
    #[serde(rename = "et")]
    pub kind: String,
    /// The backer threshold, hex.
    #[serde(rename = "bt")]
    pub toad: String,
    /// The backers.
    #[serde(rename = "b")]
    pub backers: Vec<String>,
    /// The configuration traits.
    #[serde(rename = "c")]
    pub traits: Vec<String>,
}

/// The issuer's event that anchors a credential event.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Anchor {
    /// Its sequence number.
    #[serde(rename = "s")]
    pub sequence_number: u128,
    /// Its SAID.
    #[serde(rename = "d")]
    pub said: String,
}

/// A credential's state, with keripy's `VcStateRecord` labels.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CredentialState {
    /// The protocol version, major then minor.
    #[serde(rename = "vn")]
    pub version: [u8; 2],
    /// The credential.
    #[serde(rename = "i")]
    pub credential: String,
    /// The sequence number of the credential's latest event, hex.
    #[serde(rename = "s")]
    pub sequence_number: String,
    /// The SAID of the credential's latest event.
    #[serde(rename = "d")]
    pub said: String,
    /// The registry.
    #[serde(rename = "ri")]
    pub registry: String,
    /// The registry event a backed credential event names; empty without backers.
    #[serde(rename = "ra")]
    pub registry_anchor: serde_json::Map<String, serde_json::Value>,
    /// The issuer's event that anchors the credential's latest event.
    #[serde(rename = "a")]
    pub anchor: Anchor,
    /// When the credential's latest event says it was made.
    #[serde(rename = "dt")]
    pub at: String,
    /// The kind of the credential's latest event.
    #[serde(rename = "et")]
    pub kind: String,
}

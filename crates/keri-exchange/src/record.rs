//! What a store holds for an exchange message.

use keri_cesr::crypto::signature::IndexedSignature;
use keri_protocol::attachment::ReceiptCouple;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::IdentifierPrefix;
use keri_protocol::said::Said;
use keri_protocol::serialization::SerializedEvent;
use keri_protocol::stream::{EssrPayload, PathedMaterial, TransferableSignatureGroup};

/// A sender's signatures of a message, with the establishment event of its log whose keys made
/// them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureGroup {
    pub(crate) signer: IdentifierPrefix,
    pub(crate) sequence_number: u128,
    pub(crate) said: Said,
    pub(crate) signatures: Vec<IndexedSignature>,
}

impl SignatureGroup {
    /// Builds a group, as a store reads it back.
    #[must_use]
    pub const fn new(
        signer: IdentifierPrefix,
        sequence_number: u128,
        said: Said,
        signatures: Vec<IndexedSignature>,
    ) -> Self {
        Self {
            signer,
            sequence_number,
            said,
            signatures,
        }
    }

    pub(crate) fn from_group(group: &TransferableSignatureGroup) -> Self {
        Self {
            signer: group.identifier().clone(),
            sequence_number: group.sequence_number().value(),
            said: group.said(),
            signatures: group.signatures().to_vec(),
        }
    }

    fn same_source(&self, other: &Self) -> bool {
        self.signer == other.signer && self.sequence_number == other.sequence_number && self.said == other.said
    }

    /// Returns the signer.
    #[must_use]
    pub const fn signer(&self) -> &IdentifierPrefix {
        &self.signer
    }

    /// Returns the sequence number of the establishment event whose keys signed.
    #[must_use]
    pub const fn sequence_number(&self) -> u128 {
        self.sequence_number
    }

    /// Returns the SAID of that establishment event.
    #[must_use]
    pub const fn said(&self) -> Said {
        self.said
    }

    /// Returns the indexed signatures.
    #[must_use]
    pub fn signatures(&self) -> &[IndexedSignature] {
        &self.signatures
    }
}

/// Adds `offered` to `groups`: a group from a source already there gains the signatures it
/// lacks.
pub(crate) fn merge(groups: &mut Vec<SignatureGroup>, offered: &[SignatureGroup]) {
    for group in offered {
        match groups.iter_mut().find(|held| held.same_source(group)) {
            Some(held) => {
                for signature in &group.signatures {
                    if !held.signatures.contains(signature) {
                        held.signatures.push(signature.clone());
                    }
                }
            }
            None => groups.push(group.clone()),
        }
    }
    groups.sort_by_key(|group| (group.sequence_number, group.said.to_string()));
}

/// An exchange message kept, with the signatures that verified and the material attached to it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeptExchange {
    pub(crate) message: SerializedEvent,
    pub(crate) groups: Vec<SignatureGroup>,
    pub(crate) couples: Vec<ReceiptCouple>,
    pub(crate) pathed: Vec<PathedMaterial>,
    pub(crate) payloads: Vec<EssrPayload>,
}

impl KeptExchange {
    /// Builds a kept message, as a store reads it back.
    #[must_use]
    pub const fn new(
        message: SerializedEvent,
        groups: Vec<SignatureGroup>,
        couples: Vec<ReceiptCouple>,
        pathed: Vec<PathedMaterial>,
    ) -> Self {
        Self {
            message,
            groups,
            couples,
            pathed,
            payloads: Vec::new(),
        }
    }

    /// Returns the message with the ESSR payloads attached to it.
    #[must_use]
    pub fn with_payloads(mut self, payloads: Vec<EssrPayload>) -> Self {
        self.payloads = payloads;
        self
    }

    /// Returns the message.
    #[must_use]
    pub const fn message(&self) -> &SerializedEvent {
        &self.message
    }

    /// Returns a transferable sender's signatures, lowest establishment event first.
    #[must_use]
    pub fn groups(&self) -> &[SignatureGroup] {
        &self.groups
    }

    /// Returns a non-transferable sender's signatures with its key.
    #[must_use]
    pub fn couples(&self) -> &[ReceiptCouple] {
        &self.couples
    }

    /// Returns the pathed material attached to the message.
    #[must_use]
    pub fn pathed(&self) -> &[PathedMaterial] {
        &self.pathed
    }

    /// Returns the ESSR payloads attached to the message.
    #[must_use]
    pub fn payloads(&self) -> &[EssrPayload] {
        &self.payloads
    }
}

/// An exchange message waiting for its sender's log or more signatures, with every signature
/// offered for it so far.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowedExchange {
    pub(crate) message: SerializedEvent,
    pub(crate) groups: Vec<SignatureGroup>,
    pub(crate) pathed: Vec<PathedMaterial>,
    pub(crate) payloads: Vec<EssrPayload>,
    pub(crate) since: Timestamp,
}

impl EscrowedExchange {
    /// Builds a waiting message, as a store reads it back.
    #[must_use]
    pub const fn new(
        message: SerializedEvent,
        groups: Vec<SignatureGroup>,
        pathed: Vec<PathedMaterial>,
        since: Timestamp,
    ) -> Self {
        Self {
            message,
            groups,
            pathed,
            payloads: Vec::new(),
            since,
        }
    }

    /// Returns the message with the ESSR payloads last offered with it.
    #[must_use]
    pub fn with_payloads(mut self, payloads: Vec<EssrPayload>) -> Self {
        self.payloads = payloads;
        self
    }

    /// Returns the message.
    #[must_use]
    pub const fn message(&self) -> &SerializedEvent {
        &self.message
    }

    /// Returns the signatures offered so far, not verified.
    #[must_use]
    pub fn groups(&self) -> &[SignatureGroup] {
        &self.groups
    }

    /// Returns the pathed material last offered with the message.
    #[must_use]
    pub fn pathed(&self) -> &[PathedMaterial] {
        &self.pathed
    }

    /// Returns the ESSR payloads last offered with the message.
    #[must_use]
    pub fn payloads(&self) -> &[EssrPayload] {
        &self.payloads
    }

    /// Returns when the message was first escrowed.
    #[must_use]
    pub const fn since(&self) -> &Timestamp {
        &self.since
    }
}

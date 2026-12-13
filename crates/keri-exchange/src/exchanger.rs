//! Deciding whether an exchange message is kept.

use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};

use keri_cesr::counter::{Counter, CounterCode};
use keri_cesr::crypto::digest::Digest;
use keri_cesr::crypto::signature::IndexedSignature;
use keri_cesr::crypto::verifier::VerificationKey;
use keri_cesr::sequence::SequenceNumber;
use keri_kel::{KelError, Kevery, KeyEventFields};
use keri_protocol::attachment::{AttachmentFraming, ReceiptCouple};
use keri_protocol::event::exchange::ExchangeMessage;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::IdentifierPrefix;
use keri_protocol::said::SaidVerification;
use keri_protocol::serialization::{SadValue, SerializedEvent};
use keri_protocol::stream::{EssrPayload, Message, PathedMaterial};

use crate::error::ExchangeError;
use crate::record::{EscrowedExchange, KeptExchange, SignatureGroup, merge};
use crate::store::{MemoryStore, Store};
use crate::time::instant;

/// How long a message waits for its sender's log or more signatures.
pub const ESCROW_LIFETIME: Duration = Duration::from_secs(10);

const SAID_LABEL: &str = "d";
const QUADLET: usize = 4;

/// The logs a sender's signatures are verified against.
pub trait Logs {
    /// Returns the sequence number an identifier's log has reached, or `None` for an identifier
    /// not seen.
    ///
    /// # Errors
    ///
    /// Returns [`KelError`] when the log cannot be read.
    fn reached(&self, identifier: &IdentifierPrefix) -> Result<Option<u128>, KelError>;

    /// Returns an identifier's accepted event at `sequence_number`.
    ///
    /// # Errors
    ///
    /// Returns [`KelError`] when the log cannot be read.
    fn event_at(
        &self,
        identifier: &IdentifierPrefix,
        sequence_number: u128,
    ) -> Result<Option<SerializedEvent>, KelError>;
}

impl<S: keri_kel::Store> Logs for Kevery<S> {
    fn reached(&self, identifier: &IdentifierPrefix) -> Result<Option<u128>, KelError> {
        Ok(self.kever(identifier)?.map(|kever| kever.sequence_number()))
    }

    fn event_at(
        &self,
        identifier: &IdentifierPrefix,
        sequence_number: u128,
    ) -> Result<Option<SerializedEvent>, KelError> {
        Ok(self
            .logged(identifier, sequence_number)?
            .map(|logged| logged.event().clone()))
    }
}

/// What handles the messages of one route.
pub trait Route {
    /// Returns whether a message whose signatures verified is to be kept. `pathed` is the pathed
    /// material attached to it.
    fn verify(&self, message: &ExchangeMessage, pathed: &[PathedMaterial]) -> bool {
        let _ = (message, pathed);
        true
    }

    /// Takes a message that was kept. A message offered again is handled again.
    fn handle(&mut self, message: &ExchangeMessage, pathed: &[PathedMaterial]);
}

/// What became of a message offered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Processed {
    /// It was kept.
    Saved,
    /// It waits in the escrow.
    Escrowed,
    /// Its route's handler refused it.
    Refused,
}

/// What an [`Exchanger`] did, for its owner to act on.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Cue {
    /// A message was kept.
    Saved {
        /// The message's SAID.
        said: String,
    },
    /// A message was kept and no handler is registered for its route.
    NotFound {
        /// The message's SAID.
        said: String,
    },
    /// A message waits for a sender's log to reach an event.
    Query {
        /// The sender.
        signer: String,
        /// The sequence number of the event.
        sequence_number: u128,
    },
}

/// Verifies exchange messages, holds the ones that cannot be verified yet, and keeps the rest.
pub struct Exchanger<S = MemoryStore> {
    store: S,
    routes: BTreeMap<String, Box<dyn Route + Send>>,
    cues: VecDeque<Cue>,
}

impl Exchanger<MemoryStore> {
    /// Returns an exchanger keeping messages in memory.
    #[must_use]
    pub fn new() -> Self {
        Self::with_store(MemoryStore::new())
    }
}

impl Default for Exchanger<MemoryStore> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Store> Exchanger<S> {
    /// Returns an exchanger keeping messages in `store`.
    #[must_use]
    pub fn with_store(store: S) -> Self {
        Self {
            store,
            routes: BTreeMap::new(),
            cues: VecDeque::new(),
        }
    }

    /// Returns the store.
    #[must_use]
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Returns the store, ending the exchanger.
    #[must_use]
    pub fn into_store(self) -> S {
        self.store
    }

    /// Registers the handler of a route.
    ///
    /// # Errors
    ///
    /// Returns [`ExchangeError::RouteTaken`] when the route has a handler.
    pub fn route(
        &mut self,
        route: impl Into<String>,
        handler: impl Route + Send + 'static,
    ) -> Result<(), ExchangeError> {
        let route = route.into();
        if self.routes.contains_key(&route) {
            return Err(ExchangeError::RouteTaken { route });
        }
        self.routes.insert(route, Box::new(handler));
        Ok(())
    }

    /// Returns what happened since the last call, oldest first.
    pub fn take_cues(&mut self) -> Vec<Cue> {
        self.cues.drain(..).collect()
    }

    /// Offers a message with its attachments.
    ///
    /// A message signed by a non-transferable sender is kept when every attached couple is the
    /// sender's and verifies. One signed by a transferable sender is kept when every attached
    /// group is the sender's and meets the threshold of the establishment event it names, and
    /// waits in the escrow when the sender's log has not reached that event or a group falls
    /// short; signatures offered apart are counted together when the escrow is processed.
    ///
    /// # Errors
    ///
    /// Returns [`ExchangeError::Message`] for a message that is not an exchange message or whose
    /// SAID is wrong, [`ExchangeError::Unsigned`], [`ExchangeError::ForeignSigner`],
    /// [`ExchangeError::SignerEvent`], [`ExchangeError::UnverifiedSignature`],
    /// [`ExchangeError::Pathed`] and [`ExchangeError::Sealed`] for a message that is not kept,
    /// and [`ExchangeError::Log`] or [`ExchangeError::Store`] when reading or writing fails.
    pub fn process<L: Logs>(
        &mut self,
        logs: &L,
        message: &Message,
        now: &Timestamp,
    ) -> Result<Processed, ExchangeError> {
        let exchange = ExchangeMessage::from_serialized(message.event().clone()).map_err(ExchangeError::message)?;
        exchange
            .said()
            .verify(exchange.sad(), SAID_LABEL, SaidVerification::strict())
            .map_err(ExchangeError::message)?;
        let attachments = message.attachments();
        let couples = attachments.receipt_couples();
        let groups: Vec<SignatureGroup> = attachments
            .transferable_signature_groups()
            .iter()
            .map(SignatureGroup::from_group)
            .collect();
        let pathed = attachments.pathed_material();
        let payloads = attachments.essr_payloads();
        let mut outcome = Err(ExchangeError::Unsigned);
        if !couples.is_empty() {
            outcome = Ok(self.offer_couples(&exchange, couples, pathed, payloads)?);
        }
        if !groups.is_empty() {
            outcome = Ok(self.offer_groups(logs, &exchange, &groups, pathed, payloads, now)?);
        }
        outcome
    }

    fn offer_couples(
        &mut self,
        exchange: &ExchangeMessage,
        couples: &[ReceiptCouple],
        pathed: &[PathedMaterial],
        payloads: &[EssrPayload],
    ) -> Result<Processed, ExchangeError> {
        let sender = exchange.sender().unwrap_or_default();
        for couple in couples {
            let key = couple.verifier();
            if key.qb64().map_err(ExchangeError::encoding)? != sender {
                return Err(ExchangeError::ForeignSigner);
            }
            if key.verify(couple.signature().raw(), exchange.raw()).is_err() {
                return Err(ExchangeError::UnverifiedSignature);
            }
        }
        self.keep(exchange, &[], couples, pathed, payloads)
    }

    fn offer_groups<L: Logs>(
        &mut self,
        logs: &L,
        exchange: &ExchangeMessage,
        groups: &[SignatureGroup],
        pathed: &[PathedMaterial],
        payloads: &[EssrPayload],
        now: &Timestamp,
    ) -> Result<Processed, ExchangeError> {
        let sender = exchange.sender().unwrap_or_default();
        let mut verified = Vec::with_capacity(groups.len());
        for group in groups {
            let signer = group.signer.qb64().map_err(ExchangeError::encoding)?;
            if signer != sender {
                return Err(ExchangeError::ForeignSigner);
            }
            let reached = logs.reached(&group.signer).map_err(ExchangeError::log)?;
            let counted = match reached {
                Some(reached) if reached >= group.sequence_number => counted(logs, exchange, group)?,
                _ => None,
            };
            match counted {
                Some(counted) => verified.push(counted),
                None => {
                    return self.wait(exchange, groups, (pathed, payloads), now, signer, group.sequence_number);
                }
            }
        }
        self.keep(exchange, &verified, &[], pathed, payloads)
    }

    /// Holds the message with the signatures offered, cueing a query the first time.
    fn wait(
        &mut self,
        exchange: &ExchangeMessage,
        groups: &[SignatureGroup],
        (pathed, payloads): (&[PathedMaterial], &[EssrPayload]),
        now: &Timestamp,
        signer: String,
        sequence_number: u128,
    ) -> Result<Processed, ExchangeError> {
        let said = exchange.said().to_string();
        let held = self.store.escrowed_exchange(&said)?;
        let first = held.is_none();
        let mut waiting = held.unwrap_or_else(|| EscrowedExchange {
            message: exchange.serialized().clone(),
            groups: Vec::new(),
            pathed: Vec::new(),
            payloads: Vec::new(),
            since: now.clone(),
        });
        merge(&mut waiting.groups, groups);
        waiting.pathed = pathed.to_vec();
        waiting.payloads = payloads.to_vec();
        self.store.put_escrowed_exchange(&said, waiting)?;
        if first {
            self.cues.push_back(Cue::Query {
                signer,
                sequence_number,
            });
        }
        Ok(Processed::Escrowed)
    }

    /// Keeps a message whose signatures verified, unless its route's handler refuses it.
    fn keep(
        &mut self,
        exchange: &ExchangeMessage,
        groups: &[SignatureGroup],
        couples: &[ReceiptCouple],
        pathed: &[PathedMaterial],
        payloads: &[EssrPayload],
    ) -> Result<Processed, ExchangeError> {
        for material in pathed {
            material.split().map_err(ExchangeError::pathed)?;
        }
        if let Some(SadValue::Text(digest)) = exchange.attributes() {
            sealed(digest, payloads)?;
        }
        let route = exchange.route().unwrap_or_default();
        if self
            .routes
            .get(route)
            .is_some_and(|handler| !handler.verify(exchange, pathed))
        {
            return Ok(Processed::Refused);
        }
        let said = exchange.said().to_string();
        let mut kept = self.store.exchange(&said)?.unwrap_or_else(|| KeptExchange {
            message: exchange.serialized().clone(),
            groups: Vec::new(),
            couples: Vec::new(),
            pathed: Vec::new(),
            payloads: Vec::new(),
        });
        merge(&mut kept.groups, groups);
        for couple in couples {
            if !kept.couples.contains(couple) {
                kept.couples.push(couple.clone());
            }
        }
        kept.pathed = pathed.to_vec();
        kept.payloads = payloads.to_vec();
        self.store.put_exchange(&said, kept)?;
        if let Some(prior) = exchange.prior().filter(|prior| !prior.is_empty()) {
            self.store.put_response(prior, &said)?;
        }
        self.cues.push_back(Cue::Saved { said: said.clone() });
        match self.routes.get_mut(route) {
            Some(handler) => handler.handle(exchange, pathed),
            None => self.cues.push_back(Cue::NotFound { said }),
        }
        Ok(Processed::Saved)
    }

    /// Drops the messages that have waited longer than [`ESCROW_LIFETIME`] at `now`, and returns
    /// how many.
    ///
    /// # Errors
    ///
    /// Returns [`ExchangeError::Store`] when the store fails.
    pub fn expire_escrows(&mut self, now: &Timestamp) -> Result<usize, ExchangeError> {
        let lifetime = i64::try_from(ESCROW_LIFETIME.as_micros()).unwrap_or(i64::MAX);
        let mut dropped = 0_usize;
        for (said, waiting) in self.store.escrowed_exchanges()? {
            let waited = instant(now)
                .zip(instant(&waiting.since))
                .and_then(|(now, since)| now.checked_sub(since));
            if waited.is_none_or(|waited| waited > lifetime) {
                self.store.remove_escrowed_exchange(&said)?;
                dropped = dropped.saturating_add(1);
            }
        }
        Ok(dropped)
    }

    /// Drops the messages that waited too long, offers the others again with every signature
    /// offered for them so far, and returns how many were kept.
    ///
    /// # Errors
    ///
    /// Returns [`ExchangeError::Log`] or [`ExchangeError::Store`] when reading or writing fails.
    pub fn process_escrows<L: Logs>(&mut self, logs: &L, now: &Timestamp) -> Result<usize, ExchangeError> {
        self.expire_escrows(now)?;
        let mut saved = 0_usize;
        for (said, waiting) in self.store.escrowed_exchanges()? {
            let outcome = ExchangeMessage::from_serialized(waiting.message.clone())
                .map_err(ExchangeError::message)
                .and_then(|exchange| {
                    self.offer_groups(
                        logs,
                        &exchange,
                        &waiting.groups,
                        &waiting.pathed,
                        &waiting.payloads,
                        now,
                    )
                });
            match outcome {
                Ok(Processed::Escrowed) => continue,
                Ok(Processed::Saved) => saved = saved.saturating_add(1),
                Err(error) if error.is_failure() => return Err(error),
                Ok(Processed::Refused) | Err(_) => {}
            }
            self.store.remove_escrowed_exchange(&said)?;
        }
        Ok(saved)
    }

    /// Returns whether a message is kept.
    ///
    /// # Errors
    ///
    /// Returns [`ExchangeError::Store`] when the store fails.
    pub fn complete(&self, said: &str) -> Result<bool, ExchangeError> {
        Ok(self.store.exchange(said)?.is_some())
    }

    /// Returns whether `member` leads the group whose current keys are `keys` for a message: it
    /// holds the key with the lowest index among those that signed it. `false` for a message not
    /// kept or kept without signatures.
    ///
    /// # Errors
    ///
    /// Returns [`ExchangeError::Store`] when the store fails.
    pub fn lead(&self, said: &str, keys: &[VerificationKey], member: &VerificationKey) -> Result<bool, ExchangeError> {
        let kept = self.store.exchange(said)?;
        let lowest = kept
            .as_ref()
            .and_then(|kept| kept.groups.first())
            .and_then(|group| group.signatures.iter().map(IndexedSignature::index).min())
            .and_then(|index| usize::try_from(index).ok());
        Ok(lowest.and_then(|index| keys.get(index)) == Some(member))
    }

    /// Returns a kept message once the signatures kept with it verify against the sender's log
    /// again, or `None` for a message not kept.
    ///
    /// # Errors
    ///
    /// Returns [`ExchangeError::Unverified`] when they do not, and [`ExchangeError::Log`] or
    /// [`ExchangeError::Store`] when reading fails.
    pub fn clone_message<L: Logs>(&self, logs: &L, said: &str) -> Result<Option<KeptExchange>, ExchangeError> {
        let Some(kept) = self.store.exchange(said)? else {
            return Ok(None);
        };
        let exchange = ExchangeMessage::from_serialized(kept.message.clone()).map_err(ExchangeError::message)?;
        for group in &kept.groups {
            let reached = logs.reached(&group.signer).map_err(ExchangeError::log)?;
            if reached.is_none_or(|reached| reached < group.sequence_number)
                || counted(logs, &exchange, group)?.is_none()
            {
                return Err(ExchangeError::Unverified);
            }
        }
        for couple in &kept.couples {
            if couple
                .verifier()
                .verify(couple.signature().raw(), exchange.raw())
                .is_err()
            {
                return Err(ExchangeError::Unverified);
            }
        }
        if kept.groups.is_empty() && kept.couples.is_empty() {
            return Err(ExchangeError::Unverified);
        }
        Ok(Some(kept))
    }

    /// Returns a kept message with its signatures and pathed material attached, as it is sent
    /// on, or `None` for a message not kept.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::clone_message`], and [`ExchangeError::Encoding`] for
    /// attachments CESR cannot count.
    pub fn serialize_message<L: Logs>(
        &self,
        logs: &L,
        said: &str,
        framing: AttachmentFraming,
    ) -> Result<Option<Vec<u8>>, ExchangeError> {
        let Some(kept) = self.clone_message(logs, said)? else {
            return Ok(None);
        };
        let attached = attachments(&kept)?;
        let mut message = kept.message.raw().to_vec();
        if framing == AttachmentFraming::Pipelined {
            let quadlets = attached.len().checked_div(QUADLET).unwrap_or_default();
            let code = if quadlets > 4095 {
                CounterCode::BIG_ATTACHED_MATERIAL_QUADLETS
            } else {
                CounterCode::ATTACHED_MATERIAL_QUADLETS
            };
            message.extend(counter(code, quadlets)?);
        }
        message.extend(attached);
        Ok(Some(message))
    }
}

/// Checks that a message whose attributes are a digest carries the payloads it commits to.
fn sealed(digest: &str, payloads: &[EssrPayload]) -> Result<(), ExchangeError> {
    let joined: Vec<u8> = payloads
        .iter()
        .flat_map(|payload| payload.raw().iter().copied())
        .collect();
    let committed = Digest::from_qb64(digest).map_err(|_| ExchangeError::Sealed)?;
    if payloads.is_empty() || !committed.verify(&joined) {
        return Err(ExchangeError::Sealed);
    }
    Ok(())
}

/// The group with only the signatures that verify against the keys of the establishment event it
/// names, each key once, when they meet that event's threshold.
fn counted<L: Logs>(
    logs: &L,
    exchange: &ExchangeMessage,
    group: &SignatureGroup,
) -> Result<Option<SignatureGroup>, ExchangeError> {
    let event = logs
        .event_at(&group.signer, group.sequence_number)
        .map_err(ExchangeError::log)?
        .ok_or(ExchangeError::SignerEvent)?;
    if event.said() != Some(group.said.to_string().as_str()) {
        return Err(ExchangeError::SignerEvent);
    }
    let fields = KeyEventFields::read(&event).map_err(|_| ExchangeError::SignerEvent)?;
    let threshold = fields.signing_threshold().ok_or(ExchangeError::SignerEvent)?;
    let mut indices: Vec<usize> = Vec::new();
    let mut signatures = Vec::new();
    for signature in &group.signatures {
        let Ok(index) = usize::try_from(signature.index()) else {
            continue;
        };
        let Some(key) = fields.keys().get(index) else {
            continue;
        };
        if !indices.contains(&index) && key.verify(signature.raw(), exchange.raw()).is_ok() {
            indices.push(index);
            signatures.push(signature.clone());
        }
    }
    Ok(threshold
        .is_satisfied_by(&indices)
        .unwrap_or(false)
        .then(|| SignatureGroup {
            signatures,
            ..group.clone()
        }))
}

fn counter(code: CounterCode, count: usize) -> Result<Vec<u8>, ExchangeError> {
    let count = u32::try_from(count).map_err(ExchangeError::encoding)?;
    Counter::new(code, count)
        .and_then(Counter::qb64_bytes)
        .map_err(ExchangeError::encoding)
}

/// The signatures and pathed material kept with a message, as CESR attachment groups.
fn attachments(kept: &KeptExchange) -> Result<Vec<u8>, ExchangeError> {
    let mut attached = Vec::new();
    for group in &kept.groups {
        attached.extend(counter(CounterCode::TRANSFERABLE_INDEXED_SIGNATURE_GROUPS, 1)?);
        attached.extend(group.signer.qb64().map_err(ExchangeError::encoding)?.into_bytes());
        attached.extend(
            SequenceNumber::new(group.sequence_number)
                .qb64_bytes()
                .map_err(ExchangeError::encoding)?,
        );
        attached.extend(group.said.to_string().into_bytes());
        attached.extend(counter(
            CounterCode::CONTROLLER_INDEXED_SIGNATURES,
            group.signatures.len(),
        )?);
        for signature in &group.signatures {
            attached.extend(signature.qb64_bytes().map_err(ExchangeError::encoding)?);
        }
    }
    if !kept.couples.is_empty() {
        attached.extend(counter(
            CounterCode::NON_TRANSFERABLE_RECEIPT_COUPLES,
            kept.couples.len(),
        )?);
        for couple in &kept.couples {
            attached.extend(couple.verifier().qb64_bytes().map_err(ExchangeError::encoding)?);
            attached.extend(couple.signature().qb64_bytes().map_err(ExchangeError::encoding)?);
        }
    }
    for material in &kept.pathed {
        let quadlets = material.raw().len().checked_div(QUADLET).unwrap_or_default();
        attached.extend(counter(CounterCode::PATHED_MATERIAL_QUADLETS, quadlets)?);
        attached.extend_from_slice(material.raw());
    }
    Ok(attached)
}

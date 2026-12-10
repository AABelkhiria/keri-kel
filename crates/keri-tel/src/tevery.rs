//! Many registries: which one an event is of, and the events that wait.

use std::collections::{BTreeMap, BTreeSet};

use keri_cesr::crypto::signature::IndexedSignature;
use keri_protocol::attachment::SealSourceCouple;
use keri_protocol::event::query::QueryMessage;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::serialization::{SadValue, SerializedEvent};
use keri_protocol::stream::Message;

use crate::error::TelError;
use crate::record::{CredentialState, EscrowedTelEvent, LoggedTelEvent, RegistryState, Waiting};
use crate::store::{MemoryStore, TelEscrowStore, TelStore};
use crate::tever::{Accepted, Logs, Offered, TelKind, Tever, verified};

/// How many signatures are kept with a waiting event; the latest offered are kept first.
const WAITING_SIGNATURES: usize = 64;

/// What became of an event offered to a [`Tevery`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Processed {
    /// The event was accepted.
    Accepted(Accepted),
    /// The event was accepted before; further backers' signatures that verify were added to it.
    Duplicate,
    /// The event was kept for later.
    Escrowed(Waiting),
}

impl Waiting {
    const fn of(error: &TelError) -> Option<Self> {
        match error {
            TelError::OutOfOrder => Some(Self::OutOfOrder),
            TelError::MissingAnchor => Some(Self::Anchor),
            TelError::MissingBackerSignatures { .. } => Some(Self::BackerSignatures),
            _ => None,
        }
    }
}

/// The registries, each a [`Tever`], and the events that wait.
///
/// Nothing here reads a clock: an event waits until [`Tevery::process_escrows`] accepts it or
/// [`Tevery::expire_escrows`] drops it.
#[derive(Clone, Debug, Default)]
pub struct Tevery<S = MemoryStore> {
    store: S,
    tevers: BTreeMap<String, Tever>,
    own: BTreeSet<String>,
}

impl Tevery {
    /// Returns a `Tevery` over an empty store in memory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl<S: TelStore + TelEscrowStore> Tevery<S> {
    /// Returns a `Tevery` over `store`, with the registries the store holds.
    ///
    /// # Errors
    ///
    /// Returns [`TelError::State`] or [`TelError::Store`].
    pub fn with_store(store: S) -> Result<Self, TelError> {
        let mut tevers = BTreeMap::new();
        for state in store.registry_states()? {
            tevers.insert(state.registry.clone(), Tever::from_state(&store, &state)?);
        }
        Ok(Self {
            store,
            tevers,
            own: BTreeSet::new(),
        })
    }

    /// Marks a registry as the caller's own: its events are accepted before its backers signed.
    pub fn own(&mut self, registry: &str) {
        self.own.insert(registry.to_owned());
    }

    /// Returns the store.
    #[must_use]
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Returns a registry.
    #[must_use]
    pub fn tever(&self, registry: &str) -> Option<&Tever> {
        self.tevers.get(registry)
    }

    /// Returns the registries, in the order of their identifiers.
    pub fn registries(&self) -> impl Iterator<Item = &Tever> {
        self.tevers.values()
    }

    /// Returns the registry that issued `credential`.
    ///
    /// # Errors
    ///
    /// Returns [`TelError::Store`] when the store fails.
    pub fn registry_of(&self, credential: &str) -> Result<Option<&Tever>, TelError> {
        let issuance = self.store.tel_event(credential, 0)?;
        let registry = issuance.as_ref().and_then(|held| held.event().sad().get_text("ri"));
        Ok(registry.and_then(|registry| self.tevers.get(registry)))
    }

    /// Returns the state of `credential`, or `None` when no registry held issued it.
    ///
    /// # Errors
    ///
    /// Returns [`TelError::Store`] or [`TelError::Encoding`].
    pub fn credential_state(&self, credential: &str) -> Result<Option<CredentialState>, TelError> {
        match self.registry_of(credential)? {
            Some(tever) => tever.credential_state(&self.store, credential),
            None => Ok(None),
        }
    }

    /// Offers a registry or credential event with its anchoring couple and backers' signatures.
    ///
    /// # Errors
    ///
    /// Returns a [`TelError`] for an event that is refused, or when reading or writing fails.
    pub fn process<L: Logs>(&mut self, logs: &L, message: &Message, now: &Timestamp) -> Result<Processed, TelError> {
        let attachments = message.attachments();
        let anchor = attachments.seal_source_couples().last().copied();
        let anchor = anchor.ok_or(TelError::Unanchored)?;
        let signatures = attachments.witness_signatures();
        let processed = self.offer(logs, message.event(), anchor, signatures, now)?;
        if !matches!(processed, Processed::Escrowed(_)) {
            let said = message.event().said().unwrap_or_default();
            self.store.remove_escrowed_tel_event(said)?;
        }
        Ok(processed)
    }

    /// Decides on an event and keeps it, with its signatures, when it must wait.
    fn offer<L: Logs>(
        &mut self,
        logs: &L,
        event: &SerializedEvent,
        anchor: SealSourceCouple,
        signatures: &[IndexedSignature],
        now: &Timestamp,
    ) -> Result<Processed, TelError> {
        let said = event.said().unwrap_or_default();
        let kept = self.store.escrowed_tel_event(said)?;
        let mut gathered = signatures.to_vec();
        for signature in kept.iter().flat_map(EscrowedTelEvent::backer_signatures) {
            if !gathered.contains(signature) {
                gathered.push(signature.clone());
            }
        }
        gathered.truncate(WAITING_SIGNATURES);
        let mut offered = Offered::of(event, Some(anchor), &gathered)?;
        let registry = offered.registry()?;
        offered.own = self.own.contains(registry);
        let waiting = match self.decide(logs, &offered, registry, now) {
            Ok(processed) => return Ok(processed),
            Err(error) => Waiting::of(&error).ok_or(error)?,
        };
        let since = kept.map_or_else(|| now.clone(), |kept| kept.since);
        let escrowed = EscrowedTelEvent::new(event.clone(), anchor, gathered, waiting, since);
        self.store.put_escrowed_tel_event(said, escrowed)?;
        Ok(Processed::Escrowed(waiting))
    }

    fn decide<L: Logs>(
        &mut self,
        logs: &L,
        offered: &Offered<'_>,
        registry: &str,
        now: &Timestamp,
    ) -> Result<Processed, TelError> {
        let Some(tever) = self.tevers.get_mut(registry) else {
            if offered.kind != TelKind::RegistryInception {
                return Err(TelError::OutOfOrder);
            }
            let tever = Tever::incept_offered(&mut self.store, logs, offered)?;
            self.store.put_registry_state(tever.state(now)?)?;
            self.tevers.insert(registry.to_owned(), tever);
            return Ok(Processed::Accepted(Accepted::Incepted));
        };
        let rotation = offered.kind == TelKind::RegistryRotation;
        let next = match offered.kind {
            TelKind::RegistryInception => None,
            TelKind::RegistryRotation => tever.sequence_number().checked_add(1),
            _ => {
                let latest = tever.credential_sequence_number(&self.store, offered.identifier)?;
                Some(latest.map_or(0, |latest| latest.saturating_add(1)))
            }
        };
        if next.is_some_and(|next| offered.sequence_number > next) {
            return Err(TelError::OutOfOrder);
        }
        if next == Some(offered.sequence_number) {
            let accepted = tever.update_offered(&mut self.store, logs, offered)?;
            if rotation {
                self.store.put_registry_state(tever.state(now)?)?;
            }
            return Ok(Processed::Accepted(accepted));
        }
        // An event at a number that is taken: the one held, or another.
        let held = self.store.tel_event(offered.identifier, offered.sequence_number)?;
        match held {
            Some(held) if held.event().said() == Some(offered.said) => {
                self.sign(offered, held)?;
                Ok(Processed::Duplicate)
            }
            _ => Err(match offered.kind {
                TelKind::Issuance => TelError::Issued,
                TelKind::Revocation => TelError::Revoked,
                _ => TelError::Held,
            }),
        }
    }

    /// Adds to an event held the backers' signatures offered again with it that verify.
    fn sign(&mut self, offered: &Offered<'_>, held: LoggedTelEvent) -> Result<(), TelError> {
        let mut signatures = held.backer_signatures().to_vec();
        for signature in verified(offered.signatures, held.backers(), offered.event.raw()) {
            if !signatures.iter().any(|kept| kept.index() == signature.index()) {
                signatures.push(signature);
            }
        }
        if signatures.len() > held.backer_signatures().len() {
            let signed = LoggedTelEvent::new(held.event, held.anchor, signatures, held.backers);
            self.store
                .put_tel_event(offered.identifier, offered.sequence_number, signed)?;
        }
        Ok(())
    }

    /// Offers again every event that waits, those waiting for the event before them last. An
    /// event that still waits is kept; one refused is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`TelError::Log`] or [`TelError::Store`] when reading or writing fails.
    pub fn process_escrows<L: Logs>(&mut self, logs: &L, now: &Timestamp) -> Result<(), TelError> {
        for out_of_order in [false, true] {
            let mut waiting = self.store.escrowed_tel_events()?;
            waiting.retain(|(_, event)| (event.waiting() == Waiting::OutOfOrder) == out_of_order);
            waiting.sort_by_cached_key(|(_, event)| order(event.event()));
            for (said, escrowed) in waiting {
                let signatures = escrowed.backer_signatures();
                match self.offer(logs, escrowed.event(), escrowed.anchor, signatures, now) {
                    Ok(Processed::Escrowed(_)) => {}
                    Err(error) if error.is_failure() => return Err(error),
                    Ok(_) | Err(_) => self.store.remove_escrowed_tel_event(&said)?,
                }
            }
        }
        Ok(())
    }

    /// Drops every event that has waited since before `cutoff` and returns how many.
    /// Timestamps compare as text, so they must share a UTC offset.
    ///
    /// # Errors
    ///
    /// Returns [`TelError::Store`] when the store fails.
    pub fn expire_escrows(&mut self, cutoff: &Timestamp) -> Result<usize, TelError> {
        Ok(self.store.expire_escrowed_tel_events(cutoff)?)
    }

    /// Returns how many events wait.
    ///
    /// # Errors
    ///
    /// Returns [`TelError::Store`] when the store fails.
    pub fn escrowed_event_count(&self) -> Result<usize, TelError> {
        Ok(self.store.escrowed_tel_events()?.len())
    }
}

/// What a query is answered with.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Answer {
    /// `tels`: the registry's events, then the credential's when one is asked for, to replay.
    Replay {
        /// Who the query says is asked, its `src`.
        asked: Option<String>,
        /// The events in order, each written with [`LoggedTelEvent::message`].
        events: Vec<LoggedTelEvent>,
    },
    /// `tsn`: the registry's state, and the credential's when one is asked for and issued.
    State {
        /// The registry's state.
        registry: Box<RegistryState>,
        /// The credential's state.
        credential: Option<Box<CredentialState>>,
    },
}

impl<S: TelStore + TelEscrowStore> Tevery<S> {
    /// Answers a `tels` or `tsn` query, keripy's `processQuery`: `None` when nothing is held of
    /// what it asks for. The query's signatures are the caller's to check.
    ///
    /// # Errors
    ///
    /// Returns [`TelError::Query`] or [`TelError::Store`].
    pub fn answer(&self, query: &QueryMessage, now: &Timestamp) -> Result<Option<Answer>, TelError> {
        let arguments = query.query();
        let registry = arguments.get_text("ri").ok_or(TelError::Query)?;
        let credential = match arguments.get("i") {
            None | Some(SadValue::Null) => None,
            Some(SadValue::Text(credential)) => Some(credential.as_str()).filter(|text| !text.is_empty()),
            Some(_) => return Err(TelError::Query),
        };
        match query.route() {
            "tels" => {
                let mut events = self.events(registry)?;
                if let Some(credential) = credential {
                    events.extend(self.events(credential)?);
                }
                let asked = arguments.get_text("src").map(str::to_owned);
                Ok((!events.is_empty()).then_some(Answer::Replay { asked, events }))
            }
            "tsn" => {
                let Some(tever) = self.tevers.get(registry) else {
                    return Ok(None);
                };
                let credential = match credential {
                    Some(credential) => tever.credential_state(&self.store, credential)?,
                    None => None,
                };
                Ok(Some(Answer::State {
                    registry: Box::new(tever.state(now)?),
                    credential: credential.map(Box::new),
                }))
            }
            _ => Err(TelError::Query),
        }
    }

    /// Every event held for a registry or a credential, in order.
    fn events(&self, identifier: &str) -> Result<Vec<LoggedTelEvent>, TelError> {
        let mut events = Vec::new();
        for number in 0.. {
            let Some(event) = self.store.tel_event(identifier, number)? else {
                break;
            };
            events.push(event);
        }
        Ok(events)
    }
}

/// The identifier and number an event is of.
fn order(event: &SerializedEvent) -> (String, u128) {
    let sad = event.sad();
    let number = sad
        .get_text("s")
        .and_then(|number| u128::from_str_radix(number, 16).ok());
    (
        sad.get_text("i").unwrap_or_default().to_owned(),
        number.unwrap_or_default(),
    )
}

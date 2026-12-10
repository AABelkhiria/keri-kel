//! Where registry and credential events are kept.
//!
//! Three tables: the accepted events, by the identifier they are of (a registry or a credential)
//! and their sequence number; each registry's state; and the events that wait, by SAID.

use std::collections::BTreeMap;

use keri_kel::StoreError;
use keri_protocol::event::timestamp::Timestamp;

use crate::record::{EscrowedTelEvent, LoggedTelEvent, RegistryState};

/// Accepted events, by identifier and sequence number.
pub trait TelStore {
    /// Returns the event accepted for `identifier` at `sequence_number`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn tel_event(&self, identifier: &str, sequence_number: u128) -> Result<Option<LoggedTelEvent>, StoreError>;

    /// Keeps the event accepted for `identifier` at `sequence_number`, replacing the one there.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn put_tel_event(
        &mut self,
        identifier: &str,
        sequence_number: u128,
        event: LoggedTelEvent,
    ) -> Result<(), StoreError>;
}

/// The registries' states and the events that wait.
pub trait TelEscrowStore {
    /// Returns the state of every registry, in the order of their identifiers.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn registry_states(&self) -> Result<Vec<RegistryState>, StoreError>;

    /// Keeps a registry's state, replacing the one kept for it.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn put_registry_state(&mut self, state: RegistryState) -> Result<(), StoreError>;

    /// Returns the waiting event with this SAID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn escrowed_tel_event(&self, said: &str) -> Result<Option<EscrowedTelEvent>, StoreError>;

    /// Returns every waiting event with its SAID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn escrowed_tel_events(&self) -> Result<Vec<(String, EscrowedTelEvent)>, StoreError>;

    /// Keeps a waiting event, replacing the one with the same SAID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn put_escrowed_tel_event(&mut self, said: &str, event: EscrowedTelEvent) -> Result<(), StoreError>;

    /// Drops the waiting event with this SAID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn remove_escrowed_tel_event(&mut self, said: &str) -> Result<(), StoreError>;

    /// Drops every event that has waited since before `cutoff` and returns how many.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn expire_escrowed_tel_events(&mut self, cutoff: &Timestamp) -> Result<usize, StoreError>;
}

/// A store in memory.
#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    events: BTreeMap<(String, u128), LoggedTelEvent>,
    states: BTreeMap<String, RegistryState>,
    escrowed: BTreeMap<String, EscrowedTelEvent>,
}

impl MemoryStore {
    /// Returns an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the identifier and sequence number of every event kept, in order.
    pub fn events(&self) -> impl Iterator<Item = (&str, u128)> {
        self.events
            .keys()
            .map(|(identifier, number)| (identifier.as_str(), *number))
    }
}

impl TelStore for MemoryStore {
    fn tel_event(&self, identifier: &str, sequence_number: u128) -> Result<Option<LoggedTelEvent>, StoreError> {
        Ok(self.events.get(&(identifier.to_owned(), sequence_number)).cloned())
    }

    fn put_tel_event(
        &mut self,
        identifier: &str,
        sequence_number: u128,
        event: LoggedTelEvent,
    ) -> Result<(), StoreError> {
        self.events.insert((identifier.to_owned(), sequence_number), event);
        Ok(())
    }
}

impl TelEscrowStore for MemoryStore {
    fn registry_states(&self) -> Result<Vec<RegistryState>, StoreError> {
        Ok(self.states.values().cloned().collect())
    }

    fn put_registry_state(&mut self, state: RegistryState) -> Result<(), StoreError> {
        self.states.insert(state.registry.clone(), state);
        Ok(())
    }

    fn escrowed_tel_event(&self, said: &str) -> Result<Option<EscrowedTelEvent>, StoreError> {
        Ok(self.escrowed.get(said).cloned())
    }

    fn escrowed_tel_events(&self) -> Result<Vec<(String, EscrowedTelEvent)>, StoreError> {
        let waiting = self.escrowed.iter();
        Ok(waiting.map(|(said, event)| (said.clone(), event.clone())).collect())
    }

    fn put_escrowed_tel_event(&mut self, said: &str, event: EscrowedTelEvent) -> Result<(), StoreError> {
        self.escrowed.insert(said.to_owned(), event);
        Ok(())
    }

    fn remove_escrowed_tel_event(&mut self, said: &str) -> Result<(), StoreError> {
        self.escrowed.remove(said);
        Ok(())
    }

    fn expire_escrowed_tel_events(&mut self, cutoff: &Timestamp) -> Result<usize, StoreError> {
        let before = self.escrowed.len();
        self.escrowed.retain(|_, event| event.since() >= cutoff);
        Ok(before.saturating_sub(self.escrowed.len()))
    }
}

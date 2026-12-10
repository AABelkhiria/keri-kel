//! Where registry and credential events are kept.
//!
//! One table: the accepted events, by the identifier they are of (a registry or a credential)
//! and their sequence number.

use std::collections::BTreeMap;

use keri_kel::StoreError;

use crate::record::LoggedTelEvent;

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

/// A store in memory.
#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    events: BTreeMap<(String, u128), LoggedTelEvent>,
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

//! Where exchange messages are kept.

use std::collections::BTreeMap;

use keri_kel::StoreError;

use crate::record::{EscrowedExchange, KeptExchange};

/// Exchange messages kept, by SAID.
pub trait ExchangeStore {
    /// Returns the message kept under `said`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn exchange(&self, said: &str) -> Result<Option<KeptExchange>, StoreError>;

    /// Keeps a message under `said`, replacing the one there.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn put_exchange(&mut self, said: &str, kept: KeptExchange) -> Result<(), StoreError>;

    /// Returns the SAID of the last message kept in answer to `prior`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn response(&self, prior: &str) -> Result<Option<String>, StoreError>;

    /// Records `said` as the answer to `prior`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn put_response(&mut self, prior: &str, said: &str) -> Result<(), StoreError>;
}

/// Exchange messages waiting, by SAID.
pub trait ExchangeEscrowStore {
    /// Returns the message waiting under `said`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn escrowed_exchange(&self, said: &str) -> Result<Option<EscrowedExchange>, StoreError>;

    /// Returns every waiting message with its SAID, in SAID order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn escrowed_exchanges(&self) -> Result<Vec<(String, EscrowedExchange)>, StoreError>;

    /// Holds a message under `said`, replacing the one there.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn put_escrowed_exchange(&mut self, said: &str, waiting: EscrowedExchange) -> Result<(), StoreError>;

    /// Drops the message waiting under `said`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when the store fails.
    fn remove_escrowed_exchange(&mut self, said: &str) -> Result<(), StoreError>;
}

/// Everything an [`crate::Exchanger`] keeps.
pub trait Store: ExchangeStore + ExchangeEscrowStore {}

impl<S: ExchangeStore + ExchangeEscrowStore> Store for S {}

/// A store in memory.
#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    kept: BTreeMap<String, KeptExchange>,
    responses: BTreeMap<String, String>,
    escrowed: BTreeMap<String, EscrowedExchange>,
}

impl MemoryStore {
    /// Returns an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the SAIDs of the messages kept, in order.
    pub fn exchanges(&self) -> impl Iterator<Item = &str> {
        self.kept.keys().map(String::as_str)
    }
}

impl ExchangeStore for MemoryStore {
    fn exchange(&self, said: &str) -> Result<Option<KeptExchange>, StoreError> {
        Ok(self.kept.get(said).cloned())
    }

    fn put_exchange(&mut self, said: &str, kept: KeptExchange) -> Result<(), StoreError> {
        self.kept.insert(said.to_owned(), kept);
        Ok(())
    }

    fn response(&self, prior: &str) -> Result<Option<String>, StoreError> {
        Ok(self.responses.get(prior).cloned())
    }

    fn put_response(&mut self, prior: &str, said: &str) -> Result<(), StoreError> {
        self.responses.insert(prior.to_owned(), said.to_owned());
        Ok(())
    }
}

impl ExchangeEscrowStore for MemoryStore {
    fn escrowed_exchange(&self, said: &str) -> Result<Option<EscrowedExchange>, StoreError> {
        Ok(self.escrowed.get(said).cloned())
    }

    fn escrowed_exchanges(&self) -> Result<Vec<(String, EscrowedExchange)>, StoreError> {
        Ok(self
            .escrowed
            .iter()
            .map(|(said, waiting)| (said.clone(), waiting.clone()))
            .collect())
    }

    fn put_escrowed_exchange(&mut self, said: &str, waiting: EscrowedExchange) -> Result<(), StoreError> {
        self.escrowed.insert(said.to_owned(), waiting);
        Ok(())
    }

    fn remove_escrowed_exchange(&mut self, said: &str) -> Result<(), StoreError> {
        self.escrowed.remove(said);
        Ok(())
    }
}

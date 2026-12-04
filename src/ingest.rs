//! Ingesting a whole CESR stream: every message offered in order, then one escrow pass.

use core::fmt;
use std::error::Error;

use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::serialization::SerializationError;
use keri_protocol::stream::{Message, StreamError, parse_stream};

use crate::error::KelError;
use crate::kever::Origin;
use crate::kevery::{Kevery, Processed};
use crate::store::Store;

/// A message refused outright: where it was in the stream, its SAID and why.
#[derive(Debug)]
pub struct Refused {
    index: usize,
    said: Option<String>,
    error: KelError,
}

impl Refused {
    /// Returns the message's position in the stream, from zero.
    #[must_use]
    pub const fn index(&self) -> usize {
        self.index
    }

    /// Returns the message's SAID, when it has one.
    #[must_use]
    pub fn said(&self) -> Option<&str> {
        self.said.as_deref()
    }

    /// Returns why the message was refused.
    #[must_use]
    pub const fn error(&self) -> &KelError {
        &self.error
    }
}

/// What became of an ingested stream.
#[derive(Debug, Default)]
pub struct Ingested {
    outcomes: Vec<(Processed, usize)>,
    refused: Vec<Refused>,
    unhandled: Vec<Message>,
    released: usize,
}

impl Ingested {
    /// Returns how many messages were offered.
    #[must_use]
    pub fn messages(&self) -> usize {
        self.outcomes
            .iter()
            .map(|(_, count)| count)
            .sum::<usize>()
            .saturating_add(self.refused.len())
            .saturating_add(self.unhandled.len())
    }

    /// Returns how many messages had `outcome`.
    #[must_use]
    pub fn count(&self, outcome: Processed) -> usize {
        self.outcomes
            .iter()
            .find(|(seen, _)| *seen == outcome)
            .map_or(0, |(_, count)| *count)
    }

    /// Returns how many events were accepted when offered.
    #[must_use]
    pub fn accepted(&self) -> usize {
        self.count(Processed::Accepted)
    }

    /// Returns how many events were already accepted.
    #[must_use]
    pub fn duplicates(&self) -> usize {
        self.count(Processed::Duplicate)
    }

    /// Returns how many receipts were applied.
    #[must_use]
    pub fn receipted(&self) -> usize {
        self.count(Processed::Receipted)
    }

    /// Returns how many messages were escrowed, for any reason.
    #[must_use]
    pub fn escrowed(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|(outcome, _)| matches!(outcome, Processed::Escrowed(_)))
            .map(|(_, count)| count)
            .sum()
    }

    /// Returns the messages refused outright, in stream order.
    #[must_use]
    pub fn refused(&self) -> &[Refused] {
        &self.refused
    }

    /// Returns the messages of kinds this crate does not process, such as `exn` or TEL events, in
    /// stream order.
    #[must_use]
    pub fn unhandled(&self) -> &[Message] {
        &self.unhandled
    }

    /// Returns the messages of kinds this crate does not process, giving up the rest.
    #[must_use]
    pub fn into_unhandled(self) -> Vec<Message> {
        self.unhandled
    }

    /// Returns how many escrowed events the final escrow pass accepted.
    #[must_use]
    pub const fn released(&self) -> usize {
        self.released
    }

    fn record(&mut self, outcome: Processed) {
        match self.outcomes.iter_mut().find(|(seen, _)| *seen == outcome) {
            Some((_, count)) => *count = count.saturating_add(1),
            None => self.outcomes.push((outcome, 1)),
        }
    }
}

/// Why a stream could not be ingested.
#[derive(Debug)]
#[non_exhaustive]
pub enum IngestError {
    /// The stream does not parse; nothing was processed.
    Stream {
        /// Underlying parsing failure.
        source: StreamError,
    },
    /// Processing stopped on a store failure; messages before it stay processed.
    Kel {
        /// Underlying failure.
        source: KelError,
    },
}

impl fmt::Display for IngestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stream { .. } => formatter.write_str("stream could not be parsed"),
            Self::Kel { .. } => formatter.write_str("stream processing stopped"),
        }
    }
}

impl Error for IngestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Stream { source } => Some(source),
            Self::Kel { source } => Some(source),
        }
    }
}

impl<S: Store> Kevery<S> {
    /// Parses `stream` whole, offers each message from `origin` with [`Self::process_from`], then
    /// runs [`Self::process_escrows`] and [`Self::process_escrow_delegables`] once.
    ///
    /// A stream cut between two messages still parses, so a caller that needs a particular event
    /// must check the log afterwards ([`Self::kever`], [`Self::logged`]).
    ///
    /// # Errors
    ///
    /// Returns [`IngestError::Stream`] when the stream does not parse, empty included, and
    /// [`IngestError::Kel`] when the store fails.
    pub fn ingest(&mut self, stream: &[u8], origin: Origin, now: &Timestamp) -> Result<Ingested, IngestError> {
        let messages = parse_stream(stream).map_err(|source| IngestError::Stream { source })?;
        let mut ingested = Ingested::default();
        for (index, message) in messages.into_iter().enumerate() {
            match self.process_from(&message, origin, now) {
                Ok(outcome) => ingested.record(outcome),
                Err(source @ KelError::Store { .. }) => return Err(IngestError::Kel { source }),
                Err(error) if unhandled(&error) => ingested.unhandled.push(message),
                Err(error) => ingested.refused.push(Refused {
                    index,
                    said: message.event().said().map(str::to_owned),
                    error,
                }),
            }
        }
        let kel = |source| IngestError::Kel { source };
        let released = self.process_escrows(now).map_err(kel)?;
        let delegables = self.process_escrow_delegables(now).map_err(kel)?;
        ingested.released = released.saturating_add(delegables);
        Ok(ingested)
    }
}

/// Whether `error` says the message is of a kind this crate does not process.
fn unhandled(error: &KelError) -> bool {
    match error {
        KelError::UnsupportedKind { .. } => true,
        KelError::Serialization { source } => matches!(**source, SerializationError::EventKind { .. }),
        _ => false,
    }
}

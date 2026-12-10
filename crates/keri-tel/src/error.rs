//! Why a registry or credential event was not accepted.

use std::error::Error;
use std::fmt;

use keri_kel::{KelError, StoreError};

/// Why a registry or credential event was not accepted, or a registry could not be read back.
#[derive(Debug)]
#[non_exhaustive]
pub enum TelError {
    /// The event is not a well-formed event of its kind, or its SAID is not its digest.
    Event(Box<dyn Error + Send + Sync>),
    /// The event's kind is not one that can be offered here.
    Kind {
        /// The kind found.
        found: String,
    },
    /// The event is of a kind that only a registry with backers takes, which is not supported.
    Unsupported {
        /// The kind found.
        kind: &'static str,
    },
    /// The event names another registry.
    Registry,
    /// The event is not numbered as the next one.
    Sequence {
        /// The number expected.
        expected: u128,
        /// The number found.
        found: u128,
    },
    /// The event does not name the one before it.
    Prior,
    /// The registry's backers or their threshold are not valid.
    Backers {
        /// What is wrong.
        reason: &'static str,
    },
    /// The registry takes no backers, and the event is one for a registry with backers.
    Backerless,
    /// The registry has backers, and the event is one for a registry without.
    Backed,
    /// The registry is held already.
    Held,
    /// The credential was not issued by this registry.
    NotIssued,
    /// The credential was issued by another event.
    Issued,
    /// The credential was revoked by another event.
    Revoked,
    /// The issuer's log does not hold an event anchoring this one where the event says.
    MissingAnchor,
    /// The query's route or arguments are not ones a registry answers.
    Query,
    /// The event names no event of the issuer's log as its anchor.
    Unanchored,
    /// The event comes after one that is not held yet.
    OutOfOrder,
    /// Fewer backers signed than the registry's threshold.
    MissingBackerSignatures {
        /// The threshold.
        needed: usize,
        /// How many signed.
        held: usize,
    },
    /// The state names an event the store does not hold.
    State,
    /// A value could not be written as CESR.
    Encoding(Box<dyn Error + Send + Sync>),
    /// The issuer's log could not be read.
    Log(Box<KelError>),
    /// The store failed.
    Store(StoreError),
}

impl TelError {
    pub(crate) fn event(error: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::Event(error.into())
    }

    pub(crate) fn encoding(error: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::Encoding(error.into())
    }

    pub(crate) fn log(error: KelError) -> Self {
        Self::Log(Box::new(error))
    }

    /// Returns whether the event may be accepted later, once more is known.
    #[must_use]
    pub const fn is_waiting(&self) -> bool {
        matches!(
            self,
            Self::MissingAnchor | Self::MissingBackerSignatures { .. } | Self::OutOfOrder
        )
    }

    /// Returns whether the failure is the store's or the log's own, not the event's.
    #[must_use]
    pub const fn is_failure(&self) -> bool {
        matches!(self, Self::Log(_) | Self::Store(_) | Self::Encoding(_))
    }
}

impl fmt::Display for TelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Event(_) => formatter.write_str("event is malformed"),
            Self::Kind { found } => write!(formatter, "event kind {found} cannot be offered here"),
            Self::Unsupported { kind } => write!(formatter, "event kind {kind} is not supported"),
            Self::Registry => formatter.write_str("event names another registry"),
            Self::Sequence { expected, found } => {
                write!(formatter, "event is numbered {found}, expected {expected}")
            }
            Self::Prior => formatter.write_str("event does not name the one before it"),
            Self::Backers { reason } => write!(formatter, "backers are not valid: {reason}"),
            Self::Backerless => formatter.write_str("registry takes no backers"),
            Self::Backed => formatter.write_str("registry has backers"),
            Self::Held => formatter.write_str("registry is held already"),
            Self::NotIssued => formatter.write_str("credential was not issued by this registry"),
            Self::Issued => formatter.write_str("credential was issued by another event"),
            Self::Revoked => formatter.write_str("credential was revoked by another event"),
            Self::MissingAnchor => formatter.write_str("issuer's log does not anchor the event"),
            Self::Query => formatter.write_str("query is not one a registry answers"),
            Self::Unanchored => formatter.write_str("event names no anchor"),
            Self::OutOfOrder => formatter.write_str("event comes after one that is not held"),
            Self::MissingBackerSignatures { needed, held } => {
                write!(formatter, "{held} backers signed, {needed} needed")
            }
            Self::State => formatter.write_str("state names an event that is not held"),
            Self::Encoding(_) => formatter.write_str("value cannot be written as CESR"),
            Self::Log(_) => formatter.write_str("issuer's log cannot be read"),
            Self::Store(_) => formatter.write_str("store failed"),
        }
    }
}

impl Error for TelError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Event(source) | Self::Encoding(source) => Some(source.as_ref()),
            Self::Log(source) => Some(source.as_ref()),
            Self::Store(source) => Some(source),
            _ => None,
        }
    }
}

impl From<StoreError> for TelError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

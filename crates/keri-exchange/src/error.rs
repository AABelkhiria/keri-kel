//! Why an exchange message was not kept.

use std::error::Error;
use std::fmt;

use keri_kel::{KelError, StoreError};

/// Why an exchange message was not kept, or could not be read back.
#[derive(Debug)]
#[non_exhaustive]
pub enum ExchangeError {
    /// The message is not a well-formed exchange message, or its SAID is not its digest.
    Message(Box<dyn Error + Send + Sync>),
    /// No signature is attached.
    Unsigned,
    /// A signature is attached on behalf of another identifier than the sender.
    ForeignSigner,
    /// The signatures name an event the sender's log does not hold, or one that sets no keys.
    SignerEvent,
    /// A non-transferable sender's signature does not verify.
    UnverifiedSignature,
    /// Attached pathed material has no readable path.
    Pathed(Box<dyn Error + Send + Sync>),
    /// The message's attributes are a digest that its ESSR payloads do not match, or it has none.
    Sealed,
    /// A handler is already registered for the route.
    RouteTaken {
        /// The route.
        route: String,
    },
    /// The signatures kept with a message no longer verify against the sender's log.
    Unverified,
    /// A value could not be written as CESR.
    Encoding(Box<dyn Error + Send + Sync>),
    /// The sender's log could not be read.
    Log(Box<KelError>),
    /// The store failed.
    Store(StoreError),
}

impl ExchangeError {
    pub(crate) fn message(error: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::Message(error.into())
    }

    pub(crate) fn encoding(error: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::Encoding(error.into())
    }

    pub(crate) fn pathed(error: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::Pathed(error.into())
    }

    pub(crate) fn log(error: KelError) -> Self {
        Self::Log(Box::new(error))
    }

    /// Returns whether the failure is the store's or the log's own, not the message's.
    #[must_use]
    pub const fn is_failure(&self) -> bool {
        matches!(self, Self::Log(_) | Self::Store(_) | Self::Encoding(_))
    }
}

impl fmt::Display for ExchangeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(_) => formatter.write_str("the message is not a valid exchange message"),
            Self::Unsigned => formatter.write_str("the exchange message carries no signature"),
            Self::ForeignSigner => formatter.write_str("a signature is not on behalf of the sender"),
            Self::SignerEvent => formatter.write_str("the signatures name an event the sender's log does not hold"),
            Self::UnverifiedSignature => formatter.write_str("the sender's signature does not verify"),
            Self::Pathed(_) => formatter.write_str("attached pathed material has no readable path"),
            Self::Sealed => formatter.write_str("the ESSR payloads do not match the message's digest"),
            Self::RouteTaken { route } => write!(formatter, "a handler is already registered for {route}"),
            Self::Unverified => formatter.write_str("the signatures kept with the message do not verify"),
            Self::Encoding(_) => formatter.write_str("a value could not be written as CESR"),
            Self::Log(_) => formatter.write_str("the sender's log could not be read"),
            Self::Store(_) => formatter.write_str("the exchange store failed"),
        }
    }
}

impl Error for ExchangeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Message(source) | Self::Pathed(source) | Self::Encoding(source) => Some(source.as_ref()),
            Self::Log(source) => Some(source.as_ref()),
            Self::Store(source) => Some(source),
            _ => None,
        }
    }
}

impl From<StoreError> for ExchangeError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

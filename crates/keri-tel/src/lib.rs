//! KERI transaction event logs (TEL): a credential registry's events and those of its
//! credentials.
//!
//! A [`Tever`] holds one registry. It is offered each event with its attachments and accepts it
//! once the issuer's key event log holds the event that anchors it and, for a registry with
//! backers, enough of the backers signed. Until then the event is answered
//! [`TelError::MissingAnchor`] or [`TelError::MissingBackerSignatures`], for the caller to offer
//! again. The issuer's log is read through [`Logs`], which a [`keri_kel::Kevery`] implements.
//!
//! A [`Tevery`] holds many registries: it finds the registry an event is of, keeps the events
//! that wait and offers them again on [`Tevery::process_escrows`], and answers `tels` and `tsn`
//! queries.
//!
//! The credential events of a registry with backers (`bis`, `brv`) are not supported.
//!
//! This ports keripy's `Tever` and `Tevery` (`src/keri/vdr/eventing.py`).
//!
//! ```
//! use keri_kel::Kevery;
//! use keri_protocol::stream::Message;
//! use keri_tel::{MemoryStore, TelError, Tever};
//!
//! # fn offer(inception: &[u8], issuance: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
//! let logs: Kevery = Kevery::new();
//! let mut store = MemoryStore::new();
//! let mut registry = Tever::incept(&mut store, &logs, &Message::from_bytes(inception)?)?;
//! match registry.update(&mut store, &logs, &Message::from_bytes(issuance)?) {
//!     Ok(_) => {}
//!     Err(TelError::MissingAnchor) => {}
//!     Err(error) => return Err(error.into()),
//! }
//! # Ok(())
//! # }
//! ```

pub mod error;
pub mod record;
pub mod store;
pub mod tever;
pub mod tevery;

pub use error::TelError;
pub use record::{Anchor, CredentialState, EscrowedTelEvent, LoggedTelEvent, RegistryState, Waiting};
pub use store::{MemoryStore, TelEscrowStore, TelStore};
pub use tever::{Accepted, Logs, NO_BACKERS, TelKind, Tever};
pub use tevery::{Answer, Processed, Tevery};

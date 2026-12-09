//! KERI exchange messages (`exn`): peer-to-peer messages a sender signs with its identifier's
//! keys.
//!
//! An [`Exchanger`] is offered each message with its attachments and
//!
//! - keeps it once the sender's signatures verify against the establishment event of the sender's
//!   log they name and meet that event's threshold, or, for a sender that is a non-transferable
//!   key, once that key's signature verifies;
//! - holds it in an escrow while the sender's log has not reached that event or the signatures
//!   fall short, for [`ESCROW_LIFETIME`], cueing a query for the log;
//! - asks the [`Route`] registered for the message's route whether to keep it, and hands it the
//!   message once kept.
//!
//! What happened is read from [`Exchanger::take_cues`]. The sender's log is read through
//! [`Logs`], which a [`keri_kel::Kevery`] implements.
//!
//! This ports keripy's `Exchanger` (`src/keri/peer/exchanging.py`).
//!
//! ```
//! use keri_exchange::{Exchanger, Processed};
//! use keri_kel::Kevery;
//! use keri_protocol::event::timestamp::Timestamp;
//! use keri_protocol::stream::Message;
//!
//! # fn offer(received: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
//! let logs: Kevery = Kevery::new();
//! let mut exchanger: Exchanger = Exchanger::new();
//! let now = Timestamp::parse("2026-01-01T00:00:00.000000+00:00")?;
//! match exchanger.process(&logs, &Message::from_bytes(received)?, &now)? {
//!     Processed::Saved => {}
//!     Processed::Escrowed => {}
//!     Processed::Refused => {}
//! }
//! # Ok(())
//! # }
//! ```

pub mod error;
pub mod exchanger;
pub mod record;
pub mod store;
mod time;

pub use error::ExchangeError;
pub use exchanger::{Cue, ESCROW_LIFETIME, Exchanger, Logs, Processed, Route};
pub use record::{EscrowedExchange, KeptExchange, SignatureGroup};
pub use store::{ExchangeEscrowStore, ExchangeStore, MemoryStore, Store};

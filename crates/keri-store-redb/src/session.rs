//! Several writes to one database committed together.

use core::fmt;
use std::error::Error;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, ThreadId};

use redb::{Database, WriteTransaction};

/// A database, and the transaction open on it while [`Session::atomically`] runs, into which
/// every store given a clone of the session writes.
#[derive(Clone)]
pub struct Session {
    database: Arc<Database>,
    open: Arc<Mutex<Option<Open>>>,
}

struct Open {
    owner: ThreadId,
    transaction: WriteTransaction,
}

impl fmt::Debug for Session {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Session").finish_non_exhaustive()
    }
}

/// Why work done [atomically](Session::atomically) was not kept.
#[derive(Debug)]
pub enum AtomicError<E> {
    /// The work failed; nothing it wrote is kept.
    Work(E),
    /// The database could not begin or commit; nothing is kept.
    Database(redb::Error),
}

impl<E: fmt::Display> fmt::Display for AtomicError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Work(error) => error.fmt(formatter),
            Self::Database(_) => formatter.write_str("the database could not keep the work"),
        }
    }
}

impl<E: Error + 'static> Error for AtomicError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Work(error) => error.source(),
            Self::Database(error) => Some(error),
        }
    }
}

/// Takes the open transaction back when dropped, so a panic in the work leaves none behind.
struct Closing<'a>(&'a Session);

impl Closing<'_> {
    fn take(&self) -> Option<Open> {
        self.0.open.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

impl Drop for Closing<'_> {
    fn drop(&mut self) {
        drop(self.take());
    }
}

impl Session {
    /// A session on `database`.
    #[must_use]
    pub fn new(database: Arc<Database>) -> Self {
        Self {
            database,
            open: Arc::new(Mutex::new(None)),
        }
    }

    /// The database.
    #[must_use]
    pub const fn database(&self) -> &Arc<Database> {
        &self.database
    }

    /// Runs `with` on the transaction this thread has open [atomically](Self::atomically), if
    /// any. `with` must not call back into the session.
    pub fn pending<T>(&self, with: impl FnOnce(Option<&WriteTransaction>) -> T) -> T {
        let open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(open) = open.as_ref().filter(|open| open.owner == thread::current().id()) {
            return with(Some(&open.transaction));
        }
        drop(open);
        with(None)
    }

    /// Runs `work` and keeps what the session's stores write during it in one commit, or, when
    /// `work` fails or panics, none of it.
    ///
    /// `work` must fail when a store call within it fails. Other threads read what was last
    /// committed, and their writes wait. Nested on one thread, it joins the outer commit.
    ///
    /// # Errors
    ///
    /// Returns [`AtomicError::Work`] with what `work` failed with, and [`AtomicError::Database`]
    /// when the transaction cannot begin or commit.
    pub fn atomically<T, E>(&self, work: impl FnOnce() -> Result<T, E>) -> Result<T, AtomicError<E>> {
        if self.pending(|open| open.is_some()) {
            return work().map_err(AtomicError::Work);
        }
        let transaction = self
            .database
            .begin_write()
            .map_err(|error| AtomicError::Database(error.into()))?;
        let closing = Closing(self);
        *self.open.lock().unwrap_or_else(PoisonError::into_inner) = Some(Open {
            owner: thread::current().id(),
            transaction,
        });
        let outcome = work();
        let open = closing.take();
        match (outcome, open) {
            (Ok(value), Some(open)) => {
                open.transaction
                    .commit()
                    .map_err(|error| AtomicError::Database(error.into()))?;
                Ok(value)
            }
            (Ok(_), None) => Err(AtomicError::Database(redb::Error::TransactionPoisoned)),
            (Err(error), _) => Err(AtomicError::Work(error)),
        }
    }
}

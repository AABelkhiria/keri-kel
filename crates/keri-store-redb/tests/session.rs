//! Writes made within a session's atomic work are kept together or not at all.

use std::error::Error;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use keri_kel::ReplyStore;
use keri_store_redb::redb::backends::InMemoryBackend;
use keri_store_redb::redb::{Database, ReadableDatabase, ReadableTableMetadata, TableDefinition, TableError};
use keri_store_redb::{AtomicError, RedbStore, Session};

const OTHER: TableDefinition<&str, &[u8]> = TableDefinition::new("other");
const FIRST: &str = "http://127.0.0.1:5642/oobi";
const SECOND: &str = "http://127.0.0.1:5643/oobi";

type Failure = Box<dyn Error + Send + Sync>;

fn session() -> Result<Session, Failure> {
    let database = Database::builder().create_with_backend(InMemoryBackend::new())?;
    Ok(Session::new(Arc::new(database)))
}

/// What another store sharing the session's database writes.
fn neighbour(session: &Session, key: &str) -> Result<(), Failure> {
    session.pending(|open| {
        if let Some(transaction) = open {
            transaction.open_table(OTHER)?.insert(key, b"value".as_slice())?;
            return Ok(());
        }
        let transaction = session.database().begin_write()?;
        transaction.open_table(OTHER)?.insert(key, b"value".as_slice())?;
        Ok(transaction.commit()?)
    })
}

/// How many entries the neighbour has committed.
fn neighbours(session: &Session) -> Result<u64, Failure> {
    let read = session.database().begin_read()?;
    match read.open_table(OTHER) {
        Ok(table) => Ok(table.len()?),
        Err(TableError::TableDoesNotExist(_)) => Ok(0),
        Err(error) => Err(error.into()),
    }
}

#[test]
fn work_that_succeeds_is_kept_whole_and_reads_what_it_wrote() -> Result<(), Failure> {
    let session = session()?;
    let mut store = RedbStore::with_session(session.clone())?;

    let seen = session.atomically(|| -> Result<_, Failure> {
        store.hold_oobi(FIRST)?;
        neighbour(&session, "key")?;
        store.hold_oobi(SECOND)?;
        Ok(store.oobis()?)
    });
    assert_eq!(seen.map_err(|error| error.to_string())?, [FIRST, SECOND]);
    assert_eq!(store.oobis()?, [FIRST, SECOND]);
    assert_eq!(neighbours(&session)?, 1);
    Ok(())
}

#[test]
fn work_that_fails_keeps_nothing() -> Result<(), Failure> {
    let session = session()?;
    let mut store = RedbStore::with_session(session.clone())?;
    store.hold_oobi(FIRST)?;

    let failed = session.atomically(|| -> Result<(), Failure> {
        store.hold_oobi(SECOND)?;
        neighbour(&session, "key")?;
        Err("stopped".into())
    });
    assert!(matches!(failed, Err(AtomicError::Work(_))));
    assert_eq!(store.oobis()?, [FIRST]);
    assert_eq!(neighbours(&session)?, 0);

    store.hold_oobi(SECOND)?;
    assert_eq!(store.oobis()?, [FIRST, SECOND]);
    Ok(())
}

#[test]
fn work_that_panics_keeps_nothing_and_leaves_the_session_usable() -> Result<(), Failure> {
    let session = session()?;
    let store = RedbStore::with_session(session.clone())?;
    let (working, mut writer) = (session.clone(), RedbStore::with_session(session.clone())?);

    let panicked = thread::spawn(move || {
        let _ = working.atomically(|| -> Result<(), Failure> {
            writer.hold_oobi(FIRST)?;
            std::panic::resume_unwind(Box::new("stopped"));
        });
    })
    .join();
    assert!(panicked.is_err());
    assert_eq!(store.oobis()?, Vec::<String>::new());

    let mut store = store;
    session
        .atomically(|| store.hold_oobi(SECOND))
        .map_err(|error| error.to_string())?;
    assert_eq!(store.oobis()?, [SECOND]);
    Ok(())
}

#[test]
fn work_within_work_joins_the_outer_commit() -> Result<(), Failure> {
    let session = session()?;
    let mut store = RedbStore::with_session(session.clone())?;

    let failed = session.atomically(|| -> Result<(), Failure> {
        session
            .atomically(|| store.hold_oobi(FIRST))
            .map_err(|error| error.to_string())?;
        Err("stopped".into())
    });
    assert!(failed.is_err());
    assert_eq!(store.oobis()?, Vec::<String>::new());
    Ok(())
}

#[test]
fn other_threads_read_what_is_committed_and_write_after_the_commit() -> Result<(), Failure> {
    let session = session()?;
    let mut store = RedbStore::with_session(session.clone())?;
    let (elsewhere, mut other) = (session.clone(), RedbStore::with_session(session.clone())?);
    let (opened, opening) = mpsc::channel::<()>();
    let (read, reading) = mpsc::channel::<usize>();
    let (written, writing) = mpsc::channel::<()>();

    let outside = thread::spawn(move || -> Result<(), Failure> {
        opening.recv()?;
        read.send(other.oobis()?.len())?;
        other.hold_oobi(SECOND)?;
        neighbour(&elsewhere, "key")?;
        written.send(())?;
        Ok(())
    });
    session
        .atomically(|| -> Result<(), Failure> {
            store.hold_oobi(FIRST)?;
            opened.send(())?;
            assert_eq!(reading.recv()?, 0);
            assert!(writing.recv_timeout(Duration::from_millis(200)).is_err());
            Ok(())
        })
        .map_err(|error| error.to_string())?;
    writing.recv_timeout(Duration::from_secs(10))?;
    outside.join().map_err(|_| "the other thread panicked")??;
    assert_eq!(store.oobis()?, [FIRST, SECOND]);
    assert_eq!(neighbours(&session)?, 1);
    Ok(())
}

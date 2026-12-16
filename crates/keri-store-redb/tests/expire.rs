//! Expiring escrows writes to the database only when something is stale.

use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use keri_cesr::crypto::digest::{Digest, DigestAlgorithm};
use keri_cesr::crypto::signer::{SignaturePlacement, Signer};
use keri_cesr::crypto::verifier::KeyTransferability;
use keri_kel::{EscrowLifetimes, Kevery};
use keri_protocol::attachment::SignedMessageBuilder;
use keri_protocol::event::inception::InceptionBuilder;
use keri_protocol::event::interaction::InteractionBuilder;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::prefix::PrefixDerivation;
use keri_protocol::stream::Message;
use keri_store_redb::RedbStore;
use keri_store_redb::redb::backends::InMemoryBackend;
use keri_store_redb::redb::{Database, StorageBackend};

type Failure = Box<dyn Error>;

const STAMP: &str = "2021-01-01T00:00:00.000000+00:00";
const SOON: &str = "2021-01-01T00:00:01.000000+00:00";
const LATER: &str = "2021-01-02T00:00:00.000000+00:00";

/// An in-memory backend counting its writes.
#[derive(Debug)]
struct Counting {
    inner: InMemoryBackend,
    writes: Arc<AtomicUsize>,
}

impl StorageBackend for Counting {
    fn len(&self) -> Result<u64, std::io::Error> {
        self.inner.len()
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), std::io::Error> {
        self.inner.read(offset, out)
    }

    fn set_len(&self, len: u64) -> Result<(), std::io::Error> {
        self.inner.set_len(len)
    }

    fn sync_data(&self) -> Result<(), std::io::Error> {
        self.inner.sync_data()
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), std::io::Error> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.inner.write(offset, data)
    }
}

/// An interaction event whose inception has not been seen, so it waits out of order.
fn out_of_order() -> Result<Message, Failure> {
    let key = Signer::from_seed(&[1; 32], KeyTransferability::Transferable)?;
    let next = Signer::from_seed(&[2; 32], KeyTransferability::Transferable)?;
    let inception = InceptionBuilder::new(vec![key.verifier().clone()])
        .next_key_digests(vec![Digest::derive(
            DigestAlgorithm::Blake3_256,
            &next.verifier().qb64_bytes()?,
        )])
        .prefix_derivation(PrefixDerivation::Blake3_256)
        .build()?;
    let interaction = InteractionBuilder::new(inception.identifier().clone(), inception.said(), 1).build()?;
    let message = SignedMessageBuilder::new(interaction.serialized())
        .controller_signatures(vec![
            key.sign_indexed(interaction.raw(), SignaturePlacement::both_lists(0))?,
        ])
        .build()?;
    Ok(Message::from_bytes(message.as_bytes())?)
}

#[test]
fn an_expiry_with_nothing_stale_writes_nothing() -> Result<(), Failure> {
    let writes = Arc::new(AtomicUsize::new(0));
    let backend = Counting {
        inner: InMemoryBackend::new(),
        writes: Arc::clone(&writes),
    };
    let database = Arc::new(Database::builder().create_with_backend(backend)?);
    let mut kevery = Kevery::with_store(RedbStore::with_database(database)?);
    let _ = kevery.process(&out_of_order()?, &Timestamp::parse(STAMP)?);
    assert_eq!(kevery.escrowed_event_count()?, 1);

    let before = writes.load(Ordering::Relaxed);
    let soon = Timestamp::parse(SOON)?;
    for _ in 0..3 {
        kevery.expire_escrows_after(&soon, &EscrowLifetimes::keripy())?;
    }
    assert_eq!(
        writes.load(Ordering::Relaxed),
        before,
        "an expiry with nothing stale wrote"
    );
    assert_eq!(kevery.escrowed_event_count()?, 1);

    kevery.expire_escrows_after(&Timestamp::parse(LATER)?, &EscrowLifetimes::keripy())?;
    assert!(
        writes.load(Ordering::Relaxed) > before,
        "a stale escrow was not removed"
    );
    assert_eq!(kevery.escrowed_event_count()?, 0);
    Ok(())
}

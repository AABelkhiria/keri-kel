# keri-tel

KERI transaction event logs (TEL): the events of a credential registry and of its credentials. A
`Tever` holds one registry. It is offered each event with its attachments and accepts it once

- the issuer's key event log, held by a [keri-kel](https://crates.io/crates/keri-kel) `Kevery`,
  holds the event that anchors it, and
- for a registry with backers, enough of the backers signed.

Until then the event is answered `TelError::MissingAnchor` or
`TelError::MissingBackerSignatures`, for the caller to offer again.

```rust
use keri_kel::Kevery;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::stream::Message;
use keri_tel::{Accepted, MemoryStore, TelError, Tever};

fn offer(logs: &Kevery, inception: &[u8], later: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let mut store = MemoryStore::new();
    let mut registry = Tever::incept(&mut store, logs, &Message::from_bytes(inception)?)?;
    match registry.update(&mut store, logs, &Message::from_bytes(later)?) {
        Ok(Accepted::Issued | Accepted::Revoked | Accepted::Rotated) => {}
        Err(error) if error.is_waiting() => {} // offer again once the log or the signatures arrived
        Err(error) => return Err(error.into()),
    }
    let now = Timestamp::parse("2026-01-01T00:00:00.000000+00:00")?;
    let _state = registry.state(&now)?;
    Ok(())
}
```

A `Tevery` holds many registries. It finds the registry each event is of, keeps the events that
must wait, offers them again on `process_escrows`, and answers the queries for a registry's
events (`tels`) and state (`tsn`):

```rust
use keri_kel::Kevery;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::stream::Message;
use keri_tel::{Processed, Tevery};

fn receive(logs: &Kevery, tevery: &mut Tevery, received: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let now = Timestamp::parse("2026-01-01T00:00:00.000000+00:00")?;
    match tevery.process(logs, &Message::from_bytes(received)?, &now)? {
        Processed::Accepted(_) | Processed::Duplicate => {}
        Processed::Escrowed(_waiting) => {} // kept; offered again by `process_escrows`
    }
    tevery.process_escrows(logs, &now)?;
    Ok(())
}
```

Waiting events are dropped by age with `Tevery::expire_escrows`, to which the caller gives the
cutoff.

Nothing here reads a clock or a network. Events are kept in a `MemoryStore`, or in any type
implementing `TelStore` and, for a `Tevery`, `TelEscrowStore`. A registry is restored from its
state with `Tever::from_state`, and a credential's state is read with `Tever::credential_state`.

A registry takes its inception (`vcp`) and rotations (`vrt`); a registry without backers takes
issuances (`iss`) and revocations (`rev`). The credential events of a registry with backers
(`bis`, `brv`) are not supported and are refused with `TelError::Unsupported`.

## Testing

The crate ports keripy's `Tever` and `Tevery`. Scenarios run through keripy, unmodified, are
replayed and what both hold is compared after every step; see
[fixtures/tever-keripy](fixtures/tever-keripy/README.md) and
[fixtures/tevery-keripy](fixtures/tevery-keripy/README.md).

## License

Either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. Contributions are dual licensed the same way unless you say otherwise.

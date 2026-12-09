# keri-exchange

KERI exchange messages (`exn`): the peer-to-peer messages a sender signs with its identifier's
keys. An `Exchanger` is offered each message with its attachments, verifies the signatures against
the sender's key event log, held by a [keri-kel](https://crates.io/crates/keri-kel) `Kevery`, and

- keeps the message once the signatures meet the threshold of the establishment event they name,
  or, for a sender that is a non-transferable key, once that key's signature verifies;
- holds it for ten seconds while the sender's log has not reached that event or signatures are
  missing, cueing a query for the log, and counts signatures offered apart together;
- asks the handler registered for the message's route whether to keep it, and hands it the message
  once kept.

```rust
use keri_exchange::{Exchanger, Processed};
use keri_kel::Kevery;
use keri_protocol::event::timestamp::Timestamp;
use keri_protocol::stream::Message;

fn offer(logs: &Kevery, exchanger: &mut Exchanger, received: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let now = Timestamp::parse("2026-01-01T00:00:00.000000+00:00")?;
    match exchanger.process(logs, &Message::from_bytes(received)?, &now)? {
        Processed::Saved => {}    // kept, and handled when its route has a handler
        Processed::Escrowed => {} // waits; retried by `process_escrows`
        Processed::Refused => {}  // the route's handler refused it
    }
    for cue in exchanger.take_cues() {
        // saved, no handler found, or a log to query for
    }
    Ok(())
}
```

Nothing here reads a clock or a network: the time is an argument. Messages are kept in a
`MemoryStore` by default, or through `Exchanger::with_store` in any type implementing
`ExchangeStore` and `ExchangeEscrowStore`. A kept message is read back with
`Exchanger::clone_message`, and with its signatures attached, ready to send on, with
`Exchanger::serialize_message`.

Encrypted payloads (ESSR) are not supported: a message whose attributes are a digest is refused
with `ExchangeError::Sealed`.

## Testing

The crate ports keripy's `Exchanger`. Scenarios run through keripy, unmodified, are replayed and
what both hold is compared after every step; see
[fixtures/exchanger-keripy](fixtures/exchanger-keripy/README.md).

## License

Either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. Contributions are dual licensed the same way unless you say otherwise.

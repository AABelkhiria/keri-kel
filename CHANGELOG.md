# Changelog

> Following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
> and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Require `keri-cesr` 0.1.2.
- Require `keri-protocol` 0.2.4.

## [0.2.1] - 2026-12-09

### Added

- A reply kept carries the signatures that established it: `KeptReply::proof` returns them as a
  `ReplyProof`, and `KeptReply::signed` returns the reply with them attached, to pass on, with or
  without a pipelining count. Only the signatures that verify are kept, each once. A record
  stored by an earlier version reads without them.

## [0.2.0] - 2026-12-08

### Added

- `Kevery::forget_key_state_notices`: forgets every notice kept about an identifier.

### Changed

- `ReplyStore` gains `remove_key_state_notices`, which every store must implement.

## [0.1.4] - 2026-12-04

### Added

- `Kevery::ingest` with `Ingested` and `IngestError`: takes a whole CESR stream and reports what became of it.

## [0.1.3] - 2026-12-03

### Added

- Approved delegations: a delegated event offered locally whose delegator the process controls
  waits as `Escrow::Delegable` until `Kevery::approve_delegation` names its delegating event, and
  `Kevery::process_escrow_delegables` then offers it again, verified against keripy's delegables
  escrow. `approve_delegation` also records the delegating event of an accepted event that holds
  none.
- `Kevery::expire_escrows_after` and `EscrowLifetimes`: each escrow drops its entries after its own
  lifetime, keripy's by default, verified against keripy under a moved clock.
- `KelError::DelegationNotApproved` and `EscrowedEvent::approval`.

## [0.1.2] - 2026-12-02

### Fixed

- A key or witness counts once toward a numeric threshold. One signature offered in several
  encodings was counted once per encoding, so a single signer could meet a threshold of several.
  An accepted event now stores one signature per key and per witness.
- A rotation leaving an identifier with no witnesses is treated as witnessed here when a witness in
  force before it is controlled by this process, as keripy does, so it is a misfit from elsewhere.
- A witness signature waiting for an event is kept when another event holds its sequence number.
- A local offer no longer inherits the delegating event named by an earlier copy from elsewhere.

## [0.1.1] - 2026-12-01

### Added

- Owned identifiers: `Kevery::owning` and `Kevery::own` name the identifiers a process controls,
  and `Kevery::process_from` takes a message's `Origin`. An owned or locally witnessed event
  offered locally is accepted once fully signed, without waiting for witnesses or a delegator, and
  the same event from elsewhere is escrowed as `Escrow::Misfit` and never accepted, verified
  against keripy's `Kevery` and `SignifyHab`.
- `Kevery::fully_witnessed`: whether an accepted event holds witness signatures to the current
  witness threshold.
- `KelError::MisfitSource` and `EscrowedEvent::origin`.

### Changed

- A witness signature received before its event is added to the event once it is accepted by any
  route, not only through the partially witnessed escrow.
- An event accepted while an earlier offer of it waits in escrow keeps that offer's signatures
  where they verify.

## [0.1.0] - 2026-10-30

### Added

- `Kever`: accepts inceptions, rotations and interactions of undelegated identifiers into a key
  state, with numeric and weighted thresholds, partial rotations, attached witness signatures,
  witness changes and the `EO` and `DND` traits, verified against keripy's `Kever`.
- `KeyEventFields`: reads a key event, verifying its SAID and, for an inception, its prefix.
- `KelError`, with `escrow` saying when waiting for more signatures could help.
- `Kevery`: routes events and receipts across many identifiers' logs, stores the verified
  signatures of every accepted event, and escrows partially signed and partially witnessed events
  and early receipts until they complete, verified against keripy's `Kevery`.
- Delegated identifiers: `Kevery` accepts a delegated inception or rotation once its delegator's
  log anchors a seal of it, checks the seal source couple it names, escrows it as partially
  delegated until then, and stores the delegating event with it, verified against keripy.
- Out-of-order and likely-duplicitous escrows: `Kevery` keeps an event that arrives before the
  events it follows until they are accepted, keeps an event contradicting an accepted one aside,
  and retries escrows in keripy's order, verified against keripy.
- Recovery rotations: a rotation following an event accepted since the latest establishment event
  supersedes the events after it; `Kevery::superseded` keeps them, verified against keripy.
- Delegated recovery: a delegated rotation supersedes the latest delegated rotation when its
  delegating event is later in the delegator's log, or the latest event when that is an
  interaction at its number, and every other delegated supersession is refused, as keripy does.
- Validator receipts: `Kevery` verifies receipts from transferable identifiers, in receipts and
  attached to events, against the validator's named establishment event, stores them as
  `ValidatorReceipt`s, and escrows them until the validator's event is accepted, verified against
  keripy.
- Key state notices: `Kevery` keeps `/ksn` replies from trusted sources (`NoticeTrust`), signed by
  their source, newer than the one kept before, and consistent with the local log, escrowing those
  awaiting a transferable signer, verified against keripy; an older notice never replaces a
  newer one.
- End roles and locations: `Kevery` keeps `/end/role/add` and `/end/role/cut` replies signed by
  the controller and `/loc/scheme` replies signed by the endpoint, the latest of each, verified
  against keripy.
- Watcher registrations: `Kevery` keeps `/watcher/{watcher}/add` and `/cut` replies signed by
  the controller, the latest per controller, watcher and observed identifier, and queues the OOBIs
  they give, verified against keripy.
- Queries: `Kevery` answers `logs`, `ksn` and `mbx` queries once its log holds what they ask for,
  replaying events in first-seen order, superseded ones and the delegator's log included, and
  escrows the rest until it can, verified against keripy; `LoggedEvent::first_seen` gives each
  event's first-seen ordinal, and `LoggedEvent::replay` writes it as keripy's log replay does,
  byte for byte.
- Adjudication: `adjudicate` and `Kevery::adjudicate` decide, from what an identifier's watchers
  last reported, whether the local state is consistent, lagging, due an update or contradicted,
  verified against keripy's `Adjudicator`.
- `Record`: writes every record a store keeps, key states, logged and escrowed events, waiting
  receipts, replies and queries, and kept notices, end roles, locations and observations, as
  readable JSON bytes, and reads them back.
- Store traits: `Kevery` keeps its logs, escrows, waiting receipts and replies behind `KelStore`,
  `EscrowStore`, `ReceiptStore` and `ReplyStore`, with `MemoryStore` as the default; a failing
  store is reported as `KelError::Store`.

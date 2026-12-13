# Changelog

> Following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
> and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-13

### Added

- `KeptExchange::payloads` and `EscrowedExchange::payloads`, the ESSR payloads (`-Z`) attached to
  a message, and `with_payloads` to build them.

### Changed

- A message whose attributes are a digest, such as `/essr/req`, is kept with its ESSR payloads
  when they join to that digest. `ExchangeError::Sealed` now refuses one whose payloads are
  missing or do not match.
- Require `keri-cesr` 0.1.2.
- Require `keri-protocol` 0.2.4.

## [0.1.0] - 2026-12-09

### Added

- `Exchanger`, which verifies exchange messages against their sender's key event log, holds the
  ones that cannot be verified yet and keeps the rest: `process`, `process_escrows`,
  `expire_escrows`, `complete`, `lead`, `clone_message` and `serialize_message`.
- `Route`, the handler of one route's messages, and `Cue`, what an exchanger did.
- `Logs`, the logs signatures are verified against, implemented for `keri_kel::Kevery`.
- `ExchangeStore` and `ExchangeEscrowStore`, with `MemoryStore`, and the records they hold:
  `KeptExchange`, `EscrowedExchange` and `SignatureGroup`.

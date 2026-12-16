# Changelog

> Following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
> and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.2] - 2026-12-16

### Changed

- Require `keri-cesr` 0.1.2.
- Require `keri-kel` 0.2.1.
- Require `keri-protocol` 0.2.4.

### Fixed

- Expiring escrows, receipts, replies or queries writes nothing when nothing has expired.

## [0.2.1] - 2026-12-09

### Added

- `Session`, which commits what the stores sharing a database write during
  `Session::atomically` together, or none of it when the work fails, and `AtomicError`.
- `RedbStore::with_session`.

## [0.2.0] - 2026-12-08

### Added

- `RedbStore` implements `ReplyStore::remove_key_state_notices`.

### Changed

- The crate builds against `keri-kel` 0.2.0.

Versions up to 0.1.2 are in the
[keri-watcher changelog](https://github.com/AABelkhiria/keri-watcher/blob/main/CHANGELOG.md).

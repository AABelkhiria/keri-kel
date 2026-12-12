# Changelog

> Following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
> and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Require `keri-cesr` 0.1.1.
- Require `keri-protocol` 0.2.4.

## [0.1.0] - 2026-12-10

### Added

- `Tever`, one credential registry, which accepts an event once the issuer's log anchors it and
  enough of its backers signed.
- `Tevery`, many registries: it routes events to their registry, keeps and retries the ones that
  wait, and answers `tels` and `tsn` queries.
- `Logs`, the issuer's log anchors are looked up in, implemented for `keri_kel::Kevery`.
- `TelStore` and `TelEscrowStore`, with `MemoryStore`, and the records `LoggedTelEvent`,
  `EscrowedTelEvent`, `RegistryState` and `CredentialState`.

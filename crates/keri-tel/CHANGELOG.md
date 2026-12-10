# Changelog

> Following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
> and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-10

### Added

- `Tever`, one credential registry: `incept`, `update`, `from_state`, `state`,
  `credential_state` and `credential_sequence_number`. An event is accepted once the issuer's log
  anchors it and, for a registry with backers, enough of the backers signed.
- `Logs`, the issuer's log anchors are looked up in, implemented for `keri_kel::Kevery`.
- `TelStore`, with `MemoryStore`, and the records `LoggedTelEvent`, `RegistryState` and
  `CredentialState`.

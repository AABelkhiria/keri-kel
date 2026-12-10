# KERI reference vectors of many registries (keripy)

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/keripy.git`
- Commit: `4ce4cc79e06653f77342be1bf604086b89b1f090` (release `1.3.6`, the latest KERI v1 release)
- Generated: 2026-12-10
- Sources: `src/keri/vdr/eventing.py` (`Tevery`, `Tever` and the event builders) and
  `src/keri/vdr/viring.py` (`Reger`)

## Generation

keripy is pinned in `tools/reference-vectors/pyproject.toml` and `uv.lock`. From the repository
root:

```bash
uv sync --locked --project tools/reference-vectors
uv run --project tools/reference-vectors python tools/reference-vectors/tevery_keripy.py --write   # regenerate
uv run --project tools/reference-vectors python tools/reference-vectors/tevery_keripy.py --check   # verify determinism
```

Set `DYLD_LIBRARY_PATH` to your libsodium location if pysodium cannot find it.

## How the outcomes were recorded

Each scenario runs keripy's `Kevery` and `Tevery`, unmodified, over temporary keripy databases.
The issuer's key events are fed through keripy's parser (`event` steps); a registry or credential
event is given to `Tevery.processEvent` with the couple naming the issuer's event that anchors it
and the backers' signatures (`tel` steps); `Tevery.processEscrows` runs between them (`escrows`
steps).

Each step records the message, `Accepted` or the error raised, every registry's and credential's
state, the SAIDs keripy holds for each, and the SAIDs in its three escrows. A scenario ends with
`further`: events keripy was not offered.

## Contents

Three scenarios, 52 steps in all:

- `out_of_order`: two registries of one issuer; credential events offered before their registry
  or their issuance.
- `anchorless`: a registry and a credential offered before the issuer's log holds their anchors.
- `backed_registry`: a registry with two backers; events waiting for signatures and for the event
  before them.

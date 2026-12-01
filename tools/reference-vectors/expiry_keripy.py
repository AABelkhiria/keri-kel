"""Generates and checks vectors for how long keripy keeps what waits, from the pinned keripy.

``src/kevery.rs`` ports the lifetimes of keripy's escrows: ``Kevery.TimeoutOOE`` for out-of-order
events and events waiting for a local delegator's approval, ``TimeoutPSE``, ``TimeoutPWE``,
``TimeoutLDE``, ``TimeoutUWE``, ``TimeoutURE`` and ``TimeoutVRE`` for the other events and
receipts, ``TimeoutQNF`` for queries, and nothing for misfits. Each scenario puts one thing in an
escrow, moves keripy's pinned clock to the end of that escrow's lifetime and then one second past
it, runs keripy's escrow processors each time, and records what keripy still holds, with
``kevery_keripy.Scenario``. keripy is pinned in ``pyproject.toml`` and ``uv.lock`` beside this file;
run from the repository root:

    uv sync --locked --project tools/reference-vectors
    DYLD_LIBRARY_PATH=/opt/homebrew/lib uv run --project tools/reference-vectors \\
        python tools/reference-vectors/expiry_keripy.py --write   # or --check

``DYLD_LIBRARY_PATH`` is only needed where pysodium cannot find libsodium on its own.
"""

import json
import pathlib
import sys

from keri.core import eventing
from keri.core.coring import MtrDex

from delegables_keripy import START, Delegating, controller
from kevery_keripy import STAMP, digest, signer
from reference import REFERENCE_SHA, REFERENCE_VERSION

GENERATED_ON = "2026-12-01"


def main():
    ws = [signer(30 + index, transferable=False) for index in range(2)]
    wits = [wit.verfer.qb64 for wit in ws]
    scenarios = []

    def aged(scenario, lifetime):
        return (scenario.advance("at_the_end_of_its_lifetime", lifetime)
                .advance("a_second_later", 1)
                .record())

    # Out of order: twenty minutes.
    a, icp = controller(1)
    ixn = eventing.interact(pre=icp.pre, dig=icp.said, sn=1)
    scenarios.append(aged(Delegating("out_of_order", "An interaction arriving before its inception.", [icp.pre])
                          .event("interaction", ixn, "Escrowed:OutOfOrder", sigers=[a.sign(ser=ixn.raw, index=0)]),
                          1200))

    # Partially signed: an hour.
    m = [signer(10), signer(11)]
    icp = eventing.incept(keys=[key.verfer.qb64 for key in m], isith="2", ndigs=[digest(signer(12))],
                          code=MtrDex.Blake3_256)
    scenarios.append(aged(Delegating("partially_signed", "A two-of-two inception with one signature.", [icp.pre])
                          .event("inception", icp, "Escrowed:PartiallySigned",
                                 sigers=[m[0].sign(ser=icp.raw, index=0)]), 3600))

    # Partially witnessed: an hour.
    a, icp = controller(20, wits=wits, toad=1)
    scenarios.append(aged(Delegating("partially_witnessed", "A witnessed inception with no witness signature.",
                                     [icp.pre])
                          .event("inception", icp, "Escrowed:PartiallyWitnessed",
                                 sigers=[a.sign(ser=icp.raw, index=0)]), 3600))

    # Partially delegated: an hour.
    d, dicp = controller(40)
    e0 = signer(50)
    dip = eventing.delcept(keys=[e0.verfer.qb64], delpre=dicp.pre, ndigs=[digest(signer(51))])
    scenarios.append(aged(Delegating("partially_delegated", "A delegated inception its delegator has not anchored.",
                                     [dicp.pre, dip.pre])
                          .event("delegator_inception", dicp, "Accepted", sigers=[d.sign(ser=dicp.raw, index=0)])
                          .event("delegated_inception", dip, "Escrowed:PartiallyDelegated",
                                 sigers=[e0.sign(ser=dip.raw, index=0)]), 3600))

    # Likely duplicitous: an hour.
    a, icp = controller(60)
    ixn = eventing.interact(pre=icp.pre, dig=icp.said, sn=1)
    other = eventing.interact(pre=icp.pre, dig=icp.said, sn=1, data=[{"i": icp.pre}])
    scenarios.append(aged(Delegating("likely_duplicitous", "A second interaction at an accepted number.", [icp.pre])
                          .event("inception", icp, "Accepted", sigers=[a.sign(ser=icp.raw, index=0)])
                          .event("interaction", ixn, "Accepted", sigers=[a.sign(ser=ixn.raw, index=0)])
                          .event("another_interaction", other, "Escrowed:LikelyDuplicitous",
                                 sigers=[a.sign(ser=other.raw, index=0)]), 3600))

    # A witness's indexed signature waiting for its event: an hour.
    a, icp = controller(70, wits=wits, toad=1)
    rct = eventing.receipt(pre=icp.pre, sn=0, said=icp.said)
    scenarios.append(aged(Delegating("witness_receipt", "A witness's indexed signature for an event not seen.",
                                     [icp.pre])
                          .receipt("receipt", rct, "Escrowed:UnverifiedReceipt",
                                   wigers=[ws[0].sign(ser=icp.raw, index=0)]), 3600))

    # A receipt couple waiting for its event: an hour.
    a, icp = controller(80)
    rct = eventing.receipt(pre=icp.pre, sn=0, said=icp.said)
    scenarios.append(aged(Delegating("receipt_couple", "A receipt couple for an event not seen.", [icp.pre])
                          .receipt("receipt", rct, "Escrowed:UnverifiedReceipt", cigars=[ws[0].sign(ser=icp.raw)]),
                          3600))

    # A validator's receipt waiting for its event: an hour.
    a, icp = controller(90)
    v, vicp = controller(100)
    rct = eventing.receipt(pre=icp.pre, sn=0, said=icp.said)
    scenarios.append(aged(Delegating("validator_receipt", "A validator's receipt for an event not seen.",
                                     [icp.pre, vicp.pre])
                          .event("validator_inception", vicp, "Accepted", sigers=[v.sign(ser=vicp.raw, index=0)])
                          .receipt("receipt", rct, "Escrowed:UnverifiedReceipt",
                                   group=(vicp.pre, 0, vicp.said, [v.sign(ser=icp.raw, index=0)])), 3600))

    # A query waiting for the log: five minutes.
    a, icp = controller(110)
    r, ricp = controller(120)
    qry = eventing.query(route="ksn", query={"i": icp.pre, "src": ws[0].verfer.qb64}, stamp=STAMP)
    scenarios.append(aged(Delegating("query", "A key state query for an identifier not seen.", [icp.pre, ricp.pre])
                          .event("requester_inception", ricp, "Accepted", sigers=[r.sign(ser=ricp.raw, index=0)])
                          .query("key_state_query", qry, "Escrowed:QueryNotFound", key=r, requester=ricp.pre),
                          300))

    # A misfit: kept for good.
    a, icp = controller(130)
    scenarios.append(Delegating("misfit", "An owned identifier's inception arriving from elsewhere.", [icp.pre],
                                owned=[icp.pre])
                     .event("inception_from_elsewhere", icp, "Escrowed:Misfit",
                            sigers=[a.sign(ser=icp.raw, index=0)])
                     .advance("a_year_later", 365 * 24 * 3600)
                     .record())

    fixture = {
        "schema_version": 1,
        "upstream": "https://github.com/WebOfTrust/keripy.git",
        "reference_sha": REFERENCE_SHA,
        "reference_version": REFERENCE_VERSION,
        "generated_on": GENERATED_ON,
        "sources": ["src/keri/core/eventing.py"],
        "now": START.isoformat(timespec="microseconds"),
        "lifetimes_seconds": {
            "out_of_order": eventing.Kevery.TimeoutOOE,
            "partially_signed": eventing.Kevery.TimeoutPSE,
            "partially_witnessed": eventing.Kevery.TimeoutPWE,
            "partially_delegated": eventing.Kevery.TimeoutPWE,
            "likely_duplicitous": eventing.Kevery.TimeoutLDE,
            "delegable": eventing.Kevery.TimeoutOOE,
            "receipts": eventing.Kevery.TimeoutUWE,
            "queries": eventing.Kevery.TimeoutQNF,
        },
        "scenarios": scenarios,
    }

    output = pathlib.Path(__file__).resolve().parents[2] / "fixtures" / "expiry-keripy" / "v1.json"
    rendered = json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if output.read_text(encoding="utf-8") != rendered:
            raise SystemExit("expiry-keripy fixture is stale; run with --write")
    elif "--write" in sys.argv:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


if __name__ == "__main__":
    main()

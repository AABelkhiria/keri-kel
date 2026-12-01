"""Generates and checks vectors for identifiers the process controls, from the pinned keripy.

``src/kevery.rs`` ports what keripy's ``Kevery`` does differently for prefixes in its database's
``prefixes``: an event of such an identifier, or one a witness among them receipts, is accepted once
fully signed, without waiting for witnesses or a delegator, and the same event from elsewhere is set
aside as a misfit. Each scenario offers keripy's ``Kevery``, unmodified, messages marked local or
not, processes escrows after each, and records what keripy then holds, with
``kevery_keripy.Scenario``. One scenario drives keripy's ``Habery`` and ``SignifyHab`` instead, the
way an agent registers events its client signed. keripy's clock is pinned. keripy is pinned in
``pyproject.toml`` and ``uv.lock`` beside this file; run from the repository root:

    uv sync --locked --project tools/reference-vectors
    DYLD_LIBRARY_PATH=/opt/homebrew/lib uv run --project tools/reference-vectors \\
        python tools/reference-vectors/local_keripy.py --write   # or --check

``DYLD_LIBRARY_PATH`` is only needed where pysodium cannot find libsodium on its own.
"""

import datetime
import json
import pathlib
import sys

from keri.app import habbing
from keri.core import eventing
from keri.core.coring import MtrDex
from keri.core.signing import Salter
from keri.help import helping

from kevery_keripy import STAMP, Scenario, digest, signer
from reference import REFERENCE_SHA, REFERENCE_VERSION

GENERATED_ON = "2026-12-01"
SALT = b"0123456789abcdef"


class HabScenario(Scenario):
    """A scenario over a keripy `Habery`, whose `Kevery` is strict and local, driven through
    `SignifyHab`: the client signs, the habitat registers."""

    def __init__(self, name, note, identifiers):
        self.name = name
        self.note = note
        self.identifiers = identifiers
        self.trust = None
        self.owned = list(identifiers)
        self.habery = habbing.Habery(name=name, temp=True, salt=Salter(raw=SALT).qb64)
        self.db = self.habery.db
        self.revery = self.habery.rvy
        self.kevery = self.habery.kvy
        self.hab = None
        self.steps = []

    def make(self, label, serder, expect, *, sigers):
        raw = bytes(eventing.messagize(serder, sigers=list(sigers)))

        def run():
            self.hab = self.habery.makeSignifyHab(name=self.name, serder=serder, sigers=list(sigers))
        return self._offer(label, raw, expect, run, local=True)

    def rotate(self, label, serder, expect, *, sigers):
        raw = bytes(eventing.messagize(serder, sigers=list(sigers)))
        return self._offer(label, raw, expect,
                           lambda: self.hab.rotate(serder=serder, sigers=list(sigers)) and None, local=True)

    def interact(self, label, serder, expect, *, sigers):
        raw = bytes(eventing.messagize(serder, sigers=list(sigers)))
        return self._offer(label, raw, expect,
                           lambda: self.hab.interact(serder=serder, sigers=list(sigers)) and None, local=True)

    def record(self):
        self.habery.close(clear=True)
        return {"name": self.name, "note": self.note, "steps": self.steps, "owned": self.owned}


def main():
    helping.nowIso8601 = lambda: STAMP
    helping.nowUTC = lambda: datetime.datetime(2021, 1, 1, tzinfo=datetime.timezone.utc)
    ws = [signer(30 + index, transferable=False) for index in range(5)]
    wits = [wit.verfer.qb64 for wit in ws]
    scenarios = []

    # An owned log runs ahead of its witnesses.
    a0, a1, a2 = signer(60), signer(61), signer(62)
    icp = eventing.incept(keys=[a0.verfer.qb64], ndigs=[digest(a1)], wits=wits[:3], toad=2, code=MtrDex.Blake3_256)
    rot = eventing.rotate(pre=icp.pre, keys=[a1.verfer.qb64], dig=icp.said, sn=1, ndigs=[digest(a2)],
                          wits=wits[:3], cuts=[wits[0]], adds=[wits[3]], toad=2)
    ixn = eventing.interact(pre=icp.pre, dig=rot.said, sn=2)
    scenarios.append(Scenario("an_owned_log_runs_ahead_of_its_witnesses",
                              "An inception, a rotation changing a witness, and an interaction of an owned"
                              " identifier are each accepted with no witness signature. Receipts arriving"
                              " afterwards are stored with the events, which become fully witnessed.",
                              [icp.pre], owned=[icp.pre])
                     .event("inception", icp, "Accepted", sigers=[a0.sign(ser=icp.raw, index=0)], local=True)
                     .receipt("inception_first_witness", eventing.receipt(pre=icp.pre, sn=0, said=icp.said),
                              "Receipted", wigers=[ws[0].sign(ser=icp.raw, index=0)])
                     .receipt("inception_second_witness", eventing.receipt(pre=icp.pre, sn=0, said=icp.said),
                              "Receipted", wigers=[ws[2].sign(ser=icp.raw, index=2)])
                     .event("rotation", rot, "Accepted", sigers=[a1.sign(ser=rot.raw, index=0)], local=True)
                     .event("interaction", ixn, "Accepted", sigers=[a1.sign(ser=ixn.raw, index=0)], local=True)
                     .receipt("rotation_witnesses", eventing.receipt(pre=icp.pre, sn=1, said=rot.said),
                              "Receipted", wigers=[ws[1].sign(ser=rot.raw, index=0), ws[3].sign(ser=rot.raw, index=2)])
                     .receipt("interaction_witness_couple", eventing.receipt(pre=icp.pre, sn=2, said=ixn.said),
                              "Receipted", cigars=[ws[2].sign(ser=ixn.raw)])
                     .receipt("interaction_witness_signature", eventing.receipt(pre=icp.pre, sn=2, said=ixn.said),
                              "Receipted", wigers=[ws[3].sign(ser=ixn.raw, index=2)])
                     .record())

    # The same events from elsewhere.
    b0, b1, b2 = signer(63), signer(64), signer(65)
    icp = eventing.incept(keys=[b0.verfer.qb64], ndigs=[digest(b1)], wits=wits[:2], toad=1, code=MtrDex.Blake3_256)
    rot = eventing.rotate(pre=icp.pre, keys=[b1.verfer.qb64], dig=icp.said, sn=1, ndigs=[digest(b2)],
                          wits=wits[:2], toad=1)
    scenarios.append(Scenario("an_owned_event_from_elsewhere_is_a_misfit",
                              "An owned identifier's inception arrives from elsewhere, fully signed and"
                              " witnessed, and is set aside; no escrow pass releases it. Offered locally it is"
                              " accepted. A copy from elsewhere then only adds its witness signature, and the"
                              " next event from elsewhere is set aside in turn.",
                              [icp.pre], owned=[icp.pre])
                     .event("inception_from_elsewhere", icp, "Escrowed:Misfit",
                            sigers=[b0.sign(ser=icp.raw, index=0)], wigers=[ws[0].sign(ser=icp.raw, index=0)])
                     .event("inception", icp, "Accepted", sigers=[b0.sign(ser=icp.raw, index=0)], local=True)
                     .event("inception_again_from_elsewhere", icp, "Duplicate",
                            sigers=[b0.sign(ser=icp.raw, index=0)], wigers=[ws[1].sign(ser=icp.raw, index=1)])
                     .event("rotation_from_elsewhere", rot, "Escrowed:Misfit",
                            sigers=[b1.sign(ser=rot.raw, index=0)], wigers=[ws[0].sign(ser=rot.raw, index=0)])
                     .record())

    # Offering another's event locally exempts it from nothing.
    c0, c1 = signer(66), signer(67)
    own = eventing.incept(keys=[signer(68).verfer.qb64], ndigs=[digest(signer(69))], code=MtrDex.Blake3_256)
    icp = eventing.incept(keys=[c0.verfer.qb64], ndigs=[digest(c1)], wits=wits[:3], toad=2, code=MtrDex.Blake3_256)
    scenarios.append(Scenario("anothers_event_offered_locally_still_waits",
                              "An identifier that is not owned, offered locally without witness signatures,"
                              " waits for them like any other; receipts then complete it.",
                              [icp.pre], owned=[own.pre])
                     .event("inception", icp, "Escrowed:PartiallyWitnessed",
                            sigers=[c0.sign(ser=icp.raw, index=0)], local=True)
                     .receipt("first_witness", eventing.receipt(pre=icp.pre, sn=0, said=icp.said),
                              "Escrowed:UnverifiedReceipt", wigers=[ws[0].sign(ser=icp.raw, index=0)])
                     .receipt("second_witness", eventing.receipt(pre=icp.pre, sn=0, said=icp.said),
                              "Escrowed:UnverifiedReceipt", wigers=[ws[1].sign(ser=icp.raw, index=1)])
                     .record())

    # A witness among the owned prefixes.
    d0, d1 = signer(70), signer(71)
    icp = eventing.incept(keys=[d0.verfer.qb64], ndigs=[digest(d1)], wits=wits[:3], toad=2, code=MtrDex.Blake3_256)
    ixn = eventing.interact(pre=icp.pre, dig=icp.said, sn=1)
    scenarios.append(Scenario("an_event_witnessed_here",
                              "One of an identifier's witnesses is owned. Its inception from elsewhere is set"
                              " aside; offered locally, as a witness takes what it is asked to receipt, it is"
                              " accepted without the other witnesses, and so is the interaction after it.",
                              [icp.pre], owned=[wits[1]])
                     .event("inception_from_elsewhere", icp, "Escrowed:Misfit",
                            sigers=[d0.sign(ser=icp.raw, index=0)])
                     .event("inception", icp, "Accepted", sigers=[d0.sign(ser=icp.raw, index=0)], local=True)
                     .event("interaction", ixn, "Accepted", sigers=[d0.sign(ser=ixn.raw, index=0)], local=True)
                     .record())

    # An owned delegate does not wait for its delegator.
    e0, e1, e2 = signer(72), signer(73), signer(74)
    boss = eventing.incept(keys=[signer(75).verfer.qb64], ndigs=[digest(signer(76))], code=MtrDex.Blake3_256)
    dip = eventing.delcept(keys=[e0.verfer.qb64], delpre=boss.pre, ndigs=[digest(e1)], wits=wits[:2], toad=1)
    drt = eventing.deltate(pre=dip.pre, keys=[e1.verfer.qb64], dig=dip.said, sn=1, ndigs=[digest(e2)],
                           wits=wits[:2], toad=1)
    scenarios.append(Scenario("an_owned_delegate_does_not_wait_for_its_delegator",
                              "An owned identifier's delegated inception and rotation are accepted although"
                              " its delegator's log is unknown, with no delegating event stored for them.",
                              [dip.pre, boss.pre], owned=[dip.pre])
                     .event("delegated_inception", dip, "Accepted", sigers=[e0.sign(ser=dip.raw, index=0)],
                            local=True)
                     .event("delegated_rotation", drt, "Accepted", sigers=[e1.sign(ser=drt.raw, index=0)],
                            local=True)
                     .record())

    # An owned delegator's delegate arrives from elsewhere.
    f0, f1 = signer(77), signer(78)
    g0, g1 = signer(79), signer(80)
    boss = eventing.incept(keys=[f0.verfer.qb64], ndigs=[digest(f1)], code=MtrDex.Blake3_256)
    dip = eventing.delcept(keys=[g0.verfer.qb64], delpre=boss.pre, ndigs=[digest(g1)])
    scenarios.append(Scenario("a_delegate_of_an_owned_delegator_from_elsewhere_is_a_misfit",
                              "A delegated inception naming an owned delegator arrives from elsewhere and is"
                              " set aside.", [boss.pre, dip.pre], owned=[boss.pre])
                     .event("delegator_inception", boss, "Accepted", sigers=[f0.sign(ser=boss.raw, index=0)],
                            local=True)
                     .event("delegated_inception_from_elsewhere", dip, "Escrowed:Misfit",
                            sigers=[g0.sign(ser=dip.raw, index=0)])
                     .record())

    # Signatures gathered locally.
    m = [signer(81), signer(82)]
    icp = eventing.incept(keys=[key.verfer.qb64 for key in m], isith="2", ndigs=[digest(signer(83))],
                          wits=wits[:2], toad=2, code=MtrDex.Blake3_256)
    scenarios.append(Scenario("an_owned_event_still_waits_for_its_signatures",
                              "A two-of-two owned inception offered locally with one signature waits; the"
                              " second signature completes it, with no witness signature at all.",
                              [icp.pre], owned=[icp.pre])
                     .event("inception_with_first_signature", icp, "Escrowed:PartiallySigned",
                            sigers=[m[0].sign(ser=icp.raw, index=0)], local=True)
                     .event("inception_with_second_signature", icp, "Escrowed:PartiallySigned",
                            sigers=[m[1].sign(ser=icp.raw, index=1)], local=True)
                     .record())

    # A habitat registering what its client signed.
    h0, h1, h2 = signer(84), signer(85), signer(86)
    icp = eventing.incept(keys=[h0.verfer.qb64], ndigs=[digest(h1)], wits=wits[:3], toad=2, code=MtrDex.Blake3_256)
    ixn = eventing.interact(pre=icp.pre, dig=icp.said, sn=1)
    rot = eventing.rotate(pre=icp.pre, keys=[h1.verfer.qb64], dig=ixn.said, sn=2, ndigs=[digest(h2)],
                          wits=wits[:3], toad=2)
    scenarios.append(HabScenario("a_habitat_registers_client_signed_events",
                                 "keripy's Habery makes a SignifyHab from a client-signed inception, then"
                                 " registers an interaction and a rotation through it; witness receipts for"
                                 " the inception follow.", [icp.pre])
                     .make("inception", icp, "Accepted", sigers=[h0.sign(ser=icp.raw, index=0)])
                     .interact("interaction", ixn, "Accepted", sigers=[h0.sign(ser=ixn.raw, index=0)])
                     .rotate("rotation", rot, "Accepted", sigers=[h1.sign(ser=rot.raw, index=0)])
                     .receipt("inception_witnesses", eventing.receipt(pre=icp.pre, sn=0, said=icp.said),
                              "Receipted", wigers=[ws[0].sign(ser=icp.raw, index=0), ws[1].sign(ser=icp.raw, index=1)])
                     .record())

    fixture = {
        "schema_version": 1,
        "upstream": "https://github.com/WebOfTrust/keripy.git",
        "reference_sha": REFERENCE_SHA,
        "reference_version": REFERENCE_VERSION,
        "generated_on": GENERATED_ON,
        "sources": ["src/keri/core/eventing.py", "src/keri/app/habbing.py", "src/keri/db/basing.py"],
        "now": STAMP,
        "scenarios": scenarios,
    }

    output = pathlib.Path(__file__).resolve().parents[2] / "fixtures" / "local-keripy" / "v1.json"
    rendered = json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if output.read_text(encoding="utf-8") != rendered:
            raise SystemExit("local-keripy fixture is stale; run with --write")
    elif "--write" in sys.argv:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


if __name__ == "__main__":
    main()

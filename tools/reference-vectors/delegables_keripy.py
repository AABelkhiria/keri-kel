"""Generates and checks vectors for delegations a local delegator approves, from the pinned keripy.

``src/kevery.rs`` ports keripy's delegables escrow: a delegated event offered locally to the process
that controls its delegator, naming no delegating event, waits until the delegator approves it by
recording the delegating event's sequence number and SAID for it (keripy's ``db.setAes``), and
``Kevery.processEscrowDelegables`` then offers it again with that couple. Each scenario offers
keripy's ``Kevery``, unmodified, messages marked local or not, and after each runs
``processEscrows`` then ``processEscrowDelegables``, as an agent does every turn, and records what
keripy then holds, with ``kevery_keripy.Scenario``. keripy's clock is pinned, and moved by the steps
that say so. keripy is pinned in ``pyproject.toml`` and ``uv.lock`` beside this file; run from the
repository root:

    uv sync --locked --project tools/reference-vectors
    DYLD_LIBRARY_PATH=/opt/homebrew/lib uv run --project tools/reference-vectors \\
        python tools/reference-vectors/delegables_keripy.py --write   # or --check

``DYLD_LIBRARY_PATH`` is only needed where pysodium cannot find libsodium on its own.
"""

import datetime
import json
import pathlib
import sys

from keri.core import eventing
from keri.core.coring import MtrDex, Seqner
from keri.db.dbing import dgKey
from keri.help import helping

from delegation_keripy import seal
from kevery_keripy import Scenario, digest, signer
from reference import REFERENCE_SHA, REFERENCE_VERSION

GENERATED_ON = "2026-12-01"
START = datetime.datetime(2021, 1, 1, tzinfo=datetime.timezone.utc)


class Clock:
    """keripy's clock, pinned and moved by hand."""

    def __init__(self):
        self.now = START

    def utc(self):
        return self.now

    def iso(self):
        return self.now.isoformat(timespec="microseconds")

    def pin(self):
        self.now = START
        helping.nowUTC = self.utc
        helping.nowIso8601 = self.iso


CLOCK = Clock()


class Delegating(Scenario):
    """A scenario whose every step also runs keripy's delegables processor, and whose steps may
    approve a delegation or move the clock."""

    def __init__(self, *args, **kwargs):
        CLOCK.pin()
        super().__init__(*args, **kwargs)

    def process(self):
        self.kevery.processEscrows()
        self.kevery.processEscrowDelegables()
        self.revery.processEscrowReply()

    def snapshot(self):
        snapshot = super().snapshot()
        delegables = sorted({(pre, int(snh, 16), said) for (pre, snh), said in self.db.delegables.getItemIter()})
        if delegables:
            snapshot["delegables"] = [{"identifier": pre, "sequence_number": sn, "said": said}
                                      for pre, sn, said in delegables]
        return snapshot

    def approve(self, label, serder, source):
        """Records `source`, a delegating event's sequence number and SAID, for a delegated event,
        as keripy's delegators do with `db.setAes`."""
        sn, said = source
        self.db.setAes(dgKey(serder.preb, serder.saidb), Seqner(sn=sn).qb64b + said.encode())
        return self._step({"label": label, "approve": {"identifier": serder.pre, "sequence_number": serder.sn,
                                                       "said": serder.said,
                                                       "source": {"sequence_number": sn, "said": said}}})

    def advance(self, label, seconds):
        """Moves keripy's clock forward."""
        CLOCK.now += datetime.timedelta(seconds=seconds)
        return self._step({"label": label, "advance_seconds": seconds, "now": CLOCK.iso()})

    def _step(self, step):
        self.process()
        step["after"] = self.snapshot()
        self.steps.append(step)
        return self


def controller(seed, *, wits=(), toad=0):
    """A single-key identifier: its signer and its inception."""
    key, nxt = signer(seed), signer(seed + 1)
    icp = eventing.incept(keys=[key.verfer.qb64], ndigs=[digest(nxt)], wits=list(wits), toad=toad,
                          code=MtrDex.Blake3_256)
    return key, icp


def main():
    ws = [signer(30 + index, transferable=False) for index in range(2)]
    wits = [wit.verfer.qb64 for wit in ws]
    scenarios = []

    # A delegated inception waits for the local delegator's approval.
    d, dicp = controller(60)
    e0, e1, e2 = signer(70), signer(71), signer(72)
    dip = eventing.delcept(keys=[e0.verfer.qb64], delpre=dicp.pre, ndigs=[digest(e1)])
    anchor = eventing.interact(pre=dicp.pre, dig=dicp.said, sn=1, data=[seal(dip)])
    drt = eventing.deltate(pre=dip.pre, keys=[e1.verfer.qb64], dig=dip.said, sn=1, ndigs=[digest(e2)])
    reanchor = eventing.interact(pre=dicp.pre, dig=anchor.said, sn=2, data=[seal(drt)])
    scenarios.append(Delegating("approved_delegation",
                                "The process controls the delegator. A delegated inception offered locally,"
                                " naming no delegating event, waits for approval, and keeps waiting after the"
                                " delegator anchors it. Once the delegator records the anchoring event for it,"
                                " it is accepted. The delegated rotation goes the same way.",
                                [dicp.pre, dip.pre], owned=[dicp.pre])
                     .event("delegator_inception", dicp, "Accepted", sigers=[d.sign(ser=dicp.raw, index=0)],
                            local=True)
                     .event("delegated_inception", dip, "Escrowed:Delegable",
                            sigers=[e0.sign(ser=dip.raw, index=0)], local=True)
                     .event("delegator_anchors_the_inception", anchor, "Accepted",
                            sigers=[d.sign(ser=anchor.raw, index=0)], local=True)
                     .approve("delegator_approves_the_inception", dip, (1, anchor.said))
                     .event("delegated_rotation", drt, "Escrowed:Delegable",
                            sigers=[e1.sign(ser=drt.raw, index=0)], local=True)
                     .event("delegator_anchors_the_rotation", reanchor, "Accepted",
                            sigers=[d.sign(ser=reanchor.raw, index=0)], local=True)
                     .approve("delegator_approves_the_rotation", drt, (2, reanchor.said))
                     .record())

    # An approval naming an event that does not anchor the delegate.
    d, dicp = controller(80)
    e0, e1 = signer(90), signer(91)
    dip = eventing.delcept(keys=[e0.verfer.qb64], delpre=dicp.pre, ndigs=[digest(e1)])
    unrelated = eventing.interact(pre=dicp.pre, dig=dicp.said, sn=1)
    anchor = eventing.interact(pre=dicp.pre, dig=unrelated.said, sn=2, data=[seal(dip)])
    scenarios.append(Delegating("approval_naming_the_wrong_event",
                                "The delegator records, for a waiting delegated inception, an event of its log"
                                " that holds no seal of it.", [dicp.pre, dip.pre], owned=[dicp.pre])
                     .event("delegator_inception", dicp, "Accepted", sigers=[d.sign(ser=dicp.raw, index=0)],
                            local=True)
                     .event("delegator_interaction", unrelated, "Accepted",
                            sigers=[d.sign(ser=unrelated.raw, index=0)], local=True)
                     .event("delegated_inception", dip, "Escrowed:Delegable",
                            sigers=[e0.sign(ser=dip.raw, index=0)], local=True)
                     .approve("approval_naming_an_unrelated_event", dip, (1, unrelated.said))
                     .event("delegator_anchors_the_inception", anchor, "Accepted",
                            sigers=[d.sign(ser=anchor.raw, index=0)], local=True)
                     .approve("approval_naming_the_anchoring_event", dip, (2, anchor.said))
                     .record())

    # An approval recorded before the delegator's log holds the event it names.
    d, dicp = controller(100)
    e0, e1 = signer(110), signer(111)
    dip = eventing.delcept(keys=[e0.verfer.qb64], delpre=dicp.pre, ndigs=[digest(e1)])
    anchor = eventing.interact(pre=dicp.pre, dig=dicp.said, sn=1, data=[seal(dip)])
    scenarios.append(Delegating("approval_before_the_anchoring_event",
                                "The delegator records the anchoring event for a waiting delegated inception"
                                " before that event is in its log.", [dicp.pre, dip.pre], owned=[dicp.pre])
                     .event("delegator_inception", dicp, "Accepted", sigers=[d.sign(ser=dicp.raw, index=0)],
                            local=True)
                     .event("delegated_inception", dip, "Escrowed:Delegable",
                            sigers=[e0.sign(ser=dip.raw, index=0)], local=True)
                     .approve("approval_ahead_of_the_log", dip, (1, anchor.said))
                     .event("delegator_anchors_the_inception", anchor, "Accepted",
                            sigers=[d.sign(ser=anchor.raw, index=0)], local=True)
                     .record())

    # A delegated inception offered with its delegating event named needs no approval.
    d, dicp = controller(120)
    e0, e1 = signer(130), signer(131)
    dip = eventing.delcept(keys=[e0.verfer.qb64], delpre=dicp.pre, ndigs=[digest(e1)])
    anchor = eventing.interact(pre=dicp.pre, dig=dicp.said, sn=1, data=[seal(dip)])
    scenarios.append(Delegating("delegating_event_named_by_the_offer",
                                "A delegated inception offered locally with its delegating event named is"
                                " checked against the delegator's log at once.", [dicp.pre, dip.pre],
                                owned=[dicp.pre])
                     .event("delegator_inception", dicp, "Accepted", sigers=[d.sign(ser=dicp.raw, index=0)],
                            local=True)
                     .event("delegator_anchors_the_inception", anchor, "Accepted",
                            sigers=[d.sign(ser=anchor.raw, index=0)], local=True)
                     .event("delegated_inception_naming_its_source", dip, "Accepted",
                            sigers=[e0.sign(ser=dip.raw, index=0)], source=(1, anchor.said), local=True)
                     .record())

    # Witnesses come before approval.
    d, dicp = controller(140)
    e0, e1 = signer(150), signer(151)
    dip = eventing.delcept(keys=[e0.verfer.qb64], delpre=dicp.pre, ndigs=[digest(e1)], wits=wits, toad=1)
    anchor = eventing.interact(pre=dicp.pre, dig=dicp.said, sn=1, data=[seal(dip)])
    scenarios.append(Delegating("witnessed_delegate",
                                "A witnessed delegated inception offered locally waits for its witnesses"
                                " first, and for the delegator's approval once a receipt completes it.",
                                [dicp.pre, dip.pre], owned=[dicp.pre])
                     .event("delegator_inception", dicp, "Accepted", sigers=[d.sign(ser=dicp.raw, index=0)],
                            local=True)
                     .event("delegated_inception_without_witnesses", dip, "Escrowed:PartiallyWitnessed",
                            sigers=[e0.sign(ser=dip.raw, index=0)], local=True)
                     .receipt("witness_receipt", eventing.receipt(pre=dip.pre, sn=0, said=dip.said),
                              "Escrowed:UnverifiedReceipt", wigers=[ws[1].sign(ser=dip.raw, index=1)])
                     .event("delegator_anchors_the_inception", anchor, "Accepted",
                            sigers=[d.sign(ser=anchor.raw, index=0)], local=True)
                     .approve("delegator_approves_the_inception", dip, (1, anchor.said))
                     .record())

    # The delegate's own process records the approval of an event it already accepted.
    d, dicp = controller(180)
    e0, e1 = signer(190), signer(191)
    dip = eventing.delcept(keys=[e0.verfer.qb64], delpre=dicp.pre, ndigs=[digest(e1)])
    anchor = eventing.interact(pre=dicp.pre, dig=dicp.said, sn=1, data=[seal(dip)])
    scenarios.append(Delegating("delegate_records_its_approval",
                                "The process controls the delegate, so its inception is accepted with no"
                                " delegating event. Once the delegator's log anchors it, the process records"
                                " the anchoring event for it.", [dicp.pre, dip.pre], owned=[dip.pre])
                     .event("delegator_inception", dicp, "Accepted", sigers=[d.sign(ser=dicp.raw, index=0)])
                     .event("delegated_inception", dip, "Accepted", sigers=[e0.sign(ser=dip.raw, index=0)],
                            local=True)
                     .event("delegator_anchors_the_inception", anchor, "Accepted",
                            sigers=[d.sign(ser=anchor.raw, index=0)])
                     .approve("delegate_records_the_anchoring_event", dip, (1, anchor.said))
                     .record())

    # An event waiting for approval is dropped after twenty minutes.
    d, dicp = controller(160)
    e0, e1 = signer(170), signer(171)
    dip = eventing.delcept(keys=[e0.verfer.qb64], delpre=dicp.pre, ndigs=[digest(e1)])
    anchor = eventing.interact(pre=dicp.pre, dig=dicp.said, sn=1, data=[seal(dip)])
    scenarios.append(Delegating("unapproved_delegation_expires",
                                "A delegated inception waiting for approval is still held twenty minutes"
                                " later and dropped a second after; an approval recorded then finds nothing.",
                                [dicp.pre, dip.pre], owned=[dicp.pre])
                     .event("delegator_inception", dicp, "Accepted", sigers=[d.sign(ser=dicp.raw, index=0)],
                            local=True)
                     .event("delegated_inception", dip, "Escrowed:Delegable",
                            sigers=[e0.sign(ser=dip.raw, index=0)], local=True)
                     .event("delegator_anchors_the_inception", anchor, "Accepted",
                            sigers=[d.sign(ser=anchor.raw, index=0)], local=True)
                     .advance("twenty_minutes_later", 1200)
                     .advance("a_second_later", 1)
                     .approve("approval_after_expiry", dip, (1, anchor.said))
                     .record())

    fixture = {
        "schema_version": 1,
        "upstream": "https://github.com/WebOfTrust/keripy.git",
        "reference_sha": REFERENCE_SHA,
        "reference_version": REFERENCE_VERSION,
        "generated_on": GENERATED_ON,
        "sources": ["src/keri/core/eventing.py", "src/keri/db/basing.py"],
        "now": START.isoformat(timespec="microseconds"),
        "scenarios": scenarios,
    }

    output = pathlib.Path(__file__).resolve().parents[2] / "fixtures" / "delegables-keripy" / "v1.json"
    rendered = json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if output.read_text(encoding="utf-8") != rendered:
            raise SystemExit("delegables-keripy fixture is stale; run with --write")
    elif "--write" in sys.argv:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


if __name__ == "__main__":
    main()

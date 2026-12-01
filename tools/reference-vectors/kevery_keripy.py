"""Generates and checks log-processing vectors from the pinned keripy.

``src/kevery.rs`` ports keripy's ``Kevery``. Each scenario offers keripy's ``Kevery``, unmodified, a
sequence of messages over a temporary keripy database, the way keripy's parser would: a key event to
``processEvent``, then its attached receipt couples to ``processAttachedReceiptCouples``; a receipt
to ``processReceipt``. After every message ``processEscrows`` runs, and the generator records what
keripy then holds: each identifier's key state, the signatures stored for each accepted event, and
how many events and receipts are still waiting. keripy's clock is pinned, both for first-seen times
and for escrow ages. keripy is pinned in ``pyproject.toml`` and ``uv.lock`` beside this file; run
from the repository root:

    uv sync --locked --project tools/reference-vectors
    DYLD_LIBRARY_PATH=/opt/homebrew/lib uv run --project tools/reference-vectors \\
        python tools/reference-vectors/kevery_keripy.py --write   # or --check

``DYLD_LIBRARY_PATH`` is only needed where pysodium cannot find libsodium on its own.
"""

import datetime
import json
import pathlib
import sys
from dataclasses import asdict

from keri import kering
from keri.core import eventing, routing
from keri.core.coring import Diger, MtrDex, Prefixer, Saider, Seqner
from keri.core.counting import Codens, Counter
from keri.core.signing import Signer
from keri.db import basing
from keri.db.dbing import dgKey, snKey
from keri.help import helping

from reference import REFERENCE_SHA, REFERENCE_VERSION

GENERATED_ON = "2026-10-22"
STAMP = "2021-01-01T00:00:00.000000+00:00"

OUTCOMES = {
    kering.MissingSignatureError: "PartiallySigned",
    kering.MissingWitnessSignatureError: "PartiallyWitnessed",
    kering.UnverifiedReceiptError: "UnverifiedReceipt",
    kering.MissingDelegationError: "PartiallyDelegated",
    kering.OutOfOrderError: "OutOfOrder",
    kering.LikelyDuplicitousError: "LikelyDuplicitous",
    kering.UnverifiedTransferableReceiptError: "UnverifiedTransferableReceipt",
    kering.QueryNotFoundError: "QueryNotFound",
    kering.MisfitEventSourceError: "Misfit",
    kering.MissingDelegableApprovalError: "Delegable",
}


def answers(kevery):
    """Drains the answers keripy's `Kevery` cued: replays, key state replies and mailbox streams."""
    answered = []
    while kevery.cues:
        cue = kevery.cues.pull()
        if cue["kin"] == "replay":
            answered.append({"kind": "replay", "identifier": cue["pre"],
                             "messages_hex": [bytes(msg).hex() for msg in cue["msgs"]]})
        elif cue["kin"] == "reply":
            answered.append({"kind": "key_state",
                             "state_json": json.dumps(cue["serder"].ked["a"], separators=(",", ":"))})
        elif cue["kin"] == "stream":
            answered.append({"kind": "mailbox", "identifier": cue["pre"]})
    return answered


def signer(seed, transferable=True):
    return Signer(raw=bytes([seed]) * 32, code=MtrDex.Ed25519_Seed, transferable=transferable)


def digest(key):
    return Diger(ser=key.verfer.qb64b).qb64


class Scenario:
    """Offers keripy's `Kevery` one message at a time and snapshots what it holds after each."""

    def __init__(self, name, note, identifiers, *, lax=True, watchers=(), owned=()):
        """`lax=False` applies keripy's trust policy to key state notices, trusting the `watchers`
        a local identifier configures, as keripy's controllers do. `owned` are the prefixes keripy
        takes for its own."""
        self.name = name
        self.note = note
        self.identifiers = identifiers
        self.trust = None if lax else {"watchers": list(watchers)}
        self.owned = list(owned)
        self.db = basing.Baser(name=name, temp=True, reopen=True)
        self.db.prefixes.update(self.owned)
        if watchers:
            self.db.habs.put(keys=("local",), val=basing.HabitatRecord(hid="local", watchers=list(watchers)))
        self.revery = routing.Revery(db=self.db, lax=lax)
        self.kevery = eventing.Kevery(db=self.db, lax=lax, rvy=self.revery)
        self.kevery.registerReplyRoutes(router=self.revery.rtr)
        self.steps = []

    def event(self, label, serder, expect, *, sigers=(), wigers=(), cigars=(), source=None, trqs=(), local=False):
        """`trqs` are validator receipt quadruples `(receiptor, sn, said, siger)` attached to the event.
        `local` offers the event as one this process made."""
        raw = bytes(eventing.messagize(serder, sigers=list(sigers) or None, wigers=list(wigers) or None,
                                       cigars=list(cigars) or None))
        quadruples = [(Prefixer(qb64=pre), Seqner(sn=sn), Saider(qb64=said), siger) for pre, sn, said, siger in trqs]
        if quadruples:
            raw += Counter(Codens.TransReceiptQuadruples, count=len(quadruples), gvrsn=kering.Vrsn_1_0).qb64b
            for prefixer, seqner, saider, siger in quadruples:
                raw += prefixer.qb64b + seqner.qb64b + saider.qb64b + siger.qb64b
        seqner = saider = None
        if source is not None:
            # A delegated event names its delegating event in a seal source couple, which keripy's
            # parser hands to `processEvent` apart from the signatures.
            seqner, saider = Seqner(sn=source[0]), Saider(qb64=source[1])
            raw += Counter(Codens.SealSourceCouples, count=1, gvrsn=kering.Vrsn_1_0).qb64b
            raw += seqner.qb64b + saider.qb64b

        def run():
            self.kevery.processEvent(serder=serder, sigers=list(sigers), wigers=list(wigers),
                                     delseqner=seqner, delsaider=saider, local=local)
            # keripy's parser processes attached receipts only once the event is accepted; what
            # they raise does not change what became of the event, so it is recorded apart.
            try:
                if cigars:
                    self.kevery.processAttachedReceiptCouples(serder, list(cigars))
                if quadruples:
                    self.kevery.processAttachedReceiptQuadruples(serder, quadruples)
            except Exception as error:  # noqa: BLE001 - the error class is the datum being recorded
                return {"raised": type(error).__name__, "message": str(error)[:240]}
            return None
        return self._offer(label, raw, expect, run, local=local)

    def receipt(self, label, receipt, expect, *, wigers=(), cigars=(), group=None):
        """`group` is a validator's signature group `(receiptor, sn, said, sigers)`."""
        seal, sigers, tsgs = None, None, []
        if group is not None:
            pre, sn, said, sigers = group
            seal = eventing.SealEvent(i=pre, s=f"{sn:x}", d=said)
            tsgs = [(Prefixer(qb64=pre), Seqner(sn=sn), Saider(qb64=said), list(sigers))]
        raw = bytes(eventing.messagize(receipt, sigers=sigers, seal=seal, wigers=list(wigers) or None,
                                       cigars=list(cigars) or None))
        return self._offer(label, raw, expect,
                           lambda: self.kevery.processReceipt(serder=receipt, cigars=list(cigars), tsgs=tsgs,
                                                              wigers=list(wigers)))

    def reply(self, label, serder, expect, *, cigars=(), group=None):
        """Offers a reply signed by non-transferable couples or a transferable `group`
        `(signer, sn, said, sigers)`."""
        seal, sigers, tsgs = None, None, []
        if group is not None:
            pre, sn, said, sigers = group
            seal = eventing.SealEvent(i=pre, s=f"{sn:x}", d=said)
            tsgs = [(Prefixer(qb64=pre), Seqner(sn=sn), Saider(qb64=said), list(sigers))]
        raw = bytes(eventing.messagize(serder, sigers=sigers, seal=seal, cigars=list(cigars) or None))
        return self._offer(label, raw, expect,
                           lambda: self.revery.processReply(serder=serder, cigars=list(cigars), tsgs=tsgs))

    def query(self, label, serder, expect, *, key=None, requester=None, cigar=None):
        """Offers a query signed, as keripy's agents sign one, by `key` of the transferable
        `requester` against its latest establishment event, or by a non-transferable `cigar`."""
        if cigar is not None:
            raw = bytes(eventing.messagize(serder, cigars=[cigar]))
            args = dict(serder=serder, cigars=[cigar])
        else:
            siger = key.sign(ser=serder.raw, index=0)
            raw = bytes(eventing.messagize(serder, sigers=[siger], seal=eventing.SealLast(i=requester)))
            args = dict(serder=serder, source=Prefixer(qb64=requester), sigers=[siger])
        return self._offer(label, raw, expect, lambda: self.kevery.processQuery(**args))

    def _offer(self, label, raw, expect, run, local=False):
        step = {"label": label, "raw": raw.decode(), "raw_hex": raw.hex(), "rust_outcome": expect}
        if local:
            step["origin"] = "local"
        answers(self.kevery)
        try:
            attachments = run()
            step["keripy"] = {"raised": None}
            if attachments is not None:
                step["keripy"]["attachments"] = attachments
        except Exception as error:  # noqa: BLE001 - the error class is the datum being recorded
            step["keripy"] = {"raised": type(error).__name__, "message": str(error)[:240]}
            mapped = OUTCOMES.get(type(error))
            if mapped is not None and expect != f"Escrowed:{mapped}":
                raise AssertionError(f"{self.name}/{label}: keripy escrowed {mapped}, expected {expect}")
        answered = answers(self.kevery)
        if answered:
            step["keripy"]["answers"] = answered
        self.process()
        step["after"] = self.snapshot()
        answered = answers(self.kevery)
        if answered:
            # Answers to queries escrowed earlier, given once the log arrived.
            step["after"]["answered"] = answered
        self.steps.append(step)
        return self

    def process(self):
        self.kevery.processEscrows()
        self.revery.processEscrowReply()

    def snapshot(self):
        states = []
        for pre in self.identifiers:
            kever = self.kevery.kevers.get(pre)
            if kever is None:
                states.append({"identifier": pre, "state_json": None, "events": []})
                continue
            events = []
            for sn in range(kever.sn + 1):
                dig = self.db.getKeLast(snKey(pre, sn))
                if dig is None:
                    continue
                key = dgKey(pre, bytes(dig))
                event = {
                    "sequence_number": sn,
                    "said": bytes(dig).decode(),
                    "signatures": sorted(bytes(sig).decode() for sig in self.db.getSigs(key)),
                    "witness_signatures": sorted(bytes(wig).decode() for wig in self.db.getWigs(key)),
                    "receipts": sorted(bytes(rct).decode() for rct in self.db.getRcts(key)),
                }
                validators = sorted(bytes(vrc).decode() for vrc in self.db.getVrcs(key))
                if validators:
                    # Validator receipts: receiptor, its establishment event's number and SAID, signature.
                    event["validator_receipts"] = validators
                if self.owned:
                    # keripy's `fullyWitnessed`, against the witness threshold now in force.
                    event["fully_witnessed"] = len(self.db.getWigs(key)) >= kever.toader.num
                source = self.db.getAes(key)
                if source is not None:
                    # The delegating event's sequence number and SAID, stored with a delegated event.
                    seqner = Seqner(qb64b=bytes(source))
                    event["delegation"] = {"sequence_number": seqner.sn,
                                           "said": bytes(source)[len(seqner.qb64b):].decode()}
                events.append(event)
            state = {"identifier": pre,
                     "state_json": json.dumps(asdict(kever.state()), separators=(",", ":")),
                     "events": events}
            # Events a recovery rotation superseded stay in keripy's log beside the ones that
            # replaced them.
            current = {event["said"] for event in events}
            superseded = sorted({bytes(dig).decode() for dig in self.db.getKelIter(pre)} - current)
            if superseded:
                state["superseded"] = superseded
            states.append(state)
        escrowed = {(bytes(key), bytes(dig)) for key, dig in self.db.getPseItemIter(key=b"")}
        escrowed |= {(bytes(key), bytes(dig)) for key, dig in self.db.getPweItemIter(key=b"")}
        escrowed |= {(bytes(snKey(pre, sn)), dig.encode()) for (pre,), sn, dig in self.db.pdes.getOnItemIter(keys=b"")}
        escrowed |= {(bytes(key), bytes(dig)) for key, dig in self.db.getOoeItemIter(key=b"")}
        escrowed |= {(bytes(key), bytes(dig)) for key, dig in self.db.getLdeItemIter(key=b"")}
        waiting = sum(1 for _ in self.db.uwes.getItemIter()) + sum(1 for _ in self.db.getUreItemIter(key=b""))
        waiting += sum(1 for _ in self.db.getVreItemIter(key=b""))
        snapshot = {"states": states, "escrowed_events": len(escrowed), "waiting_receipts": waiting}
        # Events keripy set aside as misfits; it never removes one, even once the event is accepted.
        misfits = sorted({(pre, int(snh, 16), said) for (pre, snh), said in self.db.misfits.getItemIter()})
        if misfits:
            snapshot["misfits"] = [{"identifier": pre, "sequence_number": sn, "said": said}
                                   for pre, sn, said in misfits]
        # Key state notices keripy accepted: per reported identifier and reporting source, the state.
        notices = []
        for (pre, source), saider in self.db.knas.getItemIter():
            ksr = self.db.ksns.get(keys=(saider.qb64,))
            notices.append({"identifier": pre, "source": source,
                            "state_json": json.dumps(asdict(ksr), separators=(",", ":"))})
        if notices:
            snapshot["key_state_notices"] = sorted(notices, key=lambda notice: (notice["identifier"],
                                                                                notice["source"]))
        # End roles and locations keripy accepted.
        ends = [{"controller": cid, "role": role, "endpoint": eid, "allowed": record.allowed}
                for (cid, role, eid), record in self.db.ends.getItemIter()]
        if ends:
            snapshot["end_roles"] = sorted(ends, key=lambda end: (end["controller"], end["role"], end["endpoint"]))
        locations = [{"endpoint": eid, "scheme": scheme, "url": record.url}
                     for (eid, scheme), record in self.db.locs.getItemIter()]
        if locations:
            snapshot["locations"] = sorted(locations, key=lambda location: (location["endpoint"], location["scheme"]))
        # Watcher observations keripy accepted, and the OOBIs they queued for resolution.
        observations = [{"controller": cid, "watcher": aid, "observed": oid, "enabled": record.enabled}
                        for (cid, aid, oid), record in self.db.obvs.getItemIter()]
        if observations:
            snapshot["observations"] = sorted(observations, key=lambda observation: (
                observation["controller"], observation["watcher"], observation["observed"]))
        oobis = sorted(url for (url,), _ in self.db.oobis.getItemIter())
        if oobis:
            snapshot["oobis"] = oobis
        queries = sum(1 for _ in self.db.qnfs.getItemIter())
        if queries:
            snapshot["escrowed_queries"] = queries
        replies = sum(1 for _ in self.db.rpes.getItemIter())
        if replies:
            snapshot["escrowed_replies"] = replies
        return snapshot

    def record(self):
        self.db.close(clear=True)
        record = {"name": self.name, "note": self.note, "steps": self.steps}
        if self.trust is not None:
            # keripy's strict trust policy, and the watchers a local identifier configures.
            record["trust"] = self.trust
        if self.owned:
            record["owned"] = self.owned
        return record


def main():
    helping.nowIso8601 = lambda: STAMP
    helping.nowUTC = lambda: datetime.datetime(2021, 1, 1, tzinfo=datetime.timezone.utc)
    ws = [signer(30 + index, transferable=False) for index in range(5)]
    wits = [wit.verfer.qb64 for wit in ws]
    stranger = signer(39, transferable=False)
    scenarios = []

    # Receipts complete an inception waiting for its witnesses.
    a0, a1 = signer(1), signer(2)
    icp = eventing.incept(keys=[a0.verfer.qb64], ndigs=[digest(a1)], wits=wits[:3], toad=2, code=MtrDex.Blake3_256)
    rct = eventing.receipt(pre=icp.pre, sn=0, said=icp.said)
    scenarios.append(Scenario("receipts_complete_a_witnessed_inception",
                              "An inception needing two of three witnesses arrives with none. A witness's indexed"
                              " signature, then another witness's receipt couple, arrive as receipts before it is"
                              " accepted; each is matched to the waiting event, and the second completes it.",
                              [icp.pre])
                     .event("inception_without_witnesses", icp, "Escrowed:PartiallyWitnessed",
                            sigers=[a0.sign(ser=icp.raw, index=0)])
                     .receipt("first_witness_signature", rct, "Escrowed:UnverifiedReceipt",
                              wigers=[ws[0].sign(ser=icp.raw, index=0)])
                     .receipt("second_witness_couple", rct, "Escrowed:UnverifiedReceipt",
                              cigars=[ws[1].sign(ser=icp.raw)])
                     .record())

    # Signatures gathered across two offers of the same event.
    m = [signer(10), signer(11), signer(12)]
    icp = eventing.incept(keys=[key.verfer.qb64 for key in m], isith="2", ndigs=[digest(signer(13))],
                          code=MtrDex.Blake3_256)
    scenarios.append(Scenario("signatures_gathered_across_offers",
                              "A two-of-three inception is offered with one signature, then again with another;"
                              " the escrow holds both and accepts the event.", [icp.pre])
                     .event("inception_with_first_signature", icp, "Escrowed:PartiallySigned",
                            sigers=[m[0].sign(ser=icp.raw, index=0)])
                     .event("inception_with_third_signature", icp, "Escrowed:PartiallySigned",
                            sigers=[m[2].sign(ser=icp.raw, index=2)])
                     .record())

    # Receipts and duplicates for events already accepted.
    b0, b1, b2 = signer(20), signer(21), signer(22)
    icp = eventing.incept(keys=[b0.verfer.qb64, b1.verfer.qb64], isith="1", ndigs=[digest(b2)], wits=wits[:2],
                          toad=1, code=MtrDex.Blake3_256)
    ixn = eventing.interact(pre=icp.pre, dig=icp.said, sn=1)
    other = eventing.interact(pre=icp.pre, dig=icp.said, sn=1, data=[{"i": icp.pre}])
    scenarios.append(Scenario("receipts_and_duplicates_for_accepted_events",
                              "An inception accepted with one of two witnesses gains the other's signature by"
                              " receipt, a stranger's receipt couple, and the second controller signature when"
                              " offered again. A receipt for another event at the same number is stale, and a"
                              " different interaction at an accepted number is likely duplicitous.", [icp.pre])
                     .event("inception_with_one_witness", icp, "Accepted",
                            sigers=[b0.sign(ser=icp.raw, index=0)], wigers=[ws[0].sign(ser=icp.raw, index=0)])
                     .receipt("second_witness_signature", eventing.receipt(pre=icp.pre, sn=0, said=icp.said),
                              "Receipted", wigers=[ws[1].sign(ser=icp.raw, index=1)])
                     .receipt("stranger_couple", eventing.receipt(pre=icp.pre, sn=0, said=icp.said), "Receipted",
                              cigars=[stranger.sign(ser=icp.raw)])
                     .event("inception_again_with_second_signature", icp, "Duplicate",
                            sigers=[b1.sign(ser=icp.raw, index=1)])
                     .receipt("receipt_for_another_event", eventing.receipt(pre=icp.pre, sn=0, said=ixn.said),
                              "StaleReceipt", wigers=[ws[0].sign(ser=ixn.raw, index=0)])
                     .event("interaction", ixn, "Accepted", sigers=[b0.sign(ser=ixn.raw, index=0)],
                            wigers=[ws[1].sign(ser=ixn.raw, index=1)])
                     .event("another_interaction_at_the_same_number", other, "Escrowed:LikelyDuplicitous",
                            sigers=[b0.sign(ser=other.raw, index=0)], wigers=[ws[1].sign(ser=other.raw, index=1)])
                     .record())

    # A rotation waiting for witnesses of its new set.
    c0, c1, c2 = signer(40), signer(41), signer(42)
    icp = eventing.incept(keys=[c0.verfer.qb64], ndigs=[digest(c1)], wits=wits[:3], toad=2, code=MtrDex.Blake3_256)
    rot = eventing.rotate(pre=icp.pre, keys=[c1.verfer.qb64], dig=icp.said, sn=1, ndigs=[digest(c2)],
                          wits=wits[:3], cuts=[wits[0]], adds=[wits[3]], toad=2)
    scenarios.append(Scenario("receipt_completes_a_rotation_changing_witnesses",
                              "A rotation cutting one witness and adding another arrives signed by the added"
                              " witness only; a receipt from a remaining witness, indexed into the new set,"
                              " completes it.", [icp.pre])
                     .event("inception", icp, "Accepted", sigers=[c0.sign(ser=icp.raw, index=0)],
                            wigers=[ws[0].sign(ser=icp.raw, index=0), ws[1].sign(ser=icp.raw, index=1)])
                     .event("rotation_with_the_added_witness", rot, "Escrowed:PartiallyWitnessed",
                            sigers=[c1.sign(ser=rot.raw, index=0)], wigers=[ws[3].sign(ser=rot.raw, index=2)])
                     .receipt("receipt_from_a_remaining_witness", eventing.receipt(pre=icp.pre, sn=1, said=rot.said),
                              "Escrowed:UnverifiedReceipt", wigers=[ws[1].sign(ser=rot.raw, index=0)])
                     .record())

    # keripy's attached-couple defect, recorded as a divergence.
    d0, d1 = signer(50), signer(51)
    icp = eventing.incept(keys=[d0.verfer.qb64], ndigs=[digest(d1)], wits=wits[:2], toad=1, code=MtrDex.Blake3_256)
    divergence = Scenario("attached_witness_couple",
                          "An inception carries one witness's indexed signature and the other witness's receipt"
                          " couple. keripy stores the couple as a plain receipt, because"
                          " `processAttachedReceiptCouples` compares the couple's key against prefix objects;"
                          " the port stores it as that witness's signature.", [icp.pre])
    divergence.event("inception_with_signature_and_couple", icp, "Accepted",
                     sigers=[d0.sign(ser=icp.raw, index=0)], wigers=[ws[0].sign(ser=icp.raw, index=0)],
                     cigars=[ws[1].sign(ser=icp.raw)])

    fixture = {
        "schema_version": 1,
        "upstream": "https://github.com/WebOfTrust/keripy.git",
        "reference_sha": REFERENCE_SHA,
        "reference_version": REFERENCE_VERSION,
        "generated_on": GENERATED_ON,
        "sources": ["src/keri/core/eventing.py"],
        "now": STAMP,
        "scenarios": scenarios,
        "divergence_attached_witness_couple": {
            **divergence.record(),
            "promoted_witness": wits[1],
        },
    }

    output = pathlib.Path(__file__).resolve().parents[2] / "fixtures" / "kevery-keripy" / "v1.json"
    rendered = json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if output.read_text(encoding="utf-8") != rendered:
            raise SystemExit("kevery-keripy fixture is stale; run with --write")
    elif "--write" in sys.argv:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


if __name__ == "__main__":
    main()

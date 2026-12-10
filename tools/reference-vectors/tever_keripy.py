"""Generates and checks registry vectors from the pinned keripy.

Each scenario offers keripy, unmodified and with its clock pinned, the issuer's key events and
registry events for a ``Tever``, and records what keripy made of each and what it then holds.
keripy is pinned in ``pyproject.toml`` and ``uv.lock`` beside this file; run from the repository
root:

    uv sync --locked --project tools/reference-vectors
    DYLD_LIBRARY_PATH=/opt/homebrew/lib uv run --project tools/reference-vectors \\
        python tools/reference-vectors/tever_keripy.py --write   # or --check

``DYLD_LIBRARY_PATH`` is only needed where pysodium cannot find libsodium on its own.
"""

import dataclasses
import json
import pathlib
import sys

from keri import core, kering
from keri.app import habbing
from keri.core import coring, eventing, parsing, serdering, signing
from keri.help import helping
from keri.vdr import eventing as registering
from keri.vdr import viring

from exchanger_keripy import Controller
from kevery_keripy import STAMP, signer
from reference import REFERENCE_SHA, REFERENCE_VERSION

GENERATED_ON = "2026-12-10"
NONCE = "AHSNDV3ABI6U8OIgKaj3aky91ZpNL54I5_7-qwtC6q2s"
LATER = "2021-01-01T00:00:01.000000+00:00"


def credential(label):
    return coring.Diger(ser=label.encode()).qb64


def altered(serder, **fields):
    """The event with `fields` changed and its SAID computed again."""
    sad = dict(serder.ked)
    sad.update(fields)
    return serdering.SerderKERI(sad=sad, makify=True)


def seal(serder):
    return {"i": serder.ked["i"], "s": serder.ked["s"], "d": serder.said}


class Issuer(Controller):
    """A controller whose interactions anchor what it is given."""

    def __init__(self, seed):
        super().__init__(seed)
        self.last = self.icp

    def anchor(self, *seals):
        self.last = eventing.interact(pre=self.pre, dig=self.last.said, sn=self.last.sn + 1, data=list(seals))
        return self.last


def message(serder, couple=None, sigers=()):
    """The event with the backers' signatures and the couple naming the event that anchors it."""
    stream = bytearray(serder.raw)
    if sigers:
        counter = core.Counter(core.Codens.WitnessIdxSigs, count=len(sigers), gvrsn=kering.Vrsn_1_0)
        stream.extend(counter.qb64b)
        for siger in sigers:
            stream.extend(siger.qb64b)
    if couple is not None:
        number, said = couple
        counter = core.Counter(core.Codens.SealSourceCouples, count=1, gvrsn=kering.Vrsn_1_0)
        stream.extend(counter.qb64b)
        stream.extend(coring.Seqner(sn=number).qb64b)
        stream.extend(said.encode())
    return bytes(stream)


class Scenario:
    """Offers keripy one message at a time and snapshots what it holds after each."""

    def __init__(self, name, description):
        self.name = name
        self.description = description
        self.steps = []
        self.tevers = {}
        self.followed = []
        self.extra = []
        helping.nowIso8601 = lambda: STAMP
        self.context = habbing.openHby(name=name, temp=True, salt=signing.Salter(raw=b"0123456789abcdef").qb64)
        self.hby = self.context.__enter__()
        self.reger = viring.Reger(name=name, temp=True)
        self.kevery = eventing.Kevery(db=self.hby.db, lax=True, local=False)
        self.parser = parsing.Parser(kvy=self.kevery)

    def _snapshot(self, step):
        step["registries"] = {name: dataclasses.asdict(tever.state()) for name, tever in self.tevers.items()}
        credentials = {}
        logged = {}
        for identifier in self.followed:
            registries = [tever.regk for tever in self.tevers.values()]
            if identifier not in registries and identifier != self.registry:
                states = [tever.vcState(identifier) for tever in self.tevers.values()]
                states = [dataclasses.asdict(state) for state in states[:1] if state is not None]
                credentials[identifier] = states[0] if states else None
            saids = [bytes(dig).decode() for _, _, dig in self.reger.getTelItemPreIter(pre=identifier.encode())]
            logged[identifier] = saids
        step["credentials"] = credentials
        step["logged"] = logged
        self.steps.append(step)
        return self

    def follow(self, registry, *credentials):
        """The registry and the credentials whose logs each step records."""
        self.registry = registry
        self.followed.extend([registry, *credentials])
        return self

    def event(self, name, stream):
        self.parser.parse(ims=bytearray(stream))
        return self._snapshot({"name": name, "kind": "event", "message": stream.decode("utf-8")})

    def tel(self, name, registry, serder, anchor=None, sigers=(), couple=None):
        """Offers the registry's `Tever` an event said to be anchored by `anchor`."""
        if couple is None and anchor is not None:
            couple = (anchor.sn, anchor.said)
        seqner = coring.Seqner(sn=couple[0]) if couple else None
        saider = coring.Saider(qb64=couple[1]) if couple else None
        try:
            if registry in self.tevers:
                self.tevers[registry].update(serder=serder, seqner=seqner, saider=saider, bigers=list(sigers))
            else:
                self.tevers[registry] = registering.Tever(serder=serder, seqner=seqner, saider=saider,
                                                         bigers=list(sigers), db=self.hby.db, reger=self.reger)
            outcome = "Accepted"
        except Exception as error:  # the kind of refusal is what is recorded
            outcome = type(error).__name__
        stream = message(serder, couple=couple, sigers=sigers)
        return self._snapshot({"name": name, "kind": "tel", "registry": registry, "outcome": outcome,
                               "message": stream.decode("utf-8")})

    def further(self, name, serder, anchor):
        """An event keripy is not offered, kept for the port to be offered after the steps."""
        stream = message(serder, couple=(anchor.sn, anchor.said))
        self.extra.append({"name": name, "message": stream.decode("utf-8")})
        return self

    def record(self):
        self.reger.close(clear=True)
        self.context.__exit__(None, None, None)
        return {"name": self.name, "description": self.description, "steps": self.steps, "further": self.extra}


def backerless():
    c = Issuer(1)
    vcp = registering.incept(c.pre, baks=[], toad=0, cnfg=["NB"], nonce=NONCE)
    one, two = credential("one"), credential("two")
    iss = registering.issue(one, vcp.pre, dt=STAMP)
    rev = registering.revoke(one, vcp.pre, iss.said, dt=LATER)
    other = registering.issue(two, vcp.pre, dt=STAMP)
    incepted = c.anchor(seal(vcp))
    issued = c.anchor(seal(iss))
    revoked = c.anchor(seal(rev))
    among = c.anchor(seal(other), {"d": credential("something else")})
    unissued = registering.revoke(credential("three"), vcp.pre, iss.said, dt=LATER)
    lone = c.anchor(seal(unissued))
    return (Scenario("backerless_registry",
                     "A registry without backers and a credential of it: each event waits for the issuer's"
                     " event that anchors it, and is accepted once that is in the issuer's log.")
            .follow(vcp.pre, one, two)
            .event("issuer_inception", c.log(c.icp))
            .tel("inception_without_a_couple", "registry", vcp)
            .tel("inception_before_its_anchor", "registry", vcp, anchor=incepted)
            .event("inception_anchored", c.log(incepted))
            .tel("inception", "registry", vcp, anchor=incepted)
            .tel("issuance_before_its_anchor", "registry", iss, anchor=issued)
            .event("issuance_anchored", c.log(issued))
            .tel("issuance", "registry", iss, anchor=issued)
            .tel("issuance_again", "registry", iss, anchor=issued)
            .tel("revocation_before_its_anchor", "registry", rev, anchor=revoked)
            .event("revocation_anchored", c.log(revoked))
            .tel("revocation", "registry", rev, anchor=revoked)
            .event("anchored_among_other_seals", c.log(among))
            .event("revocation_of_what_was_not_issued_anchored", c.log(lone))
            .further("issuance_anchored_among_other_seals", other, among)
            .further("revocation_of_what_was_not_issued", unissued, lone)
            .record())


def refused():
    c = Issuer(10)
    vcp = registering.incept(c.pre, baks=[], toad=0, cnfg=["NB"], nonce=NONCE)
    elsewhere = registering.incept(c.pre, baks=[], toad=0, cnfg=["NB"], nonce=credential("another nonce"))
    one, two, three = credential("one"), credential("two"), credential("three")
    iss = registering.issue(one, vcp.pre, dt=STAMP)
    rev = registering.revoke(one, vcp.pre, iss.said, dt=LATER)
    foreign = registering.issue(two, elsewhere.pre, dt=STAMP)
    numbered = altered(registering.issue(two, vcp.pre, dt=STAMP), s="1")
    misplaced = registering.revoke(one, vcp.pre, vcp.said, dt=LATER)
    reissued = registering.issue(one, vcp.pre, dt=LATER)
    again = altered(registering.revoke(one, vcp.pre, rev.said, dt=LATER), s="2")
    vrt = registering.rotate(vcp.pre, vcp.said, sn=1, toad=0, baks=[], cuts=[], adds=[])
    bis = registering.backerIssue(three, vcp.pre, 0, vcp.said, dt=STAMP)
    incepted = c.anchor(seal(vcp))
    issued = c.anchor(seal(iss))
    revoked = c.anchor(seal(rev))
    anchors = {serder.said: c.anchor(seal(serder))
               for serder in (foreign, numbered, misplaced, reissued, again, vrt, bis)}
    scenario = (Scenario("refused",
                         "What a registry without backers does not take: an event its anchor does not name,"
                         " an issuance of another registry or not numbered zero, a revocation not"
                         " following the issuance, a rotation, and a backed issuance.")
                .follow(vcp.pre, one, two, three)
                .event("issuer_inception", c.log(c.icp))
                .event("inception_anchored", c.log(incepted))
                .event("issuance_anchored", c.log(issued))
                .event("revocation_anchored", c.log(revoked)))
    for anchor in anchors.values():
        scenario.event(f"anchored_at_{anchor.sn}", c.log(anchor))
    return (scenario
            .tel("issuance_as_an_inception", "registry", iss, anchor=issued)
            .tel("inception_with_another_events_anchor", "registry", vcp, anchor=issued)
            .tel("inception_with_a_wrong_said_in_the_couple", "registry", vcp, couple=(incepted.sn, issued.said))
            .tel("inception_with_a_number_past_the_log", "registry", vcp, couple=(99, incepted.said))
            .tel("inception", "registry", vcp, anchor=incepted)
            .tel("issuance_of_another_registry", "registry", foreign, anchor=anchors[foreign.said])
            .tel("issuance_not_numbered_zero", "registry", numbered, anchor=anchors[numbered.said])
            .tel("issuance", "registry", iss, anchor=issued)
            .tel("revocation_not_following_the_issuance", "registry", misplaced, anchor=anchors[misplaced.said])
            .tel("revocation", "registry", rev, anchor=revoked)
            .tel("rotation", "registry", vrt, anchor=anchors[vrt.said])
            .tel("backed_issuance", "registry", bis, anchor=anchors[bis.said])
            .further("another_issuance_of_the_credential", reissued, anchors[reissued.said])
            .further("second_revocation", again, anchors[again.said])
            .record())


def backed():
    c = Issuer(20)
    backers = [signer(seed, transferable=False) for seed in (30, 31, 32)]
    names = [backer.verfer.qb64 for backer in backers]

    def signed(serder, *indices, by=None):
        by = backers if by is None else by
        return [by[index].sign(ser=serder.raw, index=index) for index in indices]

    vcp = registering.incept(c.pre, baks=names[:2], toad=2, cnfg=[], nonce=NONCE)
    one = credential("one")
    iss = registering.issue(one, vcp.pre, dt=STAMP)
    bis = registering.backerIssue(one, vcp.pre, 0, vcp.said, dt=STAMP)
    vrt = registering.rotate(vcp.pre, vcp.said, sn=1, toad=2, baks=names[:2], cuts=[names[0]], adds=[names[2]])
    after = [names[1], names[2]]
    turned = [backers[1], backers[2]]
    strangers = altered(vrt, br=[names[2]], ba=[], bt="2")
    doubled = altered(vrt, ba=[names[2], names[2]])
    held = altered(vrt, br=[], ba=[names[1]], bt="2")
    high = altered(vrt, bt="3")
    skipped = altered(vrt, s="2")
    unlinked = altered(vrt, p=iss.said)
    incepted = c.anchor(seal(vcp))
    anchors = {serder.said: c.anchor(seal(serder))
               for serder in (iss, bis, strangers, doubled, held, high, skipped, unlinked, vrt)}
    scenario = (Scenario("backed_registry",
                         "A registry with two backers, both needed: its inception and its rotation wait for"
                         " the backers' signatures, a rotation changes the backers, and a plain issuance is"
                         " not taken.")
                .follow(vcp.pre, one)
                .event("issuer_inception", c.log(c.icp))
                .event("inception_anchored", c.log(incepted)))
    for anchor in anchors.values():
        scenario.event(f"anchored_at_{anchor.sn}", c.log(anchor))
    return (scenario
            .tel("inception_without_signatures", "registry", vcp, anchor=incepted)
            .tel("inception_with_one_signature", "registry", vcp, anchor=incepted, sigers=signed(vcp, 0))
            .tel("inception_with_a_strangers_signature", "registry", vcp, anchor=incepted,
                 sigers=signed(vcp, 0) + [backers[2].sign(ser=vcp.raw, index=1)])
            .tel("inception", "registry", vcp, anchor=incepted, sigers=signed(vcp, 0, 1))
            .tel("plain_issuance", "registry", iss, anchor=anchors[iss.said])
            .tel("rotation_cutting_a_stranger", "registry", strangers, anchor=anchors[strangers.said],
                 sigers=signed(strangers, 0, 1))
            .tel("rotation_adding_twice", "registry", doubled, anchor=anchors[doubled.said])
            .tel("rotation_adding_a_backer_held", "registry", held, anchor=anchors[held.said])
            .tel("rotation_with_a_threshold_too_high", "registry", high, anchor=anchors[high.said])
            .tel("rotation_out_of_order", "registry", skipped, anchor=anchors[skipped.said])
            .tel("rotation_not_following_the_inception", "registry", unlinked, anchor=anchors[unlinked.said])
            .tel("rotation_signed_by_the_backers_before", "registry", vrt, anchor=anchors[vrt.said],
                 sigers=signed(vrt, 0, 1))
            .tel("rotation", "registry", vrt, anchor=anchors[vrt.said], sigers=signed(vrt, 0, 1, by=turned))
            .tel("backed_issuance", "registry", bis, anchor=anchors[bis.said], sigers=signed(bis, 0, 1))
            .record())


def main():
    scenarios = [backerless(), refused(), backed()]
    fixture = {
        "schema_version": 1,
        "upstream": "https://github.com/WebOfTrust/keripy.git",
        "reference_sha": REFERENCE_SHA,
        "reference_version": REFERENCE_VERSION,
        "generated_on": GENERATED_ON,
        "sources": ["src/keri/vdr/eventing.py", "src/keri/vdr/viring.py"],
        "now": STAMP,
        "scenarios": scenarios,
    }
    output = pathlib.Path(__file__).resolve().parents[2] / "crates" / "keri-tel" / "fixtures" / "tever-keripy" / "v1.json"
    rendered = json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if output.read_text(encoding="utf-8") != rendered:
            raise SystemExit("tever-keripy fixture is stale; run with --write")
    elif "--write" in sys.argv:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


if __name__ == "__main__":
    main()

"""Generates and checks vectors of many registries from the pinned keripy.

Each scenario offers keripy, unmodified and with its clock pinned, the issuer's key events and
registry events for a ``Tevery``, sweeps its escrows, and records what keripy made of each and
what it then holds. keripy is pinned in ``pyproject.toml`` and ``uv.lock`` beside this file; run
from the repository root:

    uv sync --locked --project tools/reference-vectors
    DYLD_LIBRARY_PATH=/opt/homebrew/lib uv run --project tools/reference-vectors \\
        python tools/reference-vectors/tevery_keripy.py --write   # or --check

``DYLD_LIBRARY_PATH`` is only needed where pysodium cannot find libsodium on its own.
"""

import dataclasses
import json
import pathlib
import sys

from keri.app import habbing
from keri.core import coring, eventing, parsing, signing
from keri.help import helping
from keri.vdr import eventing as registering
from keri.vdr import viring

from kevery_keripy import STAMP, signer
from reference import REFERENCE_SHA, REFERENCE_VERSION
from tever_keripy import LATER, NONCE, Issuer, altered, credential, message, seal

GENERATED_ON = "2026-12-10"


class Scenario:
    """Offers keripy one message at a time and snapshots what it holds after each."""

    def __init__(self, name, description):
        self.name = name
        self.description = description
        self.steps = []
        self.followed = []
        self.extra = []
        helping.nowIso8601 = lambda: STAMP
        self.context = habbing.openHby(name=name, temp=True, salt=signing.Salter(raw=b"0123456789abcdef").qb64)
        self.hby = self.context.__enter__()
        self.reger = viring.Reger(name=name, temp=True)
        self.kevery = eventing.Kevery(db=self.hby.db, lax=True, local=False)
        self.tevery = registering.Tevery(reger=self.reger, db=self.hby.db, local=False)
        self.parser = parsing.Parser(kvy=self.kevery)

    def _waiting(self, items):
        return sorted(bytes(said).decode() for _, said in items)

    def _snapshot(self, step):
        tevers = self.tevery.tevers
        step["registries"] = {name: dataclasses.asdict(tever.state()) for name, tever in tevers.items()}
        credentials = {}
        logged = {}
        for identifier in self.followed:
            if identifier in self.issued:
                tever = tevers.get(self.issued[identifier])
                held = tever is not None and tever.vcSn(identifier) is not None
                credentials[identifier] = dataclasses.asdict(tever.vcState(identifier)) if held else None
            saids = [bytes(dig).decode() for _, _, dig in self.reger.getTelItemPreIter(pre=identifier.encode())]
            logged[identifier] = saids
        step["credentials"] = credentials
        step["logged"] = logged
        step["out_of_order"] = self._waiting(self.reger.getOotItemIter())
        step["anchorless"] = self._waiting(self.reger.getTaeItemIter())
        step["unsigned"] = self._waiting(self.reger.getTweItemIter())
        self.steps.append(step)
        return self

    def follow(self, registries, **credentials):
        """The registries and the credentials, each with its registry, whose logs each step records."""
        self.issued = {credential(label): registry for label, registry in credentials.items()}
        self.followed.extend([*registries, *self.issued])
        return self

    def event(self, name, stream):
        self.parser.parse(ims=bytearray(stream))
        return self._snapshot({"name": name, "kind": "event", "message": stream.decode("utf-8")})

    def tel(self, name, serder, anchor, sigers=()):
        """Offers the `Tevery` an event said to be anchored by `anchor`."""
        try:
            self.tevery.processEvent(serder=serder, seqner=coring.Seqner(sn=anchor.sn),
                                     saider=coring.Saider(qb64=anchor.said), wigers=list(sigers) or None)
            outcome = "Accepted"
        except Exception as error:  # noqa: BLE001 - the error class is the datum being recorded
            outcome = type(error).__name__
        stream = message(serder, couple=(anchor.sn, anchor.said), sigers=sigers)
        return self._snapshot({"name": name, "kind": "tel", "outcome": outcome, "message": stream.decode("utf-8")})

    def escrows(self, name):
        self.tevery.processEscrows()
        return self._snapshot({"name": name, "kind": "escrows", "message": ""})

    def query(self, name, route, requester, **arguments):
        """Offers the `Tevery` a query from `requester` and records what it cues."""
        serder = eventing.query(route=route, query=arguments, stamp=STAMP)
        self.tevery.cues.clear()
        try:
            self.tevery.processQuery(serder, source=coring.Prefixer(qb64=requester))
            outcome = "Accepted"
        except Exception as error:  # noqa: BLE001 - the error class is the datum being recorded
            outcome = type(error).__name__
        cues = []
        while self.tevery.cues:
            cue = dict(self.tevery.cues.popleft())
            if "msgs" in cue:
                cue["msgs"] = [bytes(msg).decode("utf-8") for msg in cue["msgs"]]
            if not isinstance(cue["dest"], str):
                cue["dest"] = cue["dest"].qb64
            cues.append(cue)
        step = {"name": name, "kind": "query", "outcome": outcome, "message": serder.raw.decode("utf-8"),
                "cues": cues}
        return self._snapshot(step)

    def further(self, name, serder, anchor=None, sigers=()):
        """An event keripy is not offered, kept for the port to be offered after the steps."""
        couple = (anchor.sn, anchor.said) if anchor is not None else None
        stream = message(serder, couple=couple, sigers=sigers)
        self.extra.append({"name": name, "message": stream.decode("utf-8")})
        return self

    def record(self):
        self.reger.close(clear=True)
        self.context.__exit__(None, None, None)
        return {"name": self.name, "description": self.description, "steps": self.steps, "further": self.extra}


def out_of_order():
    c = Issuer(40)
    vcp = registering.incept(c.pre, baks=[], toad=0, cnfg=["NB"], nonce=NONCE)
    second = registering.incept(c.pre, baks=[], toad=0, cnfg=["NB"], nonce=credential("another nonce"))
    one, two = credential("one"), credential("two")
    iss = registering.issue(one, vcp.pre, dt=STAMP)
    rev = registering.revoke(one, vcp.pre, iss.said, dt=LATER)
    other = registering.issue(two, second.pre, dt=STAMP)
    reissued = registering.issue(one, vcp.pre, dt=LATER)
    unlinked = registering.revoke(two, second.pre, vcp.said, dt=LATER)
    events = (vcp, second, iss, rev, other, reissued, unlinked)
    anchors = {serder.said: c.anchor(seal(serder)) for serder in events}
    scenario = (Scenario("out_of_order",
                         "Two registries of one issuer, whose log holds every anchor. Credential events"
                         " offered before their registry or their issuance wait, and are accepted by a"
                         " sweep once what they follow is held; one that does not fit is dropped then.")
                .follow([vcp.pre, second.pre], one=vcp.pre, two=second.pre)
                .event("issuer_inception", c.log(c.icp)))
    for anchor in anchors.values():
        scenario.event(f"anchored_at_{anchor.sn}", c.log(anchor))

    def offer(name, serder):
        return scenario.tel(name, serder, anchors[serder.said])

    offer("revocation_before_its_registry", rev)
    offer("issuance_before_its_registry", iss)
    scenario.escrows("sweep_without_the_registry")
    offer("inception", vcp)
    offer("inception_again", vcp)
    offer("issuance_of_another_registry_not_held", other)
    scenario.escrows("sweep_with_the_first_registry")
    offer("issuance_again", iss)
    offer("another_issuance_of_the_credential", reissued)
    offer("revocation_again", rev)
    offer("revocation_not_following_an_issuance", unlinked)
    offer("second_inception", second)
    scenario.escrows("sweep_with_both_registries")
    scenario.escrows("sweep_again")
    return scenario.record()


def anchorless():
    c = Issuer(50)
    vcp = registering.incept(c.pre, baks=[], toad=0, cnfg=["NB"], nonce=NONCE)
    one = credential("one")
    iss = registering.issue(one, vcp.pre, dt=STAMP)
    rev = registering.revoke(one, vcp.pre, iss.said, dt=LATER)
    incepted = c.anchor(seal(vcp))
    issued = c.anchor(seal(iss))
    revoked = c.anchor(seal(rev))
    return (Scenario("anchorless",
                     "A registry and a credential offered before the issuer's log holds their anchors:"
                     " each waits, and a sweep accepts it once its anchor is logged.")
            .follow([vcp.pre], one=vcp.pre)
            .event("issuer_inception", c.log(c.icp))
            .tel("inception_before_its_anchor", vcp, incepted)
            .tel("issuance_before_its_registry", iss, issued)
            .tel("revocation_before_its_registry", rev, revoked)
            .escrows("sweep_without_anchors")
            .event("inception_anchored", c.log(incepted))
            .escrows("sweep_with_the_inception_anchored")
            .escrows("sweep_again")
            .event("issuance_anchored", c.log(issued))
            .escrows("sweep_with_the_issuance_anchored")
            .escrows("sweep_once_more")
            .event("revocation_anchored", c.log(revoked))
            .escrows("sweep_with_the_revocation_anchored")
            .escrows("last_sweep")
            .further("issuance_without_a_couple", iss)
            .record())


def backed():
    c = Issuer(60)
    backers = [signer(seed, transferable=False) for seed in (70, 71, 72)]
    names = [backer.verfer.qb64 for backer in backers]

    def signed(serder, *indices, by=None):
        by = backers if by is None else by
        return [by[index].sign(ser=serder.raw, index=index) for index in indices]

    vcp = registering.incept(c.pre, baks=names[:2], toad=2, cnfg=[], nonce=NONCE)
    vrt = registering.rotate(vcp.pre, vcp.said, sn=1, toad=2, baks=names[:2], cuts=[names[0]], adds=[names[2]])
    after = [names[1], names[2]]
    turned = [backers[1], backers[2]]
    next_ = registering.rotate(vcp.pre, vrt.said, sn=2, toad=1, baks=after, cuts=[names[1]], adds=[])
    last = [backers[2]]
    third = registering.rotate(vcp.pre, next_.said, sn=3, toad=1, baks=[names[2]], cuts=[], adds=[names[0]])
    ending = [backers[2], backers[0]]
    wrong = altered(vrt, p=vcp.pre, s="4")
    incepted = c.anchor(seal(vcp))
    rotated = c.anchor(seal(vrt))
    anchors = {serder.said: c.anchor(seal(serder)) for serder in (next_, wrong, third)}
    return (Scenario("backed_registry",
                     "A registry with two backers, both needed: its events wait for the backers'"
                     " signatures and for the event before them.")
            .follow([vcp.pre])
            .event("issuer_inception", c.log(c.icp))
            .event("inception_anchored", c.log(incepted))
            .event("rotation_anchored", c.log(rotated))
            .event("second_rotation_anchored", c.log(anchors[next_.said]))
            .event("misnumbered_rotation_anchored", c.log(anchors[wrong.said]))
            .event("third_rotation_anchored", c.log(anchors[third.said]))
            .tel("rotation_before_the_inception", vrt, rotated, sigers=signed(vrt, 0, 1, by=turned))
            .tel("inception_with_one_signature", vcp, incepted, sigers=signed(vcp, 0))
            .escrows("sweep_with_one_signature")
            .tel("inception", vcp, incepted, sigers=signed(vcp, 0, 1))
            .tel("rotation", vrt, rotated, sigers=signed(vrt, 0, 1, by=turned))
            .tel("rotation_again", vrt, rotated, sigers=signed(vrt, 0, 1, by=turned))
            .tel("rotation_past_the_next", wrong, anchors[wrong.said], sigers=signed(wrong, 0, 1, by=turned))
            .tel("third_rotation_before_the_second", third, anchors[third.said], sigers=signed(third, 0, by=ending))
            .tel("second_rotation", next_, anchors[next_.said], sigers=signed(next_, 0, by=last))
            .escrows("sweep_with_the_registry_rotated_twice")
            .further("inception_with_the_other_signature", vcp, incepted, sigers=signed(vcp, 1))
            .record())


def queries():
    c = Issuer(80)
    backers = [signer(seed, transferable=False) for seed in (90, 91)]
    names = [backer.verfer.qb64 for backer in backers]
    asker = signer(95, transferable=False).verfer.qb64
    vcp = registering.incept(c.pre, baks=[], toad=0, cnfg=["NB"], nonce=NONCE)
    one, two = credential("one"), credential("two")
    iss = registering.issue(one, vcp.pre, dt=STAMP)
    rev = registering.revoke(one, vcp.pre, iss.said, dt=LATER)
    with_backers = registering.incept(c.pre, baks=names, toad=1, cnfg=[], nonce=credential("another nonce"))
    vrt = registering.rotate(with_backers.pre, with_backers.said, sn=1, toad=1, baks=names, cuts=[names[0]], adds=[])
    events = (vcp, iss, rev, with_backers, vrt)
    anchors = {serder.said: c.anchor(seal(serder)) for serder in events}
    scenario = (Scenario("queries",
                         "A registry without backers with a credential issued and revoked, and a registry"
                         " with backers rotated once, asked for their events (`tels`) and states (`tsn`).")
                .follow([vcp.pre, with_backers.pre], one=vcp.pre, two=vcp.pre)
                .event("issuer_inception", c.log(c.icp)))
    for anchor in anchors.values():
        scenario.event(f"anchored_at_{anchor.sn}", c.log(anchor))
    scenario.tel("inception", vcp, anchors[vcp.said])
    scenario.tel("issuance", iss, anchors[iss.said])
    scenario.tel("revocation", rev, anchors[rev.said])
    scenario.tel("backed_inception", with_backers, anchors[with_backers.said],
                 sigers=[backers[0].sign(ser=with_backers.raw, index=0), backers[1].sign(ser=with_backers.raw, index=1)])
    scenario.tel("backed_rotation", vrt, anchors[vrt.said], sigers=[backers[1].sign(ser=vrt.raw, index=0)])
    unknown = credential("no registry")
    return (scenario
            .query("events_of_a_registry", "tels", asker, ri=vcp.pre, i="", src=c.pre)
            .query("events_of_a_registry_and_a_credential", "tels", asker, ri=vcp.pre, i=one, src=c.pre)
            .query("events_of_a_registry_and_a_credential_not_issued", "tels", asker, ri=vcp.pre, i=two, src=c.pre)
            .query("events_of_a_registry_with_backers", "tels", asker, ri=with_backers.pre, i="", src=c.pre)
            .query("events_of_a_registry_not_held", "tels", asker, ri=unknown, i="", src=c.pre)
            .query("state_of_a_registry", "tsn", asker, ri=vcp.pre, i="")
            .query("state_of_a_registry_and_a_credential", "tsn", asker, ri=vcp.pre, i=one)
            .query("state_of_a_registry_with_backers", "tsn", asker, ri=with_backers.pre, i="")
            .query("state_of_a_registry_not_held", "tsn", asker, ri=unknown, i="")
            .query("another_route", "logs", asker, ri=vcp.pre, i="")
            .query("state_of_a_credential_not_issued", "tsn", asker, ri=vcp.pre, i=two)
            .record())


def main():
    scenarios = [out_of_order(), anchorless(), backed(), queries()]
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
    output = pathlib.Path(__file__).resolve().parents[2] / "crates" / "keri-tel" / "fixtures" / "tevery-keripy" / "v1.json"
    rendered = json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if output.read_text(encoding="utf-8") != rendered:
            raise SystemExit("tevery-keripy fixture is stale; run with --write")
    elif "--write" in sys.argv:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


if __name__ == "__main__":
    main()
